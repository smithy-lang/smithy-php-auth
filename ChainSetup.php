<?php

/*
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

declare(strict_types=1);

namespace Smithy\Auth;

/**
 * Mutable assembly context used while constructing an {@see IdentityChain}.
 *
 * Providers share this object sequentially during assembly. They read the
 * environment through {@see self::getenv()}, attach arbitrary state into the
 * property bag, request named source resolvers through
 * {@see self::sourceResolver()}, and register resolvers tagged with the
 * current provider's metadata.
 */
final class ChainSetup
{
    /** @var array<string, mixed> */
    private array $properties;

    /**
     * @var list<array{
     *     resolver: IdentityResolverInterface<IdentityInterface>,
     *     metadata: ResolvedIdentityMetadata,
     *     terminal: bool
     * }>
     */
    private array $registrations = [];

    /** @var list<string> */
    private array $detectedSlots = [];

    private ?ResolvedIdentityMetadata $currentProvider = null;

    private bool $terminal = false;

    /** @var \Closure(string): (string|false|null) */
    private readonly \Closure $getenv;

    /** @var array<string, SourceIdentityProviderInterface> */
    private readonly array $sourceProviders;

    /**
     * @param array<string, mixed> $properties
     * @param null|callable(string): (string|false|null) $getenv Environment
     *     lookup. Null reads `$_ENV`, then `getenv()`.
     * @param list<SourceIdentityProviderInterface> $sourceProviders
     *     Providers available by canonical name to
     *     {@see self::sourceResolver()}.
     */
    public function __construct(
        array $properties = [],
        ?callable $getenv = null,
        array $sourceProviders = []
    ) {
        $this->properties = $properties;
        $this->getenv = $getenv === null
            ? static fn(string $name): string|false
                => $_ENV[$name] ?? \getenv($name)
            : \Closure::fromCallable($getenv);
        $registered = [];
        foreach ($sourceProviders as $provider) {
            $registered[\strtolower($provider->name())] = $provider;
        }
        $this->sourceProviders = $registered;
    }

    /**
     * Return an environment variable, or null when it is unset or empty.
     */
    public function getenv(string $name): ?string
    {
        $value = ($this->getenv)($name);
        if (!\is_string($value) || $value === '') {
            return null;
        }

        return $value;
    }

    /**
     * Create a resolver from the source provider with this canonical name.
     *
     * Names match case-insensitively. The provider does not need to have
     * registered a top-level resolver.
     *
     * @param class-string<IdentityInterface> $identityType
     * @return IdentityResolverInterface<IdentityInterface>|null Null when no source
     *     provider has this name, or when it does not resolve the
     *     identity type.
     */
    public function sourceResolver(
        string $providerName,
        string $identityType
    ): ?IdentityResolverInterface
    {
        $provider = $this->sourceProviders[\strtolower($providerName)] ?? null;

        return $provider?->createResolver($identityType, $this);
    }

    /**
     * Return all setup properties.
     *
     * @return array<string, mixed>
     */
    public function properties(): array
    {
        return $this->properties;
    }

    /**
     * Return true if a setup property exists.
     */
    public function hasProperty(string $key): bool
    {
        return \array_key_exists($key, $this->properties);
    }

    /**
     * Get a setup property.
     */
    public function getProperty(string $key, mixed $default = null): mixed
    {
        return \array_key_exists($key, $this->properties)
            ? $this->properties[$key]
            : $default;
    }

    /**
     * Set a setup property.
     *
     * @return void
     */
    public function setProperty(string $key, mixed $value): void
    {
        $this->properties[$key] = $value;
    }

    /**
     * Set the provider whose resolver registrations are being collected.
     *
     * @param ChainIdentityProviderInterface $provider
     * @return void
     */
    public function setCurrentProvider(
        ChainIdentityProviderInterface $provider
    ): void
    {
        $this->currentProvider = new ResolvedIdentityMetadata(
            providerName: $provider->name(),
            featureIds: $provider->featureIds()
        );
    }

    /**
     * Add a resolver to the identity chain.
     *
     * @param IdentityResolverInterface<IdentityInterface> $resolver
     * @param null|list<string> $featureIds
     *
     * @return void
     */
    public function addResolver(
        IdentityResolverInterface $resolver,
        ?array $featureIds = null
    ): void
    {
        if ($this->terminal) {
            throw new \LogicException(
                'Cannot register more resolvers after a terminal resolver.'
            );
        }

        $this->registrations[] = [
            'resolver' => $resolver,
            'metadata' => $this->metadataForRegistration($featureIds),
            'terminal' => false
        ];
    }

    /**
     * Add a terminal resolver to the identity chain.
     *
     * @param IdentityResolverInterface<IdentityInterface> $resolver
     * @param null|list<string> $featureIds
     *
     * @return void
     */
    public function addTerminalResolver(
        IdentityResolverInterface $resolver,
        ?array $featureIds = null
    ): void
    {
        if ($this->terminal) {
            throw new \LogicException(
                'A terminal resolver has already been registered.'
            );
        }

        $this->registrations[] = [
            'resolver' => $resolver,
            'metadata' => $this->metadataForRegistration($featureIds),
            'terminal' => true
        ];
        $this->terminal = true;
    }

    /**
     * Mark a provider slot as detected.
     *
     * @return void
     */
    public function markDetected(string $slot): void
    {
        if ($slot === '' || \in_array($slot, $this->detectedSlots, true)) {
            return;
        }

        $this->detectedSlots[] = $slot;
    }

    /**
     * Return detected provider slots.
     *
     * @return list<string>
     */
    public function detectedSlots(): array
    {
        return $this->detectedSlots;
    }

    /**
     * Return resolver registrations in insertion order.
     *
     * @return list<array{
     *     resolver: IdentityResolverInterface<IdentityInterface>,
     *     metadata: ResolvedIdentityMetadata,
     *     terminal: bool
     * }>
     */
    public function registrations(): array
    {
        return $this->registrations;
    }

    /**
     * Return true if a terminal resolver has been registered.
     */
    public function isTerminal(): bool
    {
        return $this->terminal;
    }

    private function requireCurrentProvider(): ResolvedIdentityMetadata
    {
        if ($this->currentProvider === null) {
            throw new \LogicException(
                'No current provider is active on the chain setup.'
            );
        }

        return $this->currentProvider;
    }

    /**
     * @param null|list<string> $featureIds
     */
    private function metadataForRegistration(
        ?array $featureIds
    ): ResolvedIdentityMetadata
    {
        $metadata = $this->requireCurrentProvider();
        if ($featureIds === null) {
            return $metadata;
        }

        return new ResolvedIdentityMetadata(
            providerName: $metadata->providerName,
            featureIds: $featureIds
        );
    }
}
