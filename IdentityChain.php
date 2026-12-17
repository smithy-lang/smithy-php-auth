<?php

/*
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

declare(strict_types=1);

namespace Smithy\Auth;

/**
 * Generic assembly engine for ordered identity providers.
 *
 * A chain resolves one identity type. Concrete runtimes supply the canonical
 * slot order plus discovered provider implementations. The chain validates
 * provider declarations, registers every {@see SourceIdentityProviderInterface}
 * by name, assembles the provider resolver registrations once, and then
 * behaves as a normal identity resolver. Each request runs the registered
 * resolvers in order; caching belongs to the resolvers.
 *
 * @template TIdentity of IdentityInterface
 * @implements IdentityChainInterface<TIdentity>
 */
final class IdentityChain implements IdentityChainInterface
{
    /**
     * @var list<array{
     *     resolver: IdentityResolverInterface<IdentityInterface>,
     *     metadata: ResolvedIdentityMetadata,
     *     terminal: bool
     * }>
     */
    private readonly array $registrations;

    /** @var list<string> */
    private readonly array $detectedSlots;

    private ?ResolvedIdentityMetadata $lastResolvedMetadata = null;

    /** @var list<string> */
    private array $lastProvidersTried = [];

    /**
     * @param class-string<TIdentity> $identityType Identity type
     *     this chain resolves. Providers receive it in
     *     {@see ChainIdentityProviderInterface::setup()}.
     * @param list<ChainIdentityProviderInterface> $providers
     * @param list<string> $slotOrder
     * @param array<string, mixed> $properties
     * @param null|callable(string): (string|false|null) $getenv Environment
     *     lookup used by providers during assembly. Null reads the process
     *     environment.
     * @throws \InvalidArgumentException When provider names or standard
     *     slot claims collide, or a provider rejects its configuration.
     */
    public function __construct(
        private readonly string $identityType,
        array $providers,
        array $slotOrder,
        array $properties = [],
        ?callable $getenv = null
    ) {
        $sortedProviders = self::sortProviders($providers, $slotOrder);
        $setup = new ChainSetup(
            $properties,
            $getenv,
            \array_values(\array_filter(
                $providers,
                static fn(ChainIdentityProviderInterface $provider): bool
                    => $provider instanceof SourceIdentityProviderInterface
            ))
        );

        foreach ($sortedProviders as $provider) {
            $setup->setCurrentProvider($provider);
            $provider->setup($identityType, $setup);
            if ($setup->isTerminal()) {
                break;
            }
        }

        $this->registrations = $setup->registrations();
        $this->detectedSlots = $setup->detectedSlots();
    }

    /** @inheritDoc */
    public function identityType(): string
    {
        return $this->identityType;
    }

    /** @inheritDoc */
    public function resolveIdentity(array $properties = []): IdentityResult
    {
        $this->lastProvidersTried = [];
        if ($this->registrations === []) {
            return IdentityResult::notFound(
                self::class,
                'No identity resolvers were registered in the chain.'
            );
        }

        $failures = [];

        foreach ($this->registrations as $registration) {
            $this->lastProvidersTried[] = $registration['metadata']->providerName;
            $result = $registration['resolver']->resolveIdentity($properties);
            $identity = $result->identity;
            if ($identity === null) {
                if ($registration['terminal']) {
                    $resolver = $result->resolver;

                    return IdentityResult::notFound(
                        $resolver !== null && \class_exists($resolver)
                            ? $resolver
                            : $registration['resolver']::class,
                        (string) $result->error
                    );
                }

                $failures[] = $registration['metadata']->providerName
                    . ': '
                    . $result->error;

                continue;
            }

            if (!\is_a($identity, $this->identityType)) {
                throw new \UnexpectedValueException(
                    'Provider '
                        . $registration['metadata']->providerName
                        . ' resolved '
                        . $identity::class
                        . ', not '
                        . $this->identityType
                        . '.'
                );
            }

            $this->lastResolvedMetadata = $registration['metadata'];

            return IdentityResult::success($identity);
        }

        return IdentityResult::notFound(
            self::class,
            'Unable to resolve identity from any provider in the chain. '
                . 'Tried: '
                . \implode('; ', $failures)
        );
    }

    /**
     * Pass the rejected identity unchanged to every resolver when it is an
     * instance of this chain's identity type.
     */
    public function invalidate(IdentityInterface $rejectedIdentity): void
    {
        if (!$rejectedIdentity instanceof $this->identityType) {
            return;
        }

        foreach ($this->registrations as $registration) {
            $registration['resolver']->invalidate($rejectedIdentity);
        }
    }

    /**
     * Return true when any registered resolver supports invalidation.
     */
    public function isInvalidationSupported(): bool
    {
        foreach ($this->registrations as $registration) {
            if ($registration['resolver']->isInvalidationSupported()) {
                return true;
            }
        }

        return false;
    }

    /** @inheritDoc */
    public function getLastResolvedMetadata(): ?ResolvedIdentityMetadata
    {
        return $this->lastResolvedMetadata;
    }

    /**
     * Return the names of the providers the most recent resolution called,
     * in order. A resolution that ends at a thrown error lists the throwing
     * provider last.
     *
     * @return list<string>
     */
    public function getLastProvidersTried(): array
    {
        return $this->lastProvidersTried;
    }

    /**
     * Return the names of the providers whose resolvers were registered, in
     * resolution order.
     *
     * @return list<string>
     */
    public function getAssembledProviders(): array
    {
        return \array_map(
            static fn(array $registration): string
                => $registration['metadata']->providerName,
            $this->registrations
        );
    }

    /**
     * Return the provider slots detected during setup.
     *
     * @return list<string>
     */
    public function getDetectedSlots(): array
    {
        return $this->detectedSlots;
    }

    /**
     * @param list<ChainIdentityProviderInterface> $providers
     * @param list<string> $slotOrder
     * @return list<ChainIdentityProviderInterface>
     */
    private static function sortProviders(
        array $providers,
        array $slotOrder
    ): array
    {
        $seenNames = [];
        $claimedSlots = [];
        $slotSet = [];
        $before = [];
        $standard = [];
        $after = [];

        foreach ($slotOrder as $slot) {
            if (isset($slotSet[$slot])) {
                throw new \InvalidArgumentException(
                    'Duplicate provider slot registered: ' . $slot . '.'
                );
            }

            $slotSet[$slot] = true;
        }

        foreach ($providers as $provider) {
            $name = $provider->name();
            if ($name === '') {
                throw new \InvalidArgumentException(
                    'Provider names must not be empty.'
                );
            }

            $key = \strtolower($name);
            if (isset($seenNames[$key])) {
                throw new \InvalidArgumentException(
                    'Duplicate provider name registered: ' . $name . '.'
                );
            }
            $seenNames[$key] = true;

            $ordering = $provider->ordering();
            if (!isset($slotSet[$ordering->slot])) {
                throw new \InvalidArgumentException(
                    'Provider '
                        . $name
                        . ' references unknown slot '
                        . $ordering->slot
                        . '.'
                );
            }

            if ($ordering->isStandard()) {
                if (isset($claimedSlots[$ordering->slot])) {
                    throw new \InvalidArgumentException(
                        'Multiple providers claim standard slot '
                            . $ordering->slot
                            . '.'
                    );
                }
                $claimedSlots[$ordering->slot] = true;
                $standard[$ordering->slot] = $provider;
                continue;
            }

            if ($ordering->isBefore()) {
                $before[$ordering->slot] ??= [];
                $before[$ordering->slot][] = $provider;
                continue;
            }

            $after[$ordering->slot] ??= [];
            $after[$ordering->slot][] = $provider;
        }

        $sorted = [];
        foreach ($slotOrder as $slot) {
            foreach ($before[$slot] ?? [] as $provider) {
                $sorted[] = $provider;
            }

            if (isset($standard[$slot])) {
                $sorted[] = $standard[$slot];
            }

            foreach ($after[$slot] ?? [] as $provider) {
                $sorted[] = $provider;
            }
        }

        return $sorted;
    }
}
