<?php

/*
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

declare(strict_types=1);

namespace Smithy\Auth;

/**
 * Long-lived chain of ordered identity resolvers for one identity type.
 *
 * Implementations assemble provider registrations once, then reuse the same
 * chain across requests. The chain itself remains an
 * {@see IdentityResolverInterface}; callers need not know whether the
 * underlying identity came from a single resolver or a composed chain.
 *
 * @template-covariant TIdentity of IdentityInterface
 * @extends IdentityResolverInterface<TIdentity>
 */
interface IdentityChainInterface extends IdentityResolverInterface
{
    /**
     * Return the identity type this chain resolves.
     *
     * @return class-string<IdentityInterface>
     */
    public function identityType(): string;

    /**
     * Pass the rejected identity unchanged to every child resolver that
     * accepts its type.
     *
     * @return void
     */
    public function invalidate(IdentityInterface $rejectedIdentity): void;

    /**
     * Return true when any child resolver supports invalidation.
     */
    public function isInvalidationSupported(): bool;

    /**
     * Metadata for the most recent successful resolution, or null when the
     * chain has not yet resolved an identity.
     */
    public function getLastResolvedMetadata(): ?ResolvedIdentityMetadata;
}
