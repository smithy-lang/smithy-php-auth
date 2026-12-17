<?php

/*
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

declare(strict_types=1);

namespace Smithy\Auth;

/**
 * Chain provider that also creates a resolver when another provider names it
 * as a credential source.
 *
 * An {@see IdentityChain} registers every source provider by its canonical
 * name before assembly, whether or not the provider registers a top-level
 * resolver. Other providers request it through
 * {@see ChainSetup::sourceResolver()}. The created resolver is independent
 * of the setup: implementations copy the values they need and keep no
 * reference to the {@see ChainSetup}.
 */
interface SourceIdentityProviderInterface extends ChainIdentityProviderInterface
{
    /**
     * Create a resolver for the requested identity type.
     *
     * @param class-string<IdentityInterface> $identityType
     * @return IdentityResolverInterface<IdentityInterface>|null Null when this
     *     provider does not resolve the requested identity type.
     */
    public function createResolver(
        string $identityType,
        ChainSetup $setup
    ): ?IdentityResolverInterface;
}
