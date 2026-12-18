# Changelog

## 0.1.0-RC.10 - 2026-12-18

### Breaking changes

- `IdentityResolverInterface` adds `isInvalidationSupported()`. `ChainIdentityProviderInterface::setup()` takes the identity type as its first argument. `IdentityChain` takes the identity type as its first constructor argument, runs its resolvers on every call, and has no `identityMatcher` argument. `IdentityChainInterface` adds `identityType()` and `isInvalidationSupported()`. `ChainIdentityProviderInterface` and `ChainSetup` take no identity template type, so one provider can serve several identity types; `IdentityChain` raises `UnexpectedValueException` when a resolver returns another identity type.

### Features

- Add `SourceIdentityProviderInterface` and `ChainSetup::sourceResolver()` so a chain provider can use another provider as a named credential source. `ChainSetup::getenv()` reads an environment lookup injected through `IdentityChain`. `IdentityChain` compares provider names case-insensitively, passes invalidation only for its identity type, and reports `getLastProvidersTried()` and `getAssembledProviders()`.

### Bug fixes

- Mask the secret key and session token of AWS credentials in var_dump, print_r and serialize output.
