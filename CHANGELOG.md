# Changelog

## 0.1.0-RC.12 - 2026-12-22

### Bug fixes

- Sort SigV4 canonical and signed header names by bytes so header order no longer changes the signature for numeric-looking names such as .1 and .10.

## 0.1.0-RC.11 - 2026-12-21

### Bug fixes

- Add continuous fuzz testing with php-fuzzer. Fuzzing found and fixed leaked InvalidArgumentException from timestamp parsing in the CBOR, JSON and XML deserializers, array and object values for text members in the JSON deserializer, non-scalar map keys in CBOR documents, short date-time values in TimestampFormat, query string handling in SignatureV4, trailing newlines in isValidHostLabel, and bare IPv6 hosts in parseURL.

## 0.1.0-RC.10 - 2026-12-18

### Breaking changes

- `IdentityResolverInterface` adds `isInvalidationSupported()`. `ChainIdentityProviderInterface::setup()` takes the identity type as its first argument. `IdentityChain` takes the identity type as its first constructor argument, runs its resolvers on every call, and has no `identityMatcher` argument. `IdentityChainInterface` adds `identityType()` and `isInvalidationSupported()`. `ChainIdentityProviderInterface` and `ChainSetup` take no identity template type, so one provider can serve several identity types; `IdentityChain` raises `UnexpectedValueException` when a resolver returns another identity type.

### Features

- Add `SourceIdentityProviderInterface` and `ChainSetup::sourceResolver()` so a chain provider can use another provider as a named credential source. `ChainSetup::getenv()` reads an environment lookup injected through `IdentityChain`. `IdentityChain` compares provider names case-insensitively, passes invalidation only for its identity type, and reports `getLastProvidersTried()` and `getAssembledProviders()`.

### Bug fixes

- Mask the secret key and session token of AWS credentials in var_dump, print_r and serialize output.
