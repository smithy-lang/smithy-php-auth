<?php

/*
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

declare(strict_types=1);

namespace Smithy\Auth\Aws;

use Smithy\Core\Shape\SensitiveDataRedactor;

/**
 * Store resolved AWS credentials.
 *
 * This is the primary immutable value object returned by credential
 * providers. It represents both long-lived static keys and temporary
 * credentials derived from STS, SSO, IMDS, or container sources.
 */
final class AwsCredentials implements AwsCredentialsIdentityInterface
{
    public function __construct(
        public readonly string $accessKeyId,
        #[\SensitiveParameter]
        public readonly string $secretAccessKey,
        #[\SensitiveParameter]
        public readonly ?string $sessionToken = null,
        public readonly ?float $expiration = null,
        public readonly ?string $accountId = null
    ) {}

    /**
     * Return a representation with the secret key and session token masked
     * for PHP debugging functions.
     *
     * @return array{
     *     accessKeyId: string,
     *     secretAccessKey: string,
     *     sessionToken: ?string,
     *     expiration: ?float,
     *     accountId: ?string
     * }
     */
    public function __debugInfo(): array
    {
        return [
            'accessKeyId' => $this->accessKeyId,
            'secretAccessKey' => SensitiveDataRedactor::REDACTED,
            'sessionToken' => $this->sessionToken === null
                ? null
                : SensitiveDataRedactor::REDACTED,
            'expiration' => $this->expiration,
            'accountId' => $this->accountId
        ];
    }

    /**
     * Return the masked representation for PHP serialization.
     *
     * @return array{
     *     accessKeyId: string,
     *     secretAccessKey: string,
     *     sessionToken: ?string,
     *     expiration: ?float,
     *     accountId: ?string
     * }
     */
    public function __serialize(): array
    {
        return $this->__debugInfo();
    }

    /**
     * Reject restoration from a masked serialized representation.
     *
     * @param array<string, mixed> $_data
     */
    public function __unserialize(array $_data): void
    {
        throw new \LogicException(
            'AWS credentials cannot be restored from PHP serialization.'
        );
    }

    /**
     * Return the access key ID.
     */
    public function getAccessKeyId(): string
    {
        return $this->accessKeyId;
    }

    /**
     * Return the secret access key.
     */
    public function getSecretAccessKey(): string
    {
        return $this->secretAccessKey;
    }

    /**
     * Return the AWS account ID when known.
     */
    public function getAccountId(): ?string
    {
        return $this->accountId;
    }

    /**
     * Return the session token when present.
     */
    public function getSessionToken(): ?string
    {
        return $this->sessionToken;
    }

    /**
     * Return the credential expiration time.
     */
    public function getExpirationTime(): ?float
    {
        return $this->expiration;
    }
}
