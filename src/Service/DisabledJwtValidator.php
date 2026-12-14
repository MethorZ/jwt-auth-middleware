<?php

declare(strict_types=1);

namespace MethorZ\JwtAuthMiddleware\Service;

use Lcobucci\JWT\Token\Plain;
use MethorZ\JwtAuthMiddleware\Contract\JwtValidatorInterface;
use MethorZ\JwtAuthMiddleware\Exception\InvalidTokenException;

/**
 * Fail-closed JWT validator - used when JWT authentication is disabled or not configured
 *
 * Without a secret or public key no signature can be verified, so this
 * validator rejects every token. The application still starts and public
 * routes (no `auth.required = true`) keep working, because the middleware
 * never validates tokens on those routes. Every route that requires
 * authentication answers with an authentication failure until JWT is
 * configured.
 *
 * @internal Used by JwtValidatorFactory when JWT is disabled or not configured
 */
final class DisabledJwtValidator implements JwtValidatorInterface
{
    /**
     * Reject the token: its signature cannot be verified
     *
     * @param Plain $token The token to validate (intentionally unused)
     *
     * @throws InvalidTokenException Always
     *
     * @phpcsSuppress SlevomatCodingStandard.Functions.UnusedParameter
     */
    public function validate(Plain $token): void
    {
        throw InvalidTokenException::unverifiable();
    }
}
