<?php

declare(strict_types=1);

namespace MethorZ\JwtAuthMiddleware\Exception;

use DateTimeImmutable;
use Throwable;

/**
 * Thrown when JWT token is malformed, cannot be parsed or fails a claim check
 *
 * Also thrown for every token while JWT is disabled or not configured.
 */
final class InvalidTokenException extends JwtAuthenticationException
{
    public static function malformed(Throwable $previous): self
    {
        return new self(
            'JWT token is malformed or cannot be parsed. Ensure token is properly formatted.',
            0,
            $previous,
        );
    }

    public static function invalidStructure(): self
    {
        return new self('JWT token has invalid structure. Expected 3 parts separated by dots.');
    }

    public static function unverifiable(): self
    {
        return new self('JWT token cannot be verified: JWT authentication is disabled or not configured.');
    }

    public static function invalidIssuer(): self
    {
        return new self('JWT token was issued by an unexpected issuer.');
    }

    public static function invalidAudience(): self
    {
        return new self('JWT token is not intended for this audience.');
    }

    public static function notYetValid(DateTimeImmutable $validFrom): self
    {
        return new self(
            sprintf(
                'JWT token is not valid yet. It can be used from %s.',
                $validFrom->format('Y-m-d H:i:s'),
            ),
        );
    }

    public static function invalidTimeClaims(): self
    {
        return new self('JWT token has missing or invalid time claims (iat, nbf, exp).');
    }
}
