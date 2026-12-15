<?php

declare(strict_types=1);

namespace MethorZ\JwtAuthMiddleware\Exception;

use function array_filter;
use function implode;
use function is_string;
use function sprintf;

/**
 * Thrown when token lacks required scopes/permissions
 */
final class InsufficientScopeException extends JwtAuthenticationException
{
    /**
     * Scopes that are not strings are left out of the message
     *
     * @param array<string> $requiredScopes
     * @param array<string> $providedScopes
     */
    public static function missingScopes(array $requiredScopes, array $providedScopes): self
    {
        return new self(
            sprintf(
                'Insufficient permissions. Required: [%s], Provided: [%s]',
                implode(', ', array_filter($requiredScopes, is_string(...))),
                implode(', ', array_filter($providedScopes, is_string(...))),
            ),
        );
    }

    public function getStatusCode(): int
    {
        return 403;
    }
}
