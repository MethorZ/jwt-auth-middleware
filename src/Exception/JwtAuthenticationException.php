<?php

declare(strict_types=1);

namespace MethorZ\JwtAuthMiddleware\Exception;

use RuntimeException;

/**
 * Base exception for all JWT authentication failures
 *
 * getStatusCode() returns the HTTP status for the failure (401 unless a subclass
 * says otherwise). Error handlers that read it, such as methorz/http-problem-details,
 * then answer with the right status without any exception mapping configured.
 */
class JwtAuthenticationException extends RuntimeException
{
    /**
     * Create exception with default message
     */
    public static function create(string $message = 'JWT authentication failed'): self
    {
        return new self($message);
    }

    /**
     * HTTP status code for this failure
     */
    public function getStatusCode(): int
    {
        return 401;
    }
}
