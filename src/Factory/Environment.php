<?php

declare(strict_types=1);

namespace MethorZ\JwtAuthMiddleware\Factory;

use function getenv;
use function is_string;

/**
 * Reads environment variables for the zero-config factories
 *
 * $_ENV is empty when PHP runs with variables_order=GPCS (the default in the
 * production php.ini), so the process environment (getenv()) is used as a
 * fallback. A value in $_ENV takes precedence.
 *
 * @internal
 */
final readonly class Environment
{
    public static function get(string $name): ?string
    {
        $value = $_ENV[$name] ?? null;

        if (is_string($value)) {
            return $value;
        }

        $value = getenv($name);

        return $value === false ? null : $value;
    }
}
