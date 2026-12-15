<?php

declare(strict_types=1);

namespace MethorZ\JwtAuthMiddleware\Service;

use MethorZ\JwtAuthMiddleware\Contract\TokenExtractorInterface;
use Psr\Http\Message\ServerRequestInterface;

use function strlen;
use function strncasecmp;
use function substr;
use function trim;

/**
 * Extracts JWT token from HTTP request headers
 */
final readonly class TokenExtractor implements TokenExtractorInterface
{
    public function __construct(
        private string $headerName = 'Authorization',
        private string $headerPrefix = 'Bearer',
    ) {
    }

    public function extract(ServerRequestInterface $request): ?string
    {
        $headerValue = $request->getHeaderLine($this->headerName);

        if ($headerValue === '') {
            return null;
        }

        // The scheme name is case-insensitive (RFC 9110, section 11.1)
        $scheme = trim($this->headerPrefix);

        // If no prefix is configured, return the entire header value
        if ($scheme === '') {
            return trim($headerValue);
        }

        if (strncasecmp($headerValue, $scheme, strlen($scheme)) !== 0) {
            return null;
        }

        // The scheme must be followed by whitespace: "BearerTOKEN" and "Bearers x" are no Bearer headers
        $rest = substr($headerValue, strlen($scheme));
        if ($rest === '' || ($rest[0] !== ' ' && $rest[0] !== "\t")) {
            return null;
        }

        $token = trim($rest);

        return $token !== '' ? $token : null;
    }
}
