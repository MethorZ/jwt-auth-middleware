<?php

declare(strict_types=1);

namespace MethorZ\JwtAuthMiddleware\Tests\Unit\Service;

use Laminas\Diactoros\ServerRequest;
use MethorZ\JwtAuthMiddleware\Service\TokenExtractor;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class TokenExtractorTest extends TestCase
{
    public function testExtractReturnsTokenFromBearerHeader(): void
    {
        $extractor = new TokenExtractor();
        $request = new ServerRequest(
            [],
            [],
            null,
            null,
            'php://input',
            ['Authorization' => 'Bearer my-token-here'],
        );

        $token = $extractor->extract($request);

        $this->assertSame('my-token-here', $token);
    }

    public function testExtractReturnsNullWhenHeaderMissing(): void
    {
        $extractor = new TokenExtractor();
        $request = new ServerRequest();

        $token = $extractor->extract($request);

        $this->assertNull($token);
    }

    public function testExtractReturnsNullWhenPrefixMismatch(): void
    {
        $extractor = new TokenExtractor();
        $request = new ServerRequest(
            [],
            [],
            null,
            null,
            'php://input',
            ['Authorization' => 'Basic credentials-here'],
        );

        $token = $extractor->extract($request);

        $this->assertNull($token);
    }

    public function testExtractHandlesCustomHeader(): void
    {
        $extractor = new TokenExtractor(headerName: 'X-Auth-Token');
        $request = new ServerRequest(
            [],
            [],
            null,
            null,
            'php://input',
            ['X-Auth-Token' => 'Bearer custom-token'],
        );

        $token = $extractor->extract($request);

        $this->assertSame('custom-token', $token);
    }

    public function testExtractHandlesCustomPrefix(): void
    {
        $extractor = new TokenExtractor(headerPrefix: 'JWT');
        $request = new ServerRequest(
            [],
            [],
            null,
            null,
            'php://input',
            ['Authorization' => 'JWT my-token'],
        );

        $token = $extractor->extract($request);

        $this->assertSame('my-token', $token);
    }

    public function testExtractHandlesNoPrefixConfiguration(): void
    {
        $extractor = new TokenExtractor(headerPrefix: '');
        $request = new ServerRequest(
            [],
            [],
            null,
            null,
            'php://input',
            ['Authorization' => 'raw-token-without-prefix'],
        );

        $token = $extractor->extract($request);

        $this->assertSame('raw-token-without-prefix', $token);
    }

    public function testExtractTrimsWhitespace(): void
    {
        $extractor = new TokenExtractor();
        $request = new ServerRequest(
            [],
            [],
            null,
            null,
            'php://input',
            ['Authorization' => 'Bearer   token-with-spaces   '],
        );

        $token = $extractor->extract($request);

        $this->assertSame('token-with-spaces', $token);
    }

    public function testExtractReturnsNullForEmptyToken(): void
    {
        $extractor = new TokenExtractor();
        $request = new ServerRequest(
            [],
            [],
            null,
            null,
            'php://input',
            ['Authorization' => 'Bearer '],
        );

        $token = $extractor->extract($request);

        $this->assertNull($token);
    }

    #[DataProvider('schemeCaseProvider')]
    public function testExtractAcceptsSchemeCaseInsensitively(string $header): void
    {
        $request = new ServerRequest([], [], null, null, 'php://input', ['Authorization' => $header]);

        $this->assertSame('my-token', (new TokenExtractor())->extract($request));
    }

    #[DataProvider('missingSeparatorProvider')]
    public function testExtractRejectsSchemeWithoutWhitespaceSeparator(string $header): void
    {
        $request = new ServerRequest([], [], null, null, 'php://input', ['Authorization' => $header]);

        $this->assertNull((new TokenExtractor())->extract($request));
    }

    public function testExtractAcceptsConfiguredPrefixWithTrailingSpace(): void
    {
        $extractor = new TokenExtractor(headerPrefix: 'Bearer ');
        $request = new ServerRequest([], [], null, null, 'php://input', ['Authorization' => 'Bearer my-token']);

        $this->assertSame('my-token', $extractor->extract($request));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function schemeCaseProvider(): iterable
    {
        yield 'lower case' => ['bearer my-token'];
        yield 'upper case' => ['BEARER my-token'];
        yield 'mixed case' => ['bEaReR my-token'];
        yield 'tab separator' => ["Bearer\tmy-token"];
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function missingSeparatorProvider(): iterable
    {
        yield 'token glued to scheme' => ['BearerTOKEN'];
        yield 'lower case glued' => ['bearertoken'];
        yield 'scheme only' => ['Bearer'];
        yield 'longer scheme' => ['Bearers my-token'];
        yield 'colon instead of space' => ['Bearer:my-token'];
    }
}
