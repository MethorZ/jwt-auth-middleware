<?php

declare(strict_types=1);

namespace MethorZ\JwtAuthMiddleware\Tests\Unit\Exception;

use DateTimeImmutable;
use MethorZ\JwtAuthMiddleware\Exception\ExpiredTokenException;
use MethorZ\JwtAuthMiddleware\Exception\InsufficientScopeException;
use MethorZ\JwtAuthMiddleware\Exception\InvalidSignatureException;
use MethorZ\JwtAuthMiddleware\Exception\InvalidTokenException;
use MethorZ\JwtAuthMiddleware\Exception\JwtAuthenticationException;
use MethorZ\JwtAuthMiddleware\Exception\MissingTokenException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class ExceptionTest extends TestCase
{
    public function testJwtAuthenticationExceptionIsRuntimeException(): void
    {
        $exception = JwtAuthenticationException::create('Test message');

        $this->assertInstanceOf(RuntimeException::class, $exception);
        $this->assertSame('Test message', $exception->getMessage());
    }

    public function testMissingTokenExceptionFromRequest(): void
    {
        $exception = MissingTokenException::fromRequest();

        $this->assertInstanceOf(JwtAuthenticationException::class, $exception);
        $this->assertStringContainsString('No JWT token found', $exception->getMessage());
        $this->assertStringContainsString('Bearer', $exception->getMessage());
    }

    public function testInvalidTokenExceptionMalformed(): void
    {
        $previous = new \Exception('Parse error');
        $exception = InvalidTokenException::malformed($previous);

        $this->assertInstanceOf(JwtAuthenticationException::class, $exception);
        $this->assertStringContainsString('malformed', $exception->getMessage());
        $this->assertSame($previous, $exception->getPrevious());
    }

    public function testInvalidTokenExceptionInvalidStructure(): void
    {
        $exception = InvalidTokenException::invalidStructure();

        $this->assertInstanceOf(JwtAuthenticationException::class, $exception);
        $this->assertStringContainsString('invalid structure', $exception->getMessage());
        $this->assertStringContainsString('3 parts', $exception->getMessage());
    }

    public function testExpiredTokenExceptionAtTime(): void
    {
        $expiredAt = new DateTimeImmutable('2024-01-01 12:00:00');
        $exception = ExpiredTokenException::atTime($expiredAt);

        $this->assertInstanceOf(JwtAuthenticationException::class, $exception);
        $this->assertStringContainsString('expired', $exception->getMessage());
        $this->assertStringContainsString('2024-01-01', $exception->getMessage());
    }

    public function testInvalidSignatureExceptionVerificationFailed(): void
    {
        $exception = InvalidSignatureException::verificationFailed();

        $this->assertInstanceOf(JwtAuthenticationException::class, $exception);
        $this->assertStringContainsString('signature verification failed', $exception->getMessage());
        $this->assertStringContainsString('tampered', $exception->getMessage());
    }

    public function testInsufficientScopeExceptionMissingScopes(): void
    {
        $required = ['admin', 'users:write'];
        $provided = ['users:read'];
        $exception = InsufficientScopeException::missingScopes($required, $provided);

        $this->assertInstanceOf(JwtAuthenticationException::class, $exception);
        $this->assertStringContainsString('Insufficient permissions', $exception->getMessage());
        $this->assertStringContainsString('admin', $exception->getMessage());
        $this->assertStringContainsString('users:write', $exception->getMessage());
        $this->assertStringContainsString('users:read', $exception->getMessage());
    }

    public function testInsufficientScopeExceptionIgnoresNonStringScopes(): void
    {
        /** @var array<string> $required */
        $required = ['admin', ['nested'], 42];
        /** @var array<string> $provided */
        $provided = ['users:read', ['nested'], null, new \stdClass()];

        $exception = InsufficientScopeException::missingScopes($required, $provided);

        $this->assertSame(
            'Insufficient permissions. Required: [admin], Provided: [users:read]',
            $exception->getMessage(),
        );
    }

    #[DataProvider('statusCodeProvider')]
    public function testExceptionsExposeHttpStatusCode(JwtAuthenticationException $exception, int $expected): void
    {
        $this->assertSame($expected, $exception->getStatusCode());
    }

    /**
     * @return iterable<string, array{JwtAuthenticationException, int}>
     */
    public static function statusCodeProvider(): iterable
    {
        yield 'base exception' => [JwtAuthenticationException::create(), 401];
        yield 'missing token' => [MissingTokenException::fromRequest(), 401];
        yield 'malformed token' => [InvalidTokenException::malformed(new \Exception('x')), 401];
        yield 'invalid structure' => [InvalidTokenException::invalidStructure(), 401];
        yield 'unverifiable' => [InvalidTokenException::unverifiable(), 401];
        yield 'expired' => [ExpiredTokenException::atTime(new DateTimeImmutable('2024-01-01')), 401];
        yield 'invalid signature' => [InvalidSignatureException::verificationFailed(), 401];
        yield 'insufficient scope' => [InsufficientScopeException::missingScopes(['admin'], []), 403];
    }
}
