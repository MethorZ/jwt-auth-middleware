<?php

declare(strict_types=1);

namespace MethorZ\JwtAuthMiddleware\Tests\Unit\Factory;

use DateTimeImmutable;
use InvalidArgumentException;
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Signer\Hmac\Sha256;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Token\Plain;
use MethorZ\JwtAuthMiddleware\Exception\InvalidSignatureException;
use MethorZ\JwtAuthMiddleware\Exception\JwtAuthenticationException;
use MethorZ\JwtAuthMiddleware\Factory\JwtValidatorFactory;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Container\ContainerInterface;
use Psr\Container\NotFoundExceptionInterface;
use RuntimeException;

use function putenv;
use function restore_error_handler;
use function set_error_handler;
use function sprintf;
use function str_repeat;
use function sys_get_temp_dir;
use function tempnam;
use function unlink;

final class JwtValidatorFactoryTest extends TestCase
{
    private const string SECRET = 'factory-test-secret-minimum-256-bits-for-hs256';
    private const string OTHER_SECRET = 'attacker-chosen-secret-minimum-256-bits-hs256!';

    private const array ENV_VARS = [
        'JWT_ALGORITHM',
        'JWT_SECRET',
        'JWT_PUBLIC_KEY_PATH',
        'JWT_ISSUER',
        'JWT_AUDIENCE',
    ];

    /**
     * @param array<string, mixed> $jwtConfig
     */
    #[DataProvider('unconfiguredProvider')]
    public function testUnconfiguredValidatorRejectsTokenSignedWithAnyKey(array $jwtConfig): void
    {
        $validator = (new JwtValidatorFactory())($this->createContainer($jwtConfig));

        $this->expectException(JwtAuthenticationException::class);

        $validator->validate($this->createToken(self::OTHER_SECRET));
    }

    #[DataProvider('unsupportedAlgorithmProvider')]
    public function testUnsupportedAlgorithmThrowsAtCreation(mixed $algorithm): void
    {
        $this->assertCreationFailsWithUnsupportedAlgorithm($this->createContainer([
            'algorithm' => $algorithm,
            'secret' => self::SECRET,
        ]));
    }

    public function testUnsupportedAlgorithmFromEnvironmentThrowsAtCreation(): void
    {
        putenv('JWT_ALGORITHM=ES256');

        $this->assertCreationFailsWithUnsupportedAlgorithm($this->createContainer([]));
    }

    public function testConfiguredValidatorAcceptsCorrectlySignedToken(): void
    {
        $validator = (new JwtValidatorFactory())($this->createContainer(['secret' => self::SECRET]));

        $validator->validate($this->createToken(self::SECRET));

        $this->addToAssertionCount(1);
    }

    public function testConfiguredValidatorRejectsTokenSignedWithOtherKey(): void
    {
        $validator = (new JwtValidatorFactory())($this->createContainer(['secret' => self::SECRET]));

        $this->expectException(InvalidSignatureException::class);

        $validator->validate($this->createToken(self::OTHER_SECRET));
    }

    public function testSecretIsReadFromProcessEnvironmentWhenEnvSuperglobalIsEmpty(): void
    {
        putenv('JWT_SECRET=' . self::SECRET);
        $validator = (new JwtValidatorFactory())($this->createContainer([]));

        $validator->validate($this->createToken(self::SECRET));

        $this->expectException(InvalidSignatureException::class);

        $validator->validate($this->createToken(self::OTHER_SECRET));
    }

    public function testEnvSuperglobalTakesPrecedenceOverProcessEnvironment(): void
    {
        $_ENV['JWT_SECRET'] = self::SECRET;
        putenv('JWT_SECRET=' . self::OTHER_SECRET);
        $validator = (new JwtValidatorFactory())($this->createContainer([]));

        $validator->validate($this->createToken(self::SECRET));

        $this->addToAssertionCount(1);
    }

    #[DataProvider('weakSecretProvider')]
    public function testSecretShorterThan32BytesThrowsAtCreation(string $secret): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('at least 32 bytes');

        (new JwtValidatorFactory())($this->createContainer(['secret' => $secret]));
    }

    public function testShortSecretFromEnvironmentThrowsAtCreation(): void
    {
        putenv('JWT_SECRET=your-secret-key-here');

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('at least 32 bytes');

        (new JwtValidatorFactory())($this->createContainer([]));
    }

    public function testSecretOfExactly32BytesIsAccepted(): void
    {
        $secret = str_repeat('k', 32);
        $validator = (new JwtValidatorFactory())($this->createContainer(['secret' => $secret]));

        $validator->validate($this->createToken($secret));

        $this->addToAssertionCount(1);
    }

    public function testMultiByteSecretIsMeasuredInBytes(): void
    {
        // 16 characters, 32 bytes
        $secret = str_repeat("\u{00e4}", 16);
        $validator = (new JwtValidatorFactory())($this->createContainer(['secret' => $secret]));

        $validator->validate($this->createToken($secret));

        $this->addToAssertionCount(1);
    }

    public function testNonStringSecretThrowsAtCreation(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('must be a string');

        (new JwtValidatorFactory())($this->createContainer(['secret' => ['not', 'a', 'string']]));
    }

    #[DataProvider('unreadableKeyPathProvider')]
    public function testUnreadablePublicKeyPathThrowsWithoutPhpWarning(mixed $path): void
    {
        $warnings = [];
        set_error_handler(static function (int $severity, string $message) use (&$warnings): bool {
            $warnings[] = sprintf('[%d] %s', $severity, $message);

            return true;
        });

        try {
            (new JwtValidatorFactory())($this->createContainer(['algorithm' => 'RS256', 'public_key_path' => $path]));
            $this->fail('Expected InvalidArgumentException for an unreadable public key');
        } catch (InvalidArgumentException $e) {
            $this->assertStringContainsString('public key', $e->getMessage());
        } finally {
            restore_error_handler();
        }

        $this->assertSame([], $warnings);
    }

    public function testEmptyPublicKeyFileThrowsAtCreation(): void
    {
        $path = tempnam(sys_get_temp_dir(), 'jwt-key-');
        $this->assertIsString($path);

        try {
            $this->expectException(InvalidArgumentException::class);
            $this->expectExceptionMessage('public key');

            (new JwtValidatorFactory())($this->createContainer(['algorithm' => 'RS256', 'public_key_path' => $path]));
        } finally {
            unlink($path);
        }
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function weakSecretProvider(): iterable
    {
        yield 'documentation placeholder' => ['your-secret-key-here'];
        yield 'one byte' => ['x'];
        yield '31 bytes' => [str_repeat('k', 31)];
        yield 'multi-byte, 15 characters but 30 bytes' => [str_repeat("\u{00e4}", 15)];
    }

    /**
     * @return iterable<string, array{mixed}>
     */
    public static function unreadableKeyPathProvider(): iterable
    {
        yield 'missing file' => ['/nonexistent/path/to/public.pem'];
        yield 'directory' => [sys_get_temp_dir()];
        yield 'non-string path' => [['public.pem']];
    }

    /**
     * @return iterable<string, array{array<string, mixed>}>
     */
    public static function unconfiguredProvider(): iterable
    {
        yield 'no configuration at all' => [[]];
        yield 'HS256 without secret' => [['algorithm' => 'HS256']];
        yield 'HS256 with empty secret' => [['algorithm' => 'HS256', 'secret' => '']];
        yield 'RS256 without public key path' => [['algorithm' => 'RS256']];
        yield 'explicitly disabled with secret' => [['enabled' => false, 'secret' => self::SECRET]];
    }

    /**
     * @return iterable<string, array{mixed}>
     */
    public static function unsupportedAlgorithmProvider(): iterable
    {
        yield 'ES256' => ['ES256'];
        yield 'lower-case hs256' => ['hs256'];
        yield 'none' => ['none'];
        yield 'empty string' => [''];
        yield 'integer' => [256];
    }

    protected function setUp(): void
    {
        $this->clearEnvironment();
    }

    protected function tearDown(): void
    {
        $this->clearEnvironment();
    }

    private function assertCreationFailsWithUnsupportedAlgorithm(ContainerInterface $container): void
    {
        try {
            (new JwtValidatorFactory())($container);
            $this->fail('Expected InvalidArgumentException for an unsupported algorithm');
        } catch (InvalidArgumentException $e) {
            $this->assertStringContainsString('Unsupported JWT algorithm', $e->getMessage());
        }
    }

    private function clearEnvironment(): void
    {
        foreach (self::ENV_VARS as $name) {
            unset($_ENV[$name]);
            putenv($name);
        }
    }

    /**
     * @param non-empty-string $secret
     */
    private function createToken(string $secret): Plain
    {
        $config = Configuration::forSymmetricSigner(new Sha256(), InMemory::plainText($secret));
        $now = new DateTimeImmutable();

        $token = $config->builder()
            ->issuedAt($now)
            ->canOnlyBeUsedAfter($now)
            ->expiresAt($now->modify('+1 hour'))
            ->relatedTo('user123')
            ->getToken($config->signer(), $config->signingKey());
        $this->assertInstanceOf(Plain::class, $token);

        return $token;
    }

    /**
     * @param array<string, mixed> $jwtConfig
     */
    private function createContainer(array $jwtConfig): ContainerInterface
    {
        return new class (['jwt_auth' => $jwtConfig]) implements ContainerInterface {
            /**
             * @param array<string, mixed> $config
             */
            public function __construct(private array $config)
            {
            }

            public function get(string $id): mixed
            {
                if ($id !== 'config') {
                    throw new class ($id) extends RuntimeException implements NotFoundExceptionInterface {
                    };
                }

                return $this->config;
            }

            public function has(string $id): bool
            {
                return $id === 'config';
            }
        };
    }
}
