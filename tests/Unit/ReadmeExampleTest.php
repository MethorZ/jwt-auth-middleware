<?php

declare(strict_types=1);

namespace MethorZ\JwtAuthMiddleware\Tests\Unit;

use Laminas\Diactoros\ServerRequest;
use MethorZ\JwtAuthMiddleware\Factory\JwtValidatorFactory;
use MethorZ\JwtAuthMiddleware\Service\JwtAuthenticator;
use MethorZ\JwtAuthMiddleware\Service\TokenExtractor;
use PHPUnit\Framework\TestCase;
use Psr\Container\ContainerInterface;
use Psr\Container\NotFoundExceptionInterface;
use RuntimeException;

use function dirname;
use function file_get_contents;
use function ob_get_clean;
use function ob_start;
use function preg_match;
use function str_repeat;
use function trim;

/**
 * Executes the "Generate Tokens" example from the README and authenticates its token
 */
final class ReadmeExampleTest extends TestCase
{
    private const string README_SECTION = '/### Generate Tokens.*?```php\n(.*?)\n```/s';

    /** @var array<string, mixed> */
    private array $envBackup = [];

    public function testGenerateTokensExampleProducesATokenTheMiddlewareAccepts(): void
    {
        $secret = str_repeat('s', 32);
        $_ENV['JWT_SECRET'] = $secret;

        $example = $this->extractExample();
        ob_start();
        try {
            eval($example);
        } finally {
            $output = (string) ob_get_clean();
        }

        $jwt = trim($output);
        $this->assertMatchesRegularExpression('/^[\w-]+\.[\w-]+\.[\w-]+$/', $jwt);

        $authenticator = new JwtAuthenticator(
            new TokenExtractor(),
            (new JwtValidatorFactory())($this->createContainer([
                'secret' => $secret,
                'issuer' => 'your-app',
                'audience' => 'your-api',
            ])),
        );
        $request = new ServerRequest([], [], null, null, 'php://input', ['Authorization' => 'Bearer ' . $jwt]);

        $token = $authenticator->authenticate($request);
        $authenticator->validateScopes($token, ['users:read', 'users:write']);

        $this->assertSame('user123', $token->claims()->get('sub'));
    }

    protected function setUp(): void
    {
        $this->envBackup = $_ENV;
    }

    protected function tearDown(): void
    {
        $_ENV = $this->envBackup;
    }

    private function extractExample(): string
    {
        $readme = file_get_contents(dirname(__DIR__, 2) . '/README.md');
        $this->assertIsString($readme);
        $this->assertSame(1, preg_match(self::README_SECTION, $readme, $matches), 'Generate Tokens example not found');

        $example = $matches[1] ?? null;
        $this->assertIsString($example);

        return $example;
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
