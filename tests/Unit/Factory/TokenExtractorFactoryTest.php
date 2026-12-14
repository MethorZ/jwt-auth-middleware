<?php

declare(strict_types=1);

namespace MethorZ\JwtAuthMiddleware\Tests\Unit\Factory;

use Laminas\Diactoros\ServerRequest;
use MethorZ\JwtAuthMiddleware\Factory\TokenExtractorFactory;
use PHPUnit\Framework\TestCase;
use Psr\Container\ContainerInterface;

use function putenv;

final class TokenExtractorFactoryTest extends TestCase
{
    public function testHeaderSettingsAreReadFromProcessEnvironmentWhenEnvSuperglobalIsEmpty(): void
    {
        putenv('JWT_HEADER_NAME=X-Auth-Token');
        putenv('JWT_HEADER_PREFIX=Token');

        $extractor = (new TokenExtractorFactory())($this->createEmptyContainer());
        $request = new ServerRequest(
            [],
            [],
            null,
            null,
            'php://input',
            ['X-Auth-Token' => 'Token my-token'],
        );

        $this->assertSame('my-token', $extractor->extract($request));
    }

    public function testDefaultsToBearerAuthorizationHeader(): void
    {
        $extractor = (new TokenExtractorFactory())($this->createEmptyContainer());
        $request = new ServerRequest(
            [],
            [],
            null,
            null,
            'php://input',
            ['Authorization' => 'Bearer my-token'],
        );

        $this->assertSame('my-token', $extractor->extract($request));
    }

    protected function setUp(): void
    {
        $this->clearEnvironment();
    }

    protected function tearDown(): void
    {
        $this->clearEnvironment();
    }

    private function clearEnvironment(): void
    {
        foreach (['JWT_HEADER_NAME', 'JWT_HEADER_PREFIX'] as $name) {
            unset($_ENV[$name]);
            putenv($name);
        }
    }

    private function createEmptyContainer(): ContainerInterface
    {
        return $this->createStub(ContainerInterface::class);
    }
}
