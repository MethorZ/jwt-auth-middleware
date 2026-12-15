<?php

declare(strict_types=1);

namespace MethorZ\JwtAuthMiddleware\Tests\Unit;

use MethorZ\JwtAuthMiddleware\ConfigProvider;
use MethorZ\JwtAuthMiddleware\Contract\JwtAuthenticatorInterface;
use MethorZ\JwtAuthMiddleware\Contract\JwtValidatorInterface;
use MethorZ\JwtAuthMiddleware\Contract\TokenExtractorInterface;
use MethorZ\JwtAuthMiddleware\Middleware\JwtAuthenticationMiddleware;
use PHPUnit\Framework\TestCase;

use function class_exists;
use function dirname;
use function file_get_contents;
use function is_string;
use function json_decode;

use const JSON_THROW_ON_ERROR;

final class ConfigProviderTest extends TestCase
{
    public function testComposerRegistersTheConfigProviderForLaminasComponentInstaller(): void
    {
        $composer = json_decode(
            (string) file_get_contents(dirname(__DIR__, 2) . '/composer.json'),
            true,
            512,
            JSON_THROW_ON_ERROR,
        );

        $this->assertIsArray($composer);
        $extra = $composer['extra'] ?? null;
        $this->assertIsArray($extra);
        $laminas = $extra['laminas'] ?? null;
        $this->assertIsArray($laminas);
        $this->assertSame(ConfigProvider::class, $laminas['config-provider'] ?? null);
    }

    public function testProviderRegistersFactoriesForAllServices(): void
    {
        $config = (new ConfigProvider())();

        $dependencies = $config['dependencies'];
        $this->assertIsArray($dependencies);
        $factories = $dependencies['factories'];
        $this->assertIsArray($factories);

        $services = [
            JwtAuthenticationMiddleware::class,
            JwtAuthenticatorInterface::class,
            JwtValidatorInterface::class,
            TokenExtractorInterface::class,
        ];

        foreach ($services as $service) {
            $this->assertArrayHasKey($service, $factories);
            $factory = $factories[$service];
            $this->assertTrue(is_string($factory) && class_exists($factory), $service . ' factory must exist');
            $this->assertIsCallable(new $factory());
        }
    }
}
