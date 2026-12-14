<?php

declare(strict_types=1);

namespace MethorZ\JwtAuthMiddleware\Tests\Unit\Service;

use DateTimeImmutable;
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Signer\Hmac\Sha256;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Token\Parser;
use Lcobucci\JWT\Token\Plain;
use MethorZ\JwtAuthMiddleware\Exception\InvalidTokenException;
use MethorZ\JwtAuthMiddleware\Service\DisabledJwtValidator;
use PHPUnit\Framework\TestCase;

use function base64_encode;
use function rtrim;
use function strtr;

final class DisabledJwtValidatorTest extends TestCase
{
    public function testValidateRejectsTokenWithoutValidSignature(): void
    {
        $header = $this->base64Url('{"alg":"none","typ":"JWT"}');
        $payload = $this->base64Url('{"sub":"admin","scope":"admin"}');
        $signature = $this->base64Url('forged');
        $token = (new Parser(new JoseEncoder()))->parse($header . '.' . $payload . '.' . $signature);
        $this->assertInstanceOf(Plain::class, $token);

        $this->expectException(InvalidTokenException::class);

        (new DisabledJwtValidator())->validate($token);
    }

    public function testValidateRejectsSignedToken(): void
    {
        $config = Configuration::forSymmetricSigner(
            new Sha256(),
            InMemory::plainText('any-secret-key-minimum-256-bits-required-for-hs256'),
        );
        $now = new DateTimeImmutable();
        $token = $config->builder()
            ->issuedAt($now)
            ->expiresAt($now->modify('+1 hour'))
            ->relatedTo('user123')
            ->getToken($config->signer(), $config->signingKey());
        $this->assertInstanceOf(Plain::class, $token);

        $this->expectException(InvalidTokenException::class);

        (new DisabledJwtValidator())->validate($token);
    }

    private function base64Url(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }
}
