<?php

declare(strict_types=1);

namespace MethorZ\JwtAuthMiddleware\Tests\Unit\Service;

use DateTimeImmutable;
use DateTimeZone;
use InvalidArgumentException;
use Lcobucci\Clock\FrozenClock;
use Lcobucci\Clock\SystemClock;
use Lcobucci\JWT\Builder;
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Signer\Hmac\Sha256;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Token;
use Lcobucci\JWT\Token\Plain;
use Lcobucci\JWT\Validation\Constraint;
use Lcobucci\JWT\Validation\Constraint\IssuedBy;
use Lcobucci\JWT\Validation\Constraint\PermittedFor;
use Lcobucci\JWT\Validation\Constraint\SignedWith;
use Lcobucci\JWT\Validation\Constraint\SignedWithOneInSet;
use Lcobucci\JWT\Validation\Constraint\SignedWithUntilDate;
use Lcobucci\JWT\Validation\Constraint\StrictValidAt;
use Lcobucci\JWT\Validation\ConstraintViolation;
use Lcobucci\JWT\Validation\RequiredConstraintsViolated;
use MethorZ\JwtAuthMiddleware\Exception\ExpiredTokenException;
use MethorZ\JwtAuthMiddleware\Exception\InvalidSignatureException;
use MethorZ\JwtAuthMiddleware\Exception\InvalidTokenException;
use MethorZ\JwtAuthMiddleware\Service\JwtValidator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function sprintf;

final class JwtValidatorTest extends TestCase
{
    private Configuration $jwtConfig;

    public function testValidatePassesWithValidToken(): void
    {
        $now = new DateTimeImmutable();
        $token = $this->jwtConfig->builder()
            ->issuedAt($now)
            ->canOnlyBeUsedAfter($now)
            ->expiresAt($now->modify('+1 hour'))
            ->relatedTo('user123')
            ->getToken($this->jwtConfig->signer(), $this->jwtConfig->signingKey());

        $validator = new JwtValidator([
            new StrictValidAt(new SystemClock(new DateTimeZone('UTC'))),
            new SignedWith($this->jwtConfig->signer(), $this->jwtConfig->signingKey()),
        ]);

        $validator->validate($token);

        $this->assertTrue(true); // No exception thrown
    }

    public function testValidateThrowsOnExpiredToken(): void
    {
        $pastTime = new DateTimeImmutable('-2 hours');
        $token = $this->jwtConfig->builder()
            ->issuedAt($pastTime)
            ->canOnlyBeUsedAfter($pastTime)
            ->expiresAt(new DateTimeImmutable('-1 hour'))
            ->relatedTo('user123')
            ->getToken($this->jwtConfig->signer(), $this->jwtConfig->signingKey());

        $validator = new JwtValidator([
            new SignedWith($this->jwtConfig->signer(), $this->jwtConfig->verificationKey()),
            new StrictValidAt(new SystemClock(new DateTimeZone('UTC'))),
        ]);

        $this->expectException(ExpiredTokenException::class);
        $this->expectExceptionMessage('expired');

        $validator->validate($token);
    }

    public function testValidateThrowsOnInvalidSignature(): void
    {
        $now = new DateTimeImmutable();
        $token = $this->jwtConfig->builder()
            ->issuedAt($now)
            ->canOnlyBeUsedAfter($now)
            ->expiresAt($now->modify('+1 hour'))
            ->relatedTo('user123')
            ->getToken($this->jwtConfig->signer(), $this->jwtConfig->signingKey());

        // Validator with wrong key
        $wrongKey = InMemory::plainText('wrong-secret-key-different-from-signing-key');
        $validator = new JwtValidator([
            new SignedWith(new Sha256(), $wrongKey),
        ]);

        $this->expectException(InvalidSignatureException::class);
        $this->expectExceptionMessage('signature verification failed');

        $validator->validate($token);
    }

    public function testValidateThrowsOnWrongIssuer(): void
    {
        $now = new DateTimeImmutable();
        $token = $this->buildToken($now, $now, $now->modify('+1 hour'), static fn($b) => $b->issuedBy('other-issuer'));

        $validator = new JwtValidator([
            $this->signatureConstraint(),
            new StrictValidAt(new SystemClock(new DateTimeZone('UTC'))),
            new IssuedBy('expected-issuer'),
        ]);

        $this->expectException(InvalidTokenException::class);
        $this->expectExceptionMessage('issuer');

        $validator->validate($token);
    }

    public function testValidateThrowsOnWrongAudience(): void
    {
        $now = new DateTimeImmutable();
        $token = $this->buildToken($now, $now, $now->modify('+1 hour'), static fn($b) => $b->permittedFor('other-api'));

        $validator = new JwtValidator([
            $this->signatureConstraint(),
            new StrictValidAt(new SystemClock(new DateTimeZone('UTC'))),
            new PermittedFor('expected-api'),
        ]);

        $this->expectException(InvalidTokenException::class);
        $this->expectExceptionMessage('audience');

        $validator->validate($token);
    }

    public function testValidateThrowsOnTokenNotYetValid(): void
    {
        $now = new DateTimeImmutable();
        $token = $this->buildToken($now, $now->modify('+1 hour'), $now->modify('+2 hours'));

        $validator = new JwtValidator([
            $this->signatureConstraint(),
            new StrictValidAt(new SystemClock(new DateTimeZone('UTC'))),
        ]);

        $this->expectException(InvalidTokenException::class);
        $this->expectExceptionMessage('not valid yet');

        $validator->validate($token);
    }

    public function testValidateThrowsOnTokenIssuedInTheFuture(): void
    {
        $now = new DateTimeImmutable();
        $token = $this->buildToken($now->modify('+1 hour'), $now, $now->modify('+2 hours'));

        $validator = new JwtValidator([
            $this->signatureConstraint(),
            new StrictValidAt(new SystemClock(new DateTimeZone('UTC'))),
        ]);

        $this->expectException(InvalidTokenException::class);
        $this->expectExceptionMessage('not valid yet');

        $validator->validate($token);
    }

    public function testValidateThrowsOnMissingExpirationClaim(): void
    {
        $now = new DateTimeImmutable();
        $token = $this->buildToken($now, $now, null);

        $validator = new JwtValidator([
            $this->signatureConstraint(),
            new StrictValidAt(new SystemClock(new DateTimeZone('UTC'))),
        ]);

        $this->expectException(InvalidTokenException::class);
        $this->expectExceptionMessage('time claims');

        $validator->validate($token);
    }

    public function testInvalidSignatureTakesPrecedenceOverOtherViolations(): void
    {
        $past = new DateTimeImmutable('-2 hours');
        $token = $this->buildToken($past, $past, new DateTimeImmutable('-1 hour'), static fn($b) => $b->issuedBy('x'));

        $validator = new JwtValidator([
            new SignedWith(new Sha256(), InMemory::plainText('another-secret-key-of-at-least-32-bytes!')),
            new StrictValidAt(new SystemClock(new DateTimeZone('UTC'))),
            new IssuedBy('expected-issuer'),
        ]);

        $this->expectException(InvalidSignatureException::class);

        $validator->validate($token);
    }

    public function testExpirationTakesPrecedenceOverClaimViolations(): void
    {
        $past = new DateTimeImmutable('-2 hours');
        $token = $this->buildToken($past, $past, new DateTimeImmutable('-1 hour'), static fn($b) => $b->issuedBy('x'));

        $validator = new JwtValidator([
            $this->signatureConstraint(),
            new StrictValidAt(new SystemClock(new DateTimeZone('UTC'))),
            new IssuedBy('expected-issuer'),
        ]);

        $this->expectException(ExpiredTokenException::class);

        $validator->validate($token);
    }

    public function testViolationsAreMappedByConstraintTypeNotByMessage(): void
    {
        $now = new DateTimeImmutable();
        $token = $this->buildToken($now, $now, $now->modify('+1 hour'));

        $misleading = new class implements Constraint {
            public function assert(Token $token): void
            {
                throw ConstraintViolation::error(
                    sprintf('signature mismatch: token expired, not yet valid (%s)', $token::class),
                    $this,
                );
            }
        };

        $validator = new JwtValidator([$this->signatureConstraint(), $misleading]);

        try {
            $validator->validate($token);
            $this->fail('Expected InvalidTokenException');
        } catch (InvalidSignatureException | ExpiredTokenException $e) {
            $this->fail('A violation must not be mapped from its message text: ' . $e::class);
        } catch (InvalidTokenException $e) {
            $this->assertInstanceOf(RequiredConstraintsViolated::class, $e->getPrevious());
        }
    }

    public function testExpirationIsEvaluatedWithTheInjectedClock(): void
    {
        $now = new DateTimeImmutable('2030-01-01 12:00:00');
        $token = $this->buildToken($now, $now, $now->modify('+1 hour'));
        $clock = new FrozenClock($now->modify('+2 hours'));

        $validator = new JwtValidator([
            $this->signatureConstraint(),
            new StrictValidAt($clock),
        ], $clock);

        $this->expectException(ExpiredTokenException::class);

        $validator->validate($token);
    }

    /**
     * @param array<Constraint> $constraints
     */
    #[DataProvider('constraintsWithoutSignatureProvider')]
    public function testConstructorRejectsConstraintsWithoutSignatureConstraint(array $constraints): void
    {
        $this->expectException(InvalidArgumentException::class);

        new JwtValidator($constraints);
    }

    public function testConstructorAcceptsAnySignatureConstraintImplementation(): void
    {
        $now = new DateTimeImmutable();
        $token = $this->jwtConfig->builder()
            ->issuedAt($now)
            ->canOnlyBeUsedAfter($now)
            ->expiresAt($now->modify('+1 hour'))
            ->relatedTo('user123')
            ->getToken($this->jwtConfig->signer(), $this->jwtConfig->signingKey());

        $validator = new JwtValidator([
            new SignedWithOneInSet(new SignedWithUntilDate(
                new Sha256(),
                InMemory::plainText('test-secret-key-minimum-256-bits-required-for-hs256'),
                $now->modify('+1 day'),
            )),
        ]);

        $this->assertInstanceOf(Plain::class, $token);
        $validator->validate($token);
        $this->addToAssertionCount(1);
    }

    /**
     * @return iterable<string, array{array<Constraint>}>
     */
    public static function constraintsWithoutSignatureProvider(): iterable
    {
        yield 'no constraints' => [[]];
        yield 'time constraint only' => [[new StrictValidAt(new SystemClock(new DateTimeZone('UTC')))]];
        yield 'issuer constraint only' => [[new IssuedBy('issuer')]];
    }

    protected function setUp(): void
    {
        $this->jwtConfig = Configuration::forSymmetricSigner(
            new Sha256(),
            InMemory::plainText('test-secret-key-minimum-256-bits-required-for-hs256'),
        );
    }

    private function signatureConstraint(): SignedWith
    {
        return new SignedWith($this->jwtConfig->signer(), $this->jwtConfig->verificationKey());
    }

    /**
     * @param (callable(Builder): Builder)|null $customize
     */
    private function buildToken(
        DateTimeImmutable $issuedAt,
        DateTimeImmutable $notBefore,
        ?DateTimeImmutable $expiresAt,
        ?callable $customize = null,
    ): Plain {
        $builder = $this->jwtConfig->builder()
            ->issuedAt($issuedAt)
            ->canOnlyBeUsedAfter($notBefore)
            ->relatedTo('user123');

        if ($expiresAt !== null) {
            $builder = $builder->expiresAt($expiresAt);
        }

        if ($customize !== null) {
            $builder = $customize($builder);
        }

        $token = $builder->getToken($this->jwtConfig->signer(), $this->jwtConfig->signingKey());
        $this->assertInstanceOf(Plain::class, $token);

        return $token;
    }
}
