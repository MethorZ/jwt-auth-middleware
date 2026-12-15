<?php

declare(strict_types=1);

namespace MethorZ\JwtAuthMiddleware\Service;

use DateTimeImmutable;
use DateTimeZone;
use InvalidArgumentException;
use Lcobucci\Clock\SystemClock;
use Lcobucci\JWT\Token\Plain;
use Lcobucci\JWT\Token\RegisteredClaims;
use Lcobucci\JWT\Validation\Constraint;
use Lcobucci\JWT\Validation\Constraint\IssuedBy;
use Lcobucci\JWT\Validation\Constraint\PermittedFor;
use Lcobucci\JWT\Validation\RequiredConstraintsViolated;
use Lcobucci\JWT\Validation\SignedWith;
use Lcobucci\JWT\Validation\ValidAt;
use Lcobucci\JWT\Validation\Validator;
use MethorZ\JwtAuthMiddleware\Contract\JwtValidatorInterface;
use MethorZ\JwtAuthMiddleware\Exception\ExpiredTokenException;
use MethorZ\JwtAuthMiddleware\Exception\InvalidSignatureException;
use MethorZ\JwtAuthMiddleware\Exception\InvalidTokenException;
use Psr\Clock\ClockInterface;

use function is_a;

/**
 * Validates JWT tokens against configured constraints
 *
 * The constraints must include a signature constraint (an implementation of
 * Lcobucci\JWT\Validation\SignedWith, such as Constraint\SignedWith with the
 * verification key), so a validator can never accept an unverified token.
 */
final readonly class JwtValidator implements JwtValidatorInterface
{
    private const string SIGNATURE = 'signature';
    private const string TIME = 'time';
    private const string ISSUER = 'issuer';
    private const string AUDIENCE = 'audience';
    private const string OTHER = 'other';

    /**
     * @param array<Constraint> $constraints
     * @param ClockInterface $clock Tells an expired token from one that is not valid yet;
     *                              pass the clock given to the time constraint
     * @throws InvalidArgumentException When no signature constraint is given
     */
    public function __construct(
        private array $constraints,
        private ClockInterface $clock = new SystemClock(new DateTimeZone('UTC')),
    ) {
        foreach ($constraints as $constraint) {
            if ($constraint instanceof SignedWith) {
                return;
            }
        }

        throw new InvalidArgumentException(
            'JwtValidator requires a signature constraint (Lcobucci\JWT\Validation\SignedWith) '
            . 'with the verification key; refusing to accept unverified tokens',
        );
    }

    public function validate(Plain $token): void
    {
        $validator = new Validator();

        try {
            $validator->assert($token, ...$this->constraints);
        } catch (RequiredConstraintsViolated $e) {
            $this->handleViolation($token, $e);
        }
    }

    /**
     * Map the violated constraints to a specific exception
     *
     * The violations are classified by the class of the constraint that raised
     * them, never by their message text. When several constraints are violated,
     * the most significant one wins: signature, then time (expired, not yet
     * valid, missing time claims), then issuer, then audience. Violations of
     * any other constraint give the generic InvalidTokenException.
     */
    private function handleViolation(
        Plain $token,
        RequiredConstraintsViolated $exception,
    ): never {
        $violated = [];
        foreach ($exception->violations() as $violation) {
            $constraint = $violation->constraint;
            if ($constraint === null) {
                continue;
            }

            $violated[self::classify($constraint)] = true;
        }

        if (isset($violated[self::SIGNATURE])) {
            throw InvalidSignatureException::verificationFailed();
        }

        if (isset($violated[self::TIME])) {
            throw $this->timeViolation($token);
        }

        if (isset($violated[self::ISSUER])) {
            throw InvalidTokenException::invalidIssuer();
        }

        if (isset($violated[self::AUDIENCE])) {
            throw InvalidTokenException::invalidAudience();
        }

        throw InvalidTokenException::malformed($exception);
    }

    /**
     * Tell expiry, a token that is not valid yet and missing time claims apart
     *
     * A time constraint reports all of them the same way, so the claims are
     * compared with the configured clock. Expiry wins when several apply.
     */
    private function timeViolation(Plain $token): InvalidTokenException|ExpiredTokenException
    {
        $now = $this->clock->now();
        $claims = $token->claims();

        $expiresAt = $claims->get(RegisteredClaims::EXPIRATION_TIME);
        if ($expiresAt instanceof DateTimeImmutable && $expiresAt <= $now) {
            return ExpiredTokenException::atTime($expiresAt);
        }

        foreach ([RegisteredClaims::NOT_BEFORE, RegisteredClaims::ISSUED_AT] as $claim) {
            $validFrom = $claims->get($claim);
            if ($validFrom instanceof DateTimeImmutable && $validFrom > $now) {
                return InvalidTokenException::notYetValid($validFrom);
            }
        }

        return InvalidTokenException::invalidTimeClaims();
    }

    /**
     * @param class-string $constraint
     */
    private static function classify(string $constraint): string
    {
        return match (true) {
            is_a($constraint, SignedWith::class, true) => self::SIGNATURE,
            is_a($constraint, ValidAt::class, true) => self::TIME,
            is_a($constraint, IssuedBy::class, true) => self::ISSUER,
            is_a($constraint, PermittedFor::class, true) => self::AUDIENCE,
            default => self::OTHER,
        };
    }
}
