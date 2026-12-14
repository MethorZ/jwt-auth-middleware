<?php

declare(strict_types=1);

namespace MethorZ\JwtAuthMiddleware\Tests\Unit\Middleware;

use DateTimeImmutable;
use InvalidArgumentException;
use LogicException;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Signer\Hmac\Sha256;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Validation\Constraint\SignedWith;
use MethorZ\JwtAuthMiddleware\Contract\UserLoaderInterface;
use MethorZ\JwtAuthMiddleware\Exception\InsufficientScopeException;
use MethorZ\JwtAuthMiddleware\Exception\MissingTokenException;
use MethorZ\JwtAuthMiddleware\Middleware\JwtAuthenticationMiddleware;
use MethorZ\JwtAuthMiddleware\Service\JwtAuthenticator;
use MethorZ\JwtAuthMiddleware\Service\JwtValidator;
use MethorZ\JwtAuthMiddleware\Service\TokenExtractor;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

final class JwtAuthenticationMiddlewareTest extends TestCase
{
    private Configuration $jwtConfig;
    private JwtAuthenticationMiddleware $middleware;

    public function testProcessSkipsAuthenticationWhenNotRequired(): void
    {
        $request = $this->setRouteOptions(new ServerRequest(), []);
        $handler = $this->createHandler();

        $response = $this->middleware->process($request, $handler);

        $this->assertSame(200, $response->getStatusCode());
    }

    public function testProcessThrowsWhenRouteResultIsMissing(): void
    {
        $token = $this->createValidToken();
        $request = $this->createAuthenticatedRequest($token->toString());

        $this->assertMiddlewareThrowsLogicException($request);
    }

    public function testProcessThrowsOnHeadMethodFailureThatImplicitHeadWouldRematchAsGet(): void
    {
        $request = (new ServerRequest([], [], '/admin', 'HEAD'))
            ->withAttribute('Mezzio\Router\RouteResult', $this->createFailedRouteResult(true, ['GET']));

        $this->assertMiddlewareThrowsLogicException($request);
    }

    /**
     * @param list<string>|null $allowedMethods
     */
    #[DataProvider('passThroughRoutingFailureProvider')]
    public function testProcessPassesThroughRoutingFailures(
        string $method,
        bool $isMethodFailure,
        ?array $allowedMethods,
    ): void {
        $routeResult = $this->createFailedRouteResult($isMethodFailure, $allowedMethods);
        $request = (new ServerRequest([], [], '/admin', $method))
            ->withAttribute('Mezzio\Router\RouteResult', $routeResult);

        $response = $this->middleware->process($request, $this->createHandler());

        $this->assertSame(200, $response->getStatusCode());
    }

    /**
     * @param array<string, mixed> $options
     */
    #[DataProvider('misspelledAuthOptionProvider')]
    public function testProcessThrowsOnMisspelledAuthOption(array $options): void
    {
        $request = $this->setRouteOptions(new ServerRequest(), $options);
        $handlerCalled = false;
        $handler = $this->createHandler(function () use (&$handlerCalled): void {
            $handlerCalled = true;
        });

        try {
            $this->middleware->process($request, $handler);
            $this->fail('Expected InvalidArgumentException for a misspelled "auth" route option');
        } catch (InvalidArgumentException $e) {
            $this->assertStringContainsString('"auth"', $e->getMessage());
            $this->assertFalse($handlerCalled);
        }
    }

    public function testProcessIgnoresUnrelatedRouteOptions(): void
    {
        $request = $this->setRouteOptions(new ServerRequest(), [
            'authorization' => 'x',
            'authentication' => true,
            'cache' => ['ttl' => 60],
            'name' => 'public-route',
        ]);

        $response = $this->middleware->process($request, $this->createHandler());

        $this->assertSame(200, $response->getStatusCode());
    }

    #[DataProvider('unusableRouteResultProvider')]
    public function testProcessThrowsOnUnusableRouteResult(mixed $routeResult): void
    {
        $request = (new ServerRequest())->withAttribute('Mezzio\Router\RouteResult', $routeResult);

        $this->assertMiddlewareThrowsLogicException($request);
    }

    public function testProcessSkipsAuthenticationWhenNoRouteMatched(): void
    {
        $routeResult = new class {
            public function getMatchedRoute(): false
            {
                return false;
            }
        };
        $request = (new ServerRequest())->withAttribute('Mezzio\Router\RouteResult', $routeResult);
        $handler = $this->createHandler();

        $response = $this->middleware->process($request, $handler);

        $this->assertSame(200, $response->getStatusCode());
    }

    public function testProcessAuthenticatesWhenRequired(): void
    {
        $token = $this->createValidToken();
        $request = $this->createAuthenticatedRequest($token->toString());
        $request = $this->setRouteAuthRequired($request, true);
        $handler = $this->createHandler();

        $response = $this->middleware->process($request, $handler);

        $this->assertSame(200, $response->getStatusCode());
    }

    public function testProcessAddsTokenAttributesToRequest(): void
    {
        $token = $this->createValidToken();
        $request = $this->createAuthenticatedRequest($token->toString());
        $request = $this->setRouteAuthRequired($request, true);

        $capturedRequest = null;
        $handler = $this->createHandler(function (ServerRequestInterface $req) use (&$capturedRequest): void {
            $capturedRequest = $req;
        });

        $this->middleware->process($request, $handler);

        $this->assertNotNull($capturedRequest);
        $this->assertNotNull($capturedRequest->getAttribute('jwt_token'));
        $this->assertNotNull($capturedRequest->getAttribute('jwt_claims'));
        $this->assertSame('user123', $capturedRequest->getAttribute('jwt_claims')->get('sub'));
    }

    public function testProcessThrowsWhenAuthRequiredButTokenMissing(): void
    {
        $request = new ServerRequest();
        $request = $this->setRouteAuthRequired($request, true);
        $handler = $this->createHandler();

        $this->expectException(MissingTokenException::class);

        $this->middleware->process($request, $handler);
    }

    public function testProcessLoadsUserWhenLoaderConfigured(): void
    {
        $token = $this->createValidToken();
        $request = $this->createAuthenticatedRequest($token->toString());
        $request = $this->setRouteAuthRequired($request, true);

        $userLoader = $this->createStub(UserLoaderInterface::class);
        $userLoader->method('loadUser')->willReturn((object) ['id' => 'user123']);

        $tokenExtractor = new TokenExtractor();
        $jwtValidator = new JwtValidator([
            new SignedWith($this->jwtConfig->signer(), $this->jwtConfig->verificationKey()),
        ]);
        $authenticator = new JwtAuthenticator($tokenExtractor, $jwtValidator);
        $middleware = new JwtAuthenticationMiddleware($authenticator, $userLoader);

        $capturedRequest = null;
        $handler = $this->createHandler(function (ServerRequestInterface $req) use (&$capturedRequest): void {
            $capturedRequest = $req;
        });

        $middleware->process($request, $handler);

        $this->assertNotNull($capturedRequest);
        $this->assertNotNull($capturedRequest->getAttribute('user'));
        $this->assertSame('user123', $capturedRequest->getAttribute('user')->id);
    }

    #[DataProvider('invalidAuthOptionsProvider')]
    public function testProcessThrowsOnInvalidRouteAuthOptions(mixed $auth): void
    {
        $request = $this->setRouteAuthOptions(new ServerRequest(), $auth);
        $handlerCalled = false;
        $handler = $this->createHandler(function () use (&$handlerCalled): void {
            $handlerCalled = true;
        });

        try {
            $this->middleware->process($request, $handler);
            $this->fail('Expected InvalidArgumentException for invalid route auth options');
        } catch (InvalidArgumentException) {
            $this->assertFalse($handlerCalled);
        }
    }

    public function testProcessEnforcesScopesWhenConfigured(): void
    {
        $token = $this->createValidToken();
        $request = $this->createAuthenticatedRequest($token->toString());
        $request = $this->setRouteAuthOptions($request, ['required' => true, 'scopes' => ['admin']]);

        $this->expectException(InsufficientScopeException::class);

        $this->middleware->process($request, $this->createHandler());
    }

    public function testProcessEnforcesScopesWhenRequiredIsAbsent(): void
    {
        $token = $this->createValidToken();
        $request = $this->createAuthenticatedRequest($token->toString());
        $request = $this->setRouteAuthOptions($request, ['scopes' => ['admin']]);

        $this->expectException(InsufficientScopeException::class);

        $this->middleware->process($request, $this->createHandler());
    }

    public function testProcessRequiresTokenWhenScopesSetAndRequiredIsAbsent(): void
    {
        $request = $this->setRouteAuthOptions(new ServerRequest(), ['scopes' => ['admin']]);

        $this->expectException(MissingTokenException::class);

        $this->middleware->process($request, $this->createHandler());
    }

    public function testProcessAllowsEmptyScopesOnPublicRoute(): void
    {
        $request = $this->setRouteAuthOptions(new ServerRequest(), ['required' => false, 'scopes' => []]);

        $response = $this->middleware->process($request, $this->createHandler());

        $this->assertSame(200, $response->getStatusCode());
    }

    public function testProcessDoesNotExposeTokenOnPublicRouteEvenWhenTokenIsSent(): void
    {
        $request = $this->createAuthenticatedRequest('forged.token.value');
        $request = $this->setRouteAuthRequired($request, false);

        $capturedRequest = null;
        $handler = $this->createHandler(function (ServerRequestInterface $req) use (&$capturedRequest): void {
            $capturedRequest = $req;
        });

        $response = $this->middleware->process($request, $handler);

        $this->assertSame(200, $response->getStatusCode());
        $this->assertNotNull($capturedRequest);
        $this->assertNull($capturedRequest->getAttribute('jwt_token'));
        $this->assertNull($capturedRequest->getAttribute('jwt_claims'));
    }

    /**
     * @return iterable<string, array{array<string, mixed>}>
     */
    public static function misspelledAuthOptionProvider(): iterable
    {
        yield 'capitalised' => [['Auth' => ['required' => true]]];
        yield 'upper case' => [['AUTH' => ['required' => true]]];
        yield 'trailing space' => [['auth ' => ['required' => true]]];
        yield 'leading space' => [[' auth' => ['required' => true]]];
        yield 'trailing tab' => [["auth\t" => ['required' => true]]];
        yield 'inner space' => [['au th' => ['required' => true]]];
        yield 'next to a valid auth option' => [['auth' => ['required' => true], 'Auth' => ['scopes' => ['admin']]]];
    }

    /**
     * @return iterable<string, array{string, bool, list<string>|null}>
     */
    public static function passThroughRoutingFailureProvider(): iterable
    {
        yield 'HEAD on unknown path (404)' => ['HEAD', false, null];
        yield 'HEAD on route without GET' => ['HEAD', true, ['POST']];
        yield 'GET method failure (405)' => ['GET', true, ['POST']];
        yield 'POST method failure allowing GET (405)' => ['POST', true, ['GET']];
    }

    /**
     * @return iterable<string, array{mixed}>
     */
    public static function unusableRouteResultProvider(): iterable
    {
        yield 'route result is null' => [null];
        yield 'route result is a string' => ['route'];
        yield 'route result without getMatchedRoute' => [new class {
        }];
        yield 'matched route without getOptions' => [new class {
            public function getMatchedRoute(): object
            {
                return new class {
                };
            }
        }];
        yield 'route options are not an array' => [new class {
            public function getMatchedRoute(): object
            {
                return new class {
                    public function getOptions(): string
                    {
                        return 'auth';
                    }
                };
            }
        }];
    }

    /**
     * @return iterable<string, array{mixed}>
     */
    public static function invalidAuthOptionsProvider(): iterable
    {
        yield 'auth is not an array' => [true];
        yield 'required is integer 1' => [['required' => 1]];
        yield 'required is string true' => [['required' => 'true']];
        yield 'required is null' => [['required' => null]];
        yield 'scopes is a string' => [['required' => true, 'scopes' => 'admin']];
        yield 'scopes contains a non-string' => [['required' => true, 'scopes' => ['admin', 1]]];
        yield 'required false with scopes' => [['required' => false, 'scopes' => ['admin']]];
        yield 'misspelled required key' => [['require' => true]];
        yield 'misspelled scopes key' => [['scope' => 'admin']];
        yield 'misspelled scopes key with required' => [['required' => true, 'scope' => ['admin']]];
        yield 'unknown key on public route' => [['required' => false, 'roles' => ['admin']]];
        yield 'integer key' => [[0 => true]];
    }

    protected function setUp(): void
    {
        $this->jwtConfig = Configuration::forSymmetricSigner(
            new Sha256(),
            InMemory::plainText('test-secret-key-minimum-256-bits-required-for-hs256'),
        );

        $tokenExtractor = new TokenExtractor();
        $jwtValidator = new JwtValidator([
            new SignedWith($this->jwtConfig->signer(), $this->jwtConfig->verificationKey()),
        ]);
        $authenticator = new JwtAuthenticator($tokenExtractor, $jwtValidator);

        $this->middleware = new JwtAuthenticationMiddleware($authenticator);
    }

    private function createValidToken(): \Lcobucci\JWT\Token\Plain
    {
        $now = new DateTimeImmutable();
        return $this->jwtConfig->builder()
            ->issuedAt($now)
            ->canOnlyBeUsedAfter($now)
            ->expiresAt($now->modify('+1 hour'))
            ->relatedTo('user123')
            ->getToken($this->jwtConfig->signer(), $this->jwtConfig->signingKey());
    }

    private function createAuthenticatedRequest(string $tokenString): ServerRequest
    {
        return new ServerRequest(
            [],
            [],
            null,
            null,
            'php://input',
            ['Authorization' => 'Bearer ' . $tokenString],
        );
    }

    private function setRouteAuthRequired(ServerRequest $request, bool $required): ServerRequest
    {
        return $this->setRouteAuthOptions($request, ['required' => $required]);
    }

    private function setRouteAuthOptions(ServerRequest $request, mixed $auth): ServerRequest
    {
        return $this->setRouteOptions($request, ['auth' => $auth]);
    }

    /**
     * @param array<string, mixed> $options
     */
    private function setRouteOptions(ServerRequest $request, array $options): ServerRequest
    {
        $routeResult = new class ($options) {
            /**
             * @param array<string, mixed> $options
             */
            public function __construct(private array $options)
            {
            }

            public function getMatchedRoute(): object
            {
                return new class ($this->options) {
                    /**
                     * @param array<string, mixed> $options
                     */
                    public function __construct(private array $options)
                    {
                    }

                    /**
                     * @return array<string, mixed>
                     */
                    public function getOptions(): array
                    {
                        return $this->options;
                    }
                };
            }
        };

        return $request->withAttribute('Mezzio\Router\RouteResult', $routeResult);
    }

    /**
     * @param list<string>|null $allowedMethods
     */
    private function createFailedRouteResult(bool $isMethodFailure, ?array $allowedMethods): object
    {
        return new class ($isMethodFailure, $allowedMethods) {
            /**
             * @param list<string>|null $allowedMethods
             */
            public function __construct(private bool $isMethodFailure, private ?array $allowedMethods)
            {
            }

            public function getMatchedRoute(): false
            {
                return false;
            }

            public function isMethodFailure(): bool
            {
                return $this->isMethodFailure;
            }

            /**
             * @return list<string>|null
             */
            public function getAllowedMethods(): ?array
            {
                return $this->allowedMethods;
            }
        };
    }

    private function assertMiddlewareThrowsLogicException(ServerRequestInterface $request): void
    {
        $handlerCalled = false;
        $handler = $this->createHandler(function () use (&$handlerCalled): void {
            $handlerCalled = true;
        });

        try {
            $this->middleware->process($request, $handler);
            $this->fail('Expected LogicException when the Mezzio route result is missing or unusable');
        } catch (LogicException $e) {
            $this->assertStringContainsString('RouteMiddleware', $e->getMessage());
            $this->assertFalse($handlerCalled);
        }
    }

    private function createHandler(?callable $callback = null): RequestHandlerInterface
    {
        return new class ($callback) implements RequestHandlerInterface {
            /** @var callable|null */
            private $callback;

            public function __construct(?callable $callback = null)
            {
                $this->callback = $callback;
            }

            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                if ($this->callback !== null) {
                    ($this->callback)($request);
                }

                return new Response(status: 200);
            }
        };
    }
}
