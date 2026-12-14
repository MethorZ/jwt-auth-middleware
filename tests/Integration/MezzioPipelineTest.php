<?php

declare(strict_types=1);

namespace MethorZ\JwtAuthMiddleware\Tests\Integration;

use DateTimeImmutable;
use Laminas\Diactoros\Response\TextResponse;
use Laminas\Diactoros\ResponseFactory;
use Laminas\Diactoros\ServerRequest;
use Laminas\Diactoros\StreamFactory;
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Signer\Hmac\Sha256;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Validation\Constraint\SignedWith;
use LogicException;
use MethorZ\JwtAuthMiddleware\Exception\MissingTokenException;
use MethorZ\JwtAuthMiddleware\Middleware\JwtAuthenticationMiddleware;
use MethorZ\JwtAuthMiddleware\Service\JwtAuthenticator;
use MethorZ\JwtAuthMiddleware\Service\JwtValidator;
use MethorZ\JwtAuthMiddleware\Service\TokenExtractor;
use Mezzio\Router\FastRouteRouter;
use Mezzio\Router\Middleware\DispatchMiddleware;
use Mezzio\Router\Middleware\ImplicitHeadMiddleware;
use Mezzio\Router\Middleware\ImplicitOptionsMiddleware;
use Mezzio\Router\Middleware\MethodNotAllowedMiddleware;
use Mezzio\Router\Middleware\RouteMiddleware;
use Mezzio\Router\Route;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

use function array_reverse;

/**
 * Runs the middleware in a real Mezzio routing pipeline (mezzio-router with FastRoute)
 */
final class MezzioPipelineTest extends TestCase
{
    private Configuration $jwtConfig;
    private FastRouteRouter $router;
    private JwtAuthenticationMiddleware $jwtMiddleware;
    private ?string $handledMethod = null;

    public function testProtectedGetRouteRejectsHeadWithoutToken(): void
    {
        $this->expectException(MissingTokenException::class);

        try {
            $this->runPipeline($this->documentedPipeline(), new ServerRequest([], [], '/admin', 'HEAD'));
        } finally {
            $this->assertNull($this->handledMethod);
        }
    }

    public function testProtectedGetRouteRejectsGetWithoutToken(): void
    {
        $this->expectException(MissingTokenException::class);

        try {
            $this->runPipeline($this->documentedPipeline(), new ServerRequest([], [], '/admin', 'GET'));
        } finally {
            $this->assertNull($this->handledMethod);
        }
    }

    public function testProtectedGetRouteAnswersHeadWithValidToken(): void
    {
        $request = new ServerRequest([], [], '/admin', 'HEAD', 'php://memory', [
            'Authorization' => 'Bearer ' . $this->createValidToken(),
        ]);

        $response = $this->runPipeline($this->documentedPipeline(), $request);

        $this->assertSame(200, $response->getStatusCode());
        $this->assertSame('', (string) $response->getBody());
        $this->assertSame('GET', $this->handledMethod);
    }

    public function testPublicGetRouteAnswersHeadWithoutToken(): void
    {
        $response = $this->runPipeline($this->documentedPipeline(), new ServerRequest([], [], '/public', 'HEAD'));

        $this->assertSame(200, $response->getStatusCode());
        $this->assertSame('GET', $this->handledMethod);
    }

    public function testUnknownPathStillReturnsNotFound(): void
    {
        $response = $this->runPipeline($this->documentedPipeline(), new ServerRequest([], [], '/missing', 'GET'));

        $this->assertSame(404, $response->getStatusCode());
        $this->assertNull($this->handledMethod);
    }

    public function testWrongMethodStillReturnsMethodNotAllowed(): void
    {
        $response = $this->runPipeline($this->documentedPipeline(), new ServerRequest([], [], '/admin', 'POST'));

        $this->assertSame(405, $response->getStatusCode());
        $this->assertNull($this->handledMethod);
    }

    public function testOptionsOnProtectedRouteListsAllowedMethodsWithoutRunningHandler(): void
    {
        $response = $this->runPipeline($this->documentedPipeline(), new ServerRequest([], [], '/admin', 'OPTIONS'));

        $this->assertSame(200, $response->getStatusCode());
        $this->assertSame('GET', $response->getHeaderLine('Allow'));
        $this->assertNull($this->handledMethod);
    }

    public function testMiddlewarePipedBeforeImplicitHeadFailsClosedOnHeadRequest(): void
    {
        $pipeline = [
            new RouteMiddleware($this->router),
            $this->jwtMiddleware,
            new ImplicitHeadMiddleware($this->router, new StreamFactory()),
            new ImplicitOptionsMiddleware(new ResponseFactory()),
            new MethodNotAllowedMiddleware(new ResponseFactory()),
            new DispatchMiddleware(),
        ];

        $this->expectException(LogicException::class);

        try {
            $this->runPipeline($pipeline, new ServerRequest([], [], '/admin', 'HEAD'));
        } finally {
            $this->assertNull($this->handledMethod);
        }
    }

    public function testMiddlewarePipedBeforeRouteMiddlewareFailsClosed(): void
    {
        $pipeline = [
            $this->jwtMiddleware,
            new RouteMiddleware($this->router),
            new DispatchMiddleware(),
        ];

        $this->expectException(LogicException::class);

        try {
            $this->runPipeline($pipeline, new ServerRequest([], [], '/admin', 'GET'));
        } finally {
            $this->assertNull($this->handledMethod);
        }
    }

    protected function setUp(): void
    {
        $this->jwtConfig = Configuration::forSymmetricSigner(
            new Sha256(),
            InMemory::plainText('test-secret-key-minimum-256-bits-required-for-hs256'),
        );

        $this->jwtMiddleware = new JwtAuthenticationMiddleware(new JwtAuthenticator(
            new TokenExtractor(),
            new JwtValidator([new SignedWith($this->jwtConfig->signer(), $this->jwtConfig->verificationKey())]),
        ));

        $this->handledMethod = null;
        $routeHandler = new class ($this->handledMethod) implements MiddlewareInterface {
            public function __construct(private ?string &$handledMethod)
            {
            }

            /**
             * Terminal route handler: it answers itself and never delegates to $handler
             *
             * @phpcsSuppress SlevomatCodingStandard.Functions.UnusedParameter
             */
            public function process(
                ServerRequestInterface $request,
                RequestHandlerInterface $handler,
            ): ResponseInterface {
                $this->handledMethod = $request->getMethod();

                return new TextResponse('secret');
            }
        };

        $this->router = new FastRouteRouter();

        $admin = new Route('/admin', $routeHandler, ['GET'], 'admin');
        $admin->setOptions(['auth' => ['required' => true]]);
        $this->router->addRoute($admin);
        $this->router->addRoute(new Route('/public', $routeHandler, ['GET'], 'public'));
    }

    /**
     * Pipeline order documented in the README: JWT directly before DispatchMiddleware
     *
     * @return list<MiddlewareInterface>
     */
    private function documentedPipeline(): array
    {
        return [
            new RouteMiddleware($this->router),
            new ImplicitHeadMiddleware($this->router, new StreamFactory()),
            new ImplicitOptionsMiddleware(new ResponseFactory()),
            new MethodNotAllowedMiddleware(new ResponseFactory()),
            $this->jwtMiddleware,
            new DispatchMiddleware(),
        ];
    }

    /**
     * @param list<MiddlewareInterface> $pipeline
     */
    private function runPipeline(array $pipeline, ServerRequestInterface $request): ResponseInterface
    {
        $handler = new class implements RequestHandlerInterface {
            /**
             * Pipeline fallback: every request that reaches it is unrouted
             *
             * @phpcsSuppress SlevomatCodingStandard.Functions.UnusedParameter
             */
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                return (new ResponseFactory())->createResponse(404);
            }
        };

        foreach (array_reverse($pipeline) as $middleware) {
            $handler = new class ($middleware, $handler) implements RequestHandlerInterface {
                public function __construct(
                    private MiddlewareInterface $middleware,
                    private RequestHandlerInterface $next,
                ) {
                }

                public function handle(ServerRequestInterface $request): ResponseInterface
                {
                    return $this->middleware->process($request, $this->next);
                }
            };
        }

        return $handler->handle($request);
    }

    private function createValidToken(): string
    {
        $now = new DateTimeImmutable();

        return $this->jwtConfig->builder()
            ->issuedAt($now)
            ->canOnlyBeUsedAfter($now)
            ->expiresAt($now->modify('+1 hour'))
            ->relatedTo('user123')
            ->getToken($this->jwtConfig->signer(), $this->jwtConfig->signingKey())
            ->toString();
    }
}
