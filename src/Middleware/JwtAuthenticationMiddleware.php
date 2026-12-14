<?php

declare(strict_types=1);

namespace MethorZ\JwtAuthMiddleware\Middleware;

use InvalidArgumentException;
use LogicException;
use Lcobucci\JWT\Token\Plain;
use MethorZ\JwtAuthMiddleware\Contract\JwtAuthenticatorInterface;
use MethorZ\JwtAuthMiddleware\Contract\UserLoaderInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

use function array_key_exists;
use function array_keys;
use function get_debug_type;
use function implode;
use function in_array;
use function is_array;
use function is_bool;
use function is_object;
use function is_string;
use function method_exists;
use function preg_replace;
use function sprintf;
use function strtolower;

/**
 * PSR-15 JWT authentication middleware for Mezzio
 *
 * Authenticates requests via JWT tokens and optionally loads user entities.
 * It reads the route options from the Mezzio route result, so it supports
 * only Mezzio and must be piped after RouteMiddleware, ImplicitHeadMiddleware,
 * ImplicitOptionsMiddleware and MethodNotAllowedMiddleware, directly before
 * DispatchMiddleware (ImplicitHeadMiddleware re-routes HEAD to GET routes, so
 * an earlier position would let HEAD reach protected GET handlers). When the
 * request carries no usable route result (another framework, or piped before
 * RouteMiddleware), or is a HEAD request that ImplicitHeadMiddleware would
 * still re-route, it throws LogicException instead of letting it through.
 * Other routing failures (404/405) pass through.
 *
 * Works on a route-specific basis: only routes with `auth.required = true`,
 * or with a non-empty `auth.scopes` list and no `required` key, are
 * authenticated. Other routes pass through untouched, even when the
 * request carries a token (no `jwt_token` / `jwt_claims` attributes are set).
 *
 * The `auth` route option is validated strictly: it must be an array,
 * `auth.required` a bool and `auth.scopes` a list of strings,
 * `required = false` cannot be combined with a non-empty `scopes` list, and
 * `auth` may contain no keys other than `required` and `scopes` (so `require`
 * or `scope` throws instead of being ignored). Anything else throws
 * InvalidArgumentException (a server configuration error, not a 401).
 * A route option key that differs from `auth` only by case or whitespace
 * (`Auth`, `auth `) also throws. Other misspellings of the option name (for
 * example `authentication`) cannot be told apart from unrelated route options
 * and leave the route public.
 */
final readonly class JwtAuthenticationMiddleware implements MiddlewareInterface
{
    /**
     * Keys allowed in the route's "auth" option
     */
    private const array SUPPORTED_AUTH_OPTIONS = ['required', 'scopes'];

    /**
     * Request attribute in which Mezzio's RouteMiddleware stores the RouteResult
     */
    private const string ROUTE_RESULT_ATTRIBUTE = 'Mezzio\Router\RouteResult';

    public function __construct(
        private JwtAuthenticatorInterface $authenticator,
        private ?UserLoaderInterface $userLoader = null,
    ) {
    }

    public function process(
        ServerRequestInterface $request,
        RequestHandlerInterface $handler,
    ): ResponseInterface {
        // Check if route requires authentication (validates the auth options first)
        $routeOptions = $this->getRouteOptions($request);
        $requiredScopes = $this->getRequiredScopes($routeOptions);

        if (! $this->isAuthenticationRequired($routeOptions, $requiredScopes)) {
            return $handler->handle($request);
        }

        // Authenticate request
        $token = $this->authenticator->authenticate($request);

        // Validate scopes if required
        if ($requiredScopes !== []) {
            $this->authenticator->validateScopes($token, $requiredScopes);
        }

        // Add token and claims to request attributes
        $request = $this->addTokenAttributes($request, $token);

        // Load user if loader is configured
        if ($this->userLoader !== null) {
            $user = $this->userLoader->loadUser($token);
            if ($user !== null) {
                $request = $request->withAttribute('user', $user);
            }
        }

        return $handler->handle($request);
    }

    /**
     * Get the route's "auth" options from request attributes
     *
     * Mezzio's RouteMiddleware always stores a RouteResult, also when routing
     * fails; a missing or unusable route result means the middleware is not
     * wired correctly, so it fails closed.
     *
     * @return array<mixed>
     * @throws LogicException When the request carries no usable Mezzio route result, or is a HEAD request
     *                        that ImplicitHeadMiddleware would still re-route to a GET route
     * @throws InvalidArgumentException When the "auth" option is set but not an array, or has an unsupported key
     */
    private function getRouteOptions(ServerRequestInterface $request): array
    {
        $routeResult = $request->getAttribute(self::ROUTE_RESULT_ATTRIBUTE);

        if (! is_object($routeResult) || ! method_exists($routeResult, 'getMatchedRoute')) {
            throw new LogicException(sprintf(
                'JwtAuthenticationMiddleware needs the "%s" request attribute (%s given): '
                . 'it supports only Mezzio and must be piped after RouteMiddleware and the Implicit*/MethodNotAllowed '
                . 'middlewares, directly before DispatchMiddleware',
                self::ROUTE_RESULT_ATTRIBUTE,
                get_debug_type($routeResult),
            ));
        }

        // RouteResult::getMatchedRoute() returns false when routing failed (404/405)
        $matchedRoute = $routeResult->getMatchedRoute();
        if ($matchedRoute === false) {
            $this->assertNoImplicitHeadRematch($request, $routeResult);

            return [];
        }

        if (! is_object($matchedRoute) || ! method_exists($matchedRoute, 'getOptions')) {
            throw new LogicException(sprintf(
                'The matched route from "%s" has no getOptions() method (%s given); '
                . 'use Mezzio\Router\Middleware\RouteMiddleware to route requests',
                self::ROUTE_RESULT_ATTRIBUTE,
                get_debug_type($matchedRoute),
            ));
        }

        $options = $matchedRoute->getOptions();
        if (! is_array($options)) {
            throw new LogicException(sprintf(
                'Route options from "%s" must be an array, %s given; '
                . 'use Mezzio\Router\Middleware\RouteMiddleware to route requests',
                self::ROUTE_RESULT_ATTRIBUTE,
                get_debug_type($options),
            ));
        }

        $this->assertNoMisspelledAuthOption($options);

        if (! array_key_exists('auth', $options)) {
            return [];
        }

        $auth = $options['auth'];
        if (! is_array($auth)) {
            throw new InvalidArgumentException(sprintf(
                'Route option "auth" must be an array, %s given',
                get_debug_type($auth),
            ));
        }

        foreach (array_keys($auth) as $key) {
            if (! in_array($key, self::SUPPORTED_AUTH_OPTIONS, true)) {
                throw new InvalidArgumentException(sprintf(
                    'Route option "auth" contains unsupported key "%s"; supported keys: %s',
                    $key,
                    implode(', ', self::SUPPORTED_AUTH_OPTIONS),
                ));
            }
        }

        return $auth;
    }

    /**
     * Reject route option keys that differ from "auth" only by case or whitespace
     *
     * Such a key ("Auth", "auth ") is almost certainly a typo that would
     * otherwise leave the route public. Unrelated option keys are not checked.
     *
     * @param array<mixed> $options
     * @throws InvalidArgumentException When a key differs from "auth" only by case or whitespace
     */
    private function assertNoMisspelledAuthOption(array $options): void
    {
        foreach (array_keys($options) as $key) {
            if (! is_string($key) || $key === 'auth') {
                continue;
            }

            if (strtolower((string) preg_replace('/\s+/u', '', $key)) === 'auth') {
                throw new InvalidArgumentException(sprintf(
                    'Route option "%s" looks like a misspelled "auth" option; use exactly "auth"',
                    $key,
                ));
            }
        }
    }

    /**
     * Fail closed when ImplicitHeadMiddleware would still re-match this request
     *
     * A HEAD request to a GET-only route fails routing in RouteMiddleware;
     * ImplicitHeadMiddleware then re-matches it as GET and dispatches the GET
     * handler. If this middleware runs before ImplicitHeadMiddleware, it only
     * sees the failure and would let the request reach a protected handler
     * without a token. In the supported order (directly before
     * DispatchMiddleware) ImplicitHeadMiddleware has already replaced the
     * failed result, so this never triggers there.
     *
     * @throws LogicException When the routing failure is a HEAD request to a route that allows GET
     */
    private function assertNoImplicitHeadRematch(ServerRequestInterface $request, object $routeResult): void
    {
        if ($request->getMethod() !== 'HEAD') {
            return;
        }

        if (! method_exists($routeResult, 'isMethodFailure') || ! method_exists($routeResult, 'getAllowedMethods')) {
            throw new LogicException(sprintf(
                'The route result in "%s" (%s) has no isMethodFailure()/getAllowedMethods(); '
                . 'use Mezzio\Router\Middleware\RouteMiddleware to route requests',
                self::ROUTE_RESULT_ATTRIBUTE,
                get_debug_type($routeResult),
            ));
        }

        if ($routeResult->isMethodFailure() !== true) {
            return;
        }

        $allowedMethods = $routeResult->getAllowedMethods();
        if (! is_array($allowedMethods) || ! in_array('GET', $allowedMethods, true)) {
            return;
        }

        throw new LogicException(
            'JwtAuthenticationMiddleware received a HEAD request that ImplicitHeadMiddleware would re-route '
            . 'to a GET route; pipe it after RouteMiddleware and the Implicit*/MethodNotAllowed middlewares, '
            . 'directly before DispatchMiddleware',
        );
    }

    /**
     * Check if authentication is required for this route
     *
     * A non-empty scopes list implies `required = true` when "required" is absent.
     *
     * @param array<mixed> $routeOptions
     * @param list<string> $requiredScopes
     * @throws InvalidArgumentException When "required" is not a bool, or is false while scopes are set
     */
    private function isAuthenticationRequired(array $routeOptions, array $requiredScopes): bool
    {
        if (! array_key_exists('required', $routeOptions)) {
            return $requiredScopes !== [];
        }

        $required = $routeOptions['required'];
        if (! is_bool($required)) {
            throw new InvalidArgumentException(sprintf(
                'Route option "auth.required" must be a bool, %s given',
                get_debug_type($required),
            ));
        }

        if ($required === false && $requiredScopes !== []) {
            throw new InvalidArgumentException(
                'Route option "auth.required" is false but "auth.scopes" is not empty; '
                . 'remove "required" or set it to true',
            );
        }

        return $required;
    }

    /**
     * Get required scopes from route options
     *
     * @param array<mixed> $routeOptions
     * @return list<string>
     * @throws InvalidArgumentException When "scopes" is set but not an array of strings
     */
    private function getRequiredScopes(array $routeOptions): array
    {
        if (! array_key_exists('scopes', $routeOptions)) {
            return [];
        }

        $scopes = $routeOptions['scopes'];
        if (! is_array($scopes)) {
            throw new InvalidArgumentException(sprintf(
                'Route option "auth.scopes" must be an array of strings, %s given',
                get_debug_type($scopes),
            ));
        }

        $validScopes = [];
        foreach ($scopes as $scope) {
            if (! is_string($scope)) {
                throw new InvalidArgumentException(sprintf(
                    'Route option "auth.scopes" must contain only strings, %s given',
                    get_debug_type($scope),
                ));
            }

            $validScopes[] = $scope;
        }

        return $validScopes;
    }

    /**
     * Add token and claims to request attributes
     */
    private function addTokenAttributes(ServerRequestInterface $request, Plain $token): ServerRequestInterface
    {
        return $request
            ->withAttribute('jwt_token', $token)
            ->withAttribute('jwt_claims', $token->claims());
    }
}
