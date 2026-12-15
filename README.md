# JWT Authentication Middleware

[![CI](https://github.com/methorz/jwt-auth-middleware/actions/workflows/ci.yml/badge.svg)](https://github.com/methorz/jwt-auth-middleware/actions/workflows/ci.yml)
[![codecov](https://codecov.io/gh/methorz/jwt-auth-middleware/branch/main/graph/badge.svg)](https://codecov.io/gh/methorz/jwt-auth-middleware)
[![PHPStan](https://img.shields.io/badge/PHPStan-level%20max-brightgreen.svg?style=flat)](https://phpstan.org/)
[![PHP Version](https://img.shields.io/badge/php-~8.4.28%20%7C%7C%20~8.5.13%20%7C%7C%20~8.6.0-blue)](https://www.php.net/)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

PSR-15 JWT authentication middleware for **Mezzio** with **zero-config approach**. Just add your JWT secret and you're ready to go!

## Features

- ✅ **Zero Configuration** - Works out of the box with environment variables
- ✅ **PSR-15 Compliant** - Standard middleware interface
- ✅ **Mezzio Route Options** - Reads per-route `auth` options from Mezzio's route result (Mezzio only)
- ✅ **Flexible Token Extraction** - Bearer token (default) or custom header
- ✅ **Multiple Algorithms** - Supports HS256 (symmetric) and RS256 (asymmetric)
- ✅ **Standard Claims Validation** - Validates exp, nbf, iss, aud automatically
- ✅ **Optional User Loading** - Inject your own user loader
- ✅ **Optional Scope Validation** - Route-level permission checks
- ✅ **Route-Specific Protection** - Opt-in authentication per route

## Installation

```bash
composer require methorz/jwt-auth-middleware
```

## Quick Start

### 1. Set Environment Variable

```bash
# For symmetric key (HS256): at least 32 bytes, for example from `openssl rand -base64 48`
JWT_SECRET=replace-with-at-least-32-random-bytes-from-openssl

# Or for asymmetric (RS256)
JWT_PUBLIC_KEY_PATH=/path/to/public.pem
JWT_ALGORITHM=RS256
```

### 2. Register the ConfigProvider and Add to Your Pipeline

On Mezzio with `laminas/laminas-component-installer`, `composer require` registers `MethorZ\JwtAuthMiddleware\ConfigProvider` for you. Otherwise add it to `config/config.php` yourself:

```php
$aggregator = new ConfigAggregator([
    \MethorZ\JwtAuthMiddleware\ConfigProvider::class,
    // ...
]);
```

Only Mezzio is supported: the middleware reads the route options from Mezzio's `RouteResult`. Pipe it **directly before `DispatchMiddleware`**, after `RouteMiddleware`, `ImplicitHeadMiddleware`, `ImplicitOptionsMiddleware` and `MethodNotAllowedMiddleware`:

```php
// config/pipeline.php
$app->pipe(\Mezzio\Router\Middleware\RouteMiddleware::class);
$app->pipe(\Mezzio\Router\Middleware\ImplicitHeadMiddleware::class);
$app->pipe(\Mezzio\Router\Middleware\ImplicitOptionsMiddleware::class);
$app->pipe(\Mezzio\Router\Middleware\MethodNotAllowedMiddleware::class);
$app->pipe(\MethorZ\JwtAuthMiddleware\Middleware\JwtAuthenticationMiddleware::class);
$app->pipe(\Mezzio\Router\Middleware\DispatchMiddleware::class);
```

Do not pipe it directly after `RouteMiddleware`: `ImplicitHeadMiddleware` re-routes a HEAD request for a GET-only route to the GET route, so a protected GET handler would run for HEAD without a token. The middleware detects this case and throws `LogicException`. It also throws `LogicException` when a request reaches it without a route result (piped before `RouteMiddleware`, or used in another framework such as Slim) instead of treating the route as public. Other requests that match no route (404/405) pass through.

### 3. Protect Routes

**Mezzio:**

```php
$app->get('/api/protected', ProtectedHandler::class, 'protected-route')
    ->setOptions(['auth' => ['required' => true]]);
```

**In Your Handler:**

```php
public function handle(ServerRequestInterface $request): ResponseInterface
{
    // Get JWT claims from request
    $claims = $request->getAttribute('jwt_claims');
    $userId = $claims->get('sub'); // User ID from token

    // Optional: Get loaded user (if user loader configured)
    $user = $request->getAttribute('user');

    return new JsonResponse(['user_id' => $userId]);
}
```

That's it! 🎉

## Configuration

### Environment Variables (Zero-Config)

| Variable | Default | Description |
|----------|---------|-------------|
| `JWT_SECRET` | - | Secret key for HS256 (required if using symmetric); at least 32 bytes, shorter secrets throw at startup |
| `JWT_PUBLIC_KEY_PATH` | - | Path to public key for RS256 (required if using asymmetric) |
| `JWT_ALGORITHM` | `HS256` | Algorithm: exactly `HS256` or `RS256` (case-sensitive; anything else throws at startup) |
| `JWT_ISSUER` | - | Expected `iss` claim (optional) |
| `JWT_AUDIENCE` | - | Expected `aud` claim (optional) |
| `JWT_HEADER_NAME` | `Authorization` | Header to extract token from |
| `JWT_HEADER_PREFIX` | `Bearer` | Token prefix (e.g., "Bearer ") |

Variables are read from `$_ENV` first, then from the process environment (`getenv()`), so they also work when `variables_order` does not include `E` (the default in the production `php.ini`).

### Without JWT Configuration (Fail-Closed)

If JWT is not configured (no `JWT_SECRET` for HS256, no `JWT_PUBLIC_KEY_PATH` for RS256) or is explicitly disabled with `'enabled' => false`, the application still starts and public routes work normally. Every token is rejected, so routes with `'required' => true` throw `InvalidTokenException` until JWT is configured. No token is ever accepted without a verified signature.

An unsupported algorithm (for example `ES256` or `hs256`) is a configuration error: `JwtValidatorFactory` throws `InvalidArgumentException` when the validator is created. If you build `JwtValidator` yourself, its constraints must include a signature constraint (`Lcobucci\JWT\Validation\Constraint\SignedWith` with your verification key); otherwise the constructor throws `InvalidArgumentException`.

### Advanced Configuration (Optional)

If you need more control, create a configuration file:

```php
// config/autoload/jwt-auth.php
return [
    'jwt_auth' => [
        'algorithm' => 'HS256',
        'secret' => getenv('JWT_SECRET') ?: null, // at least 32 bytes

        // Validation constraints
        'issuer' => 'your-app',
        'audience' => 'your-api',

        // Token extraction
        'header_name' => 'Authorization',
        'header_prefix' => 'Bearer',

        // Optional: Custom header
        // 'header_name' => 'X-Auth-Token',
        // 'header_prefix' => '',
    ],
];
```

## Usage Examples

### Protect Specific Routes

```php
// Only require JWT for specific routes
$app->get('/public', PublicHandler::class); // No auth

$app->get('/protected', ProtectedHandler::class)
    ->setOptions(['auth' => ['required' => true]]); // Requires JWT
```

The `auth` route option is validated strictly. `auth` must be an array, `required` must be a bool (`true`, not `1` or `'true'`) and `scopes` must be an array of strings (`['admin']`, not `'admin'`). No other keys are allowed inside `auth`, so a typo such as `require` or `scope` throws instead of being ignored. A route option that differs from `auth` only by case or whitespace (`Auth`, `'auth '`) also throws. Other misspellings of the option name (for example `authentication`) cannot be told apart from unrelated route options and leave the route public, so check the option name. A non-empty `scopes` list protects the route even without `required` (it implies `'required' => true`); combining `'required' => false` with non-empty `scopes` throws. Invalid values throw `InvalidArgumentException`, which your error handler should treat as a server error. On public routes (neither `'required' => true` nor non-empty `scopes`) the middleware does not read or validate a token and sets no `jwt_token` / `jwt_claims` attributes, even when the request carries one.

### Scope/Permission Validation

```php
// Require specific scopes
$app->post('/admin/users', AdminHandler::class)
    ->setOptions([
        'auth' => [
            'required' => true,
            'scopes' => ['admin', 'users:write'],
        ],
    ]);
```

In your token, include a `scope` claim:

```json
{
  "sub": "user123",
  "scope": "admin users:write users:read"
}
```

### Custom User Loading

Implement `UserLoaderInterface` to load user from database:

```php
use MethorZ\JwtAuthMiddleware\Contract\UserLoaderInterface;
use Lcobucci\JWT\Token\Plain;

class DatabaseUserLoader implements UserLoaderInterface
{
    public function __construct(private UserRepository $repository) {}

    public function loadUser(Plain $token): ?object
    {
        $userId = $token->claims()->get('sub');
        return $this->repository->findById($userId);
    }
}
```

Register in container:

```php
// ConfigProvider.php
use MethorZ\JwtAuthMiddleware\Contract\UserLoaderInterface;

return [
    'dependencies' => [
        'factories' => [
            UserLoaderInterface::class => DatabaseUserLoaderFactory::class,
        ],
    ],
];
```

Now `$request->getAttribute('user')` contains your user object!

### Generate Tokens (Separate from Middleware)

Tokens need the `iat`, `nbf` and `exp` claims; the middleware rejects a token that lacks one of them. The secret must be at least 32 bytes. Register claims such as `sub` through their builder methods (`relatedTo()`); `withClaim()` rejects them.

```php
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Signer\Hmac\Sha256;
use Lcobucci\JWT\Signer\Key\InMemory;

$config = Configuration::forSymmetricSigner(
    new Sha256(),
    InMemory::plainText($_ENV['JWT_SECRET'])
);

$now = new DateTimeImmutable();
$token = $config->builder()
    ->issuedBy('your-app')
    ->permittedFor('your-api')
    ->identifiedBy('unique-token-id')       // jti
    ->relatedTo('user123')                  // sub (registered claims have their own builder methods)
    ->issuedAt($now)                        // iat
    ->canOnlyBeUsedAfter($now)              // nbf: required, the middleware rejects tokens without it
    ->expiresAt($now->modify('+1 hour'))    // exp: required as well
    ->withClaim('scope', 'users:read users:write')
    ->getToken($config->signer(), $config->signingKey());

echo $token->toString(); // Send to client
```

## Request Attributes

After successful authentication, these attributes are added to the request:

| Attribute | Type | Description |
|-----------|------|-------------|
| `jwt_token` | `Lcobucci\JWT\Token\Plain` | Full parsed token |
| `jwt_claims` | `Lcobucci\JWT\Token\DataSet` | Token claims |
| `user` | `object|null` | Loaded user (if user loader configured) |

## Exceptions

All exceptions extend `MethorZ\JwtAuthMiddleware\Exception\JwtAuthenticationException`:

| Exception | HTTP status (`getStatusCode()`) | When Thrown |
|-----------|------|-------------|
| `MissingTokenException` | 401 | No token in request |
| `InvalidTokenException` | 401 | Token is malformed, was issued by another issuer, is meant for another audience, is not valid yet or lacks time claims, or JWT is disabled / not configured (every token is rejected) |
| `ExpiredTokenException` | 401 | Token has expired |
| `InvalidSignatureException` | 401 | Signature verification failed |
| `InsufficientScopeException` | 403 | Required scope missing |

Every exception provides `getStatusCode()`, so error handlers that read it answer with the right status without exception mapping. Non-string entries in a `scope` array claim are ignored, so they never grant a scope.

**Recommendation:** Use with [`methorz/http-problem-details`](https://github.com/methorz/http-problem-details): it reads `getStatusCode()`, so these exceptions are formatted as RFC 7807 Problem Details responses with status 401 or 403 without extra configuration.

## Testing

```bash
composer test          # Run tests
composer cs-check      # Check code style
composer cs-fix        # Fix code style
composer analyze       # Static analysis
composer check         # All checks
```

## Requirements

- PHP 8.4 (>= 8.4.28), PHP 8.5 (>= 8.5.13) or PHP 8.6
- Mezzio with mezzio/mezzio-router (the middleware must be piped directly before `DispatchMiddleware`)
- lcobucci/jwt ^5.7

## License

MIT License. See [LICENSE](LICENSE) for details.

## Contributing

Contributions welcome! Please ensure:
- All tests pass
- Code follows PSR-12
- PHPStan level 9 passes
- Zero-config principle maintained

