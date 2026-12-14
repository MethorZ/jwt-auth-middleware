# Security Policy

## Supported Versions

| Version         | Supported          |
| --------------- | ------------------ |
| 1.3.0 and later | :white_check_mark: |
| 1.2.1 and older | :x: (see Security Advisories) |

## Security Advisories

### Authentication bypass when JWT is not configured or disabled (Critical)

- **Affected:** 1.1.0 to 1.2.1. **Fixed:** 1.3.0 (see `CHANGELOG.md`, `[1.3.0]`).
- **Impact:** when no secret or public key was configured, when `enabled` was `false`, or when `JWT_ALGORITHM` was unsupported or wrongly cased (for example `ES256` or `hs256`), the validator accepted every token without verifying its signature. A forged token passed routes with `auth.required = true` and their scope checks. The same happened when `JWT_SECRET` was set only in the process environment and PHP ran with `variables_order` without `E` (the production `php.ini` default), because only `$_ENV` was read.
- **Fix:** unconfigured or disabled authentication rejects every token; an unsupported algorithm throws at startup; environment variables fall back to `getenv()`.
- **Workaround for affected versions:** set `jwt_auth.secret` (or `jwt_auth.public_key_path`) in the container config, set `jwt_auth.algorithm` to exactly `HS256` or `RS256`, and never set `enabled` to `false` in production.

### All routes public outside Mezzio or before RouteMiddleware (High)

- **Affected:** 1.0.0 to 1.2.1. **Fixed:** 1.3.0.
- **Impact:** the middleware reads route options only from Mezzio's `RouteResult` request attribute and treated a missing one as a public route. Used in Slim (as the README suggested) or piped before Mezzio's `RouteMiddleware`, it let every request through without a token.
- **Fix:** a request without a usable route result throws `LogicException`; a failed route match (404/405) still passes through. Only Mezzio is supported.
- **Workaround for affected versions:** use the middleware only in Mezzio and pipe it directly before `DispatchMiddleware` (after `RouteMiddleware`, `ImplicitHeadMiddleware`, `ImplicitOptionsMiddleware` and `MethodNotAllowedMiddleware`).

### HEAD requests reached protected GET handlers without a token (Medium, CVSS 4.8)

- **Affected:** 1.2.1 only, when the middleware was piped before Mezzio's `ImplicitHeadMiddleware` (for example directly after `RouteMiddleware`). 1.0.0 to 1.2.0 raise an error for such a request without running the handler. **Fixed:** 1.3.0.
- **Impact:** a HEAD request to a GET-only route fails routing in `RouteMiddleware`; the middleware saw a routing failure and let it through, and `ImplicitHeadMiddleware` then re-routed it to the GET route and ran the protected handler without a token or scope check (the response body is discarded, but the handler and its side effects ran and headers were returned).
- **Fix:** the middleware throws `LogicException` when it sees a HEAD routing failure for a route that allows GET, which only happens in the wrong pipeline position. The README now documents the required order: directly before `DispatchMiddleware`.
- **Workaround for affected versions:** pipe the middleware directly before `DispatchMiddleware`.

### Route options that left routes unprotected (Medium)

- **Affected:** 1.0.0 to 1.2.1. **Fixed:** 1.3.0.
- **Impact:** `'required' => 1` or `'true'` left a route public, `'scopes' => 'admin'` (a string) skipped the scope check, and a route with `scopes` but no `'required' => true` stayed public. Misspelled keys were ignored: `'require' => true` or `'scope' => 'admin'` left the route public, and `'required' => true, 'scope' => ['admin']` let any valid token pass without a scope check.
- **Fix:** non-bool `required`, non-array `auth`, `scopes` that are not an array of strings, and any `auth` key other than `required` and `scopes` throw `InvalidArgumentException`.
- **Also fixed:** a route option key that differs from `auth` only by case or whitespace (`Auth`, `'auth '`) was ignored and left the route public; it now throws `InvalidArgumentException`.
- **Not covered:** other misspellings of the `auth` option name (for example `authentication`) cannot be told apart from unrelated route options and leave the route public.
- **Workaround for affected versions:** use exactly the keys `required` and `scopes`, with `'required' => true` and `'scopes' => ['admin']`.

### JwtValidator without a signature constraint accepted unverified tokens (Medium)

- **Affected:** 1.0.0 to 1.2.1. **Fixed:** 1.3.0.
- **Impact:** applications that built `JwtValidator` themselves instead of using `JwtValidatorFactory` could pass no constraints (`new JwtValidator([])`) or only time and claim constraints; such a validator accepted tokens with any or no valid signature.
- **Fix:** the `JwtValidator` constructor throws `InvalidArgumentException` unless the constraints include a signature constraint (`Lcobucci\JWT\Validation\SignedWith`).
- **Workaround for affected versions:** create the validator with `JwtValidatorFactory`, or always pass `new SignedWith($signer, $verificationKey)`.

## Security Best Practices

### JWT Secret Management

**Critical:** Never commit JWT secrets to version control.

```bash
# ✅ GOOD - Use environment variables
JWT_SECRET=your-secure-random-string-at-least-256-bits

# ❌ BAD - Hardcoded in config files
```

**HS256 Requirements:**
- Minimum 256 bits (32 characters)
- Use cryptographically secure random strings
- Rotate regularly

**Generate Secure Keys:**

```bash
# Generate 256-bit secret
openssl rand -base64 32

# For RS256, generate key pair
openssl genrsa -out private.pem 2048
openssl rsa -in private.pem -outform PEM -pubout -out public.pem
```

### Token Expiration

Always set appropriate expiration times:

```php
$token = $config->builder()
    ->expiresAt(new DateTimeImmutable('+1 hour'))  // ✅ Short-lived
    ->getToken($config->signer(), $config->signingKey());
```

**Recommendations:**
- Access tokens: 15-60 minutes
- Refresh tokens: 7-30 days
- Never use tokens without expiration

### HTTPS Only

**Always use HTTPS in production.** JWT tokens in HTTP headers are vulnerable to interception.

```php
// Middleware to enforce HTTPS (example)
if ($_SERVER['HTTPS'] !== 'on' && $_ENV['APP_ENV'] === 'production') {
    throw new \RuntimeException('HTTPS required for JWT authentication');
}
```

### Scope Validation

Use specific scopes, not broad permissions:

```php
// ✅ GOOD - Specific scopes
'scopes' => ['users:read', 'users:write']

// ❌ BAD - Too broad
'scopes' => ['admin', '*']
```

### Token Storage (Client-Side)

**Never store JWT in:**
- localStorage (XSS vulnerable)
- sessionStorage (XSS vulnerable)

**Recommended:**
- HttpOnly cookies (best for web apps)
- Secure memory (mobile apps)

### Rate Limiting

Implement rate limiting for authentication endpoints:

```php
// Example: Limit login attempts
if ($attempts > 5) {
    throw new \Exception('Too many attempts. Try again in 15 minutes.');
}
```

### Input Validation

The middleware validates tokens, but **always validate claims in your handlers:**

```php
$userId = $request->getAttribute('jwt_claims')->get('sub');

// ✅ Validate the user exists and is active
if (!$userRepository->isActive($userId)) {
    throw new \Exception('User account is disabled');
}
```

## Known Security Considerations

### Algorithm Confusion Attack

The middleware enforces specific algorithms (HS256 or RS256) and does not allow algorithm switching. This prevents "none" algorithm attacks. Any other configured algorithm throws at startup.

### Missing Configuration (Fail-Closed)

Without a secret or public key, or with `enabled => false`, every token is rejected: routes with `auth.required = true` fail authentication, public routes keep working. No token is ever accepted without a verified signature.

### Timing Attacks

The `lcobucci/jwt` library uses constant-time comparison for signature verification, mitigating timing attacks.

### Token Replay

Tokens are stateless. To prevent replay:
- Use short expiration times
- Implement token blacklist (optional, requires storage)
- Use `jti` (JWT ID) claim for revocation

## Reporting a Vulnerability

**Do not open public issues for security vulnerabilities.**

Please report security vulnerabilities privately:

1. **Email:** security@methorz.dev
2. **Subject:** [SECURITY] JWT Auth Middleware - Brief Description

**Include:**
- Vulnerability description
- Steps to reproduce
- Potential impact
- Suggested fix (if known)

**Response Time:**
- Initial response: 48 hours
- Fix timeline: Depends on severity
  - Critical: 7 days
  - High: 14 days
  - Medium: 30 days
  - Low: 60 days

## Security Audit

This package has not undergone external security audit. Use at your own risk in production environments.

## License

This security policy is part of the MIT licensed `methorz/jwt-auth-middleware` package.

