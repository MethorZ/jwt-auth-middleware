# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.4.2] - 2026-12-15

### Changed

- Copyright holder in LICENSE is now MethorZ.

## [1.4.1] - 2026-12-15

### Fixed
- Removed the `algorithms` option and the `JWT_STRICT_MODE` variable from `docs/ZERO-CONFIG-APPROACH.md`: neither was ever read. A single `algorithm` (`HS256` or `RS256`) is supported.

## [1.4.0] - 2026-12-15

### Fixed
- The README "Generate Tokens" example works: `sub` is set with `relatedTo()` (`withClaim('sub')` throws `RegisteredClaimGiven`) and `nbf` is added (`canOnlyBeUsedAfter()`), which `StrictValidAt` requires. A test runs the example and authenticates its token.
- Every exception provides `getStatusCode()`: 401 for authentication failures and 403 for `InsufficientScopeException`. Error handlers that read it, such as `methorz/http-problem-details`, no longer answer 500 and log an error for these exceptions. No dependency on that package was added.
- `composer.json` declares `extra.laminas.config-provider`, so `laminas/laminas-component-installer` registers `ConfigProvider` and the zero-config setup works on Mezzio.
- `JwtValidator` maps violations by the class of the violated constraint instead of matching the message text. A wrong issuer, a wrong audience and a token that is not valid yet (`nbf` or `iat` in the future) now throw `InvalidTokenException` with a message that names the cause (before: the generic "malformed" message); a missing or invalid time claim throws `InvalidTokenException`; an expired token still throws `ExpiredTokenException`. When several constraints are violated, signature wins over time, issuer and audience, in that order.
- `TokenExtractor` accepts the scheme case-insensitively (`bearer`, `BEARER`, RFC 9110) and requires whitespace after it: `BearerTOKEN`, `Bearer:token` and `Bearers token` are rejected. Before, `BearerTOKEN` yielded `TOKEN` and `bearer token` was rejected.
- Non-string elements of an array `scope` claim are ignored instead of raising "Array to string conversion" warnings, and can no longer satisfy a required scope (before, an integer `1` matched the required scope `'1'`). `InsufficientScopeException::missingScopes()` skips non-string scopes in its message.
- An unreadable, missing or empty RS256 public key file, and a non-string secret or key path, throw `InvalidArgumentException` with a clear message when `JwtValidatorFactory` creates the validator, without a PHP warning first.
- Removed the `user_loader` option from the README and `docs/ZERO-CONFIG-APPROACH.md`: it was never read. Register your `UserLoaderInterface` implementation as a container service, as the README describes under "Custom User Loading".

### Changed
- Behaviour changes, check before upgrading:
  - An HS256 secret shorter than 32 bytes (256 bits) throws `InvalidArgumentException` when `JwtValidatorFactory` creates the validator, so the application fails at startup. Before, it booted and every request with a token failed with an uncaught `InvalidKeyProvided` (HTTP 500).
  - `JwtValidator` takes an optional second constructor argument, a `Psr\Clock\ClockInterface` (default: UTC system clock), used to tell expiry from "not valid yet". `JwtValidatorFactory` passes the clock of its time constraint.
  - `TokenExtractor` no longer accepts a header without whitespace after the scheme, and a configured prefix is compared case-insensitively.

### Documentation
- Commit 2efee05 (docs only, after v1.3.0) rewrote the released 1.3.0 notes below: the HEAD bypass is rated Medium (CVSS 4.8) instead of High and affects 1.2.1 only (1.0.0 to 1.2.0 raise an error without running the handler). The v1.3.0 tag still carries the earlier wording.

## [1.3.0] - 2026-12-14

### Security
- **Critical: authentication bypass when JWT is not configured or disabled (affects 1.1.0 to 1.2.1).** `JwtValidatorFactory` fell back to `DisabledJwtValidator`, which accepted every token without checking its signature, when no secret or public key was configured, when `enabled` was `false`, or when the algorithm was unsupported or written in another case (for example `ES256` or `hs256`). A forged token (any key, or `alg: none` with any signature) then passed routes with `auth.required = true`, including their scope checks. `DisabledJwtValidator` now rejects every token with `InvalidTokenException`; public routes keep working without configuration. Upgrade, and on affected versions make sure `JWT_SECRET` / `JWT_PUBLIC_KEY_PATH` is set and `JWT_ALGORITHM` is exactly `HS256` or `RS256`.
- **Medium: route options that left routes unprotected (affects 1.0.0 to 1.2.1).** `'required' => 1` or `'true'` left a route public, a non-array `auth` option was ignored, `'scopes' => 'admin'` (a string) skipped the scope check, and a route with `scopes` but without `'required' => true` stayed public. Misspelled keys were silently ignored: `'require' => true` or `'scope' => 'admin'` left the route public, and `'required' => true, 'scope' => ['admin']` let any valid token pass without a scope check. A route option that differs from `auth` only by case or whitespace (`Auth`, `'auth '`) was ignored as well. These values, any `auth` key other than `required` and `scopes`, and such misspelled `auth` options now throw `InvalidArgumentException`, and a non-empty `scopes` list now protects the route.
- **High: every route was public outside Mezzio or before Mezzio's `RouteMiddleware` (affects 1.0.0 to 1.2.1).** The middleware reads route options only from Mezzio's `RouteResult` request attribute and treated a missing one as a public route. Used in Slim (as the README suggested) or piped before `RouteMiddleware`, it never authenticated any request. It now throws `LogicException` when the request carries no usable route result; a failed route match (404/405) still passes through. Only Mezzio is supported, and the middleware must be piped directly before `DispatchMiddleware`.
- **Medium (CVSS 4.8): HEAD requests reached protected GET handlers without a token (affects 1.2.1 only, when piped before `ImplicitHeadMiddleware`; 1.0.0 to 1.2.0 raise an error without running the handler).** A HEAD request to a GET-only route fails routing, the middleware let the routing failure through, and `ImplicitHeadMiddleware` then re-routed it to the GET handler without authentication. The middleware now throws `LogicException` for a HEAD routing failure on a route that allows GET (which only reaches it in the wrong pipeline position), and the README documents the required order: after `RouteMiddleware`, `ImplicitHeadMiddleware`, `ImplicitOptionsMiddleware` and `MethodNotAllowedMiddleware`, directly before `DispatchMiddleware`.
- **Medium: `JwtValidator` without a signature constraint accepted unverified tokens (affects 1.0.0 to 1.2.1).** `new JwtValidator([])`, or a validator with only time or claim constraints, accepted any token without checking its signature. The constructor now throws `InvalidArgumentException` unless the constraints include a `Lcobucci\JWT\Validation\SignedWith` constraint. `JwtValidatorFactory` always adds one and is not affected.

### Fixed
- Environment variables are read with `getenv()` when `$_ENV` is empty (`variables_order` without `E`, the production `php.ini` default). Before, `JWT_SECRET` and the other `JWT_*` variables were ignored there, so authentication was disabled (see Security).
- The CI coverage job now writes `clover.xml` (`composer test-coverage` adds `--coverage-clover clover.xml`), so the Codecov upload has a report.

### Changed
- Behaviour changes, check before upgrading:
  - Routes with `auth.required = true` now fail with `InvalidTokenException` while JWT is not configured or disabled. Before, they accepted any token.
  - An unsupported or wrongly cased algorithm (anything other than exactly `HS256` or `RS256`) throws `InvalidArgumentException` when `JwtValidatorFactory` creates the validator, so the application fails at startup.
  - `auth` must be an array, `auth.required` a bool and `auth.scopes` an array of strings; other values throw `InvalidArgumentException` on the first request to the route.
  - A HEAD request to a GET route throws `LogicException` (also for public routes) when the middleware is piped before `ImplicitHeadMiddleware`, or when neither `ImplicitHeadMiddleware` nor `MethodNotAllowedMiddleware` runs first; pipe the middleware directly before `DispatchMiddleware`.
  - A request without a usable Mezzio route result throws `LogicException` (the middleware is piped before `RouteMiddleware` or used outside Mezzio). The Slim example was removed from the README; only Mezzio is supported.
  - `auth` keys other than `required` and `scopes`, and route option keys that differ from `auth` only by case or whitespace, throw `InvalidArgumentException` on the first request to the route. Other route options are not checked.
  - `new JwtValidator($constraints)` throws `InvalidArgumentException` when `$constraints` contains no `SignedWith` constraint (including an empty array). Code that built a validator without one must pass `new SignedWith($signer, $verificationKey)`.
  - A non-empty `auth.scopes` list without `required` now requires authentication (`required` defaults to `true`); `'required' => false` together with non-empty `scopes` throws `InvalidArgumentException`.
  - `JWT_*` variables in the process environment now take effect even when `$_ENV` is empty; `$_ENV` still takes precedence.
- PHP requirement raised to `~8.4.28 || ~8.5.13 || ~8.6.0` (8.4.28 and 8.5.13 are security releases). PHP 8.6 is now supported.
- Updated dependencies: lcobucci/jwt ^5.7; development: laminas/laminas-diactoros ^3.10.1, phpunit/phpunit ^13.5, phpstan/phpstan ^2.4, slevomat/coding-standard ^8.32, squizlabs/php_codesniffer ^4.0.4.
- CI tests PHP 8.4.28, 8.5.13 and 8.6.0.
- Dependabot checks Composer dependencies and GitHub Actions weekly.
- Development: added mezzio/mezzio-router ^4.3 and mezzio/mezzio-fastroute ^3.15 for an integration test that runs the middleware in a real Mezzio routing pipeline.

## [1.2.1] - 2026-10-22

### Fixed
- Requests that match no route no longer fail with "Call to a member function getOptions() on false". `RouteResult::getMatchedRoute()` returns `false` when routing fails; the middleware now passes such requests through so the application can answer 404/405.

## [1.2.0] - 2026-10-22

### Changed
- PHP requirement raised to `~8.4.27 || ~8.5.12` (releases patched for php2shell: CVE-2026-109618, CVE-2026-109619). PHP 8.2 and 8.3 are no longer supported.
- Updated dependencies: lcobucci/jwt ^5.6, lcobucci/clock ^3.6; development: laminas/laminas-diactoros ^3.9, phpunit/phpunit ^13.4, phpstan/phpstan ^2.3, slevomat/coding-standard ^8.31, squizlabs/php_codesniffer ^4.0.1.
- PHPStan analyses against the runtime PHP version (removed the `phpVersion: 80200` pin).

## [1.1.0] - 2025-12-21

### Added
- Passthrough mode when JWT is not configured: `JwtValidatorFactory` returns a `DisabledJwtValidator` if `JWT_SECRET` is not set, so public routes work without configuration while routes with `auth.required = true` still fail.
- `enabled` config option to disable JWT authentication explicitly.

## [1.0.0] - 2025-12-15

### Added
- Initial release
- PSR-15 JWT authentication middleware
- Zero-configuration approach with environment variables
- Support for HS256 (symmetric) and RS256 (asymmetric) algorithms
- Bearer token and custom header extraction
- Standard claims validation (exp, nbf, iss, aud)
- Optional user loader interface
- Optional scope/permission validation
- Route-specific authentication
- Framework-agnostic design
- Comprehensive exception hierarchy
- Full test coverage

