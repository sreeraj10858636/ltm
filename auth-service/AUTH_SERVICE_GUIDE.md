# Auth Service: Implementation Guide and Copilot Context

> Project: Chit Fund Management System  
> Component: Authentication and Authorization Service  
> Status: Proposed implementation blueprint. Verify against the existing repository before applying changes.

## 1. Purpose

Build a dedicated Spring Boot authentication service that handles account registration, login, token issuance and renewal, logout, and role-based authorization for the Chit Fund Management System.

**Assumptions to confirm:** Java 21, Spring Boot 3.x, Spring Security 6, PostgreSQL, Maven, REST APIs, and JWT access tokens. Do not assume these are already configured in the codebase.

## 2. Responsibilities and boundaries

**Auth service owns:**
- User credentials and password hashing
- Account status (active, locked, disabled)
- Authentication and JWT issuance
- Refresh-token rotation and revocation
- Roles and permissions
- Security audit events

**Auth service does not own:** chit groups, subscriptions, auctions, installments, payments, or financial balances. Other services should refer to the authenticated user's immutable `userId` and enforce their own business permissions.

## 3. Proposed roles

- `ADMIN`: manage platform users and administrative configuration.
- `ORGANIZER`: manage authorized chit operations, subject to business-service checks.
- `MEMBER`: access only their own authorized records.

Roles are a starting point, not a complete authorization model. For example, a `MEMBER` may view only records associated with their `userId`, and an `ORGANIZER` may act only within assigned chit groups. Enforce ownership in each business service.

## 4. Suggested package structure

```text
com.example.chitfund.auth
  AuthServiceApplication.java
  config/
    SecurityConfig.java
    JwtConfig.java
  controller/
    AuthController.java
  dto/
    RegisterRequest.java
    LoginRequest.java
    TokenResponse.java
    RefreshRequest.java
    UserResponse.java
  entity/
    User.java
    Role.java
    RefreshToken.java
  repository/
    UserRepository.java
    RefreshTokenRepository.java
  service/
    AuthService.java
    TokenService.java
  security/
    JwtTokenProvider.java
    JwtAuthenticationFilter.java
    CustomUserDetailsService.java
  exception/
    GlobalExceptionHandler.java
```

Adapt package names to the existing project. Prefer Spring Security's OAuth2 Resource Server JWT support for validating bearer tokens rather than writing a custom JWT filter where possible.

## 5. Data model

### `users`
- `id`: UUID primary key
- `full_name`: varchar, required
- `email`: varchar, normalized, unique, required
- `password_hash`: varchar, required
- `status`: enum (`ACTIVE`, `LOCKED`, `DISABLED`)
- `created_at`, `updated_at`: timestamps

### `user_roles`
- `user_id`: UUID foreign key
- `role`: enum (`ADMIN`, `ORGANIZER`, `MEMBER`)
- Composite unique key (`user_id`, `role`)

### `refresh_tokens`
- `id`: UUID primary key
- `user_id`: UUID foreign key
- `token_hash`: unique, never store raw refresh token
- `expires_at`, `revoked_at`, `created_at`
- `family_id`: UUID, to support rotation and reuse detection

Create schema changes with Flyway or Liquibase, not production `ddl-auto=update`.

## 6. API contract (proposal)

| Method | Path | Access | Behavior |
|---|---|---|---|
| POST | `/api/v1/auth/register` | Public or admin-controlled | Register account with least-privilege `MEMBER` role |
| POST | `/api/v1/auth/login` | Public | Verify credentials; return access and refresh tokens |
| POST | `/api/v1/auth/refresh` | Refresh token | Rotate refresh token; issue new token pair |
| POST | `/api/v1/auth/logout` | Authenticated or refresh token | Revoke refresh token/session |
| GET | `/api/v1/auth/me` | Authenticated | Return authenticated user profile and roles |
| GET | `/actuator/health` | Configured health access | Health check without secrets |

Never accept a caller-supplied `ADMIN` role during public registration. Use explicit admin workflows for privileged assignments.

### Example login request

```json
{
  "email": "member@example.com",
  "password": "example-password"
}
```

### Example token response

```json
{
  "accessToken": "<signed-jwt>",
  "refreshToken": "<opaque-random-token>",
  "tokenType": "Bearer",
  "expiresIn": 900
}
```

`expiresIn` is seconds; 900 seconds (15 minutes) is a suggested access-token lifetime, not an existing project setting.

## 7. JWT and security design

- Use an asymmetric signature such as RS256 or ES256. Keep the private signing key in a secret manager, not Git.
- Include `iss`, `sub` (immutable user UUID), `aud`, `iat`, `exp`, `jti`, and appropriate role/scope claims.
- Publish a JWKS endpoint if downstream services validate JWTs independently, and support key rotation.
- Every downstream service validates signature, issuer, audience, expiry, and its own permissions.
- Hash passwords using Spring Security `PasswordEncoder` (Argon2id or BCrypt with appropriate cost).
- Refresh tokens should be cryptographically random, stored only as hashes, rotated on use, and revoked on logout; detect reuse where feasible.
- Rate-limit login and refresh endpoints; avoid revealing whether an email exists.
- Use HTTPS, structured security logs without passwords/tokens, and safe CORS rules.
- If tokens are stored in browser cookies, use `HttpOnly`, `Secure`, appropriate `SameSite`, and CSRF protections.
- Prefer a mature OAuth2/OIDC identity provider if SSO, federation, or compliance requirements emerge. Do not invent a full OAuth authorization server unless necessary.

## 8. Spring Security implementation notes

- Use `SecurityFilterChain`, not deprecated `WebSecurityConfigurerAdapter`.
- Configure stateless sessions for bearer-token API endpoints.
- Permit only intended public endpoints, and require authentication elsewhere.
- Use method-level authorization (`@PreAuthorize`) for role checks, plus service-level ownership checks.
- Validate DTO inputs with Jakarta Bean Validation.
- Return consistent `400`, `401`, `403`, `409`, and `429` responses as appropriate.
- Keep controller logic thin; put business behavior in services.

## 9. Implementation sequence

1. Inspect current repository: Java version, dependencies, modules, package names, database, gateway, and security configuration.
2. Add required dependencies: Spring Web, Security, Validation, Data JPA, PostgreSQL driver, JWT/OAuth2 support, and Flyway.
3. Create schema migration for users, roles, and hashed refresh tokens.
4. Implement entities, repositories, DTOs, and validation.
5. Implement password encoding, registration, and login with generic failure responses.
6. Implement JWT signing and verification with externalized key configuration.
7. Implement refresh-token rotation, revocation, and logout.
8. Add `/me` and role/ownership enforcement.
9. Integrate gateway and downstream JWT validation.
10. Add integration/security tests and OpenAPI documentation.

## 10. Acceptance tests

- Registration succeeds with valid unique email and assigns only `MEMBER`.
- Duplicate email returns `409` without exposing sensitive details.
- Invalid login returns `401` with a generic message.
- Password is hashed, never persisted or logged in plaintext.
- Valid access token can call `/me`; missing, expired, tampered, wrong-issuer, or wrong-audience token fails.
- `MEMBER` cannot access `ADMIN` endpoints or another member's records.
- Refresh rotates the token; reused or revoked tokens are rejected.
- Logout revokes refresh capability; note that already-issued stateless access tokens may remain valid until expiry unless denylisting is implemented.
- Database migrations run cleanly in an empty environment.
- Concurrent refresh attempts cannot both succeed with the same refresh token.
- Testcontainers PostgreSQL integration tests cover persistence and security flows.

## 11. Definition of done

- APIs implemented and documented with OpenAPI.
- Unit, integration, and authorization tests pass.
- No hardcoded secrets or signing keys.
- Migrations reviewed; CI builds successfully.
- Error responses, audit logs, and rate limits verified.
- Gateway and at least one downstream service validate issued JWTs correctly.

## 12. Instructions for GitHub Copilot in IntelliJ IDEA

When working on the auth service:

1. Read this guide and inspect the existing repository before generating code.
2. Treat this document as a design proposal, not evidence of implemented functionality.
3. Follow existing naming, layering, build, and migration conventions.
4. Make small, reviewable changes; state affected files and tests.
5. Never introduce hardcoded credentials, secrets, or permissive security defaults.
6. Preserve backward compatibility with existing APIs unless explicitly approved.
7. Ask before choosing between custom JWT issuance and an external OIDC provider if the repository has no established approach.

### Starter prompt

> Read `AUTH_SERVICE_GUIDE.md` and inspect the current Spring Boot repository. Identify what already exists for authentication, what is missing, and any conflicts with the guide. Then propose the smallest first implementation step, listing exact files to add/change and tests. Do not assume the guide's proposed stack is already installed. Do not change code until the plan is reviewed.

## 13. Decisions to confirm

- Is auth a separate microservice or a module of an existing application?
- Is the system already using a gateway and service discovery?
- Which Java, Spring Boot, database, and build-tool versions are actually in use?
- Should users self-register, or should an administrator invite them?
- Do organizers require separate tenancy or chit-group membership permissions?
- Are there existing identity providers or SSO requirements?
- What token lifetimes and revocation requirements apply?
