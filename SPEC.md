# Caramel Sanctum

C++ port of Laravel Sanctum — lightweight API token authentication + SPA cookie auth.

## Overview
Sanctum provides two auth mechanisms:
1. **API Tokens** — hash-based bearer tokens with abilities (scopes)
2. **SPA Authentication** — cookie-based session auth for first-party SPAs

## Dependencies
- `caramel::auth` (Guard, UserProvider)
- `caramel::database` (Model, migrations)
- `caramel::hashing` (token hashing)
- `caramel::http` (middleware, request)
- `caramel::session` (SPA auth)
- `caramel::encryption` (cookie encryption)

## Public API

### `caramel::sanctum::PersonalAccessToken` (Model)
- `tokenable()` — polymorphic belongsTo relationship
- `can(ability)` / `cant(ability)` — check token abilities
- `find_token(token_string)` — static lookup by hash
- `create_token(name, abilities)` — issue new token
- `last_used_at` — auto-updated timestamp

### `caramel::sanctum::HasApiTokens` (CRTP mixin)
- `create_token(name, abilities)` → `NewAccessToken`
- `tokens()` — hasMany relationship to PersonalAccessToken
- `current_access_token()` — the token used for current request
- `with_access_token(token)` — set current token

### `caramel::sanctum::SanctumGuard`
- Implements `caramel::auth::Guard`
- Checks bearer token → falls back to session (SPA)
- Validates token abilities via middleware

### `caramel::sanctum::NewAccessToken`
- `access_token` — the PersonalAccessToken model
- `plain_text_token` — shown once at creation

### Middleware
- `CheckAbilities` — require ALL listed abilities
- `CheckForAnyAbility` — require ANY listed ability
- `EnsureFrontendRequestsAreStateful` — SPA cookie handling

### `SanctumServiceProvider`
- Registers guard, middleware, config
- Publishes migrations

## Components (match progress.json)
1. **token_model** — PersonalAccessToken with CRUD, hashing, abilities
2. **token_guard** — SanctumGuard implementing auth::Guard
3. **spa_auth** — Cookie/session-based SPA authentication
4. **middleware** — CheckAbilities, CheckForAnyAbility, EnsureFrontend...
5. **abilities** — Wildcard matching, ability check logic
6. **config** — Sanctum config (expiration, prefix, middleware)
7. **migrations** — personal_access_tokens table schema
8. **tests** — Unit tests covering all components

## File Structure
```
include/caramel/sanctum/
  sanctum.hpp                  # Main include
  personal_access_token.hpp    # Token model
  has_api_tokens.hpp           # CRTP mixin for User models
  guard.hpp                    # SanctumGuard
  new_access_token.hpp         # Plain-text token wrapper
  middleware.hpp               # All middleware
  service_provider.hpp         # SanctumServiceProvider
  config.hpp                   # Default configuration

tests/sanctum.cpp              # → sanctum_unit
```

## Implementation Notes
- Token hashing uses SHA-256 (not bcrypt — Sanctum uses fast hash for lookup)
- Token format: `{id}|{random_40_chars}` split on `|` for DB lookup
- SPA auth requires CSRF + session middleware already in framework
- Abilities support `*` wildcard
- Token expiration configurable, checked at validation time

## Test Plan (~30 assertions)
- Create token, verify plain text returned once
- Find token by hash
- Ability checking (can/cant, wildcard)
- Guard authenticates via bearer token
- Guard falls back to session for SPA
- Middleware rejects missing/insufficient abilities
- Token expiration
- Token revocation (delete)
