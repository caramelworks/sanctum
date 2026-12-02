# Caramel Sanctum

Lightweight API token authentication + SPA cookie auth — C++ port of Laravel Sanctum.

## Install

```bash
caramel install sanctum
```

This publishes `config/sanctum.hpp` and `database/migrations/create_personal_access_tokens_table.cpp`.

```bash
caramel migrate
```

## Quickstart

### 1. Add the mixin to your User model

```cpp
#include <caramel/sanctum/sanctum.hpp>

class User : public caramel::sanctum::HasApiTokens<User> {
public:
    int64_t id;
    std::string email;

    std::string auth_id()       const { return std::to_string(id); }
    std::string auth_password() const { return password_hash; }
    std::string sanctum_type()  const { return "App\\Models\\User"; }
};
```

### 2. Issue tokens

```cpp
user.with_token_repository(repo);  // inject your DB-backed repository

auto result = user.create_token("mobile-app", {"server:read", "server:write"});
// result.plain_text_token — send to client ONCE, never stored
// result.access_token     — the persisted record
```

### 3. Authenticate requests

```cpp
// In your route handler:
caramel::sanctum::SanctumGuard<User> guard(request, repo);
guard.set_user_loader([&](const auto &tok) {
    return User::find(conn, std::stoll(tok.tokenable_id));
});

if (!guard.check()) throw caramel::HttpException(401, "Unauthenticated.");
auto &user = *guard.user();
```

### 4. Protect routes with ability middleware

```cpp
// Require ALL abilities:
caramel::sanctum::CheckAbilities mw({"read", "write"}, token_resolver);

// Require ANY ability:
caramel::sanctum::CheckForAnyAbility mw({"admin", "superuser"}, token_resolver);
```

### 5. SPA authentication

```cpp
// Add EnsureFrontendRequestsAreStateful to your SPA routes:
caramel::sanctum::EnsureFrontendRequestsAreStateful spa_mw({"myapp.com"});
```

## Token Format

Tokens have the format `{id}|{40-char-secret}`. The secret is hashed with SHA-256 for storage.

## Token Expiration

Set `expiration` in `config/sanctum.hpp` (minutes). Expired tokens are rejected automatically.

## Token Abilities

```cpp
token.can("read");        // exact match
token.can("*");           // wildcard — matches everything
token.cant("admin");      // negation
```

## API Reference

| Class | Description |
|-------|-------------|
| `PersonalAccessToken` | Token model — stored hash, abilities, expiry |
| `HasApiTokens<User>` | CRTP mixin — `create_token`, `current_access_token` |
| `NewAccessToken` | Wrapper for newly issued token + plain text |
| `SanctumGuard<User>` | Auth guard — bearer → session fallback |
| `CheckAbilities` | Middleware — require ALL listed abilities |
| `CheckForAnyAbility` | Middleware — require ANY listed ability |
| `EnsureFrontendRequestsAreStateful` | Middleware — SPA origin checking |
| `InMemoryTokenRepository` | In-memory token store (testing) |
| `SanctumConfig` | Configuration struct |
