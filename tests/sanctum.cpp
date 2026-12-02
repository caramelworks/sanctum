// tests/sanctum.cpp — Sanctum unit tests (~35 assertions)
#include <caramel/sanctum/sanctum.hpp>

#include <cassert>
#include <chrono>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

using namespace caramel::sanctum;

// ---------------------------------------------------------------------------
// Minimal User model for tests (no real DB needed)
// ---------------------------------------------------------------------------
struct TestUser : public HasApiTokens<TestUser> {
    int64_t     id    = 1;
    std::string email = "user@example.com";

    std::string auth_id()     const { return std::to_string(id); }
    std::string auth_password() const { return ""; }
    std::string sanctum_type()  const { return "TestUser"; }
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
static int g_pass = 0;
static int g_fail = 0;

#define CHECK(expr)                                                   \
    do {                                                              \
        if (!(expr)) {                                                \
            std::cerr << "FAIL [" << __LINE__ << "]: " #expr "\n";   \
            ++g_fail;                                                 \
        } else {                                                      \
            ++g_pass;                                                 \
        }                                                             \
    } while (false)

// ---------------------------------------------------------------------------
// 1. Token hashing (SHA-256)
// ---------------------------------------------------------------------------
void test_hashing() {
    std::cout << "--- token hashing\n";

    std::string h1 = PersonalAccessToken::hash_token("hello");
    std::string h2 = PersonalAccessToken::hash_token("hello");
    std::string h3 = PersonalAccessToken::hash_token("world");

    CHECK(h1 == h2);                     // deterministic
    CHECK(h1 != h3);                     // different inputs → different hashes
    CHECK(h1.size() == 64);              // SHA-256 hex = 64 chars
    CHECK(h1.find_first_not_of("0123456789abcdef") == std::string::npos); // hex chars
}

// ---------------------------------------------------------------------------
// 2. Token parsing
// ---------------------------------------------------------------------------
void test_parsing() {
    std::cout << "--- token parsing\n";

    auto ok = PersonalAccessToken::parse("42|abcdefghij1234567890");
    CHECK(ok.has_value());
    CHECK(ok->first  == "42");
    CHECK(ok->second == "abcdefghij1234567890");

    CHECK(!PersonalAccessToken::parse("").has_value());         // empty
    CHECK(!PersonalAccessToken::parse("nopipe").has_value());   // no pipe
    CHECK(!PersonalAccessToken::parse("|trailing").has_value()); // empty id
    CHECK(!PersonalAccessToken::parse("id|").has_value());       // empty secret
}

// ---------------------------------------------------------------------------
// 3. Ability checking — can / cant / wildcard
// ---------------------------------------------------------------------------
void test_abilities() {
    std::cout << "--- abilities\n";

    PersonalAccessToken tok;
    tok.abilities = {"read", "write"};

    CHECK(tok.can("read"));
    CHECK(tok.can("write"));
    CHECK(!tok.can("delete"));
    CHECK(tok.cant("delete"));

    // Wildcard
    PersonalAccessToken wild;
    wild.abilities = {"*"};
    CHECK(wild.can("read"));
    CHECK(wild.can("delete"));
    CHECK(wild.can("any:thing"));
    CHECK(!wild.cant("read"));

    // Empty abilities
    PersonalAccessToken none;
    CHECK(!none.can("read"));
    CHECK(none.cant("read"));
}

// ---------------------------------------------------------------------------
// 4. Token expiration
// ---------------------------------------------------------------------------
void test_expiration() {
    std::cout << "--- expiration\n";

    PersonalAccessToken tok;

    // No expires_at → never expires
    CHECK(!tok.is_expired());
    CHECK(tok.is_valid());

    // Expired in the past
    tok.expires_at = std::chrono::system_clock::now() - std::chrono::hours(1);
    CHECK(tok.is_expired());
    CHECK(!tok.is_valid());

    // Expires in the future
    tok.expires_at = std::chrono::system_clock::now() + std::chrono::hours(24);
    CHECK(!tok.is_expired());
    CHECK(tok.is_valid());
}

// ---------------------------------------------------------------------------
// 5. InMemoryTokenRepository — CRUD operations
// ---------------------------------------------------------------------------
void test_repository() {
    std::cout << "--- repository\n";

    InMemoryTokenRepository repo;

    PersonalAccessToken tok;
    tok.name           = "test-token";
    tok.tokenable_id   = "1";
    tok.tokenable_type = "TestUser";
    tok.token          = PersonalAccessToken::hash_token("secret123");
    tok.abilities      = {"read"};

    auto saved = repo.save(tok);
    CHECK(saved.id != 0);               // ID was assigned
    CHECK(saved.name == "test-token");

    auto found = repo.find_by_hash(PersonalAccessToken::hash_token("secret123"));
    CHECK(found.has_value());
    CHECK(found->name == "test-token");

    auto not_found = repo.find_by_hash(PersonalAccessToken::hash_token("wrong"));
    CHECK(!not_found.has_value());

    // touch updates last_used_at
    repo.touch(saved.id);
    auto after_touch = repo.find_by_hash(PersonalAccessToken::hash_token("secret123"));
    CHECK(after_touch->last_used_at.has_value());

    // revoke
    repo.revoke(saved.id);
    CHECK(!repo.find_by_hash(PersonalAccessToken::hash_token("secret123")).has_value());
}

// ---------------------------------------------------------------------------
// 6. HasApiTokens — create_token
// ---------------------------------------------------------------------------
void test_create_token() {
    std::cout << "--- create_token\n";

    auto repo = std::make_shared<InMemoryTokenRepository>();

    TestUser user;
    user.with_token_repository(repo);

    // Basic token
    auto t1 = user.create_token("mobile-app");
    CHECK(!t1.plain_text_token.empty());
    CHECK(t1.plain_text_token.find('|') != std::string::npos);  // has id|secret format
    CHECK(t1.access_token.name == "mobile-app");
    CHECK(t1.access_token.abilities == std::vector<std::string>{"*"}); // default wildcard

    // Token with custom abilities
    auto t2 = user.create_token("read-only", {"read"});
    CHECK(t2.access_token.abilities == std::vector<std::string>{"read"});

    // Token with prefix
    auto t3 = user.create_token("prefixed", {"*"}, "myapp_");
    CHECK(t3.plain_text_token.starts_with("myapp_"));

    // Both tokens persisted
    CHECK(repo->all().size() == 3);

    // Plain-text token is never stored; DB has the hash
    for (const auto &[id, stored] : repo->all()) {
        CHECK(stored.token.size() == 64); // SHA-256 hex
        // The hash in the repo should be a valid hex string
        CHECK(stored.token.find_first_not_of("0123456789abcdef") == std::string::npos);
    }
}

// ---------------------------------------------------------------------------
// 7. HasApiTokens — with_access_token / current_access_token
// ---------------------------------------------------------------------------
void test_current_token() {
    std::cout << "--- current_access_token\n";

    TestUser user;
    CHECK(!user.current_access_token().has_value()); // none initially

    PersonalAccessToken tok;
    tok.id        = 7;
    tok.abilities = {"read"};

    user.with_access_token(tok);
    auto cur = user.current_access_token();
    CHECK(cur.has_value());
    CHECK(cur->id == 7);

    CHECK(user.token_can("read"));
    CHECK(!user.token_can("write"));
    CHECK(user.token_cant("write"));
}

// ---------------------------------------------------------------------------
// 8. SanctumGuard — bearer token resolution
// ---------------------------------------------------------------------------
void test_guard_bearer() {
    std::cout << "--- guard bearer\n";

    auto repo = std::make_shared<InMemoryTokenRepository>();

    // Pre-load a known token
    std::string secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"; // 40 chars
    PersonalAccessToken tok;
    tok.id           = 1;
    tok.name         = "guard-test";
    tok.tokenable_id = "42";
    tok.tokenable_type = "TestUser";
    tok.token        = PersonalAccessToken::hash_token(secret);
    tok.abilities    = {"read"};
    repo->save(tok);

    std::string plain = "1|" + secret;

    // Build a fake request with Bearer token
    caramel::Request req;
    req.headers["authorization"] = "Bearer " + plain;

    SanctumGuard<TestUser> guard(req, repo);

    // Set a user loader so the guard can return a User
    guard.set_user_loader([](const PersonalAccessToken &t) -> std::optional<TestUser> {
        TestUser u;
        u.id = std::stoll(t.tokenable_id);
        return u;
    });

    auto user_opt = guard.user();
    CHECK(user_opt.has_value());
    CHECK(user_opt->id == 42);
    CHECK(guard.check());
    CHECK(!guard.guest());

    // Current token is set
    CHECK(guard.current_token().has_value());
    CHECK(guard.current_token()->name == "guard-test");
}

// ---------------------------------------------------------------------------
// 9. SanctumGuard — missing/invalid token → guest
// ---------------------------------------------------------------------------
void test_guard_no_token() {
    std::cout << "--- guard no token\n";

    auto repo = std::make_shared<InMemoryTokenRepository>();

    // No Authorization header
    caramel::Request req;
    SanctumGuard<TestUser> guard1(req, repo);
    CHECK(!guard1.check());
    CHECK(guard1.guest());
    CHECK(!guard1.id().has_value());

    // Wrong token hash
    caramel::Request req2;
    req2.headers["authorization"] = "Bearer 1|wrongsecretAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    SanctumGuard<TestUser> guard2(req2, repo);
    guard2.set_user_loader([](const PersonalAccessToken &) -> std::optional<TestUser> {
        return std::nullopt;
    });
    CHECK(!guard2.check());
}

// ---------------------------------------------------------------------------
// 10. SanctumGuard — SPA session fallback
// ---------------------------------------------------------------------------
void test_guard_session_fallback() {
    std::cout << "--- guard session fallback\n";

    auto repo = std::make_shared<InMemoryTokenRepository>();

    caramel::Request req; // no bearer token
    bool session_called = false;

    TestUser session_user;
    session_user.id = 99;

    SanctumGuard<TestUser> guard(req, repo, [&]() -> std::optional<TestUser> {
        session_called = true;
        return session_user;
    });

    auto user_opt = guard.user();
    CHECK(session_called);
    CHECK(user_opt.has_value());
    CHECK(user_opt->id == 99);
    CHECK(!guard.current_token().has_value()); // no token for SPA session auth
}

// ---------------------------------------------------------------------------
// 11. SanctumGuard — expired token rejected
// ---------------------------------------------------------------------------
void test_guard_expired() {
    std::cout << "--- guard expired token\n";

    auto repo = std::make_shared<InMemoryTokenRepository>();

    std::string secret = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    PersonalAccessToken tok;
    tok.id           = 2;
    tok.tokenable_id = "1";
    tok.token        = PersonalAccessToken::hash_token(secret);
    tok.abilities    = {"*"};
    tok.expires_at   = std::chrono::system_clock::now() - std::chrono::hours(1); // expired
    repo->save(tok);

    caramel::Request req;
    req.headers["authorization"] = "Bearer 2|" + secret;

    SanctumGuard<TestUser> guard(req, repo);
    guard.set_user_loader([](const PersonalAccessToken &) -> std::optional<TestUser> {
        return TestUser{};
    });

    CHECK(!guard.check()); // expired → not authenticated
}

// ---------------------------------------------------------------------------
// 12. CheckAbilities middleware
// ---------------------------------------------------------------------------
void test_check_abilities() {
    std::cout << "--- CheckAbilities middleware\n";

    PersonalAccessToken tok;
    tok.abilities = {"read", "write"};

    // Token resolver returns our test token
    TokenResolver resolver = [&]() -> std::optional<PersonalAccessToken> { return tok; };

    caramel::Request  req;
    caramel::Response ok_response;
    ok_response.status = 200;

    // All abilities present → passes through
    CheckAbilities mw_ok({"read", "write"}, resolver);
    bool next_called = false;
    auto result = mw_ok.handle(req, [&](const caramel::Request &) {
        next_called = true;
        return ok_response;
    });
    CHECK(next_called);
    CHECK(result.status == 200);

    // Missing ability → throws
    CheckAbilities mw_fail({"read", "delete"}, resolver);
    bool threw = false;
    try {
        mw_fail.handle(req, [&](const caramel::Request &) { return ok_response; });
    } catch (const AbilityException &e) {
        threw = true;
        CHECK(e.status() == 403);
    }
    CHECK(threw);

    // No token → throws
    TokenResolver null_resolver = []() -> std::optional<PersonalAccessToken> {
        return std::nullopt;
    };
    CheckAbilities mw_no_tok({"read"}, null_resolver);
    bool threw2 = false;
    try {
        mw_no_tok.handle(req, [&](const caramel::Request &) { return ok_response; });
    } catch (const AbilityException &) {
        threw2 = true;
    }
    CHECK(threw2);
}

// ---------------------------------------------------------------------------
// 13. CheckForAnyAbility middleware
// ---------------------------------------------------------------------------
void test_check_any_ability() {
    std::cout << "--- CheckForAnyAbility middleware\n";

    PersonalAccessToken tok;
    tok.abilities = {"read"};
    TokenResolver resolver = [&]() -> std::optional<PersonalAccessToken> { return tok; };

    caramel::Request  req;
    caramel::Response ok_response;
    ok_response.status = 200;

    // Has "read" → satisfies any of {"read", "write"}
    CheckForAnyAbility mw_ok({"read", "write"}, resolver);
    bool next_called = false;
    auto result = mw_ok.handle(req, [&](const caramel::Request &) {
        next_called = true;
        return ok_response;
    });
    CHECK(next_called);

    // Has neither "admin" nor "superuser" → throws
    CheckForAnyAbility mw_fail({"admin", "superuser"}, resolver);
    bool threw = false;
    try {
        mw_fail.handle(req, [&](const caramel::Request &) { return ok_response; });
    } catch (const AbilityException &e) {
        threw = true;
        CHECK(e.status() == 403);
    }
    CHECK(threw);
}

// ---------------------------------------------------------------------------
// 14. EnsureFrontendRequestsAreStateful middleware
// ---------------------------------------------------------------------------
void test_spa_middleware() {
    std::cout << "--- EnsureFrontendRequestsAreStateful\n";

    caramel::Response ok_response;
    ok_response.status = 200;

    // No domains configured → allow all
    EnsureFrontendRequestsAreStateful mw_permissive;
    caramel::Request req;
    bool called = false;
    mw_permissive.handle(req, [&](const caramel::Request &) {
        called = true;
        return ok_response;
    });
    CHECK(called);

    // Configured with allowed domain — matching origin → pass
    EnsureFrontendRequestsAreStateful mw_strict({"example.com"});
    caramel::Request req_ok;
    req_ok.headers["origin"] = "https://example.com";
    bool ok_called = false;
    mw_strict.handle(req_ok, [&](const caramel::Request &) {
        ok_called = true;
        return ok_response;
    });
    CHECK(ok_called);

    // Non-matching origin → throws 403
    caramel::Request req_bad;
    req_bad.headers["origin"] = "https://evil.com";
    bool threw = false;
    try {
        mw_strict.handle(req_bad, [&](const caramel::Request &) { return ok_response; });
    } catch (const caramel::HttpException &e) {
        threw = true;
        CHECK(e.status() == 403);
    }
    CHECK(threw);

    // Bearer token requests are NOT considered stateful (no domain check)
    caramel::Request req_bearer;
    req_bearer.headers["authorization"] = "Bearer 1|token";
    CHECK(!EnsureFrontendRequestsAreStateful::is_stateful_request(req_bearer));

    // No auth header → stateful
    caramel::Request req_no_auth;
    CHECK(EnsureFrontendRequestsAreStateful::is_stateful_request(req_no_auth));
}

// ---------------------------------------------------------------------------
// 15. NewAccessToken — bearer_header
// ---------------------------------------------------------------------------
void test_new_access_token() {
    std::cout << "--- NewAccessToken\n";

    NewAccessToken nat;
    nat.plain_text_token = "1|abcdefghij";
    CHECK(nat.bearer_header() == "Bearer 1|abcdefghij");
}

// ---------------------------------------------------------------------------
// 16. Config defaults
// ---------------------------------------------------------------------------
void test_config() {
    std::cout << "--- config defaults\n";

    auto cfg = default_config();
    CHECK(!cfg.expiration.has_value());     // no default expiration
    CHECK(cfg.token_prefix.empty());        // no prefix
    CHECK(!cfg.guard.empty());              // at least one guard
    CHECK(cfg.guard[0] == "web");
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------
int main() {
    std::cout << "=== Sanctum Unit Tests ===\n";

    test_hashing();
    test_parsing();
    test_abilities();
    test_expiration();
    test_repository();
    test_create_token();
    test_current_token();
    test_guard_bearer();
    test_guard_no_token();
    test_guard_session_fallback();
    test_guard_expired();
    test_check_abilities();
    test_check_any_ability();
    test_spa_middleware();
    test_new_access_token();
    test_config();

    std::cout << "\nResults: " << g_pass << " passed, " << g_fail << " failed\n";
    return (g_fail == 0) ? 0 : 1;
}
