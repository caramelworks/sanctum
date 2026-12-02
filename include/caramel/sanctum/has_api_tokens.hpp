#pragma once
// caramel/sanctum/has_api_tokens.hpp — CRTP mixin for user models
//
// Usage:
//   class User : public HasApiTokens<User> {
//     // ...
//     std::string auth_id() const { return std::to_string(id); }
//     std::string sanctum_type() const { return "App\\Models\\User"; }
//   };
//
//   auto token = user.create_token("mobile-app", {"server:read"});
//   res.json({{"token", token.plain_text_token}});

#include "new_access_token.hpp"
#include "personal_access_token.hpp"

#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace caramel::sanctum {

// ---------------------------------------------------------------------------
// TokenRepository — interface for persisting/loading tokens
//
// Provide a concrete implementation backed by caramel::db::Connection, or
// use InMemoryTokenRepository for testing.
// ---------------------------------------------------------------------------
struct TokenRepository {
    virtual ~TokenRepository() = default;

    // Persist a new token and assign its id. Returns the saved token.
    virtual PersonalAccessToken save(PersonalAccessToken token) = 0;

    // Look up a token by its SHA-256 hash. Returns nullopt if not found.
    virtual std::optional<PersonalAccessToken>
    find_by_hash(const std::string &hash) = 0;

    // Update last_used_at for a token (best-effort, may be no-op in tests).
    virtual void touch(int64_t token_id) = 0;

    // Delete a token by id.
    virtual void revoke(int64_t token_id) = 0;
};

// ---------------------------------------------------------------------------
// InMemoryTokenRepository — in-memory implementation (for testing / no-DB use)
// ---------------------------------------------------------------------------
class InMemoryTokenRepository : public TokenRepository {
public:
    PersonalAccessToken save(PersonalAccessToken tok) override {
        if (tok.id == 0) tok.id = ++next_id_;
        tokens_[tok.id] = tok;
        return tok;
    }

    std::optional<PersonalAccessToken>
    find_by_hash(const std::string &hash) override {
        for (const auto &[id, tok] : tokens_)
            if (tok.token == hash) return tok;
        return std::nullopt;
    }

    void touch(int64_t token_id) override {
        auto it = tokens_.find(token_id);
        if (it != tokens_.end())
            it->second.last_used_at = std::chrono::system_clock::now();
    }

    void revoke(int64_t token_id) override {
        tokens_.erase(token_id);
    }

    // Test helper: direct access
    const std::unordered_map<int64_t, PersonalAccessToken> &all() const {
        return tokens_;
    }

private:
    std::unordered_map<int64_t, PersonalAccessToken> tokens_;
    int64_t next_id_ = 0;
};

// ---------------------------------------------------------------------------
// HasApiTokens<Derived> — CRTP mixin
// ---------------------------------------------------------------------------
template<typename Derived>
class HasApiTokens {
public:
    // Issue a new token for this user.
    // Requires a TokenRepository to be set via with_token_repository().
    NewAccessToken create_token(
        const std::string &name,
        const std::vector<std::string> &abilities = {"*"},
        const std::string &prefix = "")
    {
        const Derived &self = static_cast<const Derived &>(*this);

        PersonalAccessToken tok;
        tok.name           = name;
        tok.abilities      = abilities;
        tok.tokenable_id   = self.auth_id();
        tok.tokenable_type = self.sanctum_type();
        tok.created_at     = std::chrono::system_clock::now();
        tok.updated_at     = tok.created_at;

        // Generate a temporary ID placeholder to build the plain-text token.
        // The repository will assign the real ID.
        std::string secret = detail::random_string(40);
        tok.token = PersonalAccessToken::hash_token(secret);

        PersonalAccessToken saved = repo_->save(tok);

        std::string plain = prefix + std::to_string(saved.id) + "|" + secret;

        return NewAccessToken{std::move(saved), std::move(plain)};
    }

    // Attach a token repository (call before create_token / find_token).
    void with_token_repository(std::shared_ptr<TokenRepository> repo) {
        repo_ = std::move(repo);
    }

    // Set the current access token (called by SanctumGuard after resolution).
    void with_access_token(const PersonalAccessToken &tok) {
        current_token_ = tok;
    }

    // Returns the token used to authenticate this request (if any).
    std::optional<PersonalAccessToken> current_access_token() const {
        return current_token_;
    }

    // Check ability on the current access token (shorthand).
    bool token_can(std::string_view ability) const {
        if (!current_token_) return false;
        return current_token_->can(ability);
    }

    bool token_cant(std::string_view ability) const {
        return !token_can(ability);
    }

    // Returns the class/type name for polymorphic token ownership.
    // Override in Derived if needed.
    std::string sanctum_type() const {
        return typeid(Derived).name();
    }

protected:
    std::shared_ptr<TokenRepository> repo_;
    std::optional<PersonalAccessToken> current_token_;
};

} // namespace caramel::sanctum
