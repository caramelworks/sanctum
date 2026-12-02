#pragma once
// caramel/sanctum/guard.hpp — SanctumGuard
//
// Authentication guard that:
//   1. Checks for a Bearer token in the Authorization header
//   2. Falls back to session-based auth (SPA) if no bearer token
//
// Usage:
//   SanctumGuard<User> guard(request, repo, session_guard);
//   auto user_opt = guard.user();

#include "has_api_tokens.hpp"
#include "personal_access_token.hpp"

#include <caramel/http.hpp>

#include <functional>
#include <optional>
#include <string>
#include <string_view>

namespace caramel::sanctum {

// ---------------------------------------------------------------------------
// SanctumGuard<User>
//
// User must satisfy:
//   - auth_id() -> std::string
//   - sanctum_type() -> std::string   (via HasApiTokens mixin)
//   - with_access_token(PersonalAccessToken)
// ---------------------------------------------------------------------------
template<typename User>
class SanctumGuard {
public:
    using SessionFallback = std::function<std::optional<User>()>;

    // repo:            token repository for bearer-token lookup
    // session_user_fn: callback that returns user from session (SPA fallback)
    //                  Pass nullptr / empty function to disable SPA fallback.
    SanctumGuard(
        const caramel::Request     &request,
        std::shared_ptr<TokenRepository> repo,
        SessionFallback             session_user_fn = {})
        : request_(request)
        , repo_(std::move(repo))
        , session_user_fn_(std::move(session_user_fn))
    {}

    // Resolve and return the authenticated user (caches result).
    std::optional<User> user() {
        if (resolved_) return user_;
        resolved_ = true;
        user_ = resolve();
        return user_;
    }

    bool check() { return user().has_value(); }
    bool guest() { return !check(); }

    std::optional<std::string> id() {
        if (auto u = user()) return u->auth_id();
        return std::nullopt;
    }

    // The token that authenticated the current request (nullopt for SPA session auth).
    const std::optional<PersonalAccessToken> &current_token() const {
        return current_token_;
    }

private:
    const caramel::Request            &request_;
    std::shared_ptr<TokenRepository>  repo_;
    SessionFallback                   session_user_fn_;

    bool                       resolved_ = false;
    std::optional<User>        user_;
    std::optional<PersonalAccessToken> current_token_;

    // Extract "Bearer <token>" from the Authorization header, or check
    // for a sanctum_token query parameter (for compatibility).
    std::optional<std::string> extract_bearer() const {
        // Authorization: Bearer <token>
        auto auth = request_.header("authorization");
        if (!auth.empty()) {
            static constexpr std::string_view prefix = "Bearer ";
            if (auth.starts_with(prefix)) {
                std::string tok = auth.substr(prefix.size());
                // Trim trailing whitespace
                while (!tok.empty() && (tok.back() == ' ' || tok.back() == '\r'))
                    tok.pop_back();
                if (!tok.empty()) return tok;
            }
        }
        return std::nullopt;
    }

    std::optional<User> resolve() {
        // 1. Try bearer token
        if (auto plain_opt = extract_bearer()) {
            auto parsed = PersonalAccessToken::parse(*plain_opt);
            if (!parsed) return std::nullopt;

            const auto &[id_str, secret] = *parsed;
            std::string hash = PersonalAccessToken::hash_token(secret);

            auto tok_opt = repo_->find_by_hash(hash);
            if (!tok_opt) return std::nullopt;
            if (tok_opt->is_expired()) return std::nullopt;

            // Update last_used_at
            repo_->touch(tok_opt->id);
            tok_opt->last_used_at = std::chrono::system_clock::now();

            current_token_ = *tok_opt;

            // The guard doesn't know how to load the User model from tokenable_id;
            // it stores the token so callers can build/inject the user.
            // For integration with a user provider, use SanctumGuard with
            // a user loader function (see user_loader_ below).
            if (user_loader_) {
                auto u = user_loader_(*tok_opt);
                if (u) {
                    u->with_access_token(*tok_opt);
                    return u;
                }
                return std::nullopt;
            }
            return std::nullopt; // no user loader → caller queries token directly
        }

        // 2. Fall back to session (SPA)
        if (session_user_fn_) return session_user_fn_();
        return std::nullopt;
    }

public:
    // Set a function that loads a User given an authenticated PersonalAccessToken.
    // This is how the guard resolves the actual User model from tokenable_id.
    //
    // Example:
    //   guard.set_user_loader([&](const PersonalAccessToken &tok) {
    //       return User::find(conn, std::stoll(tok.tokenable_id));
    //   });
    void set_user_loader(std::function<std::optional<User>(const PersonalAccessToken &)> fn) {
        user_loader_ = std::move(fn);
    }

private:
    std::function<std::optional<User>(const PersonalAccessToken &)> user_loader_;
};

} // namespace caramel::sanctum
