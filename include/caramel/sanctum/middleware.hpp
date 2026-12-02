#pragma once
// caramel/sanctum/middleware.hpp — Sanctum middleware
//
// Three middleware classes:
//   CheckAbilities        — require ALL listed abilities on the token
//   CheckForAnyAbility    — require ANY of the listed abilities
//   EnsureFrontendRequestsAreStateful — SPA cookie/session guard

#include "personal_access_token.hpp"

#include <caramel/http.hpp>

#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace caramel::sanctum {

// ---------------------------------------------------------------------------
// AbilityException — thrown when a token lacks required abilities
// ---------------------------------------------------------------------------
class AbilityException : public caramel::HttpException {
public:
    explicit AbilityException(const std::string &message = "This action is unauthorized.")
        : caramel::HttpException(403, message) {}
};

// ---------------------------------------------------------------------------
// TokenResolver — callable to get the current token from the request context.
// In real app: pulls from SanctumGuard or request extension.
// In tests: set directly.
// ---------------------------------------------------------------------------
using TokenResolver = std::function<std::optional<PersonalAccessToken>()>;

// ---------------------------------------------------------------------------
// CheckAbilities — token must have ALL listed abilities
//
// Usage (in route middleware):
//   CheckAbilities mw({"read", "write"}, token_resolver);
//   mw.handle(request, next);
// ---------------------------------------------------------------------------
class CheckAbilities {
public:
    CheckAbilities(
        std::vector<std::string> required_abilities,
        TokenResolver            resolver)
        : required_(std::move(required_abilities))
        , resolver_(std::move(resolver))
    {}

    // Invoke the middleware. Calls next(request) if all abilities are present.
    // Throws AbilityException (HTTP 403) if the token is missing or lacks abilities.
    caramel::Response handle(
        const caramel::Request                                        &request,
        const std::function<caramel::Response(const caramel::Request &)> &next)
    {
        auto tok = resolver_();
        if (!tok) throw AbilityException("No authentication token present.");

        for (const auto &ability : required_) {
            if (!tok->can(ability))
                throw AbilityException("Token missing required ability: " + ability);
        }

        return next(request);
    }

private:
    std::vector<std::string> required_;
    TokenResolver            resolver_;
};

// ---------------------------------------------------------------------------
// CheckForAnyAbility — token must have AT LEAST ONE of the listed abilities
// ---------------------------------------------------------------------------
class CheckForAnyAbility {
public:
    CheckForAnyAbility(
        std::vector<std::string> abilities,
        TokenResolver            resolver)
        : abilities_(std::move(abilities))
        , resolver_(std::move(resolver))
    {}

    caramel::Response handle(
        const caramel::Request                                        &request,
        const std::function<caramel::Response(const caramel::Request &)> &next)
    {
        auto tok = resolver_();
        if (!tok) throw AbilityException("No authentication token present.");

        for (const auto &ability : abilities_) {
            if (tok->can(ability)) return next(request);
        }

        throw AbilityException("Token does not have any of the required abilities.");
    }

private:
    std::vector<std::string> abilities_;
    TokenResolver            resolver_;
};

// ---------------------------------------------------------------------------
// EnsureFrontendRequestsAreStateful
//
// For SPA cookie authentication: ensures the request originates from a
// first-party frontend (matching the configured stateful domains).
// In a full integration this would add session/CSRF middleware; here it
// validates the Origin/Referer header against allowed domains.
// ---------------------------------------------------------------------------
class EnsureFrontendRequestsAreStateful {
public:
    explicit EnsureFrontendRequestsAreStateful(std::vector<std::string> stateful_domains = {})
        : stateful_domains_(std::move(stateful_domains))
    {}

    caramel::Response handle(
        const caramel::Request                                        &request,
        const std::function<caramel::Response(const caramel::Request &)> &next)
    {
        // If no domains configured, allow all (permissive default for dev).
        if (!stateful_domains_.empty() && is_stateful_request(request)) {
            if (!from_first_party(request))
                throw caramel::HttpException(403, "Request not from an allowed first-party origin.");
        }
        return next(request);
    }

    // Returns true when the request looks like a stateful SPA request
    // (no Bearer token, possibly with session cookie).
    static bool is_stateful_request(const caramel::Request &request) {
        auto auth = request.header("authorization");
        return auth.empty() || !auth.starts_with("Bearer ");
    }

private:
    std::vector<std::string> stateful_domains_;

    bool from_first_party(const caramel::Request &request) const {
        auto origin = request.header("origin");
        if (origin.empty()) origin = request.header("referer");
        if (origin.empty()) return true; // same-origin browser requests often omit origin

        for (const auto &domain : stateful_domains_) {
            if (origin.find(domain) != std::string::npos) return true;
        }
        return false;
    }
};

} // namespace caramel::sanctum
