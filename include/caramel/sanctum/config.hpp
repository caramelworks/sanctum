#pragma once
// caramel/sanctum/config.hpp — Default Sanctum configuration
//
// Published to config/sanctum.hpp in the user's project by `caramel install sanctum`.
// Users edit the published copy; this header provides the defaults used by
// SanctumServiceProvider when no published config is loaded.

#include <optional>
#include <string>
#include <vector>

namespace caramel::sanctum {

struct SanctumConfig {
    // Token expiration in minutes. nullopt = tokens never expire.
    std::optional<int> expiration = std::nullopt;

    // Optional prefix prepended to plain-text tokens (e.g. "myapp_").
    std::string token_prefix = "";

    // Guard names used for SPA stateful authentication fallback.
    std::vector<std::string> guard = {"web"};

    // Middleware applied to stateful SPA requests.
    struct Middleware {
        bool encrypt_cookies     = true;
        bool add_queued_cookies  = true;
        bool start_session       = true;
        bool verify_csrf_token   = true;
    } middleware;
};

// Returns the default Sanctum configuration.
inline SanctumConfig default_config() {
    return SanctumConfig{};
}

} // namespace caramel::sanctum
