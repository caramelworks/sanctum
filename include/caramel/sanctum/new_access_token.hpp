#pragma once
// caramel/sanctum/new_access_token.hpp — Wraps newly created token + plain text
//
// The plain_text_token is shown ONCE at creation time and never stored.
// Clients must save it; subsequent requests use the token as a Bearer credential.

#include "personal_access_token.hpp"

#include <string>

namespace caramel::sanctum {

struct NewAccessToken {
    PersonalAccessToken access_token;   // the persisted token record
    std::string         plain_text_token; // "{prefix}{id}|{secret}" — shown once

    // Convenience: format the token as an Authorization header value.
    std::string bearer_header() const {
        return "Bearer " + plain_text_token;
    }
};

} // namespace caramel::sanctum
