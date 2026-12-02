#pragma once
// caramel/sanctum/personal_access_token.hpp — Token model and SHA-256 hashing
//
// Token format for the user: "{id}|{40-char random secret}"
// The DB stores the SHA-256 hash of the secret, not the secret itself.
// Fast hashing (SHA-256, not PBKDF2) because tokens are long random values.

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <optional>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace caramel::sanctum {

// ---------------------------------------------------------------------------
// Token hashing helpers — SHA-256 hex digest
// ---------------------------------------------------------------------------
namespace detail {

inline std::string sha256_hex(std::string_view input) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int  digest_len = 0;

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) throw std::runtime_error("EVP_MD_CTX_new failed");

    if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1 ||
        EVP_DigestUpdate(ctx, input.data(), input.size()) != 1 ||
        EVP_DigestFinal_ex(ctx, digest, &digest_len) != 1) {
        EVP_MD_CTX_free(ctx);
        throw std::runtime_error("SHA-256 digest failed");
    }
    EVP_MD_CTX_free(ctx);

    static constexpr char hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(digest_len * 2);
    for (unsigned int i = 0; i < digest_len; ++i) {
        out += hex[(digest[i] >> 4) & 0xF];
        out += hex[digest[i] & 0xF];
    }
    return out;
}

inline std::string random_string(int length) {
    static constexpr std::string_view charset =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    std::vector<unsigned char> buf(static_cast<size_t>(length));
    if (RAND_bytes(buf.data(), length) != 1)
        throw std::runtime_error("RAND_bytes failed");
    std::string result;
    result.reserve(static_cast<size_t>(length));
    for (unsigned char b : buf)
        result += charset[b % charset.size()];
    return result;
}

} // namespace detail

// ---------------------------------------------------------------------------
// PersonalAccessToken — represents one row in personal_access_tokens
// ---------------------------------------------------------------------------
struct PersonalAccessToken {
    int64_t     id            = 0;
    std::string tokenable_id;              // e.g. user's primary key as string
    std::string tokenable_type;            // e.g. "App\\Models\\User"
    std::string name;                      // human label ("mobile-app")
    std::string token;                     // SHA-256 hex of the secret part
    std::vector<std::string> abilities;    // ["read", "write"] or ["*"]
    std::optional<std::chrono::system_clock::time_point> last_used_at;
    std::optional<std::chrono::system_clock::time_point> expires_at;
    std::chrono::system_clock::time_point created_at = std::chrono::system_clock::now();
    std::chrono::system_clock::time_point updated_at = std::chrono::system_clock::now();

    // ---- ability checking -------------------------------------------------

    // Returns true if this token has the given ability (or the wildcard "*").
    bool can(std::string_view ability) const {
        for (const auto &a : abilities) {
            if (a == "*" || a == ability) return true;
        }
        return false;
    }

    // Returns true if this token does NOT have the given ability.
    bool cant(std::string_view ability) const { return !can(ability); }

    // Returns true if the token has expired.
    bool is_expired() const {
        if (!expires_at) return false;
        return std::chrono::system_clock::now() > *expires_at;
    }

    // Returns true if the token is still valid (not expired).
    bool is_valid() const { return !is_expired(); }

    // ---- static helpers ---------------------------------------------------

    // Hash the secret part of a plain-text token for DB storage.
    static std::string hash_token(std::string_view secret) {
        return detail::sha256_hex(secret);
    }

    // Parse a plain-text token string into (id_part, secret_part).
    // Format: "{id}|{secret}". Returns nullopt if malformed.
    static std::optional<std::pair<std::string, std::string>>
    parse(std::string_view plain_text) {
        auto sep = plain_text.find('|');
        if (sep == std::string_view::npos || sep == 0 || sep == plain_text.size() - 1)
            return std::nullopt;
        return std::make_pair(
            std::string(plain_text.substr(0, sep)),
            std::string(plain_text.substr(sep + 1))
        );
    }

    // Generate a new plain-text token (40-char secret). Does NOT persist.
    // Returns {id_part, secret_part, hashed_secret}.
    static std::tuple<std::string, std::string, std::string>
    generate(std::string_view id_str) {
        std::string secret = detail::random_string(40);
        std::string hash   = hash_token(secret);
        return {std::string(id_str), secret, hash};
    }
};

} // namespace caramel::sanctum
