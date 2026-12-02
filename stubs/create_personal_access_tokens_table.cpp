// stubs/create_personal_access_tokens_table.cpp
// Published to database/migrations/ by `caramel install sanctum`.
// Run with: caramel migrate

#include <caramel/database/migration.hpp>

using namespace caramel::db;

struct CreatePersonalAccessTokensTable : Migration {
    void up(Schema &schema) override {
        schema.create("personal_access_tokens", [](Blueprint &t) {
            t.big_increments("id");
            t.string("tokenable_type");
            t.big_integer("tokenable_id");
            t.string("name");
            t.string("token", 64).unique();
            t.text("abilities").nullable();
            t.timestamp("last_used_at").nullable();
            t.timestamp("expires_at").nullable();
            t.timestamps();
        });
        schema.index("personal_access_tokens", {"tokenable_type", "tokenable_id"});
    }

    void down(Schema &schema) override {
        schema.drop_if_exists("personal_access_tokens");
    }
};
