#pragma once
// caramel/sanctum/service_provider.hpp — SanctumServiceProvider
//
// Auto-registered by `caramel install sanctum`.
// Binds config and makes the guard/middleware available to the app.

#include "config.hpp"

#include <caramel/service_provider.hpp>
#include <caramel/container.hpp>

#include <string>
#include <vector>

namespace caramel::sanctum {

class SanctumServiceProvider : public caramel::ServiceProvider {
public:
    void register_services(caramel::Container &container) override {
        // Bind default Sanctum config (users can override via published config).
        container.singleton<SanctumConfig>([](caramel::Container &) {
            return std::make_shared<SanctumConfig>(default_config());
        });
    }

    void boot(caramel::Application & /*app*/) override {
        // In a full integration: register "auth:sanctum" guard, middleware aliases, etc.
        // For the initial release, guard registration is done directly by the user
        // via SanctumGuard<User> in their route files.
    }

    bool is_deferred() const override { return true; }

    std::vector<std::string> provides() const override {
        return {"caramel.sanctum.config"};
    }
};

} // namespace caramel::sanctum
