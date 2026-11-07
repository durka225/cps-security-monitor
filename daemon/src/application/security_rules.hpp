#pragma once

#include <optional>
#include <vector>

#include "domain/models.hpp"

namespace cps::app {

class SecurityRules {
public:
    std::optional<domain::SecurityAlert> evaluate_event(
        const domain::SecurityEvent& evt) const;

    std::vector<domain::SecurityAlert> evaluate_secure_boot(
        const domain::SecureBootStatus& status) const;
};

} // namespace cps::app
