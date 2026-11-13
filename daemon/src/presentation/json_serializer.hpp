#pragma once

#include <nlohmann/json.hpp>
#include <vector>

#include "domain/models.hpp"

namespace cps::presentation {

nlohmann::json to_json(const domain::SecurityEvent& evt);
nlohmann::json to_json(const domain::SecurityAlert& alert);
nlohmann::json to_json(const domain::ProcessInfo& proc);
nlohmann::json to_json(const domain::DeviceInfo& dev);
nlohmann::json to_json(const domain::SecureBootStatus& sb);
nlohmann::json to_json(const domain::SystemOverview& ov);

template <typename T>
nlohmann::json to_json_array(const std::vector<T>& items) {
    nlohmann::json arr = nlohmann::json::array();
    for (const auto& item : items) {
        arr.push_back(to_json(item));
    }
    return arr;
}

} // namespace cps::presentation
