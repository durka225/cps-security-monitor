#pragma once

#include <vector>

#include "domain/models.hpp"

namespace cps::infra {

class SystemSnapshot {
public:
    domain::HostInfo read_host_info() const;
    std::vector<domain::ProcessInfo> read_processes() const;
    std::vector<domain::DeviceInfo> read_devices() const;
};

} // namespace cps::infra
