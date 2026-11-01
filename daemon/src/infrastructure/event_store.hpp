#pragma once

#include <condition_variable>
#include <deque>
#include <functional>
#include <mutex>
#include <vector>

#include "domain/models.hpp"

namespace cps::infra {

class EventStore {
public:
    explicit EventStore(size_t max_events = 2000, size_t max_alerts = 500);

    void add_event(domain::SecurityEvent evt);
    void add_alert(domain::SecurityAlert alert);
    bool acknowledge_alert(uint64_t alert_id);

    void update_secure_boot(domain::SecureBootStatus status);
    void update_snapshot(domain::HostInfo host,
                         std::vector<domain::ProcessInfo> procs,
                         std::vector<domain::DeviceInfo> devices);
    void set_kernel_connected(bool connected);

    std::vector<domain::SecurityEvent> recent_events(size_t limit,
                                                     const std::string& subsystem_filter) const;
    std::vector<domain::SecurityAlert> recent_alerts(size_t limit) const;
    domain::SecureBootStatus secure_boot_status() const;
    std::vector<domain::ProcessInfo> processes() const;
    std::vector<domain::DeviceInfo> devices() const;
    domain::SystemOverview overview() const;

    bool wait_for_update(uint64_t last_seen_version, uint64_t& new_version, int timeout_ms) const;

private:
    size_t max_events_;
    size_t max_alerts_;

    mutable std::mutex mu_;
    mutable std::condition_variable cv_;

    uint64_t version_ = 0;
    uint64_t next_alert_id_ = 1;
    uint64_t total_events_ = 0;
    uint64_t total_alerts_ = 0;
    uint64_t last_event_ns_ = 0;
    bool kernel_connected_ = false;

    std::deque<domain::SecurityEvent> events_;
    std::deque<domain::SecurityAlert> alerts_;
    domain::SecureBootStatus secure_boot_;
    domain::HostInfo host_;
    std::vector<domain::ProcessInfo> processes_;
    std::vector<domain::DeviceInfo> devices_;
};

} // namespace cps::infra
