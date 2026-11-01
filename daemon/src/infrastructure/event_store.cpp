#include "infrastructure/event_store.hpp"

#include <chrono>

namespace cps::infra {

EventStore::EventStore(size_t max_events, size_t max_alerts)
    : max_events_(max_events), max_alerts_(max_alerts) {}

void EventStore::add_event(domain::SecurityEvent evt) {
    {
        std::lock_guard<std::mutex> lock(mu_);
        last_event_ns_ = evt.timestamp_ns;
        total_events_++;
        if (events_.size() >= max_events_) {
            events_.pop_front();
        }
        events_.push_back(std::move(evt));
        version_++;
    }
    cv_.notify_all();
}

void EventStore::add_alert(domain::SecurityAlert alert) {
    {
        std::lock_guard<std::mutex> lock(mu_);
        alert.id = next_alert_id_++;
        total_alerts_++;
        if (alerts_.size() >= max_alerts_) {
            alerts_.pop_front();
        }
        alerts_.push_back(std::move(alert));
        version_++;
    }
    cv_.notify_all();
}

bool EventStore::acknowledge_alert(uint64_t alert_id) {
    bool updated = false;
    {
        std::lock_guard<std::mutex> lock(mu_);
        for (auto& a : alerts_) {
            if (a.id == alert_id) {
                a.acknowledged = true;
                updated = true;
                version_++;
                break;
            }
        }
    }
    if (updated) {
        cv_.notify_all();
    }
    return updated;
}

void EventStore::update_secure_boot(domain::SecureBootStatus status) {
    {
        std::lock_guard<std::mutex> lock(mu_);
        secure_boot_ = std::move(status);
        version_++;
    }
    cv_.notify_all();
}

void EventStore::update_snapshot(domain::HostInfo host,
                                 std::vector<domain::ProcessInfo> procs,
                                 std::vector<domain::DeviceInfo> devices) {
    {
        std::lock_guard<std::mutex> lock(mu_);
        host_ = std::move(host);
        processes_ = std::move(procs);
        devices_ = std::move(devices);
        version_++;
    }
    cv_.notify_all();
}

void EventStore::set_kernel_connected(bool connected) {
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (kernel_connected_ != connected) {
            kernel_connected_ = connected;
            version_++;
        }
    }
    cv_.notify_all();
}

std::vector<domain::SecurityEvent> EventStore::recent_events(
    size_t limit, const std::string& subsystem_filter) const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<domain::SecurityEvent> out;
    out.reserve(std::min(limit, events_.size()));

    for (auto it = events_.rbegin(); it != events_.rend() && out.size() < limit; ++it) {
        if (!subsystem_filter.empty() && it->subsystem != subsystem_filter) {
            continue;
        }
        out.push_back(*it);
    }
    return out;
}

std::vector<domain::SecurityAlert> EventStore::recent_alerts(size_t limit) const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<domain::SecurityAlert> out;
    out.reserve(std::min(limit, alerts_.size()));

    for (auto it = alerts_.rbegin(); it != alerts_.rend() && out.size() < limit; ++it) {
        out.push_back(*it);
    }
    return out;
}

domain::SecureBootStatus EventStore::secure_boot_status() const {
    std::lock_guard<std::mutex> lock(mu_);
    return secure_boot_;
}

std::vector<domain::ProcessInfo> EventStore::processes() const {
    std::lock_guard<std::mutex> lock(mu_);
    return processes_;
}

std::vector<domain::DeviceInfo> EventStore::devices() const {
    std::lock_guard<std::mutex> lock(mu_);
    return devices_;
}

domain::SystemOverview EventStore::overview() const {
    std::lock_guard<std::mutex> lock(mu_);
    domain::SystemOverview ov;
    ov.host = host_;
    ov.kernel_device_connected = kernel_connected_;
    ov.secure_boot_enabled = secure_boot_.secure_boot_enabled;
    ov.total_events = total_events_;
    ov.total_alerts = total_alerts_;
    ov.process_count = processes_.size();
    ov.device_count = devices_.size();
    ov.last_event_ns = last_event_ns_;

    for (const auto& a : alerts_) {
        if (!a.acknowledged) {
            ov.active_alerts++;
            if (a.severity == domain::Severity::High ||
                a.severity == domain::Severity::Critical) {
                ov.high_critical_alerts++;
            }
        }
    }
    return ov;
}

bool EventStore::wait_for_update(uint64_t last_seen_version,
                                 uint64_t& new_version,
                                 int timeout_ms) const {
    std::unique_lock<std::mutex> lock(mu_);
    bool changed = cv_.wait_for(lock, std::chrono::milliseconds(timeout_ms),
                                [&]() { return version_ != last_seen_version; });
    new_version = version_;
    return changed;
}

} // namespace cps::infra
