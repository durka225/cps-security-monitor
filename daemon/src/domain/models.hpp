#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace cps::domain {

enum class Severity {
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4
};

struct SecurityEvent {
    uint64_t seq_id = 0;
    uint64_t timestamp_ns = 0;
    uint32_t type = 0;
    std::string type_name;
    Severity severity = Severity::Info;
    int32_t pid = 0;
    int32_t ppid = 0;
    uint32_t uid = 0;
    uint32_t euid = 0;
    uint64_t flags = 0;
    std::string comm;
    std::string subsystem;
    std::string detail;
};

struct SecurityAlert {
    uint64_t id = 0;
    uint64_t event_seq_id = 0;
    uint64_t timestamp_ns = 0;
    Severity severity = Severity::Medium;
    std::string rule_id;
    std::string title;
    std::string description;
    std::string subsystem;
    bool acknowledged = false;
};

struct ProcessInfo {
    int32_t pid = 0;
    int32_t ppid = 0;
    uint32_t uid = 0;
    std::string name;
    std::string state;
    std::string exe_path;
    std::string cmdline;
    uint64_t rss_kb = 0;
};

struct DeviceInfo {
    std::string bus;
    std::string id;
    std::string name;
    std::string driver;
    std::string status;
    std::string details;
};

struct SecureBootCheck {
    std::string key;
    std::string label;
    std::string value;
    std::string status; // "ok", "warn", "fail", "unknown"
    std::string note;
};

struct SecureBootStatus {
    std::string platform_model;
    std::string boot_mode;
    std::string lockdown_mode;
    bool secure_boot_enabled = false;
    bool module_sig_enforced = false;
    bool kernel_module_loaded = false;
    uint64_t kernel_taint_mask = 0;
    uint64_t checked_at_ns = 0;
    std::vector<SecureBootCheck> checks;
};

struct HostInfo {
    std::string hostname;
    std::string kernel_release;
    std::string architecture;
    uint64_t uptime_sec = 0;
    double load_1m = 0.0;
    double load_5m = 0.0;
    double load_15m = 0.0;
};

struct SystemOverview {
    HostInfo host;
    bool kernel_device_connected = false;
    bool secure_boot_enabled = false;
    uint64_t total_events = 0;
    uint64_t total_alerts = 0;
    uint64_t active_alerts = 0;
    uint64_t high_critical_alerts = 0;
    size_t process_count = 0;
    size_t device_count = 0;
    uint64_t last_event_ns = 0;
};

inline std::string severity_to_string(Severity sev) {
    switch (sev) {
        case Severity::Info: return "info";
        case Severity::Low: return "low";
        case Severity::Medium: return "medium";
        case Severity::High: return "high";
        case Severity::Critical: return "critical";
    }
    return "info";
}

} // namespace cps::domain
