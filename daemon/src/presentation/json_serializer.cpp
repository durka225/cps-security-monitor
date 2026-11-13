#include "presentation/json_serializer.hpp"

namespace cps::presentation {

nlohmann::json to_json(const domain::SecurityEvent& evt) {
    return {
        {"seq_id", evt.seq_id},
        {"timestamp_ns", evt.timestamp_ns},
        {"type", evt.type},
        {"type_name", evt.type_name},
        {"severity", domain::severity_to_string(evt.severity)},
        {"pid", evt.pid},
        {"ppid", evt.ppid},
        {"uid", evt.uid},
        {"euid", evt.euid},
        {"flags", evt.flags},
        {"comm", evt.comm},
        {"subsystem", evt.subsystem},
        {"detail", evt.detail}
    };
}

nlohmann::json to_json(const domain::SecurityAlert& alert) {
    return {
        {"id", alert.id},
        {"event_seq_id", alert.event_seq_id},
        {"timestamp_ns", alert.timestamp_ns},
        {"severity", domain::severity_to_string(alert.severity)},
        {"rule_id", alert.rule_id},
        {"title", alert.title},
        {"description", alert.description},
        {"subsystem", alert.subsystem},
        {"acknowledged", alert.acknowledged}
    };
}

nlohmann::json to_json(const domain::ProcessInfo& proc) {
    return {
        {"pid", proc.pid},
        {"ppid", proc.ppid},
        {"uid", proc.uid},
        {"name", proc.name},
        {"state", proc.state},
        {"exe_path", proc.exe_path},
        {"cmdline", proc.cmdline},
        {"rss_kb", proc.rss_kb}
    };
}

nlohmann::json to_json(const domain::DeviceInfo& dev) {
    return {
        {"bus", dev.bus},
        {"id", dev.id},
        {"name", dev.name},
        {"driver", dev.driver},
        {"status", dev.status},
        {"details", dev.details}
    };
}

nlohmann::json to_json(const domain::SecureBootStatus& sb) {
    nlohmann::json checks = nlohmann::json::array();
    for (const auto& c : sb.checks) {
        checks.push_back({
            {"key", c.key},
            {"label", c.label},
            {"value", c.value},
            {"status", c.status},
            {"note", c.note}
        });
    }

    return {
        {"platform_model", sb.platform_model},
        {"boot_mode", sb.boot_mode},
        {"lockdown_mode", sb.lockdown_mode},
        {"secure_boot_enabled", sb.secure_boot_enabled},
        {"module_sig_enforced", sb.module_sig_enforced},
        {"kernel_module_loaded", sb.kernel_module_loaded},
        {"kernel_taint_mask", sb.kernel_taint_mask},
        {"checked_at_ns", sb.checked_at_ns},
        {"checks", checks}
    };
}

nlohmann::json to_json(const domain::SystemOverview& ov) {
    return {
        {"host", {
            {"hostname", ov.host.hostname},
            {"kernel_release", ov.host.kernel_release},
            {"architecture", ov.host.architecture},
            {"uptime_sec", ov.host.uptime_sec},
            {"load_1m", ov.host.load_1m},
            {"load_5m", ov.host.load_5m},
            {"load_15m", ov.host.load_15m}
        }},
        {"kernel_device_connected", ov.kernel_device_connected},
        {"secure_boot_enabled", ov.secure_boot_enabled},
        {"total_events", ov.total_events},
        {"total_alerts", ov.total_alerts},
        {"active_alerts", ov.active_alerts},
        {"high_critical_alerts", ov.high_critical_alerts},
        {"process_count", ov.process_count},
        {"device_count", ov.device_count},
        {"last_event_ns", ov.last_event_ns}
    };
}

} // namespace cps::presentation
