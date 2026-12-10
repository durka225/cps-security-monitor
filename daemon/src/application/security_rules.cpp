#include "application/security_rules.hpp"

#include <array>
#include <functional>

#include "cps_protocol.h"

namespace cps::app {

namespace {

bool starts_with(const std::string& s, const char* prefix) {
    return s.rfind(prefix, 0) == 0;
}

std::optional<domain::SecurityAlert> rule_untrusted_exec(const domain::SecurityEvent& evt) {
    if (evt.type != CPS_EVT_PROC_EXEC) {
        return std::nullopt;
    }
    const bool suspicious_path =
        starts_with(evt.detail, "/tmp/") ||
        starts_with(evt.detail, "/var/tmp/") ||
        starts_with(evt.detail, "/dev/shm/");
    if (!suspicious_path) {
        return std::nullopt;
    }

    return domain::SecurityAlert{
        0, evt.seq_id, evt.timestamp_ns, domain::Severity::High,
        "PROC-001",
        "Запуск бинарного файла из временного каталога",
        "Процесс " + evt.comm + " (PID " + std::to_string(evt.pid) + ") запущен из " + evt.detail,
        "proc", false
    };
}

std::optional<domain::SecurityAlert> rule_priv_escalation(const domain::SecurityEvent& evt) {
    if (evt.type != CPS_EVT_PROC_EXEC) {
        return std::nullopt;
    }
    if (!(evt.uid != 0 && evt.euid == 0)) {
        return std::nullopt;
    }

    return domain::SecurityAlert{
        0, evt.seq_id, evt.timestamp_ns, domain::Severity::Critical,
        "PROC-002",
        "Выполнение процесса с повышением привилегий (SUID root)",
        "Пользователь UID=" + std::to_string(evt.uid) + " запустил " + evt.detail + " с EUID=0",
        "proc", false
    };
}

std::optional<domain::SecurityAlert> rule_usb_attach(const domain::SecurityEvent& evt) {
    if (evt.type != CPS_EVT_USB_ADD) {
        return std::nullopt;
    }

    return domain::SecurityAlert{
        0, evt.seq_id, evt.timestamp_ns, domain::Severity::High,
        "DEV-001",
        "Подключено новое USB-устройство",
        evt.detail,
        "usb", false
    };
}

std::optional<domain::SecurityAlert> rule_bus_or_net_attach(const domain::SecurityEvent& evt) {
    if (evt.type != CPS_EVT_NET_REGISTER && evt.type != CPS_EVT_BUS_ADD) {
        return std::nullopt;
    }
    if (evt.type == CPS_EVT_NET_REGISTER && starts_with(evt.detail, "iface=lo ")) {
        return std::nullopt;
    }

    return domain::SecurityAlert{
        0, evt.seq_id, evt.timestamp_ns, domain::Severity::Medium,
        "DEV-002",
        "Обнаружено новое устройство на интерфейсе " + evt.subsystem,
        evt.detail,
        evt.subsystem, false
    };
}

std::optional<domain::SecurityAlert> rule_kernel_module(const domain::SecurityEvent& evt) {
    if (evt.type != CPS_EVT_MODULE_LOAD && evt.type != CPS_EVT_MODULE_UNLOAD) {
        return std::nullopt;
    }

    const bool is_load = (evt.type == CPS_EVT_MODULE_LOAD);
    return domain::SecurityAlert{
        0, evt.seq_id, evt.timestamp_ns,
        is_load ? domain::Severity::High : domain::Severity::Medium,
        is_load ? "KRN-001" : "KRN-002",
        is_load ? "Загружен модуль ядра Linux" : "Выгружен модуль ядра Linux",
        evt.detail,
        "kernel", false
    };
}

} // namespace

std::optional<domain::SecurityAlert> SecurityRules::evaluate_event(
    const domain::SecurityEvent& evt) const {
    using RuleFn = std::optional<domain::SecurityAlert> (*)(const domain::SecurityEvent&);
    static constexpr std::array<RuleFn, 5> kRules = {
        &rule_priv_escalation,
        &rule_untrusted_exec,
        &rule_usb_attach,
        &rule_kernel_module,
        &rule_bus_or_net_attach
    };

    for (RuleFn fn : kRules) {
        if (auto alert = fn(evt); alert.has_value()) {
            return alert;
        }
    }
    return std::nullopt;
}

std::vector<domain::SecurityAlert> SecurityRules::evaluate_secure_boot(
    const domain::SecureBootStatus& status) const {
    std::vector<domain::SecurityAlert> alerts;

    if (!status.secure_boot_enabled) {
        alerts.push_back({
            0, 0, status.checked_at_ns, domain::Severity::Medium,
            "BOOT-001",
            "Secure Boot не подтверждён",
            "Режим загрузки: " + status.boot_mode + ". Рекомендуется включить подпись загрузчика.",
            "boot", false
        });
    }

    if (status.lockdown_mode != "integrity" && status.lockdown_mode != "confidentiality") {
        alerts.push_back({
            0, 0, status.checked_at_ns, domain::Severity::Low,
            "BOOT-002",
            "Kernel Lockdown отключён",
            "Текущий режим lockdown: " + status.lockdown_mode,
            "boot", false
        });
    }

    return alerts;
}

} // namespace cps::app
