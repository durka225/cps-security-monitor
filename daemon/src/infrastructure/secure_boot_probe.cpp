#include "infrastructure/secure_boot_probe.hpp"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <sstream>

#include "cps_protocol.h"

namespace fs = std::filesystem;

namespace cps::infra {

namespace {

uint64_t now_ns() {
    auto now = std::chrono::system_clock::now().time_since_epoch();
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(now).count());
}

std::string read_trimmed_file(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    if (!in.is_open()) {
        return {};
    }
    std::ostringstream ss;
    ss << in.rdbuf();
    std::string s = ss.str();
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == '\0' || s.back() == ' ')) {
        s.pop_back();
    }
    return s;
}

std::string extract_lockdown_mode(const std::string& raw) {
    auto l = raw.find('[');
    auto r = raw.find(']');
    if (l != std::string::npos && r != std::string::npos && r > l + 1) {
        return raw.substr(l + 1, r - l - 1);
    }
    return raw.empty() ? "unavailable" : raw;
}

bool check_efi_secure_boot(bool& found_efi) {
    const fs::path efivars = "/sys/firmware/efi/efivars";
    found_efi = fs::exists(efivars);
    if (!found_efi) {
        return false;
    }

    std::error_code ec;
    for (const auto& entry : fs::directory_iterator(efivars, ec)) {
        auto name = entry.path().filename().string();
        if (name.rfind("SecureBoot-", 0) != 0) {
            continue;
        }
        std::ifstream in(entry.path(), std::ios::binary);
        char buf[8] = {};
        in.read(buf, sizeof(buf));
        if (in.gcount() >= 5) {
            return static_cast<unsigned char>(buf[4]) == 1;
        }
    }
    return false;
}

bool check_rpi_signed_boot(bool& is_rpi_dt) {
    std::string model = read_trimmed_file("/proc/device-tree/model");
    is_rpi_dt = model.find("Raspberry Pi") != std::string::npos;
    if (!is_rpi_dt) {
        return false;
    }

    std::string signed_flag = read_trimmed_file("/proc/device-tree/chosen/bootloader/signed");
    if (!signed_flag.empty() && signed_flag != "0") {
        return true;
    }
    return false;
}

bool is_kernel_module_loaded() {
    std::ifstream in("/proc/modules");
    std::string line;
    while (std::getline(in, line)) {
        if (line.rfind("cps_secmon ", 0) == 0) {
            return true;
        }
    }
    return fs::exists(CPS_DEVICE_PATH);
}

uint64_t read_kernel_taint() {
    std::string raw = read_trimmed_file("/proc/sys/kernel/tainted");
    if (raw.empty()) {
        return 0;
    }
    try {
        return std::stoull(raw);
    } catch (...) {
        return 0;
    }
}

bool read_sig_enforce() {
    std::string raw = read_trimmed_file("/sys/module/module/parameters/sig_enforce");
    return raw == "Y" || raw == "1";
}

} // namespace

domain::SecureBootStatus SecureBootProbe::probe() const {
    domain::SecureBootStatus st;
    st.checked_at_ns = now_ns();

    std::string dt_model = read_trimmed_file("/proc/device-tree/model");
    st.platform_model = dt_model.empty() ? "ARM64 Virtual Machine (QEMU virt)" : dt_model;

    bool has_efi = false;
    bool efi_sb = check_efi_secure_boot(has_efi);
    bool is_rpi = false;
    bool rpi_sb = check_rpi_signed_boot(is_rpi);

    if (is_rpi) {
        st.boot_mode = "Raspberry Pi EEPROM / Device Tree";
        st.secure_boot_enabled = rpi_sb;
    } else if (has_efi) {
        st.boot_mode = "UEFI";
        st.secure_boot_enabled = efi_sb;
    } else {
        st.boot_mode = "Direct Linux Kernel Boot (Non-UEFI)";
        st.secure_boot_enabled = false;
    }

    st.lockdown_mode = extract_lockdown_mode(read_trimmed_file("/sys/kernel/security/lockdown"));
    st.module_sig_enforced = read_sig_enforce();
    st.kernel_module_loaded = is_kernel_module_loaded();
    st.kernel_taint_mask = read_kernel_taint();

    st.checks.push_back({
        "secure_boot",
        "Secure Boot / Подпись загрузчика",
        st.secure_boot_enabled ? "Включён" : "Отключён / не подтверждён",
        st.secure_boot_enabled ? "ok" : "warn",
        st.boot_mode
    });

    const bool lockdown_active = (st.lockdown_mode == "integrity" || st.lockdown_mode == "confidentiality");
    st.checks.push_back({
        "kernel_lockdown",
        "Kernel Lockdown LSM",
        st.lockdown_mode,
        lockdown_active ? "ok" : "warn",
        lockdown_active ? "Ограничение модификации ядра активно" : "Режим lockdown не включён"
    });

    st.checks.push_back({
        "module_sig",
        "Проверка подписей модулей (sig_enforce)",
        st.module_sig_enforced ? "Включена" : "Отключена",
        st.module_sig_enforced ? "ok" : "warn",
        st.module_sig_enforced ? "Загрузка неподписанных .ko запрещена" : "Разрешена загрузка неподписанных .ko"
    });

    st.checks.push_back({
        "kernel_taint",
        "Целостность ядра (kernel.tainted)",
        "0x" + ([](uint64_t v) {
            std::ostringstream os;
            os << std::hex << v;
            return os.str();
        })(st.kernel_taint_mask),
        st.kernel_taint_mask == 0 ? "ok" : "warn",
        st.kernel_taint_mask == 0 ? "Ядро без флагов taint" : "Установлены флаги taint (например, out-of-tree модуль)"
    });

    st.checks.push_back({
        "cps_sensor",
        "Модуль ядра cps_secmon.ko",
        st.kernel_module_loaded ? "Активен (/dev/cps_secmon)" : "Не загружен",
        st.kernel_module_loaded ? "ok" : "fail",
        st.kernel_module_loaded ? "Сбор событий из ядра работает" : "Загрузите модуль: insmod cps_secmon.ko"
    });

    return st;
}

} // namespace cps::infra
