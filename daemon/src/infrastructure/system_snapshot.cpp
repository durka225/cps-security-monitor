#include "infrastructure/system_snapshot.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <sys/utsname.h>
#include <unistd.h>

namespace fs = std::filesystem;

namespace cps::infra {

namespace {

std::string read_line_trimmed(const fs::path& p) {
    std::ifstream in(p);
    if (!in.is_open()) {
        return {};
    }
    std::string line;
    std::getline(in, line);
    while (!line.empty() && (line.back() == '\r' || line.back() == '\n' || line.back() == ' ')) {
        line.pop_back();
    }
    return line;
}

bool is_numeric(const std::string& s) {
    if (s.empty()) {
        return false;
    }
    return std::all_of(s.begin(), s.end(), [](unsigned char c) {
        return std::isdigit(c) != 0;
    });
}

std::string read_cmdline(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    if (!in.is_open()) {
        return {};
    }
    std::string raw((std::istreambuf_iterator<char>(in)),
                    std::istreambuf_iterator<char>());
    for (char& ch : raw) {
        if (ch == '\0') {
            ch = ' ';
        }
    }
    while (!raw.empty() && raw.back() == ' ') {
        raw.pop_back();
    }
    return raw;
}

std::string read_symlink_safe(const fs::path& p) {
    std::error_code ec;
    auto target = fs::read_symlink(p, ec);
    return ec ? std::string{} : target.string();
}

void parse_proc_status(const fs::path& status_path, domain::ProcessInfo& proc) {
    std::ifstream in(status_path);
    std::string line;
    while (std::getline(in, line)) {
        if (line.rfind("Name:", 0) == 0) {
            std::istringstream ss(line.substr(5));
            ss >> proc.name;
        } else if (line.rfind("State:", 0) == 0) {
            std::istringstream ss(line.substr(6));
            ss >> proc.state;
        } else if (line.rfind("PPid:", 0) == 0) {
            std::istringstream ss(line.substr(5));
            ss >> proc.ppid;
        } else if (line.rfind("Uid:", 0) == 0) {
            std::istringstream ss(line.substr(4));
            ss >> proc.uid;
        } else if (line.rfind("VmRSS:", 0) == 0) {
            std::istringstream ss(line.substr(6));
            ss >> proc.rss_kb;
        }
    }
}

void collect_net_devices(std::vector<domain::DeviceInfo>& out) {
    std::error_code ec;
    const fs::path root = "/sys/class/net";
    if (!fs::exists(root, ec)) {
        return;
    }

    for (const auto& entry : fs::directory_iterator(root, ec)) {
        auto iface = entry.path().filename().string();
        std::string operstate = read_line_trimmed(entry.path() / "operstate");
        std::string mac = read_line_trimmed(entry.path() / "address");
        std::string driver = read_symlink_safe(entry.path() / "device/driver");
        if (!driver.empty()) {
            driver = fs::path(driver).filename().string();
        }

        out.push_back({
            "net",
            iface,
            iface,
            driver.empty() ? "virtual" : driver,
            operstate.empty() ? "unknown" : operstate,
            "mac=" + (mac.empty() ? "n/a" : mac)
        });
    }
}

void collect_usb_devices(std::vector<domain::DeviceInfo>& out) {
    std::error_code ec;
    const fs::path root = "/sys/bus/usb/devices";
    if (!fs::exists(root, ec)) {
        return;
    }

    for (const auto& entry : fs::directory_iterator(root, ec)) {
        auto dev_id = entry.path().filename().string();
        if (dev_id.find(':') != std::string::npos) {
            continue;
        }
        std::string vid = read_line_trimmed(entry.path() / "idVendor");
        std::string pid = read_line_trimmed(entry.path() / "idProduct");
        if (vid.empty() || pid.empty()) {
            continue;
        }
        std::string product = read_line_trimmed(entry.path() / "product");
        std::string manuf = read_line_trimmed(entry.path() / "manufacturer");
        std::string speed = read_line_trimmed(entry.path() / "speed");

        out.push_back({
            "usb",
            dev_id,
            product.empty() ? ("USB " + vid + ":" + pid) : product,
            "usbcore",
            "connected",
            "vid=" + vid + " pid=" + pid +
                (manuf.empty() ? "" : (" mfg=" + manuf)) +
                (speed.empty() ? "" : (" speed=" + speed + "Mbps"))
        });
    }
}

void collect_pci_devices(std::vector<domain::DeviceInfo>& out) {
    std::error_code ec;
    const fs::path root = "/sys/bus/pci/devices";
    if (!fs::exists(root, ec)) {
        return;
    }

    for (const auto& entry : fs::directory_iterator(root, ec)) {
        auto slot = entry.path().filename().string();
        std::string vendor = read_line_trimmed(entry.path() / "vendor");
        std::string device = read_line_trimmed(entry.path() / "device");
        std::string drv = read_symlink_safe(entry.path() / "driver");
        if (!drv.empty()) {
            drv = fs::path(drv).filename().string();
        }

        out.push_back({
            "pci",
            slot,
            "PCI " + vendor + ":" + device,
            drv.empty() ? "none" : drv,
            "bound",
            "slot=" + slot
        });
    }
}

void collect_simple_bus(const std::string& bus_name,
                        const fs::path& root,
                        std::vector<domain::DeviceInfo>& out) {
    std::error_code ec;
    if (!fs::exists(root, ec)) {
        return;
    }

    for (const auto& entry : fs::directory_iterator(root, ec)) {
        auto id = entry.path().filename().string();
        std::string modalias = read_line_trimmed(entry.path() / "modalias");
        std::string drv = read_symlink_safe(entry.path() / "driver");
        if (!drv.empty()) {
            drv = fs::path(drv).filename().string();
        }

        out.push_back({
            bus_name,
            id,
            id,
            drv.empty() ? "none" : drv,
            "present",
            modalias.empty() ? ("bus=" + bus_name) : modalias
        });
    }
}

} // namespace

domain::HostInfo SystemSnapshot::read_host_info() const {
    domain::HostInfo info;

    char hostbuf[256] = {};
    if (::gethostname(hostbuf, sizeof(hostbuf) - 1) == 0) {
        info.hostname = hostbuf;
    }

    struct utsname u {};
    if (::uname(&u) == 0) {
        info.kernel_release = u.release;
        info.architecture = u.machine;
    }

    std::ifstream up("/proc/uptime");
    double up_sec = 0.0;
    if (up >> up_sec) {
        info.uptime_sec = static_cast<uint64_t>(up_sec);
    }

    std::ifstream load("/proc/loadavg");
    load >> info.load_1m >> info.load_5m >> info.load_15m;
    return info;
}

std::vector<domain::ProcessInfo> SystemSnapshot::read_processes() const {
    std::vector<domain::ProcessInfo> result;
    std::error_code ec;

    for (const auto& entry : fs::directory_iterator("/proc", ec)) {
        if (!entry.is_directory(ec)) {
            continue;
        }
        auto dirname = entry.path().filename().string();
        if (!is_numeric(dirname)) {
            continue;
        }

        domain::ProcessInfo proc;
        proc.pid = std::stoi(dirname);
        parse_proc_status(entry.path() / "status", proc);
        proc.cmdline = read_cmdline(entry.path() / "cmdline");
        proc.exe_path = read_symlink_safe(entry.path() / "exe");
        result.push_back(std::move(proc));
    }

    std::sort(result.begin(), result.end(),
              [](const auto& a, const auto& b) { return a.pid < b.pid; });
    return result;
}

std::vector<domain::DeviceInfo> SystemSnapshot::read_devices() const {
    std::vector<domain::DeviceInfo> result;
    collect_usb_devices(result);
    collect_net_devices(result);
    collect_pci_devices(result);
    collect_simple_bus("i2c", "/sys/bus/i2c/devices", result);
    collect_simple_bus("spi", "/sys/bus/spi/devices", result);
    return result;
}

} // namespace cps::infra
