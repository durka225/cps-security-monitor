#include "cps.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <system_error>
#include <vector>
#include <fcntl.h>
#include <time.h>

namespace {
using namespace cps;

std::string option(std::vector<std::string>& args, const std::string& flag, std::string fallback) {
    const auto at = std::find(args.begin(), args.end(), flag);
    if (at == args.end()) return fallback;
    if (at + 1 == args.end() || (at + 1)->starts_with("--")) throw std::runtime_error("Missing value for " + flag);
    auto value = *(at + 1);
    args.erase(at, at + 2);
    return value;
}

Fd control() {
    Fd fd(::open("/dev/cps_control", O_RDWR | O_CLOEXEC));
    if (!fd) throw std::system_error(errno, std::generic_category(), "/dev/cps_control");
    return fd;
}

std::int64_t clock_offset() {
    timespec mono{};
    if (::clock_gettime(CLOCK_MONOTONIC, &mono) < 0)
        throw std::system_error(errno, std::generic_category(), "clock_gettime");
    return wall_ms() * 1000000 - mono.tv_sec * 1000000000 - mono.tv_nsec;
}

void apply(const std::string& data) {
    if (data.size() < CPS_CONFIG_HEADER_SIZE || data.compare(0, 4, "CPSB") != 0)
        throw std::runtime_error("Expected a CPSB profile");
    const auto fd = control();
    cps_cmd_begin begin{static_cast<__u32>(data.size()), 0};
    ioctl_checked(fd.get(), CPS_BEGIN, &begin);
    for (size_t offset = 0; offset < data.size();) {
        cps_cmd_write write{};
        write.offset = static_cast<__u32>(offset);
        write.len = static_cast<__u32>(std::min(data.size() - offset, sizeof(write.data)));
        std::memcpy(write.data, data.data() + offset, write.len);
        ioctl_checked(fd.get(), CPS_WRITE, &write);
        offset += write.len;
    }
    ioctl_checked(fd.get(), CPS_COMMIT);
    try {
        ioctl_checked(fd.get(), CPS_START);
    } catch (...) {
        try { ioctl_checked(fd.get(), CPS_RESET); }
        catch (const std::exception& e) { std::cerr << "Rollback failed: " << e.what() << '\n'; }
        throw;
    }
}

void usage() {
    std::cout << "cpsctl validate PROFILE [--catalog PATH] [--config-root PATH]\n"
                 "cpsctl compile PROFILE -o PROFILE.cpsb [--runtime runtime.json]\n"
                 "cpsctl modules PROFILE | cpsctl apply PROFILE.cpsb | cpsctl start | cpsctl stop | cpsctl reset\n"
                 "cpsctl status | cpsctl events [--follow] [--catalog PATH]\n";
}
}  // namespace

int main(int argc, char** argv) try {
    using namespace cps;
    if (argc < 2 || std::string_view(argv[1]) == "--help") { usage(); return argc < 2 ? 2 : 0; }
    const std::string command = argv[1];
    std::vector<std::string> args(argv + 2, argv + argc);
    if (command == "compile" || command == "validate" || command == "modules") {
        const auto catalog = load_catalog(option(args, "--catalog", "shared/catalog.json"));
        const auto root = option(args, "--config-root", ".");
        const auto output = option(args, "-o", "profile.cpsb");
        const auto runtime = option(args, "--runtime", output + ".json");
        if (args.size() != 1) throw std::runtime_error("Expected profile YAML path");
        const auto compiled = compile_file(args.front(), root, catalog);
        for (const auto& warning : compiled.warnings) std::cerr << "warning: " << warning << '\n';
        if (command == "modules") {
            std::vector<std::string> names;
            for (const auto& monitor : compiled.runtime["profile"]["monitors"]) {
                const auto& provider = by_key(catalog, monitor["provider"].asString());
                if (provider["space"] != "kernel") continue;
                const auto name = provider["module"].asString();
                if (name.empty() || !name.starts_with("cps_") || name.find_first_not_of("abcdefghijklmnopqrstuvwxyz_0123456789") != std::string::npos)
                    throw std::runtime_error("Invalid module name in catalog");
                if (std::find(names.begin(), names.end(), name) != names.end()) continue;
                bool required = false;
                for (const auto& other : compiled.runtime["profile"]["monitors"])
                    required |= other["provider"] == monitor["provider"] && other["required"].asBool();
                std::cout << (required ? "required " : "optional ") << name << '\n';
                names.push_back(name);
            }
        } else {
            if (command == "compile") {
                if (fs::absolute(output).lexically_normal() == fs::absolute(runtime).lexically_normal())
                    throw std::runtime_error("CPSB and runtime JSON require different paths");
                const auto& data = compiled.binary;
                atomic_write(output, {reinterpret_cast<const char*>(data.data()), data.size()});
                atomic_write(runtime, dump(compiled.runtime) + "\n");
            }
            std::cout << compiled.runtime["profile"]["profile"].asString() << " " << compiled.runtime["digest"].asString() << '\n';
        }
    } else if (command == "status" && args.empty()) {
        std::cout << dump(KernelClient(false).status()) << '\n';
    } else if (command == "apply" && args.size() == 1) {
        apply(read_file(args.front(), CPS_CONFIG_MAX));
    } else if ((command == "start" || command == "stop" || command == "reset") && args.empty()) {
        const auto fd = control();
        ioctl_checked(fd.get(), command == "start" ? CPS_START : command == "stop" ? CPS_STOP : CPS_RESET);
    } else if (command == "events") {
        const auto catalog = load_catalog(option(args, "--catalog", "shared/catalog.json"));
        const bool follow = args.size() == 1 && args[0] == "--follow";
        if (!args.empty() && !follow) throw std::runtime_error("Unexpected events option");
        const KernelClient client(true);
        if (driver_info(client.info())["catalog_hash"] != catalog["hash"])
            throw std::runtime_error("Driver catalog mismatch");
        auto boot = read_file("/proc/sys/kernel/random/boot_id", 64);
        if (!boot.empty() && boot.back() == '\n') boot.pop_back();
        const auto offset = clock_offset();
        for (;;) {
            const auto records = client.read(follow ? -1 : 0);
            if (!follow && records.empty()) break;
            for (const auto& record : records) {
                const auto* data = reinterpret_cast<const std::uint8_t*>(&record);
                std::cout << dump(normalize_record({data, sizeof(record)}, catalog, boot, offset)) << std::endl;
            }
        }
    } else {
        usage();
        return 2;
    }
    return 0;
} catch (const std::exception& error) {
    std::cerr << "cpsctl: " << error.what() << '\n';
    return 1;
}
