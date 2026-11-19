#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include <json/json.h>
#include "cps_monitor.h"

namespace cps {
using Json = ::Json::Value;
using Bytes = std::vector<std::uint8_t>;
namespace fs = std::filesystem;

class Fd {
    int fd_ = -1;
public:
    explicit Fd(int fd = -1) noexcept : fd_(fd) {}
    ~Fd();
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    Fd(Fd&& other) noexcept;
    Fd& operator=(Fd&& other) noexcept;
    int get() const noexcept { return fd_; }
    explicit operator bool() const noexcept { return fd_ >= 0; }
};

std::string read_file(const fs::path& path, size_t limit = 256 * 1024);
void atomic_write(const fs::path& path, std::string_view contents);
Json parse_json(std::string_view data);
Json parse_yaml(std::string_view data);
std::string dump(const Json& value);
std::string sha256(std::string_view data);
std::string hex(std::span<const std::uint8_t> bytes);
bool valid_utf8(std::string_view text);
std::int64_t wall_ms();
const Json& by_key(const Json& catalog, std::string_view key);
const Json& by_id(const Json& catalog, unsigned id);
Json load_catalog(const fs::path& path);

struct Compiled {
    Bytes binary;
    Json runtime;
    std::vector<std::string> warnings;
};

Compiled compile(Json profile, const Json& policy, const Json& catalog);
Compiled compile_file(const fs::path& profile, const fs::path& config_root, const Json& catalog);
Json normalize_record(std::span<const std::uint8_t> data, const Json& catalog,
                      std::string_view boot, std::int64_t wall_offset_ns);
Json evaluate(const Json& event, const Json& policy, const Json& catalog, const Json& trust = {});
Json score(const Json& incidents, const Json& monitors);

class KernelClient {
    Fd fd_;
public:
    explicit KernelClient(bool claim, const fs::path& device = "/dev/cps_monitor");
    cps_info info() const;
    Json status() const;
    std::vector<cps_event_v1> read(int timeout_ms) const;
};

void ioctl_checked(int fd, unsigned long op, void* arg = nullptr);
Json driver_info(const cps_info& info);
}  // namespace cps
