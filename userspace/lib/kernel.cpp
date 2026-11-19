#include "cps.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cerrno>
#include <limits>
#include <set>
#include <stdexcept>
#include <system_error>
#include <fcntl.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <unistd.h>

namespace cps {
static_assert(sizeof(cps_event_v1) == CPS_RECORD_SIZE);
static_assert(offsetof(cps_event_v1, payload) == CPS_EVENT_HEADER_SIZE);
static_assert(offsetof(cps_event_v1, sequence) == 24);
static_assert(sizeof(cps_config_header_v1) == CPS_CONFIG_HEADER_SIZE);
static_assert(sizeof(cps_config_instance_v1) == CPS_CONFIG_INSTANCE_SIZE);
static_assert(sizeof(cps_field_v1) == 8);
static_assert(sizeof(cps_info) == 80 && sizeof(cps_stats) == 32 && sizeof(cps_instance_status) == 16);
static_assert(sizeof(cps_cmd_begin) == 8 && sizeof(cps_cmd_write) == 4104);

namespace {
std::uint64_t get(std::span<const std::uint8_t> data, size_t offset, size_t size) {
    std::uint64_t result = 0;
    for (size_t i = 0; i < size; ++i) result |= std::uint64_t{data[offset + i]} << (i * 8);
    return result;
}

const char* state_name(unsigned state) {
    switch (state) {
    case CPS_EMPTY: return "empty";
    case CPS_STAGING: return "staging";
    case CPS_READY: return "ready";
    case CPS_RUNNING: return "running";
    default: return "unknown";
    }
}

std::string member_name(const Json& group, unsigned id) {
    for (const auto& key : group.getMemberNames()) if (group[key]["id"].asUInt() == id) return key;
    return {};
}

Json decode_field(const Json& spec, unsigned type, std::span<const std::uint8_t> bytes) {
    const auto kind = spec["type"].asString();
    if (kind == "u16" && type == CPS_U16 && bytes.size() == 2) return ::Json::UInt(get(bytes, 0, 2));
    if (kind == "u32" && type == CPS_U32 && bytes.size() == 4) return ::Json::UInt(get(bytes, 0, 4));
    if (kind == "u64" && type == CPS_U64 && bytes.size() == 8) return ::Json::UInt64(get(bytes, 0, 8));
    if (kind == "i32" && type == CPS_I32 && bytes.size() == 4)
        return std::bit_cast<std::int32_t>(static_cast<std::uint32_t>(get(bytes, 0, 4)));
    if (kind == "i64" && type == CPS_I64 && bytes.size() == 8)
        return ::Json::Int64(std::bit_cast<std::int64_t>(get(bytes, 0, 8)));
    if (kind == "bool" && type == CPS_BOOL && bytes.size() == 1 && bytes[0] <= 1) return bytes[0] == 1;
    if (kind == "string" && type == CPS_STRING && bytes.size() <= spec.get("max_bytes", 64).asUInt()) {
        const std::string text(bytes.begin(), bytes.end());
        if (valid_utf8(text) && text.find('\0') == std::string::npos) return text;
    }
    throw std::runtime_error("TLV field violates the catalog type");
}
}  // namespace

Json normalize_record(std::span<const std::uint8_t> bytes, const Json& catalog,
                      std::string_view boot, std::int64_t wall_offset_ns) {
    if (bytes.size() != CPS_RECORD_SIZE || get(bytes, 0, 2) != CPS_ABI_MAJOR ||
        get(bytes, 2, 2) != CPS_EVENT_HEADER_SIZE)
        throw std::runtime_error("Unsupported event record");
    const auto payload_size = get(bytes, 12, 4);
    const auto flags = get(bytes, 20, 4);
    if (payload_size > CPS_PAYLOAD_SIZE || (flags & ~CPS_FLAG_METRIC) || get(bytes, 8, 4) == 0 ||
        get(bytes, 16, 4) == 0 || get(bytes, 24, 8) == 0)
        throw std::runtime_error("Malformed event header");
    const auto& provider = by_id(catalog, get(bytes, 4, 2));
    if (provider["space"] != "kernel") throw std::runtime_error("Non-kernel provider in kernel record");
    const bool metric = flags & CPS_FLAG_METRIC;
    const auto& observations = provider[metric ? "metrics" : "events"];
    const auto observation = member_name(observations, get(bytes, 6, 2));
    if (observation.empty()) throw std::runtime_error("Unknown event or metric ID");
    auto payload = bytes.subspan(CPS_EVENT_HEADER_SIZE, payload_size);
    Json fields(::Json::objectValue);
    std::set<unsigned> ids;
    while (!payload.empty()) {
        if (payload.size() < sizeof(cps_field_v1)) throw std::runtime_error("Truncated TLV");
        const auto id = get(payload, 0, 2);
        const auto length = get(payload, 4, 2);
        const auto width = (sizeof(cps_field_v1) + length + 3) & ~std::size_t{3};
        if (!id || !ids.insert(id).second || width > payload.size() || payload[3] || payload[6] || payload[7] ||
            std::any_of(payload.begin() + 8 + length, payload.begin() + width, [](auto b) { return b != 0; }))
            throw std::runtime_error("Invalid TLV bounds, duplicate ID or nonzero padding");
        const auto name = member_name(provider["fields"], id);
        if (!name.empty()) {
            const auto& declared = observations[observation]["fields"];
            if (!metric && std::find(declared.begin(), declared.end(), Json(name)) == declared.end())
                throw std::runtime_error("Field is outside event schema");
            fields[name] = decode_field(provider["fields"][name], payload[2], payload.subspan(8, length));
        }
        payload = payload.subspan(width);
    }
    if (metric && !fields.isMember("value")) throw std::runtime_error("Metric has no value");
    const auto monotonic = get(bytes, 32, 8);
    if (monotonic > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) ||
        (wall_offset_ns > 0 && monotonic > static_cast<std::uint64_t>(INT64_MAX - wall_offset_ns)))
        throw std::runtime_error("Event clock overflow");
    Json event;
    event["boot_id"] = std::string(boot);
    event["generation"] = ::Json::UInt(get(bytes, 16, 4));
    event["sequence"] = std::to_string(get(bytes, 24, 8));
    event["monotonic_ns"] = std::to_string(monotonic);
    event["timestamp"] = ::Json::Int64((static_cast<std::int64_t>(monotonic) + wall_offset_ns) / 1000000);
    event["provider"] = provider["provider"];
    event["monitor_id"] = ::Json::UInt(get(bytes, 8, 4));
    event[metric ? "metric" : "event"] = observation;
    event["fields"] = std::move(fields);
    event["source"] = "kernel";
    event["quality"] = "ok";
    return event;
}

void ioctl_checked(int fd, unsigned long op, void* arg) {
    if (::ioctl(fd, op, arg) < 0) throw std::system_error(errno, std::generic_category(), "CPS ioctl");
}

Json driver_info(const cps_info& info) {
    Json result;
    result["major"] = info.major;
    result["minor"] = info.minor;
    result["record_size"] = info.record_size;
    result["state"] = state_name(info.state);
    result["generation"] = info.generation;
    result["catalog_hash"] = hex(info.catalog_hash);
    result["digest"] = hex(info.profile_digest);
    return result;
}

KernelClient::KernelClient(bool claim, const fs::path& device)
    : fd_(::open(device.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK)) {
    if (!fd_) throw std::system_error(errno, std::generic_category(), device.string());
    const auto header = info();
    if (header.major != CPS_ABI_MAJOR || header.record_size != CPS_RECORD_SIZE ||
        header.instances > CPS_MAX_INSTANCES)
        throw std::runtime_error("Kernel ABI mismatch");
    if (claim) ioctl_checked(fd_.get(), CPS_CLAIM);
}

cps_info KernelClient::info() const {
    cps_info result{};
    ioctl_checked(fd_.get(), CPS_GET_INFO, &result);
    return result;
}

Json KernelClient::status() const {
    for (unsigned attempt = 0; attempt < 3; ++attempt) {
        const auto before = info();
        cps_stats stats{};
        ioctl_checked(fd_.get(), CPS_GET_STATS, &stats);
        Json instances(::Json::arrayValue);
        bool changing = false;
        for (unsigned i = 0; i < before.instances; ++i) {
            cps_instance_status item{};
            item.index = i;
            if (::ioctl(fd_.get(), CPS_GET_INSTANCE, &item) < 0) {
                if (errno == ENOENT) { changing = true; break; }
                throw std::system_error(errno, std::generic_category(), "CPS instance");
            }
            Json v;
            v["id"] = item.monitor_id;
            v["provider_id"] = item.provider_id;
            v["state"] = item.state == CPS_INSTANCE_ACTIVE ? "active" :
                         item.state == CPS_INSTANCE_READY ? "ready" : "unavailable";
            v["error"] = item.error;
            instances.append(std::move(v));
        }
        const auto after = info();
        if (changing || after.generation != before.generation || after.state != before.state ||
            !std::equal(std::begin(before.profile_digest), std::end(before.profile_digest),
                        std::begin(after.profile_digest)) ||
            stats.generation != after.generation || stats.state != after.state) continue;
        auto out = driver_info(after);
        out["stats"]["sequence"] = std::to_string(stats.sequence);
        out["stats"]["dropped"] = ::Json::UInt64(stats.dropped);
        out["stats"]["queued"] = stats.queued;
        out["stats"]["capacity"] = stats.capacity;
        out["instances"] = std::move(instances);
        return out;
    }
    throw std::runtime_error("Driver state is changing");
}

std::vector<cps_event_v1> KernelClient::read(int timeout_ms) const {
    pollfd watch{fd_.get(), POLLIN, 0};
    const int ready = ::poll(&watch, 1, timeout_ms);
    if (!ready || (ready < 0 && errno == EINTR)) return {};
    if (ready < 0) throw std::system_error(errno, std::generic_category(), "poll");
    std::array<cps_event_v1, 32> batch;
    const auto count = ::read(fd_.get(), batch.data(), sizeof(batch));
    if (count < 0 && (errno == EAGAIN || errno == EINTR)) return {};
    if (count <= 0) throw std::system_error(count < 0 ? errno : EPIPE, std::generic_category(), "CPS data");
    if (count % CPS_RECORD_SIZE) throw std::runtime_error("Partial CPS record");
    return {batch.begin(), batch.begin() + count / CPS_RECORD_SIZE};
}
}  // namespace cps
