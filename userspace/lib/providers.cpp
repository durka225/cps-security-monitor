#include "providers.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <fstream>
#include <iterator>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <utility>
#include <dirent.h>
#include <fcntl.h>
#include <linux/media.h>
#include <linux/openat2.h>
#include <openssl/evp.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace cps {
namespace {
std::string line(const fs::path& path) {
    std::ifstream input(path);
    std::string text;
    std::getline(input, text);
    return text;
}

std::optional<std::uint64_t> integer(std::string_view text, int base = 10) {
    if (text.starts_with("0x")) { text.remove_prefix(2); base = 16; }
    std::uint64_t value;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value, base);
    if (error == std::errc{} && end == text.data() + text.size()) return value;
    return {};
}

bool includes(const Json& array, const std::string& value) {
    return std::find(array.begin(), array.end(), Json(value)) != array.end();
}

Fd open_components(std::string_view path, int flags) {
    if (!path.starts_with('/')) {
        errno = EINVAL;
        return Fd{};
    }
    const auto last = path.find_last_not_of('/');
    if (last == std::string_view::npos) return Fd(::open("/", flags | O_DIRECTORY));
    const auto relative = fs::path(path.substr(0, last + 1)).relative_path();
    Fd parent(::open("/", O_PATH | O_DIRECTORY | O_CLOEXEC));
    if (!parent) return Fd{};
    for (auto part = relative.begin(); part != relative.end(); ++part) {
        if (*part == "." || *part == "..") {
            errno = EINVAL;
            return Fd{};
        }
        if (std::next(part) == relative.end()) return Fd(::openat(parent.get(), part->c_str(), flags));
        Fd next(::openat(parent.get(), part->c_str(), O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
        if (!next) return Fd{};
        parent = std::move(next);
    }
    errno = EINVAL;
    return Fd{};
}

Fd safe_open(const std::string& path, int flags) {
    flags |= O_CLOEXEC | O_NOFOLLOW | ((flags & O_PATH) ? 0 : O_NONBLOCK);
    const open_how how{.flags = static_cast<__u64>(flags), .mode = 0,
                       .resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS};
    Fd fd(static_cast<int>(::syscall(SYS_openat2, AT_FDCWD, path.c_str(), &how, sizeof(how))));
    // systemd's RestrictSUIDSGID can leave openat2 unavailable.
    if (!fd && errno == ENOSYS) fd = open_components(path, flags);
    if (fd && (flags & O_PATH)) {
        struct stat info{};
        if (::fstat(fd.get(), &info) < 0) return Fd{};
        if (S_ISLNK(info.st_mode)) {
            errno = ELOOP;
            return Fd{};
        }
    }
    return fd;
}

Json event_for(const Json& monitor, const std::string& boot, std::string_view kind,
               const std::string& name, Json fields, bool valid = true) {
    Json event;
    event["timestamp"] = ::Json::Int64(wall_ms());
    event["generation"] = 0;
    event["sequence"] = ::Json::nullValue;
    event["boot_id"] = boot;
    event["monitor_id"] = monitor["id"];
    event["provider"] = monitor["provider"];
    event[std::string(kind)] = name;
    event["fields"] = std::move(fields);
    event["source"] = "userspace";
    event["quality"] = valid ? "ok" : "unavailable";
    return event;
}

std::optional<std::string> file_hash(int fd, const struct stat& before, size_t& budget) {
    const auto ctx = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) return {};
    std::array<unsigned char, 16384> data;
    for (;;) {
        const auto count = ::read(fd, data.data(), data.size());
        if (count < 0 && errno == EINTR) continue;
        if (count < 0 || static_cast<size_t>(count) > budget) return {};
        if (!count) break;
        budget -= count;
        if (EVP_DigestUpdate(ctx.get(), data.data(), count) != 1) return {};
    }
    struct stat after{};
    if (::fstat(fd, &after) < 0 || before.st_size != after.st_size ||
        before.st_mtim.tv_sec != after.st_mtim.tv_sec || before.st_mtim.tv_nsec != after.st_mtim.tv_nsec ||
        before.st_ctim.tv_sec != after.st_ctim.tv_sec || before.st_ctim.tv_nsec != after.st_ctim.tv_nsec)
        return {};
    std::array<unsigned char, 32> bytes{};
    unsigned size;
    if (EVP_DigestFinal_ex(ctx.get(), bytes.data(), &size) != 1 || size != bytes.size()) return {};
    return hex(bytes);
}

struct Scan {
    Json files = Json(::Json::objectValue);
    unsigned missing = 0, entries = 0;
    size_t budget = 32 * 1024 * 1024;
    bool complete = true;

    void visit(int fd, const std::string& path, unsigned depth) {
        struct stat info{};
        if (++entries > 1024 || depth > 12 || path.size() > 4096 || ::fstat(fd, &info) < 0) {
            complete = false;
            return;
        }
        if (S_ISDIR(info.st_mode)) {
            const int copy = ::fcntl(fd, F_DUPFD_CLOEXEC, 0);
            if (copy < 0) { complete = false; return; }
            DIR* raw = ::fdopendir(copy);
            if (!raw) { ::close(copy); complete = false; return; }
            const auto closer = [](DIR* d) { ::closedir(d); };
            const std::unique_ptr<DIR, decltype(closer)> dir(raw, closer);
            while (entries <= 1024) {
                errno = 0;
                const auto* entry = ::readdir(raw);
                if (!entry) {
                    if (errno) complete = false;
                    break;
                }
                std::string name(entry->d_name);
                if (name == "." || name == "..") continue;
                struct stat child_info{};
                if (::fstatat(fd, name.c_str(), &child_info, AT_SYMLINK_NOFOLLOW) < 0) {
                    complete = false;
                    continue;
                }
                if (!S_ISREG(child_info.st_mode) && !S_ISDIR(child_info.st_mode)) {
                    if (++entries > 1024) complete = false;
                    continue;
                }
                const Fd child(::openat(fd, name.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
                if (!child) { complete = false; continue; }
                visit(child.get(), path + "/" + name, depth + 1);
            }
        } else if (S_ISREG(info.st_mode) && info.st_size >= 0 &&
                   static_cast<std::uint64_t>(info.st_size) <= 8 * 1024 * 1024 && valid_utf8(path)) {
            const auto hash = file_hash(fd, info, budget);
            if (!hash) { complete = false; return; }
            files[path] = *hash;
        } else {
            complete = false;
        }
    }
};

std::optional<bool> efi_secure_boot() {
    constexpr auto variable = "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c";
    std::ifstream input(variable, std::ios::binary);
    std::array<unsigned char, 5> bytes{};
    input.read(reinterpret_cast<char*>(bytes.data()), bytes.size());
    if (!input || input.peek() != EOF || bytes[4] > 1) return {};
    return bytes[4] == 1;
}

enum class Crypt { unknown, plain, luks, other, mixed };

Crypt inspect_block(const fs::path& node, std::set<fs::path>& parents, unsigned depth) {
    std::error_code ec;
    const auto resolved = fs::canonical(node, ec);
    if (ec || depth > 12 || !parents.insert(resolved).second) return Crypt::unknown;
    struct Restore {
        std::set<fs::path>& set;
        const fs::path& path;
        ~Restore() { set.erase(path); }
    } restore{parents, resolved};
    const auto uuid = line(resolved / "dm/uuid");
    if (uuid.starts_with("CRYPT-LUKS1-") || uuid.starts_with("CRYPT-LUKS2-")) return Crypt::luks;
    if (uuid.starts_with("CRYPT-")) return Crypt::other;
    if (fs::exists(resolved / "partition", ec)) return inspect_block(resolved.parent_path(), parents, depth + 1);
    fs::directory_iterator entries(resolved / "slaves", ec), end;
    if (ec) return Crypt::unknown;
    std::optional<Crypt> found;
    for (; entries != end && !ec; entries.increment(ec)) {
        const auto child = inspect_block(entries->path(), parents, depth + 1);
        if (child == Crypt::unknown) return child;
        if (found && *found != child) found = Crypt::mixed;
        else found = child;
    }
    if (ec) return Crypt::unknown;
    if (found) return *found;
    if (!uuid.empty() || resolved.string().find("/virtual/") != std::string::npos) return Crypt::unknown;
    return Crypt::plain;
}

std::string root_status() {
    std::ifstream mounts("/proc/self/mountinfo");
    for (std::string text; std::getline(mounts, text);) {
        std::istringstream fields(text);
        std::string one, parent, device, root, mountpoint;
        fields >> one >> parent >> device >> root >> mountpoint;
        if (mountpoint != "/") continue;
        std::string type;
        while (fields >> one) if (one == "-") { fields >> type; break; }
        if (type != "ext4" && type != "ext3" && type != "ext2" && type != "xfs" && type != "f2fs")
            return "unknown";
        if (device.find_first_not_of("0123456789:") != std::string::npos) return "unknown";
        std::set<fs::path> chain;
        switch (inspect_block(fs::path("/sys/dev/block") / device, chain, 0)) {
        case Crypt::luks: return "enabled";
        case Crypt::plain: return "disabled";
        case Crypt::other: return "other_dm_crypt";
        case Crypt::mixed: return "mixed";
        default: return "unknown";
        }
    }
    return "unknown";
}

std::optional<unsigned> tcp_ports() {
    std::set<std::string> ports;
    for (const auto* path : {"/proc/net/tcp", "/proc/net/tcp6"}) {
        std::ifstream table(path);
        if (!table) {
            if (std::string_view(path).ends_with("tcp6") && !fs::exists(path)) continue;
            return {};
        }
        std::string row;
        std::getline(table, row);
        unsigned lines = 0;
        while (std::getline(table, row)) {
            if (++lines > 65536) return {};
            std::istringstream fields(row);
            std::string slot, local, remote, state;
            fields >> slot >> local >> remote >> state;
            const auto colon = local.rfind(':');
            if (state == "0A" && colon != std::string::npos) ports.insert(local.substr(colon + 1));
        }
    }
    return ports.size();
}

struct CpuTicks { std::uint64_t total = 0, idle = 0; };

Json system_metrics(std::optional<CpuTicks>& previous) {
    Json metrics(::Json::objectValue);
    std::istringstream stat(line("/proc/stat"));
    std::string label;
    std::array<std::uint64_t, 8> ticks{};
    if (stat >> label && label == "cpu" &&
        stat >> ticks[0] >> ticks[1] >> ticks[2] >> ticks[3] >> ticks[4] >> ticks[5] >> ticks[6] >> ticks[7]) {
        CpuTicks current;
        for (auto v : ticks) current.total += v;
        current.idle = ticks[3] + ticks[4];
        if (previous && current.total > previous->total && current.idle >= previous->idle) {
            const auto fraction = static_cast<double>(current.idle - previous->idle) /
                                  static_cast<double>(current.total - previous->total);
            metrics["cpu_percent"] = 100.0 * std::clamp(1.0 - fraction, 0.0, 1.0);
        }
        previous = current;
    }
    std::ifstream mem("/proc/meminfo");
    std::optional<std::uint64_t> total, available;
    for (std::string text; std::getline(mem, text);) {
        std::istringstream fields(text);
        std::uint64_t kb;
        if (fields >> label >> kb) {
            if (label == "MemTotal:") total = kb;
            if (label == "MemAvailable:") available = kb;
        }
    }
    if (total && available && *total >= *available) {
        metrics["ram_bytes"] = ::Json::UInt64((*total - *available) * 1024);
        metrics["ram_total_bytes"] = ::Json::UInt64(*total * 1024);
    }
    for (int zone = 0; zone < 32; ++zone) {
        const auto base = fs::path("/sys/class/thermal") / ("thermal_zone" + std::to_string(zone));
        const auto type = line(base / "type");
        if (type.find("cpu") == std::string::npos && type != "x86_pkg_temp") continue;
        if (auto t = integer(line(base / "temp")); t && *t <= 160000) {
            metrics["temperature_c"] = static_cast<double>(*t) / 1000;
            break;
        }
    }
    struct statvfs disk{};
    if (::statvfs("/", &disk) == 0 && disk.f_blocks)
        metrics["storage_percent"] = 100.0 * (1.0 - static_cast<double>(disk.f_bavail) / disk.f_blocks);
    if (auto taint = integer(line("/proc/sys/kernel/tainted"))) metrics["kernel_taint"] = ::Json::UInt64(*taint);
    if (auto ports = tcp_ports()) metrics["ports"] = *ports;
    return metrics;
}

template <typename T>
__u64 pointer(const std::vector<T>& data) {
    return reinterpret_cast<std::uintptr_t>(data.data());
}

Json media_snapshot(const std::string& path) {
    const auto fd = safe_open(path, O_RDONLY);
    if (!fd) return {};
    struct stat info{};
    if (::fstat(fd.get(), &info) < 0 || !S_ISCHR(info.st_mode)) return {};
    media_v2_topology topology{};
    if (::ioctl(fd.get(), MEDIA_IOC_G_TOPOLOGY, &topology) < 0 || topology.num_entities > 1024 ||
        topology.num_links > 4096 || topology.num_pads > 4096 || topology.num_interfaces > 1024) return {};
    std::vector<media_v2_entity> entities(topology.num_entities);
    std::vector<media_v2_link> links(topology.num_links);
    std::vector<media_v2_pad> pads(topology.num_pads);
    std::vector<media_v2_interface> interfaces(topology.num_interfaces);
    const auto version = topology.topology_version;
    topology.ptr_entities = pointer(entities);
    topology.ptr_links = pointer(links);
    topology.ptr_pads = pointer(pads);
    topology.ptr_interfaces = pointer(interfaces);
    if (::ioctl(fd.get(), MEDIA_IOC_G_TOPOLOGY, &topology) < 0 || topology.topology_version != version ||
        topology.num_entities != entities.size() || topology.num_links != links.size()) return {};
    Json result;
    result["name"] = fs::path(path).filename().string();
    result["entities"] = topology.num_entities;
    result["links"] = topology.num_links;
    result["version"] = std::to_string(version);
    Json entity_list(::Json::arrayValue);
    for (const auto& entity : entities) {
        const std::string name(entity.name, strnlen(entity.name, sizeof(entity.name)));
        if (!valid_utf8(name)) continue;
        Json entry;
        entry["id"] = ::Json::UInt(entity.id);
        entry["name"] = name;
        entry["function"] = ::Json::UInt(entity.function);
        entity_list.append(std::move(entry));
    }
    result["entity_list"] = std::move(entity_list);
    Json link_list(::Json::arrayValue);
    for (const auto& link : links) {
        Json entry;
        entry["source"] = ::Json::UInt(link.source_id);
        entry["sink"] = ::Json::UInt(link.sink_id);
        entry["flags"] = ::Json::UInt(link.flags);
        link_list.append(std::move(entry));
    }
    result["link_list"] = std::move(link_list);
    return result;
}

Json bus_inventory(const Json& monitor) {
    const auto provider = monitor["provider"].asString();
    const auto& select = monitor["select"];
    Json items(::Json::arrayValue);
    fs::path base;
    if (provider == "pci.device") base = "/sys/bus/pci/devices";
    else if (provider == "usb.device") base = "/sys/bus/usb/devices";
    else if (provider == "i2c.device") base = "/sys/bus/i2c/devices";
    else if (provider == "spi.device") base = "/sys/bus/spi/devices";
    else if (provider == "platform.device") base = "/sys/bus/platform/devices";
    else if (provider == "kernel.module") {
        std::ifstream input("/proc/modules");
        if (!input) return {};
        for (std::string row; items.size() < 512 && std::getline(input, row);) {
            Json entry;
            entry["name"] = row.substr(0, row.find(' '));
            items.append(std::move(entry));
        }
        return items;
    } else {
        return {};
    }
    std::error_code ec;
    fs::directory_iterator entries(base, ec), end;
    if (ec) return {};
    unsigned seen = 0;
    const auto filter = [&](const char* key, std::uint64_t val) {
        const auto& configured = select[key];
        if (configured.isArray())
            return std::any_of(configured.begin(), configured.end(), [&](const Json& v) { return v.asUInt64() == val; });
        return configured.isNull() || configured == "*" || configured.asUInt64() == val;
    };
    for (; entries != end && !ec && seen++ < 4096 && items.size() < 512; entries.increment(ec)) {
        const auto path = entries->path();
        const auto name = path.filename().string();
        if (!valid_utf8(name)) continue;
        Json item;
        item["name"] = name;
        auto fill = [&](const char* key, const char* file, int radix = 10) {
            if (auto n = integer(line(path / file), radix)) item[key] = ::Json::UInt64(*n);
        };
        if (provider == "pci.device") {
            if (name.size() < 7) continue;
            const auto bus = integer(std::string_view(name).substr(5, 2), 16);
            if (!bus || !filter("bus", *bus)) continue;
            item["bus"] = ::Json::UInt64(*bus);
            fill("vendor", "vendor");
            fill("device", "device");
            fill("cls", "class");
            const auto width = line(path / "current_link_width");
            const auto speed = line(path / "current_link_speed");
            if (!width.empty()) item["link_width"] = width;
            if (!speed.empty()) item["link_speed"] = speed;
        } else if (provider == "usb.device") {
            const auto bus = integer(line(path / "busnum"));
            if (!bus || !filter("bus", *bus)) continue;
            item["bus"] = ::Json::UInt64(*bus);
            fill("vendor", "idVendor", 16);
            fill("device", "idProduct", 16);
            fill("cls", "bDeviceClass", 16);
        } else if (provider == "i2c.device") {
            const auto separator = name.find('-');
            if (separator == std::string::npos) continue;
            const auto adapter = integer(std::string_view(name).substr(0, separator));
            const auto addr = integer(std::string_view(name).substr(separator + 1), 16);
            if (!adapter || !addr || !filter("adapter", *adapter) || !filter("address", *addr & 0x3ff)) continue;
            item["adapter"] = ::Json::UInt64(*adapter);
            item["address"] = ::Json::UInt64(*addr & 0x3ff);
        } else if (provider == "spi.device") {
            const auto dot = name.find('.');
            if (!name.starts_with("spi") || dot == std::string::npos) continue;
            const auto bus = integer(std::string_view(name).substr(3, dot - 3));
            const auto cs = integer(std::string_view(name).substr(dot + 1));
            if (!bus || !cs || !filter("bus", *bus)) continue;
            item["bus"] = ::Json::UInt64(*bus);
            item["chip_select"] = ::Json::UInt64(*cs);
        } else {
            std::error_code link_error;
            const auto driver = fs::read_symlink(path / "driver", link_error);
            if (!link_error && valid_utf8(driver.filename().string())) item["driver"] = driver.filename().string();
        }
        items.append(std::move(item));
    }
    return ec ? Json{} : items;
}
}  // namespace

struct Samplers::Impl {
    Storage& storage;
    std::string digest, boot;
    Fd notify{::inotify_init1(IN_NONBLOCK | IN_CLOEXEC)};
    std::map<int, std::set<unsigned>> watches;
    std::map<unsigned, Json> current_files, media, status_metrics;
    std::map<unsigned, std::optional<CpuTicks>> cpu;

    Impl(Storage& db, std::string d, std::string b) : storage(db), digest(std::move(d)), boot(std::move(b)) {}

    void watch(unsigned id, const std::string& path) {
        if (!notify || path.empty()) return;
        const auto target = safe_open(path, O_PATH);
        if (!target) return;
        const auto anchored = "/proc/self/fd/" + std::to_string(target.get());
        const int wd = ::inotify_add_watch(notify.get(), anchored.c_str(),
            IN_MODIFY | IN_CLOSE_WRITE | IN_ATTRIB | IN_MOVE | IN_DELETE | IN_CREATE | IN_DELETE_SELF | IN_MOVE_SELF);
        if (wd >= 0) watches[wd].insert(id);
    }
};

Samplers::Samplers(Storage& storage, std::string digest, std::string boot_id)
    : data_(std::make_unique<Impl>(storage, std::move(digest), std::move(boot_id))) {}
Samplers::~Samplers() = default;

std::vector<unsigned> Samplers::pending_integrity() {
    std::set<unsigned> ids;
    alignas(inotify_event) std::array<char, 8192> records;
    if (!data_->notify) return {};
    for (unsigned batch = 0; batch < 4; ++batch) {
        const auto bytes = ::read(data_->notify.get(), records.data(), records.size());
        if (bytes <= 0) break;
        for (size_t cursor = 0; cursor < static_cast<size_t>(bytes);) {
            const auto* record = reinterpret_cast<const inotify_event*>(records.data() + cursor);
            cursor += sizeof(inotify_event) + record->len;
            if (record->mask & IN_Q_OVERFLOW) {
                for (const auto& [id, _] : data_->current_files) ids.insert(id);
            } else if (auto hit = data_->watches.find(record->wd); hit != data_->watches.end()) {
                ids.insert(hit->second.begin(), hit->second.end());
                if (record->mask & IN_IGNORED) data_->watches.erase(hit);
            }
        }
    }
    return {ids.begin(), ids.end()};
}

Json Samplers::inventory(const Json& monitor) { return bus_inventory(monitor); }

Observation Samplers::sample(const Json& monitor) {
    Observation out;
    const auto provider = monitor["provider"].asString();
    const auto id = monitor["id"].asUInt();
    const auto emit = [&](const char* kind, const std::string& name, Json value, bool valid = true) {
        out.events.append(event_for(monitor, data_->boot, kind, name, std::move(value), valid));
    };
    if (provider == "fs.integrity") {
        Scan scan;
        auto paths = monitor["select"]["paths"];
        if (!paths.isArray()) { paths = Json(::Json::arrayValue); paths.append(monitor["select"]["paths"]); }
        for (const auto& selected : paths) {
            const auto path = selected.asString();
            data_->watch(id, fs::path(path).parent_path().string());
            const auto fd = safe_open(path, O_RDONLY);
            if (fd) {
                data_->watch(id, path);
                scan.visit(fd.get(), path, 0);
            } else if (errno == ENOENT) {
                ++scan.missing;
            } else {
                scan.complete = false;
            }
        }
        out.snapshot["files"] = scan.files.size();
        out.snapshot["missing_paths"] = scan.missing;
        out.snapshot["inotify"] = static_cast<bool>(data_->notify);
        if (!scan.complete) {
            out.state = "unavailable";
            out.detail = "Снимок неполон: права, тип файла или лимит чтения";
            return out;
        }
        auto baseline = data_->storage.baseline(data_->digest, id);
        if (!baseline) {
            if (scan.missing || scan.files.empty()) {
                out.state = "unavailable";
                out.detail = "Нужен полный исходный снимок файлов";
                return out;
            }
            data_->storage.save_baseline(data_->digest, id, scan.files);
            baseline = scan.files;
        }
        const auto last = data_->current_files.find(id);
        const auto& before = last == data_->current_files.end() ? *baseline : last->second;
        unsigned differences = 0;
        const auto& after = std::as_const(scan.files);
        const auto& original = std::as_const(*baseline);
        for (const auto& name : after.getMemberNames()) {
            if (after[name] == original[name]) continue;
            ++differences;
            if (before[name] == after[name]) continue;
            const std::string event = original.isMember(name) ? "modified" : "created";
            if (!includes(monitor["events"], event)) continue;
            Json fields;
            fields["path"] = name;
            fields["sha256"] = after[name];
            emit("event", event, std::move(fields));
        }
        for (const auto& name : original.getMemberNames())
            if (!after.isMember(name)) ++differences;
        for (const auto& name : before.getMemberNames())
            if (!after.isMember(name) && includes(monitor["events"], "deleted")) {
                Json fields;
                fields["path"] = name;
                fields["sha256"] = before[name];
                emit("event", "deleted", std::move(fields));
            }
        data_->current_files[id] = std::move(scan.files);
        out.snapshot["differences"] = differences;
    } else if (provider == "media.topology") {
        const auto path = monitor["select"].get("device", "/dev/media0").asString();
        out.snapshot = media_snapshot(path);
        if (out.snapshot.isNull()) {
            out.state = "unavailable";
            out.detail = "Media Controller отсутствует или недоступен";
        } else {
            const auto prev = data_->media.find(id);
            if (prev != data_->media.end() && prev->second != out.snapshot && includes(monitor["events"], "topology_changed")) {
                Json fields;
                for (const auto* key : {"name", "entities", "links"}) fields[key] = out.snapshot[key];
                emit("event", "topology_changed", std::move(fields));
            }
            data_->media[id] = out.snapshot;
        }
    } else if (provider == "security.boot" || provider == "storage.rootfs") {
        std::string status;
        if (provider == "security.boot") {
            const auto secure = efi_secure_boot();
            status = secure ? (*secure ? "enabled" : "disabled") : "unknown";
        } else {
            status = root_status();
        }
        const bool valid = status != "unknown";
        out.snapshot["status"] = status;
        out.state = valid ? "active" : "unavailable";
        if (!valid) out.detail = "Источник состояния недоступен на этой платформе";
        if (data_->status_metrics[id] != status && includes(monitor["metrics"], "status")) {
            Json fields;
            fields["value"] = status;
            emit("metric", "status", std::move(fields), valid);
            data_->status_metrics[id] = status;
        }
    } else if (provider == "system.metrics") {
        out.snapshot = system_metrics(data_->cpu[id]);
        for (const auto& selected : monitor["metrics"]) {
            const auto key = selected.asString();
            Json fields;
            fields["value"] = out.snapshot.get(key, Json{});
            const bool valid = !fields["value"].isNull();
            emit("metric", key, std::move(fields), valid);
        }
        if (out.snapshot.empty()) out.state = "unavailable";
    } else {
        out.state = "unavailable";
        out.detail = "Обработчик источника не установлен";
    }
    return out;
}
}  // namespace cps
