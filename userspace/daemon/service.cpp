#include "service.hpp"

#include <algorithm>
#include <iostream>
#include <map>
#include <stdexcept>
#include <time.h>

namespace cps {
namespace {
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

Json verified_runtime(const fs::path& path, const Json& catalog) {
    auto runtime = parse_json(read_file(path, 512 * 1024));
    if (!runtime.isObject() || runtime["schema"] != "cps.runtime/v1" || runtime["catalog_hash"] != catalog["hash"])
        throw std::runtime_error("Runtime schema or catalog mismatch");
    const auto verified = compile(runtime["profile"], runtime["policy"], catalog);
    if (dump(verified.runtime) != dump(runtime)) throw std::runtime_error("Runtime profile digest mismatch");
    return runtime;
}

std::string boot_id() {
    auto boot = read_file("/proc/sys/kernel/random/boot_id", 64);
    if (!boot.empty() && boot.back() == '\n') boot.pop_back();
    if (boot.size() != 36) throw std::runtime_error("Invalid Linux boot ID");
    return boot;
}

std::int64_t wall_offset_ns() {
    timespec mono{}, wall{};
    if (::clock_gettime(CLOCK_MONOTONIC, &mono) < 0 || ::clock_gettime(CLOCK_REALTIME, &wall) < 0)
        throw std::runtime_error("Unable to read kernel clocks");
    return (wall.tv_sec - mono.tv_sec) * 1000000000 + wall.tv_nsec - mono.tv_nsec;
}

Json absent_driver(const std::string& detail) {
    Json driver;
    driver["state"] = "unavailable";
    driver["detail"] = detail;
    return driver;
}
}  // namespace

Service::Service(const fs::path& catalog, const fs::path& runtime, const fs::path& db)
    : catalog_(load_catalog(catalog)), runtime_(verified_runtime(runtime, catalog_)), boot_(boot_id()),
      storage_(db), samplers_(storage_, runtime_["digest"].asString(), boot_),
      monitors_(runtime_["profile"]["monitors"]), driver_(absent_driver("Ожидание драйвера")) {
    for (auto& monitor : monitors_) monitor["state"] = "unavailable";
}

Service::~Service() = default;
void Service::start() { worker_ = std::jthread([this](std::stop_token stop) { run(stop); }); }

Json Service::monitors() {
    const std::scoped_lock lock(lock_);
    return monitors_;
}

Json Service::driver() {
    const std::scoped_lock lock(lock_);
    return driver_;
}

Json Service::health() {
    const auto configuration = profile()["profile"].asString();
    const auto available = monitors();
    const bool ready = std::all_of(available.begin(), available.end(), [](const auto& monitor) {
        return !monitor["required"].asBool() || monitor["state"] == "active";
    });
    const std::scoped_lock lock(lock_);
    Json out;
    out["status"] = ready && storage_error_.empty() && !decode_errors_ && !losses_.load() ? "ok" : "degraded";
    out["profile"] = configuration;
    out["mode"] = "live";
    out["decode_errors"] = ::Json::UInt64(decode_errors_);
    out["storage"] = storage_error_.empty() ? "ok" : "degraded";
    out["storage_detail"] = storage_error_;
    out["driver"] = driver_;
    return out;
}

void Service::db_error(std::string error) {
    const std::scoped_lock lock(lock_);
    if (storage_error_ != error && !error.empty()) std::cerr << "CPS storage: " << error << '\n';
    storage_error_ = std::move(error);
}

bool Service::status(std::uint64_t id, const std::string& value) {
    const bool changed = storage_.status(id, value);
    if (changed) ++revision_;
    return changed;
}

bool Service::comment(std::uint64_t id, const std::string& text) {
    const bool changed = storage_.comment(id, text);
    if (changed) ++revision_;
    return changed;
}

void Service::ingest(const Json& event) {
    const auto matches = evaluate(event, runtime_["policy"], catalog_);
    try {
        storage_.ingest(event, matches);
        ++revision_;
    } catch (const std::exception& e) {
        db_error(e.what());
    }
}

void Service::run(std::stop_token stop) {
    const auto profile_monitors = profile()["monitors"];
    const auto offset = wall_offset_ns();
    std::unique_ptr<KernelClient> client;
    std::map<unsigned, Clock::time_point> due, last_sample;
    std::map<unsigned, Json> inventory;
    Json driver_cache = absent_driver("Драйвер ещё не опрошен");
    const auto is_kernel = [&](const Json& monitor) {
        return by_key(catalog_, monitor["provider"].asString())["space"] == "kernel";
    };
    const bool expects_kernel = std::any_of(profile_monitors.begin(), profile_monitors.end(), is_kernel);
    auto check_driver = Clock::time_point::min(), check_inventory = check_driver, check_retention = check_driver;
    std::uint64_t previous_sequence = 0, previous_drops = 0;
    unsigned previous_generation = 0;
    auto states = monitors();
    while (!stop.stop_requested()) {
        const auto now = Clock::now();
        if (now >= check_driver) {
            check_driver = now + 1s;
            if (expects_kernel) {
                try {
                    if (!client) client = std::make_unique<KernelClient>(true);
                    driver_cache = client->status();
                    if (driver_cache["catalog_hash"] != catalog_["hash"] ||
                        driver_cache["digest"] != runtime_["digest"]) {
                        client.reset();
                        driver_cache["state"] = "mismatch";
                        driver_cache["detail"] = "Драйвер использует другой каталог или профиль";
                    } else {
                        const auto generation = driver_cache["generation"].asUInt();
                        const auto drop = driver_cache["stats"]["dropped"].asUInt64();
                        if (generation != previous_generation || drop < previous_drops) {
                            previous_generation = generation;
                            previous_drops = previous_sequence = 0;
                            check_inventory = Clock::time_point::min();
                        }
                        if (drop > previous_drops) {
                            losses_ += drop - previous_drops;
                            previous_drops = drop;
                            check_inventory = Clock::time_point::min();
                        }
                    }
                } catch (const std::exception& e) {
                    client.reset();
                    driver_cache = absent_driver(e.what());
                }
            } else {
                driver_cache = absent_driver("В профиле отсутствуют источники ядра");
            }
        }

        const bool rescan = now >= check_inventory;
        if (rescan) check_inventory = now + 5s;
        for (auto& monitor : states) {
            if (!is_kernel(monitor)) continue;
            const auto id = monitor["id"].asUInt();
            monitor["state"] = "unavailable";
            monitor["detail"] = driver_cache.get("detail", "Экземпляр отсутствует в драйвере");
            if (client)
                for (const auto& inst : driver_cache["instances"]) {
                    if (inst["id"].asUInt() != id) continue;
                    monitor["state"] = inst["state"];
                    monitor["detail"] = inst["error"].asInt() ? "Код ошибки ядра: " +
                        std::to_string(inst["error"].asInt()) : "";
                }
            if (rescan && monitor["state"] == "active") {
                const auto snapshot = samplers_.inventory(monitor);
                if (snapshot.isNull()) inventory.erase(id);
                else inventory[id] = snapshot;
            }
            if (monitor["state"] == "active" && inventory.contains(id)) monitor["inventory"] = inventory.at(id);
            else monitor.removeMember("inventory");
        }
        const auto changed = samplers_.pending_integrity();
        for (auto& monitor : states) {
            if (is_kernel(monitor)) continue;
            const auto id = monitor["id"].asUInt();
            const auto event_pending = std::find(changed.begin(), changed.end(), id) != changed.end();
            if (event_pending) due[id] = std::min(due[id], last_sample[id] + 250ms);
            if (now < due[id]) continue;
            due[id] = now + std::chrono::milliseconds(monitor["interval_ms"].asUInt());
            last_sample[id] = now;
            try {
                const auto result = samplers_.sample(monitor);
                monitor["state"] = result.state;
                monitor["detail"] = result.detail;
                monitor["snapshot"] = result.snapshot;
                for (const auto& event : result.events) ingest(event);
            } catch (const std::exception& e) {
                monitor["state"] = "unavailable";
                monitor["detail"] = e.what();
            }
        }
        {
            const std::scoped_lock lock(lock_);
            if (driver_ != driver_cache || monitors_ != states) {
                driver_ = driver_cache;
                monitors_ = states;
                ++revision_;
            }
        }
        if (now >= check_retention) {
            check_retention = now + 5min;
            try { storage_.prune(wall_ms()); db_error({}); }
            catch (const std::exception& e) { db_error(e.what()); }
        }
        if (client && driver_cache["state"] == "running") {
            try {
                for (const auto& record : client->read(100)) {
                    const auto* bytes = reinterpret_cast<const std::uint8_t*>(&record);
                    Json event;
                    try {
                        event = normalize_record({bytes, sizeof(record)}, catalog_, boot_, offset);
                        if (event["generation"].asUInt() != previous_generation)
                            throw std::runtime_error("Event from another activation");
                        const auto match = std::find_if(profile_monitors.begin(), profile_monitors.end(), [&](const Json& m) {
                            return event["provider"] == m["provider"] &&
                                   event["monitor_id"].asUInt() == m["id"].asUInt();
                        });
                        if (match == profile_monitors.end()) throw std::runtime_error("Event source outside the profile");
                        const auto& allowed = (*match)[event.isMember("metric") ? "metrics" : "events"];
                        const auto& name = event[event.isMember("metric") ? "metric" : "event"];
                        if (std::find(allowed.begin(), allowed.end(), name) == allowed.end())
                            throw std::runtime_error("Event observation outside the profile");
                        const auto sequence = std::stoull(event["sequence"].asString());
                        if (previous_sequence && sequence > previous_sequence + 1) {
                            event["sequence_gap"] = ::Json::UInt64(sequence - previous_sequence - 1);
                            check_inventory = Clock::time_point::min();
                        }
                        previous_sequence = sequence;
                    } catch (const std::exception& e) {
                        {
                            const std::scoped_lock lock(lock_);
                            if (++decode_errors_ == 1) std::cerr << "CPS record rejected: " << e.what() << '\n';
                        }
                        ++revision_;
                        continue;
                    }
                    ingest(event);
                }
            } catch (const std::exception&) {
                client.reset();
                check_driver = Clock::time_point::min();
            }
        } else {
            std::this_thread::sleep_for(100ms);
        }
    }
}
}  // namespace cps
