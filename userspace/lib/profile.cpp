#include "cps.hpp"

#include <algorithm>
#include <initializer_list>
#include <limits>
#include <regex>
#include <set>
#include <stdexcept>
#include <utility>

namespace cps {
namespace {
void require(bool ok, const std::string& message) {
    if (!ok) throw std::runtime_error(message);
}

void keys(const Json& value, std::initializer_list<std::string_view> allowed, const std::string& context) {
    require(value.isObject(), context + " must be a mapping");
    for (const auto& key : value.getMemberNames())
        require(std::find(allowed.begin(), allowed.end(), key) != allowed.end(), context + ": unknown key " + key);
}

bool integer(const Json& value) {
    return value.type() == ::Json::intValue || value.type() == ::Json::uintValue;
}

unsigned number(const Json& value, unsigned min, unsigned max, const std::string& name) {
    require(integer(value) && value.isUInt() && value.asUInt() >= min && value.asUInt() <= max,
            name + " is outside its integer range");
    return value.asUInt();
}

std::string string(const Json& value, size_t max, const std::string& name) {
    require(value.isString() && !value.asString().empty() && value.asString().size() <= max &&
            valid_utf8(value.asString()) && value.asString().find('\0') == std::string::npos,
            name + " must be a nonempty string within its size limit");
    return value.asString();
}

void put(Bytes& bytes, std::uint64_t value, unsigned length) {
    for (unsigned i = 0; i < length; ++i) bytes.push_back(static_cast<std::uint8_t>(value >> (i * 8)));
}

void put_hash(Bytes& bytes, const std::string& hash) {
    require(hash.size() == 64 && hash.find_first_not_of("0123456789abcdef") == std::string::npos, "Malformed hash");
    for (size_t i = 0; i < hash.size(); i += 2)
        bytes.push_back(static_cast<std::uint8_t>(std::stoul(hash.substr(i, 2), nullptr, 16)));
}

std::uint32_t observations(const Json& selection, const Json& manifest, const std::string& context) {
    require(selection.isArray() && selection.size() > 0 && selection.size() <= 32, context + ": expected 1–32 entries");
    std::uint32_t mask = 0;
    for (const auto& item : selection) {
        const auto name = string(item, 64, context);
        require(manifest.isMember(name), context + ": unknown observation " + name);
        const auto bit = std::uint32_t{1} << (manifest[name]["id"].asUInt() - 1);
        require(!(mask & bit), context + ": duplicate observation " + name);
        mask |= bit;
    }
    return mask;
}

Bytes selectors(const Json& values, const Json& provider) {
    require(values.isObject(), "select must be a mapping");
    const auto& declared = provider["selectors"];
    std::vector<std::pair<unsigned, Bytes>> encoded;
    for (const auto& key : values.getMemberNames()) {
        require(declared.isMember(key), "unknown selector: " + key);
        const auto& spec = declared[key];
        const auto& value = values[key];
        if (value == "*" && spec.get("wildcard", false).asBool()) continue;
        auto list = value;
        if (!list.isArray()) {
            list = Json(::Json::arrayValue);
            list.append(value);
        } else {
            require(spec.get("list", false).asBool(), key + " does not accept a list");
        }
        require(list.size() > 0 && list.size() <= 32, key + ": expected 1–32 entries");
        std::set<std::string> unique;
        Bytes fields;
        for (const auto& one : list) {
            require(unique.insert(dump(one)).second, key + ": duplicate selector value");
            const auto type = spec["type"].asString();
            if (type == "path") {
                const auto path_text = string(one, spec.get("max_bytes", 4096).asUInt(), key);
                const fs::path path(path_text);
                require(path.is_absolute() && path != "/" &&
                        std::none_of(path.begin(), path.end(), [](const auto& part) { return part == ".." || part == "."; }),
                        key + " requires an absolute path without . or ..");
                if (spec.isMember("pattern"))
                    require(std::regex_match(path_text, std::regex(spec["pattern"].asString())), key + ": path rejected");
                continue;
            }
            const auto id = spec["id"].asUInt();
            const auto& field = provider["fields"][spec["field"].asString()];
            const bool short_value = field["type"] == "u16";
            unsigned n;
            if (type == "enum") {
                const auto name = string(one, 64, key);
                require(spec["values"].isMember(name), key + ": unknown enum value " + name);
                n = spec["values"][name].asUInt();
            } else {
                n = number(one, spec.get("min", 0).asUInt(),
                           spec.get("max", short_value ? 65535u : std::numeric_limits<unsigned>::max()).asUInt(), key);
            }
            put(fields, id, 2);
            put(fields, short_value ? CPS_U16 : CPS_U32, 1);
            put(fields, 0, 1);
            put(fields, short_value ? 2 : 4, 2);
            put(fields, 0, 2);
            put(fields, n, 4);
        }
        encoded.emplace_back(spec["id"].asUInt(), std::move(fields));
    }
    std::ranges::sort(encoded, {}, &std::pair<unsigned, Bytes>::first);
    Bytes result;
    for (const auto& [id, bytes] : encoded) result.insert(result.end(), bytes.begin(), bytes.end());
    return result;
}

bool typed(const Json& value, const std::string& type) {
    if (type == "string") return value.isString() && valid_utf8(value.asString());
    if (type == "bool") return value.isBool();
    if (type == "number") return value.isNumeric();
    if (!integer(value)) return false;
    if (type == "u16") return value.isUInt() && value.asUInt() <= 65535;
    if (type == "u32") return value.isUInt();
    if (type == "u64") return value.isUInt64();
    if (type == "i32") return value.isInt();
    return type == "i64" && value.isInt64();
}

void policy_check(const Json& policy, const Json& catalog, const Json& monitors, std::vector<std::string>& warnings) {
    keys(policy, {"schema", "rules", "trusted"}, "policy");
    require(policy["schema"] == "cps.policy/v1" && policy["rules"].isArray() &&
            policy["rules"].size() <= 64, "Invalid policy schema or rules");
    const auto trust = policy.get("trusted", Json(::Json::objectValue));
    require(trust.isObject() && trust.size() <= 32, "trusted must be a mapping with at most 32 sets");
    for (const auto& name : trust.getMemberNames()) {
        require(!name.empty() && name.size() <= 64 && trust[name].isArray() && trust[name].size() <= 32,
                "Invalid trusted set " + name);
    }
    std::set<std::string> ids;
    const std::set<std::string> severities = {"info", "low", "medium", "high", "critical"};
    const std::set<std::string> operators = {"eq", "ne", "gt", "gte", "lt", "lte", "in", "not_in", "exists",
                                             "trusted", "not_trusted"};
    for (const auto& rule : policy["rules"]) {
        keys(rule, {"id", "match", "severity", "title", "dedup_ms"}, "rule");
        const auto id = string(rule["id"], 64, "rule.id");
        require(ids.insert(id).second, "Duplicate rule " + id);
        string(rule["title"], 256, id + ".title");
        require(severities.contains(string(rule["severity"], 10, id + ".severity")), id + ": invalid severity");
        number(rule["dedup_ms"], 0, 86400000, id + ".dedup_ms");
        const auto& match = rule["match"];
        keys(match, {"provider", "event", "metric", "monitor", "where"}, id + ".match");
        const auto& provider = by_key(catalog, string(match["provider"], 64, id + ".provider"));
        const bool metric = match.isMember("metric");
        require(metric != match.isMember("event"), id + ": select exactly one observation");
        const std::string kind = metric ? "metric" : "event";
        const auto name = string(match[kind], 64, id + "." + kind);
        const auto& observation = provider[kind + "s"][name];
        require(observation.isObject(), id + ": unknown observation " + name);
        if (match.isMember("monitor")) number(match["monitor"], 1, UINT32_MAX, id + ".monitor");
        const auto where = match.get("where", Json(::Json::arrayValue));
        require(where.isArray() && where.size() <= 32, id + ": invalid predicates");
        for (const auto& predicate : where) {
            keys(predicate, {"field", "op", "value"}, id + ".where");
            const auto field = string(predicate["field"], 64, "predicate.field");
            const auto op = string(predicate["op"], 16, "predicate.op");
            require(operators.contains(op), id + ": unknown operator " + op);
            const auto& spec = metric && field == "value" ? observation : provider["fields"][field];
            require(spec.isObject() && (metric || std::any_of(observation["fields"].begin(),
                    observation["fields"].end(), [&](const Json& item) { return item == field; })),
                    id + ": undeclared predicate field " + field);
            const auto type = spec["type"].asString();
            const auto& expected = predicate["value"];
            if (op == "exists") {
                require(predicate.isMember("value") ? expected.isBool() : true, id + ": exists expects a boolean");
            } else if (op == "in" || op == "not_in" || op == "trusted" || op == "not_trusted") {
                const bool named = op == "trusted" || op == "not_trusted";
                if (named) require(expected.isString() && trust.isMember(expected.asString()), id + ": unknown trusted set");
                const auto& list = named ? trust[expected.asString()] : expected;
                require(list.isArray() && list.size() <= 32 &&
                        std::all_of(list.begin(), list.end(), [&](const auto& v) { return typed(v, type); }),
                        id + ": predicate set has wrong types");
            } else {
                require(typed(expected, type) && ((op == "eq" || op == "ne") || (type != "bool" && type != "string")),
                        id + ": predicate value has wrong type");
            }
        }
        bool reachable = false;
        for (const auto& monitor : monitors) {
            if (monitor["provider"] != match["provider"] ||
                (match.isMember("monitor") && monitor["id"] != match["monitor"])) continue;
            const auto& chosen = monitor[kind + "s"];
            if (std::none_of(chosen.begin(), chosen.end(), [&](const auto& value) { return value == name; })) continue;
            bool possible = true;
            for (const auto& p : where) {
                for (const auto& key : monitor["select"].getMemberNames()) {
                    const auto& definition = provider["selectors"][key];
                    const auto& configured = monitor["select"][key];
                    if (definition["field"] != p["field"] || configured == "*" || definition["type"] == "enum") continue;
                    auto items = configured;
                    if (!items.isArray()) { items = Json(::Json::arrayValue); items.append(configured); }
                    const auto op = p["op"].asString();
                    auto matches = [&](const Json& item) {
                        if (op == "eq") return item == p["value"];
                        if (op == "ne") return item != p["value"];
                        if (op == "in" || op == "not_in") {
                            const bool found = std::find(p["value"].begin(), p["value"].end(), item) != p["value"].end();
                            return found == (op == "in");
                        }
                        return true;
                    };
                    possible &= std::any_of(items.begin(), items.end(), matches);
                }
            }
            reachable |= possible;
        }
        if (!reachable) warnings.push_back("Rule cannot match this profile: " + id);
    }
}
}  // namespace

Compiled compile(Json profile, const Json& policy, const Json& catalog) {
    keys(profile, {"schema", "profile", "core", "monitors", "policy"}, "profile");
    require(profile["schema"] == "cps.monitor/v1", "Invalid profile schema");
    const auto name = string(profile["profile"], 64, "profile");
    const auto policy_path = string(profile["policy"], 128, "policy");
    require(std::regex_match(name, std::regex("[A-Za-z0-9_-]+")), "Invalid profile name");
    require(std::regex_match(policy_path, std::regex("policies/[A-Za-z0-9_-]+\\.(yaml|json)")), "Invalid local policy path");
    auto core = profile.get("core", Json(::Json::objectValue));
    keys(core, {"queue_records", "default_interval_ms"}, "core");
    const auto queue = number(core.get("queue_records", 1024u), 64, 4096, "core.queue_records");
    require((queue & (queue - 1)) == 0, "queue_records must be a power of two");
    const auto interval = number(core.get("default_interval_ms", 1000u),
                                 CPS_MIN_INTERVAL_MS, CPS_MAX_INTERVAL_MS, "core.default_interval_ms");
    core["queue_records"] = queue;
    core["default_interval_ms"] = interval;
    profile["core"] = core;
    auto& monitors = profile["monitors"];
    require(monitors.isArray() && monitors.size() > 0 && monitors.size() <= CPS_MAX_INSTANCES, "Expected 1–64 monitors");

    Compiled result;
    Bytes records;
    unsigned kernel_count = 0;
    std::set<unsigned> ids;
    std::set<std::string> names;
    for (auto& monitor : monitors) {
        keys(monitor, {"id", "name", "provider", "required", "select", "events", "metrics", "interval_ms"}, "monitor");
        const auto id = number(monitor["id"], 1, UINT32_MAX, "monitor.id");
        const auto label = string(monitor["name"], 64, "monitor.name");
        require(ids.insert(id).second && names.insert(label).second, "Duplicate monitor id or name: " + label);
        const auto& provider = by_key(catalog, string(monitor["provider"], 64, "monitor.provider"));
        require(monitor["required"].isBool(), label + ": required must be boolean");
        const auto& clean_monitor = std::as_const(monitor);
        const auto configured_interval = number(monitor.get("interval_ms", interval), CPS_MIN_INTERVAL_MS,
                                                CPS_MAX_INTERVAL_MS, label + ".interval_ms");
        const auto events = monitor.isMember("events") ? observations(clean_monitor["events"], provider["events"], label) : 0;
        const auto metrics = monitor.isMember("metrics") ? observations(clean_monitor["metrics"], provider["metrics"], label) : 0;
        require(events || metrics, label + ": no observations");
        const auto select = monitor.get("select", Json(::Json::objectValue));
        const auto encoded = selectors(select, provider);
        if (provider["provider"] == "fs.integrity")
            require(select.isMember("paths"), label + ": select.paths is required");
        monitor["select"] = select;
        monitor["interval_ms"] = configured_interval;
        if (provider["space"] != "kernel") continue;
        ++kernel_count;
        put(records, id, 4);
        put(records, provider["id"].asUInt(), 2);
        put(records, monitor["required"].asBool() ? CPS_INSTANCE_REQUIRED : 0, 2);
        put(records, configured_interval, 4);
        put(records, events, 4);
        put(records, metrics, 4);
        put(records, encoded.size(), 2);
        put(records, 0, 2);
        records.insert(records.end(), encoded.begin(), encoded.end());
    }
    policy_check(policy, catalog, monitors, result.warnings);
    auto& runtime = result.runtime;
    runtime["schema"] = "cps.runtime/v1";
    runtime["catalog_hash"] = catalog["hash"];
    runtime["profile"] = profile;
    runtime["policy"] = policy;
    runtime["digest"] = sha256(dump(runtime));

    auto& binary = result.binary;
    binary.assign({'C', 'P', 'S', 'B'});
    put(binary, CPS_ABI_MAJOR, 2);
    put(binary, CPS_ABI_MINOR, 2);
    put(binary, CPS_CONFIG_HEADER_SIZE + records.size(), 4);
    put(binary, kernel_count, 2);
    put(binary, queue, 2);
    put_hash(binary, catalog["hash"].asString());
    put_hash(binary, runtime["digest"].asString());
    binary.resize(CPS_CONFIG_HEADER_SIZE);
    binary.insert(binary.end(), records.begin(), records.end());
    require(binary.size() <= CPS_CONFIG_MAX, "CPSB exceeds size limit");
    return result;
}

Compiled compile_file(const fs::path& path, const fs::path& config_root, const Json& catalog) {
    auto profile = parse_yaml(read_file(path));
    require(profile.isObject(), "Expected profile mapping");
    const auto policy = string(profile["policy"], 128, "policy");
    require(std::regex_match(policy, std::regex("policies/[A-Za-z0-9_-]+\\.(yaml|json)")), "Invalid local policy path");
    return compile(std::move(profile), parse_yaml(read_file(config_root / policy)), catalog);
}
}  // namespace cps
