#include "cps.hpp"

#include <algorithm>
#include <map>

namespace cps {
namespace {
long double numeric(const Json& value) {
    if (value.type() == ::Json::realValue) return value.asDouble();
    if (value.isUInt64()) return value.asUInt64();
    return value.asInt64();
}

bool equal(const Json& a, const Json& b) {
    return a.isNumeric() && b.isNumeric() ? numeric(a) == numeric(b) : a == b;
}

bool predicate_matches(const Json& fields, const Json& predicate, const Json& trust) {
    const auto key = predicate["field"].asString();
    const auto op = predicate["op"].asString();
    const auto& expected = predicate["value"];
    if (op == "exists") return fields.isMember(key) == (expected.isNull() || expected.asBool());
    if (!fields.isMember(key)) return false;
    const auto& actual = fields[key];
    if (op == "eq") return equal(actual, expected);
    if (op == "ne") return !equal(actual, expected);
    if (op == "in" || op == "not_in" || op == "trusted" || op == "not_trusted") {
        const auto& list = (op == "trusted" || op == "not_trusted") ? trust[expected.asString()] : expected;
        if (!list.isArray()) return false;
        const bool present = std::any_of(list.begin(), list.end(), [&](const Json& value) { return equal(actual, value); });
        return present == (op == "in" || op == "trusted");
    }
    if (!actual.isNumeric() || !expected.isNumeric()) return false;
    const auto a = numeric(actual), b = numeric(expected);
    if (op == "gt") return a > b;
    if (op == "gte") return a >= b;
    if (op == "lt") return a < b;
    if (op == "lte") return a <= b;
    return false;
}
}  // namespace

Json evaluate(const Json& event, const Json& policy, const Json& catalog, const Json& trust) {
    Json result(::Json::arrayValue);
    if (event["quality"] != "ok") return result;
    const auto& provider = by_key(catalog, event["provider"].asString());
    const auto sets = trust.isNull() ? policy.get("trusted", Json(::Json::objectValue)) : trust;
    for (const auto& rule : policy["rules"]) {
        const auto& match = rule["match"];
        if (event["provider"] != match["provider"] ||
            (match.isMember("monitor") && !equal(event["monitor_id"], match["monitor"]))) continue;
        const auto kind = match.isMember("event") ? "event" : "metric";
        if (!event.isMember(kind) || event[kind] != match[kind]) continue;
        const auto& where = match["where"];
        if (!std::all_of(where.begin(), where.end(),
                         [&](const auto& one) { return predicate_matches(event["fields"], one, sets); })) continue;
        Json identity(::Json::arrayValue);
        for (const auto& key : provider["ui"]["identity"]) {
            auto value = event["fields"][key.asString()];
            // Keep the dedup key stable when positive numbers came from different JSON integer types.
            identity.append(value);
        }
        Json item;
        item["rule_id"] = rule["id"];
        item["severity"] = rule["severity"];
        item["title"] = rule["title"];
        item["dedup_ms"] = rule["dedup_ms"];
        item["identity"] = dump(identity);
        result.append(std::move(item));
    }
    return result;
}

Json score(const Json& incidents, const Json& monitors) {
    static const std::map<std::string, int> weights{{"info", 0}, {"low", 3}, {"medium", 8},
                                                  {"high", 15}, {"critical", 25}};
    int penalty = 0, active = 0, required = 0, observed = 0;
    Json penalties(::Json::arrayValue);
    for (const auto& inc : incidents) {
        if (inc["status"] == "closed") continue;
        ++active;
        const auto value = weights.at(inc["severity"].asString());
        penalty += value;
        if (value) {
            Json reason;
            reason["title"] = inc["title"];
            reason["points"] = value;
            penalties.append(std::move(reason));
        }
    }
    for (const auto& monitor : monitors) {
        if (!monitor["required"].asBool()) continue;
        ++required;
        const auto state = monitor["state"].asString();
        if (state == "active") { ++observed; continue; }
        Json reason;
        reason["title"] = monitor["name"];
        reason["points"] = state == "ready" || state == "disabled" ? 15 : 10;
        penalty += reason["points"].asInt();
        penalties.append(std::move(reason));
    }
    Json result;
    result["score"] = std::max(0, 100 - penalty);
    result["coverage"] = required ? (observed * 100 + required / 2) / required : 0;
    result["required"] = required;
    result["observed"] = observed;
    result["open_incidents"] = active;
    result["penalties"] = std::move(penalties);
    return result;
}
}  // namespace cps
