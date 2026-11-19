#pragma once

#include <memory>
#include <optional>
#include "cps.hpp"

namespace cps {
struct EventQuery {
    unsigned limit = 100;
    std::uint64_t before = 0;
    unsigned monitor = 0;
    bool metrics = false;
    std::string search;
};

class Storage {
    struct Impl;
    std::unique_ptr<Impl> db_;
public:
    explicit Storage(const fs::path& path);
    ~Storage();
    Storage(const Storage&) = delete;
    Storage& operator=(const Storage&) = delete;
    Json ingest(Json event, const Json& matches);
    Json events(const EventQuery& filter);
    Json incidents();
    bool status(std::uint64_t id, const std::string& value);
    bool comment(std::uint64_t id, const std::string& text);
    std::optional<Json> baseline(const std::string& digest, unsigned monitor);
    void save_baseline(const std::string& digest, unsigned monitor, const Json& files);
    void prune(std::int64_t now);
};
}  // namespace cps
