#pragma once

#include <atomic>
#include <mutex>
#include <thread>
#include "providers.hpp"

namespace cps {
class Service {
    Json catalog_, runtime_;
    std::string boot_;
    Storage storage_;
    Samplers samplers_;
    std::mutex lock_;
    Json monitors_, driver_;
    std::string storage_error_;
    std::uint64_t decode_errors_ = 0;
    std::atomic_uint64_t revision_{0}, losses_{0};
    std::jthread worker_;

    void run(std::stop_token stop);
    void ingest(const Json& event);
    void db_error(std::string error);
public:
    Service(const fs::path& catalog, const fs::path& runtime, const fs::path& db);
    ~Service();
    void start();
    const Json& catalog() const { return catalog_; }
    const Json& profile() const { return runtime_["profile"]; }
    Json trusted() const { return runtime_["policy"].get("trusted", Json(::Json::objectValue)); }
    Json monitors();
    Json driver();
    Json health();
    Json events(const EventQuery& filter) { return storage_.events(filter); }
    Json incidents() { return storage_.incidents(); }
    Json security() { return score(incidents(), monitors()); }
    bool status(std::uint64_t id, const std::string& value);
    bool comment(std::uint64_t id, const std::string& text);
    std::uint64_t revision() const { return revision_; }
    std::uint64_t losses() const { return losses_; }
};
}  // namespace cps
