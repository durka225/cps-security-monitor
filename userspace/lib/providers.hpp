#pragma once

#include <memory>
#include "storage.hpp"

namespace cps {
struct Observation {
    std::string state = "active";
    std::string detail;
    Json snapshot = Json(::Json::objectValue);
    Json events = Json(::Json::arrayValue);
};

class Samplers {
    struct Impl;
    std::unique_ptr<Impl> data_;
public:
    Samplers(Storage& storage, std::string digest, std::string boot_id);
    ~Samplers();
    Observation sample(const Json& monitor);
    std::vector<unsigned> pending_integrity();
    Json inventory(const Json& monitor);
};
}  // namespace cps
