#pragma once

#include <atomic>
#include <optional>
#include <string>

#include "domain/models.hpp"

namespace cps::infra {

class KernelReader {
public:
    explicit KernelReader(std::string device_path);
    ~KernelReader();

    KernelReader(const KernelReader&) = delete;
    KernelReader& operator=(const KernelReader&) = delete;

    bool open_device();
    void close_device();
    bool is_open() const;

    std::optional<domain::SecurityEvent> read_next(int timeout_ms);

private:
    std::string device_path_;
    int fd_ = -1;
};

} // namespace cps::infra
