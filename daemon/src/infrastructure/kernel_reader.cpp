#include "infrastructure/kernel_reader.hpp"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>

#include "cps_protocol.h"

namespace cps::infra {

namespace {

std::string event_type_to_name(uint32_t type) {
    switch (type) {
        case CPS_EVT_PROC_EXEC: return "proc_exec";
        case CPS_EVT_PROC_EXIT: return "proc_exit";
        case CPS_EVT_USB_ADD: return "usb_add";
        case CPS_EVT_USB_REMOVE: return "usb_remove";
        case CPS_EVT_NET_REGISTER: return "net_register";
        case CPS_EVT_NET_UNREGISTER: return "net_unregister";
        case CPS_EVT_NET_UP: return "net_up";
        case CPS_EVT_NET_DOWN: return "net_down";
        case CPS_EVT_BUS_ADD: return "bus_add";
        case CPS_EVT_BUS_REMOVE: return "bus_remove";
        case CPS_EVT_MODULE_LOAD: return "module_load";
        case CPS_EVT_MODULE_UNLOAD: return "module_unload";
        case CPS_EVT_KERNEL_INTEGRITY: return "kernel_integrity";
        default: return "unknown";
    }
}

domain::Severity map_severity(uint32_t hint) {
    if (hint <= static_cast<uint32_t>(domain::Severity::Critical)) {
        return static_cast<domain::Severity>(hint);
    }
    return domain::Severity::Info;
}

std::string safe_cstr(const char* buf, size_t max_len) {
    size_t len = strnlen(buf, max_len);
    return std::string(buf, len);
}

domain::SecurityEvent map_kernel_record(const cps_kernel_event& raw) {
    domain::SecurityEvent evt;
    evt.seq_id = raw.seq_id;
    evt.timestamp_ns = raw.timestamp_ns;
    evt.type = raw.type;
    evt.type_name = event_type_to_name(raw.type);
    evt.severity = map_severity(raw.severity_hint);
    evt.pid = raw.pid;
    evt.ppid = raw.ppid;
    evt.uid = raw.uid;
    evt.euid = raw.euid;
    evt.flags = raw.flags;
    evt.comm = safe_cstr(raw.comm, sizeof(raw.comm));
    evt.subsystem = safe_cstr(raw.subsystem, sizeof(raw.subsystem));
    evt.detail = safe_cstr(raw.detail, sizeof(raw.detail));
    return evt;
}

} // namespace

KernelReader::KernelReader(std::string device_path)
    : device_path_(std::move(device_path)) {}

KernelReader::~KernelReader() {
    close_device();
}

bool KernelReader::open_device() {
    if (fd_ >= 0) {
        return true;
    }
    fd_ = ::open(device_path_.c_str(), O_RDONLY | O_NONBLOCK);
    return fd_ >= 0;
}

void KernelReader::close_device() {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
}

bool KernelReader::is_open() const {
    return fd_ >= 0;
}

std::optional<domain::SecurityEvent> KernelReader::read_next(int timeout_ms) {
    if (fd_ < 0) {
        return std::nullopt;
    }

    struct pollfd pfd {};
    pfd.fd = fd_;
    pfd.events = POLLIN;

    int ready = ::poll(&pfd, 1, timeout_ms);
    if (ready <= 0) {
        return std::nullopt;
    }
    if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
        close_device();
        return std::nullopt;
    }

    cps_kernel_event raw {};
    ssize_t n = ::read(fd_, &raw, sizeof(raw));
    if (n != static_cast<ssize_t>(sizeof(raw))) {
        if (n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR)) {
            close_device();
        }
        return std::nullopt;
    }

    return map_kernel_record(raw);
}

} // namespace cps::infra
