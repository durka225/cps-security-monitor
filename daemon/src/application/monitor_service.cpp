#include "application/monitor_service.hpp"

#include <chrono>

#include "cps_protocol.h"

namespace cps::app {

MonitorService::MonitorService(infra::KernelReader& kernel_reader,
                               infra::SecureBootProbe& sb_probe,
                               infra::SystemSnapshot& snapshot,
                               infra::EventStore& store,
                               SecurityRules& rules)
    : kernel_reader_(kernel_reader),
      sb_probe_(sb_probe),
      snapshot_(snapshot),
      store_(store),
      rules_(rules) {}

MonitorService::~MonitorService() {
    stop();
}

void MonitorService::start() {
    if (running_.exchange(true)) {
        return;
    }

    refresh_system_state(true);
    kernel_thread_ = std::thread(&MonitorService::kernel_loop, this);
    snapshot_thread_ = std::thread(&MonitorService::snapshot_loop, this);
}

void MonitorService::stop() {
    if (!running_.exchange(false)) {
        return;
    }

    if (kernel_thread_.joinable()) {
        kernel_thread_.join();
    }
    if (snapshot_thread_.joinable()) {
        snapshot_thread_.join();
    }
    kernel_reader_.close_device();
}

void MonitorService::trigger_rescan() {
    refresh_system_state(false);
}

void MonitorService::refresh_system_state(bool emit_boot_alerts) {
    auto sb = sb_probe_.probe();
    store_.update_secure_boot(sb);

    if (emit_boot_alerts) {
        for (auto& alert : rules_.evaluate_secure_boot(sb)) {
            store_.add_alert(std::move(alert));
        }
    }

    auto host = snapshot_.read_host_info();
    auto procs = snapshot_.read_processes();
    auto devs = snapshot_.read_devices();
    store_.update_snapshot(std::move(host), std::move(procs), std::move(devs));
}

void MonitorService::kernel_loop() {
    while (running_.load()) {
        if (!kernel_reader_.is_open()) {
            bool opened = kernel_reader_.open_device();
            store_.set_kernel_connected(opened);
            if (!opened) {
                std::this_thread::sleep_for(std::chrono::seconds(2));
                continue;
            }
        }

        auto evt = kernel_reader_.read_next(500);
        if (!evt.has_value()) {
            store_.set_kernel_connected(kernel_reader_.is_open());
            continue;
        }

        const bool is_device_evt =
            evt->type == CPS_EVT_USB_ADD || evt->type == CPS_EVT_USB_REMOVE ||
            evt->type == CPS_EVT_NET_REGISTER || evt->type == CPS_EVT_NET_UNREGISTER ||
            evt->type == CPS_EVT_BUS_ADD || evt->type == CPS_EVT_BUS_REMOVE;

        if (auto alert = rules_.evaluate_event(*evt); alert.has_value()) {
            store_.add_alert(std::move(*alert));
        }
        store_.add_event(std::move(*evt));

        if (is_device_evt) {
            refresh_system_state(false);
        }
    }
}

void MonitorService::snapshot_loop() {
    while (running_.load()) {
        for (int i = 0; i < 50 && running_.load(); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        if (!running_.load()) {
            break;
        }
        refresh_system_state(false);
    }
}

} // namespace cps::app
