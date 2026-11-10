#pragma once

#include <atomic>
#include <thread>

#include "application/security_rules.hpp"
#include "infrastructure/event_store.hpp"
#include "infrastructure/kernel_reader.hpp"
#include "infrastructure/secure_boot_probe.hpp"
#include "infrastructure/system_snapshot.hpp"

namespace cps::app {

class MonitorService {
public:
    MonitorService(infra::KernelReader& kernel_reader,
                   infra::SecureBootProbe& sb_probe,
                   infra::SystemSnapshot& snapshot,
                   infra::EventStore& store,
                   SecurityRules& rules);
    ~MonitorService();

    void start();
    void stop();
    void trigger_rescan();

private:
    void kernel_loop();
    void snapshot_loop();
    void refresh_system_state(bool emit_boot_alerts);

    infra::KernelReader& kernel_reader_;
    infra::SecureBootProbe& sb_probe_;
    infra::SystemSnapshot& snapshot_;
    infra::EventStore& store_;
    SecurityRules& rules_;

    std::atomic<bool> running_{false};
    std::thread kernel_thread_;
    std::thread snapshot_thread_;
};

} // namespace cps::app
