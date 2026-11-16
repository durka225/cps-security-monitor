#include <csignal>
#include <iostream>
#include <string>

#include "application/monitor_service.hpp"
#include "application/security_rules.hpp"
#include "cps_protocol.h"
#include "infrastructure/event_store.hpp"
#include "infrastructure/kernel_reader.hpp"
#include "infrastructure/secure_boot_probe.hpp"
#include "infrastructure/system_snapshot.hpp"
#include "presentation/http_server.hpp"

namespace {

cps::presentation::HttpServer* g_server = nullptr;

void handle_signal(int) {
    if (g_server != nullptr) {
        g_server->stop();
    }
}

struct CliOptions {
    std::string bind_host = "0.0.0.0";
    int port = 8080;
    std::string device_path = CPS_DEVICE_PATH;
    std::string web_root;
};

CliOptions parse_args(int argc, char** argv) {
    CliOptions opts;
    for (int i = 1; i + 1 < argc; i += 2) {
        std::string flag = argv[i];
        std::string val = argv[i + 1];
        if (flag == "--host") {
            opts.bind_host = val;
        } else if (flag == "--port") {
            opts.port = std::stoi(val);
        } else if (flag == "--device") {
            opts.device_path = val;
        } else if (flag == "--web-root") {
            opts.web_root = val;
        }
    }
    return opts;
}

} // namespace

int main(int argc, char** argv) {
    CliOptions opts = parse_args(argc, argv);

    cps::infra::KernelReader kernel_reader(opts.device_path);
    cps::infra::SecureBootProbe sb_probe;
    cps::infra::SystemSnapshot snapshot;
    cps::infra::EventStore store;
    cps::app::SecurityRules rules;

    cps::app::MonitorService monitor(kernel_reader, sb_probe, snapshot, store, rules);
    monitor.start();

    cps::presentation::ServerConfig srv_cfg{opts.bind_host, opts.port, opts.web_root};
    cps::presentation::HttpServer server(srv_cfg, store, monitor);
    g_server = &server;

    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    std::cout << "[cps-secmon-daemon] listening on http://" << opts.bind_host
              << ":" << opts.port << " (device: " << opts.device_path << ")" << std::endl;

    server.run();
    monitor.stop();
    return 0;
}
