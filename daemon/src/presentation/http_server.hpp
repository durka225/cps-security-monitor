#pragma once

#include <atomic>
#include <string>

#include "application/monitor_service.hpp"
#include "infrastructure/event_store.hpp"

namespace cps::presentation {

struct ServerConfig {
    std::string bind_host = "0.0.0.0";
    int port = 8080;
    std::string web_root;
};

class HttpServer {
public:
    HttpServer(ServerConfig cfg,
               infra::EventStore& store,
               app::MonitorService& monitor);

    bool run();
    void stop();

private:
    ServerConfig cfg_;
    infra::EventStore& store_;
    app::MonitorService& monitor_;
    std::atomic<bool> stopping_{false};
    void* server_handle_ = nullptr;
};

} // namespace cps::presentation
