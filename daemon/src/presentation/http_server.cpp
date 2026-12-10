#include "presentation/http_server.hpp"

#include <filesystem>
#include <fstream>
#include <httplib.h>
#include <sstream>

#include "presentation/json_serializer.hpp"

namespace fs = std::filesystem;

namespace cps::presentation {

namespace {

void send_json(httplib::Response& res, const nlohmann::json& body, int status = 200) {
    res.status = status;
    res.set_header("Access-Control-Allow-Origin", "*");
    res.set_content(body.dump(), "application/json; charset=utf-8");
}

size_t parse_limit(const httplib::Request& req, size_t fallback, size_t max_val) {
    if (!req.has_param("limit")) {
        return fallback;
    }
    try {
        size_t v = std::stoul(req.get_param_value("limit"));
        return (v == 0 || v > max_val) ? fallback : v;
    } catch (...) {
        return fallback;
    }
}

void register_api_routes(httplib::Server& svr,
                         infra::EventStore& store,
                         app::MonitorService& monitor,
                         const std::atomic<bool>& stopping) {
    svr.Options(R"(/api/.*)", [](const httplib::Request&, httplib::Response& res) {
        res.set_header("Access-Control-Allow-Origin", "*");
        res.set_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
        res.set_header("Access-Control-Allow-Headers", "Content-Type");
        res.status = 204;
    });

    svr.Get("/api/v1/health", [&](const httplib::Request&, httplib::Response& res) {
        auto ov = store.overview();
        send_json(res, {
            {"status", "ok"},
            {"kernel_connected", ov.kernel_device_connected}
        });
    });

    svr.Get("/api/v1/overview", [&](const httplib::Request&, httplib::Response& res) {
        send_json(res, to_json(store.overview()));
    });

    svr.Get("/api/v1/secure-boot", [&](const httplib::Request&, httplib::Response& res) {
        send_json(res, to_json(store.secure_boot_status()));
    });

    svr.Get("/api/v1/processes", [&](const httplib::Request&, httplib::Response& res) {
        send_json(res, to_json_array(store.processes()));
    });

    svr.Get("/api/v1/devices", [&](const httplib::Request&, httplib::Response& res) {
        send_json(res, to_json_array(store.devices()));
    });

    svr.Get("/api/v1/events", [&](const httplib::Request& req, httplib::Response& res) {
        size_t limit = parse_limit(req, 200, 1000);
        std::string subsys = req.has_param("subsystem") ? req.get_param_value("subsystem") : "";
        send_json(res, to_json_array(store.recent_events(limit, subsys)));
    });

    svr.Get("/api/v1/alerts", [&](const httplib::Request& req, httplib::Response& res) {
        size_t limit = parse_limit(req, 200, 500);
        send_json(res, to_json_array(store.recent_alerts(limit)));
    });

    svr.Post(R"(/api/v1/alerts/(\d+)/ack)", [&](const httplib::Request& req, httplib::Response& res) {
        uint64_t id = std::stoull(req.matches[1].str());
        bool ok = store.acknowledge_alert(id);
        send_json(res, {{"acknowledged", ok}, {"id", id}}, ok ? 200 : 404);
    });

    svr.Post("/api/v1/scan", [&](const httplib::Request&, httplib::Response& res) {
        monitor.trigger_rescan();
        send_json(res, {{"status", "rescanned"}});
    });

    svr.Get("/api/v1/events/stream", [&](const httplib::Request&, httplib::Response& res) {
        res.set_header("Access-Control-Allow-Origin", "*");
        res.set_header("Cache-Control", "no-cache");
        res.set_header("Connection", "keep-alive");

        auto last_ver = std::make_shared<uint64_t>(0);
        res.set_chunked_content_provider(
            "text/event-stream",
            [&store, &stopping, last_ver](size_t, httplib::DataSink& sink) {
                if (stopping.load()) {
                    return false;
                }
                uint64_t next_ver = *last_ver;
                bool changed = store.wait_for_update(*last_ver, next_ver, 3000);
                *last_ver = next_ver;

                std::string payload = changed
                    ? ("event: update\ndata: {\"version\":" + std::to_string(next_ver) + "}\n\n")
                    : ": keepalive\n\n";
                return sink.write(payload.data(), payload.size());
            }
        );
    });
}

void mount_static_ui(httplib::Server& svr, const std::string& web_root) {
    if (web_root.empty() || !fs::exists(web_root)) {
        return;
    }
    svr.set_mount_point("/", web_root);
}

} // namespace

HttpServer::HttpServer(ServerConfig cfg,
                       infra::EventStore& store,
                       app::MonitorService& monitor)
    : cfg_(std::move(cfg)), store_(store), monitor_(monitor) {}

bool HttpServer::run() {
    httplib::Server svr;
    svr.new_task_queue = [] { return new httplib::ThreadPool(16); };
    server_handle_ = &svr;

    register_api_routes(svr, store_, monitor_, stopping_);
    mount_static_ui(svr, cfg_.web_root);

    bool ok = svr.listen(cfg_.bind_host, cfg_.port);
    server_handle_ = nullptr;
    return ok;
}

void HttpServer::stop() {
    stopping_.store(true);
    if (server_handle_ != nullptr) {
        static_cast<httplib::Server*>(server_handle_)->stop();
    }
}

} // namespace cps::presentation
