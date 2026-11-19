#include "service.hpp"

#include <charconv>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <vector>
#include <sys/stat.h>
#include <unistd.h>
#include <drogon/drogon.h>
#include <drogon/WebSocketController.h>
#include <trantor/utils/SerialTaskQueue.h>

namespace {
using namespace drogon;
using namespace cps;

class BadRequest : public std::runtime_error { using std::runtime_error::runtime_error; };
using Reply = std::function<void(const HttpResponsePtr&)>;
using Handler = std::function<HttpResponsePtr(const HttpRequestPtr&)>;

HttpResponsePtr json(const ::Json::Value& body, HttpStatusCode code = k200OK) {
    auto response = HttpResponse::newHttpJsonResponse(body);
    response->setStatusCode(code);
    response->addHeader("Cache-Control", "no-store");
    response->addHeader("X-Content-Type-Options", "nosniff");
    return response;
}
HttpResponsePtr fail(HttpStatusCode code, const std::string& text) {
    ::Json::Value value;
    value["error"] = text;
    return json(value, code);
}
std::uint64_t bounded(std::string_view input, std::uint64_t maximum, std::uint64_t fallback = 0) {
    if (input.empty()) return fallback;
    std::uint64_t value{};
    const auto [end, error] = std::from_chars(input.data(), input.data() + input.size(), value);
    if (error != std::errc{} || end != input.data() + input.size() || value > maximum)
        throw BadRequest("Invalid numeric parameter");
    return value;
}

bool local_origin(const HttpRequestPtr& req, bool required) {
    const auto& host = req->getHeader("host");
    if (host.empty()) return false;
    const auto colon = host.find(':');
    const auto address = host.substr(0, colon);
    if (address != "127.0.0.1" && address != "localhost") return false;
    const auto& origin = req->getHeader("origin");
    return origin.empty() ? !required : origin == "http://" + host || origin == "https://" + host;
}

class Socket final : public WebSocketController<Socket, false> {
    std::mutex mutex_;
    std::vector<std::weak_ptr<WebSocketConnection>> sockets_;
    const Service& state_;
    std::uint64_t delivered_ = 0, losses_ = 0;
public:
    explicit Socket(const Service& state) : state_(state) {}
    WS_PATH_LIST_BEGIN
    WS_PATH_ADD("/ws/events");
    WS_PATH_LIST_END

    void handleNewMessage(const WebSocketConnectionPtr& conn, std::string&&, const WebSocketMessageType& type) override {
        if (type == WebSocketMessageType::Text || type == WebSocketMessageType::Binary) conn->forceClose();
    }
    void handleNewConnection(const HttpRequestPtr& req, const WebSocketConnectionPtr& conn) override {
        if (!local_origin(req, false)) { conn->forceClose(); return; }
        const std::scoped_lock lock(mutex_);
        if (sockets_.size() >= 32) { conn->forceClose(); return; }
        sockets_.push_back(conn);
        conn->send(R"({"type":"resync"})");
    }
    void handleConnectionClosed(const WebSocketConnectionPtr& conn) override {
        const std::scoped_lock lock(mutex_);
        std::erase_if(sockets_, [&](const auto& item) { return item.expired() || item.lock() == conn; });
    }
    void tick() {
        const auto revision = state_.revision(), losses = state_.losses();
        if (revision == delivered_ && losses == losses_) return;
        ::Json::Value message;
        message["type"] = losses != losses_ ? "driver.events_lost" : "resync";
        message["revision"] = ::Json::UInt64(revision);
        message["losses"] = ::Json::UInt64(losses);
        const auto body = dump(message);
        std::vector<WebSocketConnectionPtr> clients;
        {
            const std::scoped_lock lock(mutex_);
            for (const auto& weak : sockets_) if (auto conn = weak.lock()) clients.push_back(std::move(conn));
        }
        for (const auto& conn : clients) if (conn->connected()) conn->send(body);
        delivered_ = revision;
        losses_ = losses;
    }
};

EventQuery filters(const HttpRequestPtr& req, bool metrics) {
    EventQuery query;
    query.limit = bounded(req->getParameter("limit"), 500, 100);
    if (!query.limit) throw BadRequest("limit must be at least one");
    query.before = bounded(req->getParameter("before"), INT64_MAX);
    query.monitor = bounded(req->getParameter("monitor"), UINT32_MAX);
    query.metrics = metrics;
    query.search = req->getParameter("q");
    if (query.search.size() > 128 || !valid_utf8(query.search)) throw BadRequest("Invalid search text");
    return query;
}

std::string csv_cell(std::string cell) {
    if (!cell.empty() && std::string_view("=+-@\t\r").find(cell.front()) != std::string_view::npos)
        cell.insert(cell.begin(), '\'');
    std::string result = "\"";
    for (const char ch : cell) {
        result += ch;
        if (ch == '"') result += ch;
    }
    return result + "\"";
}

void routes(Service& state, trantor::SerialTaskQueue& work) {
    const auto pending = std::make_shared<std::atomic_uint>();
    const auto route = [&](const std::string& path, Handler handler, HttpMethod method = Get) {
        auto dispatch = [handler = std::move(handler), &work, pending](const HttpRequestPtr& req, Reply&& reply) {
            if (!local_origin(req, false)) { reply(fail(k403Forbidden, "Local HTTP access required")); return; }
            if (pending->fetch_add(1) >= 32) {
                pending->fetch_sub(1);
                reply(fail(k503ServiceUnavailable, "API queue is full"));
                return;
            }
            work.runTaskInQueue([handler, req, reply = std::move(reply), pending] {
                struct Slot { std::atomic_uint& count; ~Slot() { count.fetch_sub(1); } } slot{*pending};
                try { reply(handler(req)); }
                catch (const BadRequest& err) { reply(fail(k400BadRequest, err.what())); }
                catch (const std::exception& err) {
                    std::cerr << "CPS API: " << err.what() << '\n';
                    reply(fail(k503ServiceUnavailable, "Data service unavailable"));
                }
            });
        };
        if (path.starts_with("^")) app().registerHandlerViaRegex(path, std::move(dispatch), {method});
        else app().registerHandler(path, std::move(dispatch), {method});
    };
    route("/api/health", [&](const auto&) { return json(state.health()); });
    route("/api/catalog", [&](const auto&) { return json(state.catalog()); });
    route("/api/profile", [&](const auto&) { return json(state.profile()); });
    route("/api/trusted", [&](const auto&) { return json(state.trusted()); });
    route("/api/settings", [&](const auto&) {
        ::Json::Value settings;
        settings["mode"] = "local";
        settings["metrics_retention_days"] = 7;
        settings["controls"] = "cpsctl";
        return json(settings);
    });
    route("/api/monitors", [&](const auto&) { return json(state.monitors()); });
    route("^/api/monitors/[0-9]+$", [&](const auto& req) {
        const auto path = req->path();
        const auto id = bounded(std::string_view(path).substr(path.rfind('/') + 1), UINT32_MAX);
        for (const auto& monitor : state.monitors()) if (monitor["id"].asUInt() == id) return json(monitor);
        return fail(k404NotFound, "Unknown monitor");
    });
    route("/api/driver/info", [&](const auto&) { return json(state.driver()); });
    route("/api/driver/stats", [&](const auto&) {
        const auto driver = state.driver();
        return json(driver.get("stats", ::Json::Value(::Json::objectValue)));
    });
    route("/api/security/status", [&](const auto&) { return json(state.security()); });
    route("/api/system", [&](const auto&) {
        for (const auto& monitor : state.monitors())
            if (monitor["provider"] == "system.metrics" && monitor.isMember("snapshot")) return json(monitor["snapshot"]);
        return json(::Json::Value(::Json::objectValue));
    });
    route("/api/events", [&](const auto& req) { return json(state.events(filters(req, false))); });
    route("/api/metrics", [&](const auto& req) { return json(state.events(filters(req, true))); });
    route("/api/incidents", [&](const auto&) { return json(state.incidents()); });
    route("/api/events/export", [&](const auto& req) {
        const auto items = state.events(filters(req, false));
        const auto format = req->getParameter("format");
        if (format.empty() || format == "json") {
            auto response = json(items);
            response->addHeader("Content-Disposition", "attachment; filename=cps-events.json");
            return response;
        }
        if (format != "csv") throw BadRequest("Unsupported export format");
        std::string text = "id,timestamp,monitor_id,provider,event,source,quality,fields\r\n";
        for (const auto& e : items) {
            text += e["id"].asString() + "," + e["timestamp"].asString() + "," + e["monitor_id"].asString() +
                    "," + csv_cell(e["provider"].asString()) + "," + csv_cell(e["event"].asString()) +
                    "," + csv_cell(e["source"].asString()) + "," + csv_cell(e["quality"].asString()) +
                    "," + csv_cell(dump(e["fields"])) + "\r\n";
        }
        auto response = HttpResponse::newHttpResponse();
        response->setContentTypeString("text/csv; charset=utf-8");
        response->addHeader("Content-Disposition", "attachment; filename=cps-events.csv");
        response->addHeader("Cache-Control", "no-store");
        response->setBody(std::move(text));
        return response;
    });
    const auto mutate = [&](bool note, const HttpRequestPtr& req) {
        if (!local_origin(req, false) || req->getHeader("x-cps-local") != "1" ||
            !req->getHeader("content-type").starts_with("application/json"))
            return fail(k403Forbidden, "Same-origin JSON request required");
        auto path = req->path();
        if (note) path.resize(path.size() - std::string_view("/comments").size());
        const auto id = bounded(std::string_view(path).substr(path.rfind('/') + 1), INT64_MAX);
        const auto body = req->getJsonObject();
        const auto key = note ? "text" : "status";
        if (!id || !body || !body->isObject() || body->size() != 1 || !(*body)[key].isString())
            throw BadRequest("Invalid incident update");
        const auto value = (*body)[key].asString();
        if (note && (value.empty() || value.size() > 2048 || !valid_utf8(value)))
            throw BadRequest("Comment must be 1–2048 UTF-8 bytes");
        if (!note && value != "new" && value != "ack" && value != "investigating" && value != "closed")
            throw BadRequest("Unknown incident status");
        const bool changed = note ? state.comment(id, value) : state.status(id, value);
        if (!changed) return fail(k404NotFound, "Unknown incident");
        ::Json::Value result;
        result["saved"] = true;
        return json(result);
    };
    route("^/api/incidents/[0-9]+$", [mutate](const auto& req) { return mutate(false, req); }, Patch);
    route("^/api/incidents/[0-9]+/comments$", [mutate](const auto& req) { return mutate(true, req); }, Post);
}
}  // namespace

int main(int argc, char** argv) try {
    using namespace cps;
    std::map<std::string, std::string> options{
        {"--catalog", "shared/catalog.json"}, {"--runtime", "runtime.json"}, {"--db", "cps.db"},
        {"--ui", "frontend/dist"}, {"--port", "8080"}
    };
    for (int i = 1; i < argc; ++i) {
        const std::string key = argv[i];
        if (key == "--help") {
            std::cout << "cps-monitor-daemon [--catalog PATH] [--runtime PATH] [--db PATH] [--ui PATH] [--port N]\n";
            return 0;
        }
        if (!options.contains(key) || i + 1 >= argc) throw std::runtime_error("Unknown or incomplete option: " + key);
        options[key] = argv[++i];
    }
    if (::geteuid() == 0) throw std::runtime_error("Run the daemon under an unprivileged user");
    const auto port = bounded(options.at("--port"), 65535);
    if (!port) throw std::runtime_error("Invalid port");
    ::umask(0077);
    const auto upload_dir = fs::absolute(options.at("--db")).parent_path() / ".cps-uploads";
    Service state(options.at("--catalog"), options.at("--runtime"), options.at("--db"));
    trantor::SerialTaskQueue work("cps-api");
    const auto socket = std::make_shared<Socket>(state);
    app().setThreadNum(2).setDocumentRoot(options.at("--ui")).setClientMaxBodySize(8192)
         .setFileTypes({"html", "css", "js", "svg", "png", "ico", "woff2", "woff"})
         .setUploadPath(upload_dir.string()).setHomePage("index.html").addListener("127.0.0.1", static_cast<uint16_t>(port));
    routes(state, work);
    app().registerController(socket);
    app().registerBeginningAdvice([socket, &state] {
        state.start();
        app().getLoop()->runEvery(1.0, [socket] { socket->tick(); });
    });
    app().run();
    work.waitAllTasksFinished();
    return 0;
} catch (const std::exception& error) {
    std::cerr << "cps-monitor-daemon: " << error.what() << '\n';
    return 1;
}
