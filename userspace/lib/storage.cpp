#include "storage.hpp"

#include <mutex>
#include <stdexcept>
#include <sqlite3.h>

namespace cps {
namespace {
void exec(sqlite3* db, const char* sql) {
    if (sqlite3_exec(db, sql, nullptr, nullptr, nullptr) != SQLITE_OK)
        throw std::runtime_error(sqlite3_errmsg(db));
}

class Statement {
    sqlite3_stmt* value_ = nullptr;
    sqlite3* db_;
    void check(int status) {
        if (status != SQLITE_OK) throw std::runtime_error(sqlite3_errmsg(db_));
    }
public:
    Statement(sqlite3* db, const char* sql) : db_(db) {
        check(sqlite3_prepare_v2(db_, sql, -1, &value_, nullptr));
    }
    ~Statement() { sqlite3_finalize(value_); }
    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;
    void bind(int index, std::string_view value) {
        check(sqlite3_bind_text64(value_, index, value.data(), value.size(), SQLITE_TRANSIENT, SQLITE_UTF8));
    }
    void bind(int index, std::int64_t value) { check(sqlite3_bind_int64(value_, index, value)); }
    bool row() {
        const auto status = sqlite3_step(value_);
        if (status == SQLITE_ROW) return true;
        if (status != SQLITE_DONE) throw std::runtime_error(sqlite3_errmsg(db_));
        return false;
    }
    std::int64_t integer(int col) const { return sqlite3_column_int64(value_, col); }
    std::string text(int col) const {
        const auto* text = reinterpret_cast<const char*>(sqlite3_column_text(value_, col));
        return text ? std::string(text, static_cast<size_t>(sqlite3_column_bytes(value_, col))) : std::string{};
    }
};

class Transaction {
    sqlite3* db_;
    bool committed_ = false;
public:
    explicit Transaction(sqlite3* db) : db_(db) { exec(db_, "BEGIN IMMEDIATE"); }
    ~Transaction() {
        if (!committed_) sqlite3_exec(db_, "ROLLBACK", nullptr, nullptr, nullptr);
    }
    void commit() { exec(db_, "COMMIT"); committed_ = true; }
};

constexpr char schema[] = R"SQL(
CREATE TABLE events (
 id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
 monitor INTEGER NOT NULL, metric INTEGER NOT NULL, data TEXT NOT NULL
);
CREATE INDEX events_filter ON events(metric,monitor,id DESC);
CREATE INDEX events_retention ON events(metric,ts);
CREATE TABLE incidents (
 id INTEGER PRIMARY KEY AUTOINCREMENT, rule TEXT NOT NULL, monitor INTEGER NOT NULL,
 identity TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL, status TEXT NOT NULL,
 first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, count INTEGER NOT NULL
);
CREATE INDEX incident_dedup ON incidents(rule,monitor,identity,last_seen DESC);
CREATE TABLE incident_events (
 incident INTEGER REFERENCES incidents ON DELETE CASCADE,
 event INTEGER REFERENCES events ON DELETE CASCADE,
 PRIMARY KEY (incident,event)
);
CREATE TABLE incident_comments (
 id INTEGER PRIMARY KEY, incident INTEGER NOT NULL REFERENCES incidents ON DELETE CASCADE,
 text TEXT NOT NULL, ts INTEGER NOT NULL
);
CREATE TABLE audit (id INTEGER PRIMARY KEY, incident INTEGER NOT NULL, operation TEXT NOT NULL, ts INTEGER NOT NULL);
CREATE TABLE baselines (
 digest TEXT NOT NULL, monitor INTEGER NOT NULL, files TEXT NOT NULL, PRIMARY KEY (digest,monitor)
);
PRAGMA user_version=1;
)SQL";
}  // namespace

struct Storage::Impl {
    sqlite3* handle = nullptr;
    std::mutex lock;
    ~Impl() { if (handle) sqlite3_close(handle); }
};

Storage::Storage(const fs::path& path) : db_(std::make_unique<Impl>()) {
    if (sqlite3_open_v2(path.c_str(), &db_->handle,
                       SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, nullptr) != SQLITE_OK)
        throw std::runtime_error(sqlite3_errmsg(db_->handle));
    auto* db = db_->handle;
    sqlite3_busy_timeout(db, 2000);
    exec(db, "PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON");
    Transaction transaction(db);
    {
        Statement version(db, "PRAGMA user_version");
        if (!version.row()) throw std::runtime_error("Cannot read database version");
        const auto current = version.integer(0);
        if (!current) exec(db, schema);
        else if (current != 1) throw std::runtime_error("Unsupported database version");
    }
    transaction.commit();
}

Storage::~Storage() = default;

Json Storage::ingest(Json event, const Json& matches) {
    const std::scoped_lock lock(db_->lock);
    auto* db = db_->handle;
    const auto at = event["timestamp"].asInt64();
    const auto monitor = event["monitor_id"].asUInt();
    Transaction transaction(db);
    Statement insert(db, "INSERT INTO events(ts,monitor,metric,data) VALUES(?,?,?,?)");
    insert.bind(1, at);
    insert.bind(2, monitor);
    insert.bind(3, event.isMember("metric"));
    insert.bind(4, dump(event));
    insert.row();
    const auto event_id = sqlite3_last_insert_rowid(db);
    for (const auto& match : matches) {
        const auto rule = match["rule_id"].asString();
        const auto identity = match["identity"].asString();
        Statement find(db, "SELECT id FROM incidents WHERE rule=? AND monitor=? AND identity=?"
                           " AND status!='closed' AND last_seen>=? ORDER BY last_seen DESC LIMIT 1");
        find.bind(1, rule);
        find.bind(2, monitor);
        find.bind(3, identity);
        find.bind(4, at - match["dedup_ms"].asUInt());
        std::int64_t id;
        if (find.row()) {
            id = find.integer(0);
            Statement update(db, "UPDATE incidents SET count=count+1, last_seen=max(last_seen,?),"
                                 " first_seen=min(first_seen,?) WHERE id=?");
            update.bind(1, at);
            update.bind(2, at);
            update.bind(3, id);
            update.row();
        } else {
            Statement add(db, "INSERT INTO incidents(rule,monitor,identity,severity,title,status,first_seen,last_seen,count)"
                              " VALUES(?,?,?,?,?,'new',?,?,1)");
            add.bind(1, rule);
            add.bind(2, monitor);
            add.bind(3, identity);
            add.bind(4, match["severity"].asString());
            add.bind(5, match["title"].asString());
            add.bind(6, at);
            add.bind(7, at);
            add.row();
            id = sqlite3_last_insert_rowid(db);
        }
        Statement relation(db, "INSERT INTO incident_events(incident,event) VALUES(?,?)");
        relation.bind(1, id);
        relation.bind(2, event_id);
        relation.row();
    }
    transaction.commit();
    event["id"] = ::Json::Int64(event_id);
    return event;
}

Json Storage::events(const EventQuery& f) {
    const std::scoped_lock lock(db_->lock);
    Statement query(db_->handle, "SELECT id,data FROM events WHERE metric=? AND (?=0 OR id<?)"
                                 " AND (?=0 OR monitor=?) AND (?='' OR instr(lower(data),lower(?))>0)"
                                 " ORDER BY id DESC LIMIT ?");
    query.bind(1, f.metrics);
    query.bind(2, f.before);
    query.bind(3, f.before);
    query.bind(4, f.monitor);
    query.bind(5, f.monitor);
    query.bind(6, f.search);
    query.bind(7, f.search);
    query.bind(8, f.limit);
    Json items(::Json::arrayValue);
    while (query.row()) {
        auto event = parse_json(query.text(1));
        event["id"] = ::Json::Int64(query.integer(0));
        items.append(std::move(event));
    }
    return items;
}

Json Storage::incidents() {
    const std::scoped_lock lock(db_->lock);
    Statement query(db_->handle, "SELECT id,rule,monitor,severity,title,status,first_seen,last_seen,count "
                               "FROM incidents ORDER BY (status='closed'),last_seen DESC,id DESC");
    Json items(::Json::arrayValue);
    while (query.row()) {
        Json inc;
        const auto id = query.integer(0);
        inc["id"] = ::Json::Int64(id);
        inc["rule_id"] = query.text(1);
        inc["monitor_id"] = ::Json::UInt(query.integer(2));
        inc["severity"] = query.text(3);
        inc["title"] = query.text(4);
        inc["status"] = query.text(5);
        inc["first_seen"] = ::Json::Int64(query.integer(6));
        inc["last_seen"] = ::Json::Int64(query.integer(7));
        inc["count"] = ::Json::Int64(query.integer(8));
        Json comments(::Json::arrayValue);
        Statement notes(db_->handle, "SELECT text,ts FROM incident_comments WHERE incident=? ORDER BY id DESC LIMIT 20");
        notes.bind(1, id);
        while (notes.row()) {
            Json note;
            note["text"] = notes.text(0);
            note["timestamp"] = ::Json::Int64(notes.integer(1));
            comments.append(std::move(note));
        }
        inc["comments"] = std::move(comments);
        items.append(std::move(inc));
    }
    return items;
}

bool Storage::status(std::uint64_t id, const std::string& value) {
    const std::scoped_lock lock(db_->lock);
    auto* db = db_->handle;
    Transaction transaction(db);
    Statement update(db, "UPDATE incidents SET status=? WHERE id=?");
    update.bind(1, value);
    update.bind(2, id);
    update.row();
    if (!sqlite3_changes(db)) return false;
    Statement audit(db, "INSERT INTO audit(incident,operation,ts) VALUES(?,?,?)");
    audit.bind(1, id);
    audit.bind(2, "status:" + value);
    audit.bind(3, wall_ms());
    audit.row();
    transaction.commit();
    return true;
}

bool Storage::comment(std::uint64_t id, const std::string& text) {
    const std::scoped_lock lock(db_->lock);
    auto* db = db_->handle;
    Transaction transaction(db);
    Statement insert(db, "INSERT INTO incident_comments(incident,text,ts)"
                         " SELECT id,?,? FROM incidents WHERE id=?");
    insert.bind(1, text);
    insert.bind(2, wall_ms());
    insert.bind(3, id);
    insert.row();
    if (!sqlite3_changes(db)) return false;
    Statement audit(db, "INSERT INTO audit(incident,operation,ts) VALUES(?,'comment',?)");
    audit.bind(1, id);
    audit.bind(2, wall_ms());
    audit.row();
    transaction.commit();
    return true;
}

std::optional<Json> Storage::baseline(const std::string& digest, unsigned monitor) {
    const std::scoped_lock lock(db_->lock);
    Statement query(db_->handle, "SELECT files FROM baselines WHERE digest=? AND monitor=?");
    query.bind(1, digest);
    query.bind(2, monitor);
    if (!query.row()) return {};
    return parse_json(query.text(0));
}

void Storage::save_baseline(const std::string& digest, unsigned monitor, const Json& files) {
    const std::scoped_lock lock(db_->lock);
    Statement save(db_->handle, "INSERT INTO baselines(digest,monitor,files) VALUES(?,?,?)"
                               " ON CONFLICT(digest,monitor) DO UPDATE SET files=excluded.files");
    save.bind(1, digest);
    save.bind(2, monitor);
    save.bind(3, dump(files));
    save.row();
}

void Storage::prune(std::int64_t now) {
    const std::scoped_lock lock(db_->lock);
    auto* db = db_->handle;
    Transaction transaction(db);
    Statement old(db, "DELETE FROM events WHERE metric=1 AND ts<?");
    old.bind(1, now - 7LL * 24 * 60 * 60 * 1000);
    old.row();
    exec(db, "DELETE FROM events WHERE id IN (SELECT id FROM events WHERE metric=0 ORDER BY id DESC LIMIT -1 OFFSET 20000);"
             "DELETE FROM incidents WHERE id IN (SELECT id FROM incidents WHERE status='closed' ORDER BY id DESC LIMIT -1 OFFSET 1000);"
             "DELETE FROM audit WHERE id IN (SELECT id FROM audit ORDER BY id DESC LIMIT -1 OFFSET 10000);");
    transaction.commit();
}
}  // namespace cps
