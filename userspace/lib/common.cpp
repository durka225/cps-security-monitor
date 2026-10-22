#include "cps.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cerrno>
#include <cmath>
#include <fstream>
#include <memory>
#include <regex>
#include <stdexcept>
#include <system_error>
#include <utility>
#include <fcntl.h>
#include <unistd.h>
#include <openssl/evp.h>
#include <yaml-cpp/yaml.h>
#include <yaml.h>

namespace cps {

Fd::~Fd() { if (fd_ >= 0) ::close(fd_); }
Fd::Fd(Fd&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}
Fd& Fd::operator=(Fd&& other) noexcept {
    if (this != &other) {
        if (fd_ >= 0) ::close(fd_);
        fd_ = std::exchange(other.fd_, -1);
    }
    return *this;
}

std::string read_file(const fs::path& path, size_t limit) {
    std::ifstream input(path, std::ios::binary);
    if (!input) throw std::runtime_error("Cannot open " + path.string());
    std::string result(limit + 1, '\0');
    input.read(result.data(), static_cast<std::streamsize>(result.size()));
    result.resize(static_cast<size_t>(input.gcount()));
    if (input.bad() || result.size() > limit) throw std::runtime_error("Cannot read bounded file " + path.string());
    return result;
}

void atomic_write(const fs::path& path, std::string_view contents) {
    auto pattern = path.string() + ".XXXXXX";
    Fd out(::mkostemp(pattern.data(), O_CLOEXEC));
    if (!out) throw std::system_error(errno, std::generic_category(), path.string());
    try {
        while (!contents.empty()) {
            const auto count = ::write(out.get(), contents.data(), contents.size());
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) throw std::system_error(errno, std::generic_category(), "write");
            contents.remove_prefix(static_cast<size_t>(count));
        }
        if (::fsync(out.get()) < 0) throw std::system_error(errno, std::generic_category(), "fsync");
        fs::rename(pattern, path);
    } catch (...) {
        std::error_code ignore;
        fs::remove(pattern, ignore);
        throw;
    }
}

Json parse_json(std::string_view data) {
    ::Json::CharReaderBuilder options;
    options["rejectDupKeys"] = true;
    options["failIfExtra"] = true;
    options["allowComments"] = false;
    options["allowTrailingCommas"] = false;
    options["stackLimit"] = 40;
    const std::unique_ptr<::Json::CharReader> reader(options.newCharReader());
    Json value;
    std::string errors;
    if (!reader->parse(data.data(), data.data() + data.size(), &value, &errors))
        throw std::runtime_error(errors);
    return value;
}

static void guard_yaml(std::string_view data) {
    if (data.size() > 256 * 1024) throw std::runtime_error("YAML must be at most 256 KiB");
    yaml_parser_t parser;
    if (!yaml_parser_initialize(&parser)) throw std::bad_alloc();
    const auto cleanup = std::unique_ptr<yaml_parser_t, decltype(&yaml_parser_delete)>(&parser, yaml_parser_delete);
    yaml_parser_set_input_string(&parser, reinterpret_cast<const unsigned char*>(data.data()), data.size());
    unsigned depth = 0, documents = 0;
    for (;;) {
        yaml_event_t event;
        if (!yaml_parser_parse(&parser, &event))
            throw std::runtime_error(parser.problem ? parser.problem : "Invalid YAML");
        const auto token = event.type;
        bool forbidden = token == YAML_ALIAS_EVENT;
        if (token == YAML_MAPPING_START_EVENT) {
            forbidden |= event.data.mapping_start.anchor || event.data.mapping_start.tag;
            ++depth;
        }
        if (token == YAML_SEQUENCE_START_EVENT) {
            forbidden |= event.data.sequence_start.anchor || event.data.sequence_start.tag;
            ++depth;
        }
        if (token == YAML_SCALAR_EVENT)
            forbidden |= event.data.scalar.anchor || event.data.scalar.tag;
        if (token == YAML_SEQUENCE_END_EVENT || token == YAML_MAPPING_END_EVENT) --depth;
        if (token == YAML_DOCUMENT_START_EVENT) {
            ++documents;
            forbidden |= event.data.document_start.version_directive ||
                event.data.document_start.tag_directives.start != event.data.document_start.tag_directives.end;
        }
        yaml_event_delete(&event);
        if (forbidden || depth > 12 || documents > 1)
            throw std::runtime_error("YAML alias, anchor, tag, directive, depth > 12 or extra document");
        if (token == YAML_STREAM_END_EVENT) break;
    }
}

static Json scalar(const YAML::Node& node) {
    std::string text = node.Scalar();
    if (!valid_utf8(text) || text.find('\0') != std::string::npos) throw std::runtime_error("Invalid scalar text");
    if (node.Tag() == "!") return text;
    if (text == "true") return true;
    if (text == "false") return false;
    std::string_view digits = text;
    int radix = 10;
    if (digits.starts_with("0x")) {
        digits.remove_prefix(2);
        radix = 16;
    }
    if (!digits.empty() && digits.front() == '-' && radix == 10) {
        ::Json::Int64 integer;
        const auto [end, error] = std::from_chars(digits.data(), digits.data() + digits.size(), integer);
        if (error == std::errc{} && end == digits.data() + digits.size()) return integer;
    } else if (!digits.empty()) {
        ::Json::UInt64 integer;
        const auto [end, error] = std::from_chars(digits.data(), digits.data() + digits.size(), integer, radix);
        if (error == std::errc{} && end == digits.data() + digits.size()) return integer;
    }
    if (radix == 10 && text.find_first_of(".eE") != std::string::npos) {
        double number;
        const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), number);
        if (error == std::errc{} && end == text.data() + text.size() && std::isfinite(number)) return number;
    }
    return text;
}

static Json yaml_value(const YAML::Node& node) {
    if (node.IsNull()) return {};
    if (node.IsScalar()) return scalar(node);
    if (node.IsSequence()) {
        if (node.size() > 64) throw std::runtime_error("YAML sequence exceeds 64 entries");
        Json result(::Json::arrayValue);
        for (const auto& item : node) result.append(yaml_value(item));
        return result;
    }
    if (!node.IsMap()) throw std::runtime_error("Expected a YAML document");
    Json result(::Json::objectValue);
    for (const auto& item : node) {
        if (!item.first.IsScalar()) throw std::runtime_error("YAML mapping keys must be scalars");
        const auto key = item.first.Scalar();
        if (key == "<<" || !valid_utf8(key) || result.isMember(key))
            throw std::runtime_error("Duplicate or invalid YAML key: " + key);
        result[key] = yaml_value(item.second);
    }
    return result;
}

Json parse_yaml(std::string_view data) {
    guard_yaml(data);
    return yaml_value(YAML::Load(std::string(data)));
}

std::string dump(const Json& value) {
    ::Json::StreamWriterBuilder options;
    options["indentation"] = "";
    options["emitUTF8"] = true;
    return ::Json::writeString(options, value);
}

std::string hex(std::span<const std::uint8_t> bytes) {
    static constexpr std::string_view alphabet = "0123456789abcdef";
    std::string result;
    result.reserve(bytes.size() * 2);
    for (const auto byte : bytes) {
        result += alphabet[byte >> 4];
        result += alphabet[byte & 15];
    }
    return result;
}

std::string sha256(std::string_view data) {
    std::array<unsigned char, 32> output{};
    unsigned length = 0;
    if (EVP_Digest(data.data(), data.size(), output.data(), &length, EVP_sha256(), nullptr) != 1 ||
        length != output.size()) throw std::runtime_error("SHA-256 failed");
    return hex(output);
}

bool valid_utf8(std::string_view text) {
    for (size_t i = 0; i < text.size();) {
        const auto first = static_cast<unsigned char>(text[i++]);
        if (first < 0x80) continue;
        unsigned length, value, minimum;
        if (first >= 0xc2 && first <= 0xdf) { length = 1; value = first & 0x1f; minimum = 0x80; }
        else if (first >= 0xe0 && first <= 0xef) { length = 2; value = first & 0x0f; minimum = 0x800; }
        else if (first >= 0xf0 && first <= 0xf4) { length = 3; value = first & 0x07; minimum = 0x10000; }
        else return false;
        if (i + length > text.size()) return false;
        while (length--) {
            const auto next = static_cast<unsigned char>(text[i++]);
            if ((next & 0xc0) != 0x80) return false;
            value = (value << 6) | (next & 0x3f);
        }
        if (value < minimum || value > 0x10ffff || (value >= 0xd800 && value <= 0xdfff)) return false;
    }
    return true;
}

std::int64_t wall_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

const Json& by_key(const Json& catalog, std::string_view key) {
    for (const auto& entry : catalog["providers"])
        if (entry["provider"].asString() == key) return entry;
    throw std::runtime_error("Unknown provider: " + std::string(key));
}

const Json& by_id(const Json& catalog, unsigned id) {
    for (const auto& entry : catalog["providers"])
        if (entry["id"].asUInt() == id) return entry;
    throw std::runtime_error("Unknown provider ID: " + std::to_string(id));
}

Json load_catalog(const fs::path& path) {
    auto catalog = parse_json(read_file(path));
    const auto hash = catalog["hash"].asString();
    catalog.removeMember("hash");
    if (catalog["schema"] != "cps.catalog/v1" || !catalog["providers"].isArray() ||
        sha256(dump(catalog)) != hash) throw std::runtime_error("Catalog schema or hash mismatch");
    catalog["hash"] = hash;
    return catalog;
}
}  // namespace cps
