#pragma once
#include <cstddef>
#include <cstdint>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>
#include "awg/codec.hpp"

namespace awgcore::awg::detail {

inline constexpr std::size_t kMaxJsonInputBytes = 4U * 1024U * 1024U;
inline constexpr int kMaxJsonDepth = 64;

struct JsonValue;
using JsonArray = std::vector<JsonValue>;
using JsonObject = std::vector<std::pair<std::string, JsonValue>>;

struct JsonValue {
    std::variant<std::nullptr_t, bool, std::int64_t, double, std::string, JsonArray, JsonObject> data{nullptr};

    bool is_null() const noexcept { return std::holds_alternative<std::nullptr_t>(data); }
    bool is_bool() const noexcept { return std::holds_alternative<bool>(data); }
    bool is_int() const noexcept { return std::holds_alternative<std::int64_t>(data); }
    bool is_double() const noexcept { return std::holds_alternative<double>(data); }
    bool is_string() const noexcept { return std::holds_alternative<std::string>(data); }
    bool is_array() const noexcept { return std::holds_alternative<JsonArray>(data); }
    bool is_object() const noexcept { return std::holds_alternative<JsonObject>(data); }

    std::string as_string_lossy() const {
        if (const auto* s = std::get_if<std::string>(&data)) return *s;
        if (const auto* i = std::get_if<std::int64_t>(&data)) return std::to_string(*i);
        if (const auto* b = std::get_if<bool>(&data)) return *b ? "true" : "false";
        return {};
    }

    const JsonValue* get(std::string_view key) const noexcept {
        const auto* obj = std::get_if<JsonObject>(&data);
        if (!obj) return nullptr;
        for (const auto& [k, v] : *obj) if (k == key) return &v;
        return nullptr;
    }

    static void set_key(JsonObject& obj, std::string key, JsonValue val) {
        for (auto& [k, v] : obj) {
            if (k == key) { v = std::move(val); return; }
        }
        obj.emplace_back(std::move(key), std::move(val));
    }
};

Result<JsonValue> parse_json_strict(std::string_view src);
void serialize_json(std::ostringstream& os, const JsonValue& v, bool pretty, int indent);

Result<SendPayloadSpec> send_payload_spec_from_json(const JsonValue& val);
JsonValue send_payload_spec_to_json(const SendPayloadSpec& spec);
Result<AmneziaServerRecord> server_record_from_json(const JsonValue& root);
JsonValue server_record_to_json(const AmneziaServerRecord& rec);
Result<AwgProfile> parse_container_last_config(std::string_view last_config,
                                               std::string_view rec_dns1,
                                               std::string_view rec_dns2,
                                               const std::map<std::string, std::string>& extra_fields,
                                               const ParseOptions& opts);
bool is_awg_or_wg_section(std::string_view sec) noexcept;

}  // namespace awgcore::awg::detail
