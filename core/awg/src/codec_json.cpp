#include "codec_priv.hpp"
#include <array>
#include <charconv>
#include <cstdint>

namespace awgcore::awg::detail {
namespace {

class JsonParser {
public:
    explicit JsonParser(std::string_view src) noexcept : src_(src) {}

    Result<JsonValue> parse() {
        if (src_.size() > kMaxJsonInputBytes) return Result<JsonValue>::failure("JSON input exceeds 4 MiB limit");
        if (!is_valid_utf8(src_)) return Result<JsonValue>::failure("JSON input contains invalid UTF-8");
        skip_ws();
        auto v = parse_value(0);
        if (!v) return v;
        skip_ws();
        if (pos_ != src_.size()) return Result<JsonValue>::failure("Unexpected trailing data after JSON root");
        return v;
    }

private:
    std::string_view src_;
    std::size_t pos_{0};

    void skip_ws() noexcept {
        while (pos_ < src_.size() && (src_[pos_] == ' ' || src_[pos_] == '\t' || src_[pos_] == '\r' || src_[pos_] == '\n')) ++pos_;
    }
    Result<JsonValue> parse_value(int depth) {
        skip_ws();
        if (pos_ >= src_.size()) return Result<JsonValue>::failure("Unexpected end of JSON input");
        const char c = src_[pos_];
        if (depth >= kMaxJsonDepth && (c == '{' || c == '[')) {
            return Result<JsonValue>::failure("JSON nesting exceeds depth 64");
        }
        if (c == '{') return parse_object(depth + 1);
        if (c == '[') return parse_array(depth + 1);
        if (c == '"') {
            auto s = parse_string();
            return s ? Result<JsonValue>::success(JsonValue{std::move(s.value)}) : Result<JsonValue>::failure(s.error);
        }
        if (c == 't' && src_.substr(pos_, 4U) == "true") { pos_ += 4U; return Result<JsonValue>::success(JsonValue{true}); }
        if (c == 'f' && src_.substr(pos_, 5U) == "false") { pos_ += 5U; return Result<JsonValue>::success(JsonValue{false}); }
        if (c == 'n' && src_.substr(pos_, 4U) == "null") { pos_ += 4U; return Result<JsonValue>::success(JsonValue{nullptr}); }
        if (c == '-' || (c >= '0' && c <= '9')) return parse_number();
        return Result<JsonValue>::failure("Unexpected token in JSON");
    }
    static void append_utf8(std::string& out, std::uint32_t cp) {
        if (cp <= 0x7FU) out.push_back(static_cast<char>(cp));
        else if (cp <= 0x7FFU) { out.push_back(static_cast<char>(0xC0U | (cp >> 6U))); out.push_back(static_cast<char>(0x80U | (cp & 0x3FU))); }
        else if (cp <= 0xFFFFU) { out.push_back(static_cast<char>(0xE0U | (cp >> 12U))); out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU))); out.push_back(static_cast<char>(0x80U | (cp & 0x3FU))); }
        else { out.push_back(static_cast<char>(0xF0U | (cp >> 18U))); out.push_back(static_cast<char>(0x80U | ((cp >> 12U) & 0x3FU))); out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU))); out.push_back(static_cast<char>(0x80U | (cp & 0x3FU))); }
    }
    std::optional<std::uint16_t> parse_hex4() noexcept {
        if (pos_ + 4U > src_.size()) return std::nullopt;
        std::uint16_t val = 0;
        for (int i = 0; i < 4; ++i) {
            const char c = src_[pos_++];
            val = static_cast<std::uint16_t>(val << 4U);
            if (c >= '0' && c <= '9') val |= static_cast<std::uint16_t>(c - '0');
            else if (c >= 'a' && c <= 'f') val |= static_cast<std::uint16_t>(10 + c - 'a');
            else if (c >= 'A' && c <= 'F') val |= static_cast<std::uint16_t>(10 + c - 'A');
            else return std::nullopt;
        }
        return val;
    }
    Result<std::string> parse_string() {
        if (pos_ >= src_.size() || src_[pos_] != '"') return Result<std::string>::failure("Expected '\"'");
        ++pos_;
        std::string out;
        while (pos_ < src_.size()) {
            const char c = src_[pos_++];
            if (c == '"') return Result<std::string>::success(std::move(out));
            if (static_cast<unsigned char>(c) < 0x20U) return Result<std::string>::failure("Unescaped control char in JSON");
            if (c != '\\') { out.push_back(c); continue; }
            if (pos_ >= src_.size()) return Result<std::string>::failure("Unterminated escape in JSON");
            const char esc = src_[pos_++];
            switch (esc) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u': {
                    const auto hi = parse_hex4();
                    if (!hi) return Result<std::string>::failure("Invalid \\uXXXX escape");
                    std::uint32_t cp = *hi;
                    if (cp >= 0xD800U && cp <= 0xDBFFU) {
                        if (pos_ + 2U > src_.size() || src_[pos_] != '\\' || src_[pos_ + 1U] != 'u') return Result<std::string>::failure("Unpaired surrogate");
                        pos_ += 2U;
                        const auto lo = parse_hex4();
                        if (!lo || *lo < 0xDC00U || *lo > 0xDFFFU) return Result<std::string>::failure("Invalid low surrogate");
                        cp = 0x10000U + (((cp - 0xD800U) << 10U) | (*lo - 0xDC00U));
                    } else if (cp >= 0xDC00U && cp <= 0xDFFFU) {
                        return Result<std::string>::failure("Unexpected low surrogate");
                    }
                    if (cp == 0U) return Result<std::string>::failure("NUL rejected in JSON string");
                    append_utf8(out, cp);
                    break;
                }
                default: return Result<std::string>::failure("Invalid JSON escape");
            }
        }
        return Result<std::string>::failure("Unterminated JSON string");
    }
    Result<JsonValue> parse_number() {
        const std::size_t start = pos_;
        if (src_[pos_] == '-') ++pos_;
        if (pos_ >= src_.size() || src_[pos_] < '0' || src_[pos_] > '9') return Result<JsonValue>::failure("Invalid JSON number");
        if (src_[pos_] == '0') ++pos_;
        else while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') ++pos_;
        bool is_float = false;
        if (pos_ < src_.size() && src_[pos_] == '.') {
            is_float = true; ++pos_;
            if (pos_ >= src_.size() || src_[pos_] < '0' || src_[pos_] > '9') return Result<JsonValue>::failure("Invalid JSON fraction");
            while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') ++pos_;
        }
        if (pos_ < src_.size() && (src_[pos_] == 'e' || src_[pos_] == 'E')) {
            is_float = true; ++pos_;
            if (pos_ < src_.size() && (src_[pos_] == '+' || src_[pos_] == '-')) ++pos_;
            if (pos_ >= src_.size() || src_[pos_] < '0' || src_[pos_] > '9') return Result<JsonValue>::failure("Invalid JSON exponent");
            while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') ++pos_;
        }
        const std::string_view sv = src_.substr(start, pos_ - start);
        if (!is_float) {
            std::int64_t iv = 0;
            const auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), iv, 10);
            if (ec == std::errc{} && ptr == sv.data() + sv.size()) return Result<JsonValue>::success(JsonValue{iv});
        }
        double dv = 0.0;
        const auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), dv);
        if (ec == std::errc{} && ptr == sv.data() + sv.size()) return Result<JsonValue>::success(JsonValue{dv});
        return Result<JsonValue>::failure("JSON number out of range");
    }
    Result<JsonValue> parse_array(int depth) {
        ++pos_;
        JsonArray arr;
        skip_ws();
        if (pos_ < src_.size() && src_[pos_] == ']') { ++pos_; return Result<JsonValue>::success(JsonValue{std::move(arr)}); }
        while (true) {
            auto el = parse_value(depth);
            if (!el) return el;
            arr.push_back(std::move(el.value));
            skip_ws();
            if (pos_ >= src_.size()) return Result<JsonValue>::failure("Unterminated JSON array");
            if (src_[pos_] == ']') { ++pos_; return Result<JsonValue>::success(JsonValue{std::move(arr)}); }
            if (src_[pos_] != ',') return Result<JsonValue>::failure("Expected ',' or ']' in JSON array");
            ++pos_;
        }
    }
    Result<JsonValue> parse_object(int depth) {
        ++pos_;
        JsonObject obj;
        skip_ws();
        if (pos_ < src_.size() && src_[pos_] == '}') { ++pos_; return Result<JsonValue>::success(JsonValue{std::move(obj)}); }
        while (true) {
            skip_ws();
            auto key = parse_string();
            if (!key) return Result<JsonValue>::failure(key.error);
            skip_ws();
            if (pos_ >= src_.size() || src_[pos_] != ':') return Result<JsonValue>::failure("Expected ':' in JSON object");
            ++pos_;
            auto val = parse_value(depth);
            if (!val) return val;
            JsonValue::set_key(obj, std::move(key.value), std::move(val.value));
            skip_ws();
            if (pos_ >= src_.size()) return Result<JsonValue>::failure("Unterminated JSON object");
            if (src_[pos_] == '}') { ++pos_; return Result<JsonValue>::success(JsonValue{std::move(obj)}); }
            if (src_[pos_] != ',') return Result<JsonValue>::failure("Expected ',' or '}' in JSON object");
            ++pos_;
        }
    }
};

void write_json_string(std::ostringstream& os, std::string_view s) {
    static constexpr char kHex[] = "0123456789abcdef";
    os << '"';
    for (unsigned char uc : s) {
        if (uc == '"') os << "\\\"";
        else if (uc == '\\') os << "\\\\";
        else if (uc == '\b') os << "\\b";
        else if (uc == '\f') os << "\\f";
        else if (uc == '\n') os << "\\n";
        else if (uc == '\r') os << "\\r";
        else if (uc == '\t') os << "\\t";
        else if (uc < 0x20U) os << "\\u00" << kHex[(uc >> 4U) & 0xFU] << kHex[uc & 0xFU];
        else os << static_cast<char>(uc);
    }
    os << '"';
}
void write_indent(std::ostringstream& os, bool pretty, int indent) {
    if (pretty) { os << '\n'; for (int i = 0; i < indent * 4; ++i) os << ' '; }
}

}  // namespace

Result<JsonValue> parse_json_strict(std::string_view src) { return JsonParser(src).parse(); }

void serialize_json(std::ostringstream& os, const JsonValue& v, bool pretty, int indent) {
    if (v.is_null()) os << "null";
    else if (v.is_bool()) os << (std::get<bool>(v.data) ? "true" : "false");
    else if (v.is_int()) os << std::get<std::int64_t>(v.data);
    else if (v.is_double()) {
        std::array<char, 64> buf{};
        const auto [ptr, ec] = std::to_chars(buf.data(), buf.data() + buf.size(), std::get<double>(v.data));
        if (ec == std::errc{}) os.write(buf.data(), ptr - buf.data());
        else os << "0";
    } else if (v.is_string()) {
        write_json_string(os, std::get<std::string>(v.data));
    } else if (v.is_array()) {
        const auto& arr = std::get<JsonArray>(v.data);
        if (arr.empty()) { os << "[]"; return; }
        os << '[';
        for (std::size_t i = 0; i < arr.size(); ++i) {
            if (i > 0U) os << ',';
            write_indent(os, pretty, indent + 1);
            serialize_json(os, arr[i], pretty, indent + 1);
        }
        write_indent(os, pretty, indent);
        os << ']';
    } else if (v.is_object()) {
        const auto& obj = std::get<JsonObject>(v.data);
        if (obj.empty()) { os << "{}"; return; }
        os << '{';
        for (std::size_t i = 0; i < obj.size(); ++i) {
            if (i > 0U) os << ',';
            write_indent(os, pretty, indent + 1);
            write_json_string(os, obj[i].first);
            os << (pretty ? ": " : ":");
            serialize_json(os, obj[i].second, pretty, indent + 1);
        }
        write_indent(os, pretty, indent);
        os << '}';
    }
}

}  // namespace awgcore::awg::detail
