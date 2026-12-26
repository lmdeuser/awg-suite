#include "horizon/horizon.hpp"

namespace awgcore::horizon {
namespace {

void append_json_str(std::string& out, std::string_view s) {
    static constexpr char kHex[] = "0123456789abcdef";
    out.push_back('"');
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') {
            out.push_back('\\');
            out.push_back(static_cast<char>(c));
        } else if (c < 0x20U) {
            out += "\\u00";
            out.push_back(kHex[c >> 4U]);
            out.push_back(kHex[c & 0x0FU]);
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    out.push_back('"');
}

void append_json_array(std::string& out, const std::vector<std::string>& items) {
    out.push_back('[');
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (i > 0) {
            out.push_back(',');
        }
        append_json_str(out, items[i]);
    }
    out.push_back(']');
}

}  // namespace

std::string evaluation_to_json(const HorizonEvaluation& eval) {
    std::string out = "{\"trusted\":";
    out += eval.trusted ? "true" : "false";
    out += ",\"standby_home_gateway\":";
    out += eval.standby_home_gateway ? "true" : "false";
    out += ",\"matched_horizon\":";
    append_json_str(out, eval.matched_horizon);
    out += ",\"local_zone\":";
    append_json_str(out, eval.local_zone);
    out += ",\"local_dns_servers\":";
    append_json_array(out, eval.local_dns_servers);
    out += ",\"sealed_zones\":";
    append_json_array(out, eval.sealed_zones);
    out += ",\"observed_spki_sha256\":";
    append_json_str(out, eval.observed_spki_sha256);
    out += ",\"root_fallback_gateway\":";
    append_json_str(out, eval.root_fallback_gateway);
    out += ",\"reason\":";
    append_json_str(out, eval.reason);
    out.push_back('}');
    return out;
}

HorizonMonitor::HorizonMonitor(ports::IProtectFd& protect, ports::IClock& clock) noexcept
    : protect_(protect), clock_(clock) {}

bool HorizonMonitor::probe(int fd, std::uint64_t net_handle, bool spki_matched) noexcept {
    last_ms_ = clock_.monotonic_ms();
    if (fd < 0 || !protect_.protect_and_bind(fd, net_handle)) {
        trusted_ = false;
        return false;
    }
    trusted_ = spki_matched;
    return trusted_;
}

HorizonEvaluation HorizonMonitor::evaluate(
    std::span<const HorizonProfile> profiles,
    std::span<const UplinkSnapshot> uplinks,
    std::uint64_t net_handle,
    bool auto_home_horizon,
    int timeout_ms) {
    last_ms_ = clock_.monotonic_ms();
    last_eval_ = evaluate_horizons(
        profiles,
        uplinks,
        auto_home_horizon,
        [this, net_handle](std::string_view host, std::uint16_t port, std::string_view sni, int tmo) {
            return probe_tls_spki_pin(host, port, sni, protect_, net_handle, tmo);
        },
        timeout_ms);
    trusted_ = last_eval_.trusted;
    return last_eval_;
}

const HorizonEvaluation& HorizonMonitor::last_evaluation() const noexcept {
    return last_eval_;
}

bool HorizonMonitor::is_trusted() const noexcept {
    return trusted_;
}

bool HorizonMonitor::is_standby_home_gateway() const noexcept {
    return last_eval_.standby_home_gateway;
}

std::int64_t HorizonMonitor::last_probe_ms() const noexcept {
    return last_ms_;
}

}  // namespace awgcore::horizon
