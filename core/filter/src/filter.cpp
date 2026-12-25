#include "filter/filter.hpp"
#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <mutex>
#include "dns/dnsfilter/dnsfilter.h"
#include <ldns/ldns.h>

namespace awgcore::filter {
namespace {
std::string normalize_qname(std::string_view qname) noexcept {
    while (!qname.empty() && (qname.front() == ' ' || qname.front() == '\t' || qname.front() == '.')) {
        qname.remove_prefix(1);
    }
    while (!qname.empty() && (qname.back() == ' ' || qname.back() == '\t' || qname.back() == '.' || qname.back() == '\r')) {
        qname.remove_suffix(1);
    }
    std::string out;
    out.reserve(qname.size());
    for (char c : qname) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

std::size_t count_rules(std::string_view text) noexcept {
    std::size_t count = 0;
    std::size_t pos = 0;
    while (pos < text.size()) {
        const std::size_t nl = text.find('\n', pos);
        std::string_view ln = (nl == std::string_view::npos) ? text.substr(pos) : text.substr(pos, nl - pos);
        pos = (nl == std::string_view::npos) ? text.size() : nl + 1;
        while (!ln.empty() && (ln.front() == ' ' || ln.front() == '\t')) ln.remove_prefix(1);
        while (!ln.empty() && (ln.back() == ' ' || ln.back() == '\t' || ln.back() == '\r')) ln.remove_suffix(1);
        if (!ln.empty() && ln.front() != '#' && ln.front() != '!') ++count;
    }
    return count;
}

bool is_null_sink_ip(std::string_view ip) noexcept {
    return ip == "0.0.0.0" || ip == "::" || ip == "::0" || ip == "0:0:0:0:0:0:0:0" || ip == "127.0.0.1";
}

std::string extract_rr_value(const ldns_rr* rr) noexcept {
    if (!rr || ldns_rr_rd_count(rr) == 0) return {};
    char* s = ldns_rdf2str(ldns_rr_rdf(rr, 0));
    if (!s) return {};
    std::string val(s);
    std::free(s);
    const auto rtype = ldns_rr_get_type(rr);
    if ((rtype == LDNS_RR_TYPE_CNAME || rtype == LDNS_RR_TYPE_PTR) && !val.empty() && val.back() == '.') {
        val.pop_back();
    }
    return val;
}

void json_escape_append(std::string_view s, std::string& out) {
    out.push_back('"');
    for (unsigned char c : s) {
        if (c == '"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else if (c == '\b') out += "\\b";
        else if (c == '\f') out += "\\f";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (c < 0x20U) {
            char buf[7];
            std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
            out += buf;
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    out.push_back('"');
}

const char* action_name(FilterAction action) noexcept {
    if (action == FilterAction::Block) return "block";
    if (action == FilterAction::Rewrite) return "rewrite";
    return "allow";
}
}  // namespace

struct DnsFilterEngine::Impl {
    static constexpr std::size_t kRingCapacity = 512;
    mutable std::mutex engine_mtx;
    ag::dns::DnsFilter engine;
    ag::dns::DnsFilter::Handle handle{nullptr};
    bool is_enabled{true};
    mutable std::mutex stats_mtx;
    FilterStats stats;
    std::array<DnsLogEntry, kRingCapacity> ring{};
    std::size_t ring_head{0};
    std::size_t ring_count{0};
    ~Impl() { if (handle != nullptr) { engine.destroy(handle); handle = nullptr; } }
};

FilterEngine::FilterEngine(ports::IFeedSource& feeds) noexcept : feeds_(feeds) {}
std::size_t FilterEngine::load_ruleset(std::string_view id, std::span<std::uint8_t> scratch) noexcept {
    if (id.empty() || scratch.empty()) return 0;
    loaded_bytes_ = feeds_.read_feed(id, scratch);
    return loaded_bytes_;
}
bool FilterEngine::is_loaded() const noexcept { return loaded_bytes_ > 0; }

DnsFilterEngine::DnsFilterEngine() noexcept : impl_(std::make_unique<Impl>()) {}
DnsFilterEngine::~DnsFilterEngine() noexcept = default;
DnsFilterEngine::DnsFilterEngine(DnsFilterEngine&&) noexcept = default;
DnsFilterEngine& DnsFilterEngine::operator=(DnsFilterEngine&&) noexcept = default;

bool DnsFilterEngine::load_rules(std::string_view default_rules, std::string_view user_rules,
                                 std::string_view extra_rules) noexcept {
    if (!impl_) return false;
    ag::dns::DnsFilter::EngineParams params;
    params.mem_limit = 0;
    std::size_t total_rules = 0;
    auto push_filter = [&](std::int32_t id, std::string_view rules) {
        if (!rules.empty()) {
            params.filters.push_back({id, std::string(rules), true, {}});
            total_rules += count_rules(rules);
        }
    };
    push_filter(1, default_rules);
    push_filter(2, extra_rules);
    push_filter(3, user_rules);

    std::lock_guard<std::mutex> lock(impl_->engine_mtx);
    if (params.filters.empty()) {
        if (impl_->handle != nullptr) { impl_->engine.destroy(impl_->handle); impl_->handle = nullptr; }
        std::lock_guard<std::mutex> slock(impl_->stats_mtx);
        impl_->stats.loaded_rules = 0;
        return true;
    }
    auto [new_handle, err] = impl_->engine.create(params);
    if (err || new_handle == nullptr) {
        if (new_handle != nullptr) impl_->engine.destroy(new_handle);
        return false;
    }
    if (impl_->handle != nullptr) impl_->engine.destroy(impl_->handle);
    impl_->handle = new_handle;
    std::lock_guard<std::mutex> slock(impl_->stats_mtx);
    impl_->stats.loaded_rules = total_rules;
    return true;
}

void DnsFilterEngine::set_enabled(bool enabled) noexcept {
    if (!impl_) return;
    std::lock_guard<std::mutex> lock(impl_->engine_mtx);
    impl_->is_enabled = enabled;
}

bool DnsFilterEngine::enabled() const noexcept {
    if (!impl_) return false;
    std::lock_guard<std::mutex> lock(impl_->engine_mtx);
    return impl_->is_enabled;
}

FilterDecision DnsFilterEngine::evaluate_query(std::string_view qname, std::uint16_t qtype) const noexcept {
    FilterDecision out;
    if (!impl_) return out;
    const std::string norm = normalize_qname(qname);
    if (norm.empty()) return out;

    std::lock_guard<std::mutex> lock(impl_->engine_mtx);
    if (!impl_->is_enabled || impl_->handle == nullptr) return out;

    const auto matched = impl_->engine.match(impl_->handle, {norm, static_cast<ldns_rr_type>(qtype)});
    if (matched.empty()) return out;

    const auto eff = ag::dns::DnsFilter::get_effective_rules(matched);
    if (!eff.dnsrewrite.empty()) {
        auto rw = ag::dns::DnsFilter::apply_dnsrewrite_rules(eff.dnsrewrite);
        if (!rw.rules.empty() && rw.rules.front() != nullptr) {
            out.filter_id = rw.rules.front()->filter_id;
            out.rule_text = rw.rules.front()->text;
        }
        if (rw.rewritten_info.has_value()) {
            out.action = FilterAction::Rewrite;
            out.rcode = static_cast<std::uint16_t>(rw.rewritten_info->rcode);
            out.rewrite_cname = rw.rewritten_info->cname;
            for (const auto& rr : rw.rewritten_info->rrs) {
                if (!rr) continue;
                const std::uint32_t ttl = ldns_rr_ttl(rr.get());
                out.rewrite_rrs.push_back({static_cast<std::uint16_t>(ldns_rr_get_type(rr.get())),
                    ttl > 0 ? ttl : 60U, extract_rr_value(rr.get())});
            }
            return out;
        }
        if (eff.leftovers.empty() && !out.rule_text.empty()) return out;
    }
    if (!eff.leftovers.empty() && eff.leftovers.front() != nullptr) {
        const auto* r = eff.leftovers.front();
        out.filter_id = r->filter_id;
        out.rule_text = r->text;
        if (const auto* info = std::get_if<ag::dns::DnsFilter::AdblockRuleInfo>(&r->content)) {
            out.action = info->props.test(ag::dns::DnsFilter::DARP_EXCEPTION)
                ? FilterAction::Allow : FilterAction::Block;
        } else if (std::holds_alternative<ag::dns::DnsFilter::HostsRuleInfo>(r->content)) {
            for (const auto* lr : eff.leftovers) {
                const auto* h = lr ? std::get_if<ag::dns::DnsFilter::HostsRuleInfo>(&lr->content) : nullptr;
                if (!h) continue;
                if (is_null_sink_ip(h->ip)) { out.action = FilterAction::Block; out.rewrite_rrs.clear(); break; }
                out.action = FilterAction::Rewrite;
                const std::uint16_t rtype = (h->ip.find(':') != std::string::npos) ? LDNS_RR_TYPE_AAAA : LDNS_RR_TYPE_A;
                if (qtype == rtype || qtype == 0) out.rewrite_rrs.push_back({rtype, 60U, h->ip});
            }
        }
    }
    return out;
}

FilterDecision DnsFilterEngine::evaluate_cname_chain(std::span<const std::string> cnames, std::uint16_t qtype) const noexcept {
    for (const auto& cname : cnames) {
        FilterDecision d = evaluate_query(cname, qtype);
        if (d.action != FilterAction::Allow) return d;
    }
    return {};
}

void DnsFilterEngine::record_query(std::string_view qname, std::uint16_t qtype, const FilterDecision& decision,
                                   std::uint32_t elapsed_us, std::int64_t ts_ms, int hour_0_23) noexcept {
    if (!impl_) return;
    std::lock_guard<std::mutex> lock(impl_->stats_mtx);
    ++impl_->stats.total_queries;
    if (decision.action == FilterAction::Block) {
        ++impl_->stats.blocked_today;
        if (hour_0_23 >= 0 && hour_0_23 < 24) ++impl_->stats.hourly_blocked[static_cast<std::size_t>(hour_0_23)];
    } else if (decision.action == FilterAction::Rewrite) {
        ++impl_->stats.rewritten_today;
    } else {
        ++impl_->stats.allowed_today;
    }
    const char* src = decision.rule_text.empty() ? "upstream"
        : (decision.filter_id == 1 ? "default" : (decision.filter_id == 2 ? "extra" : (decision.filter_id == 3 ? "user" : "filter")));
    impl_->ring[impl_->ring_head] = DnsLogEntry{
        ts_ms, std::string(qname), qtype, decision.action, decision.rule_text, src, elapsed_us};
    impl_->ring_head = (impl_->ring_head + 1) % Impl::kRingCapacity;
    if (impl_->ring_count < Impl::kRingCapacity) ++impl_->ring_count;
}

FilterStats DnsFilterEngine::stats() const noexcept {
    if (!impl_) return {};
    std::lock_guard<std::mutex> lock(impl_->stats_mtx);
    return impl_->stats;
}

std::string DnsFilterEngine::stats_json() const {
    const FilterStats s = stats();
    std::string out = "{\"total_queries\":" + std::to_string(s.total_queries)
        + ",\"blocked_today\":" + std::to_string(s.blocked_today)
        + ",\"allowed_today\":" + std::to_string(s.allowed_today)
        + ",\"rewritten_today\":" + std::to_string(s.rewritten_today)
        + ",\"loaded_rules\":" + std::to_string(s.loaded_rules) + ",\"hourly_blocked\":[";
    for (std::size_t i = 0; i < s.hourly_blocked.size(); ++i) {
        if (i > 0) out.push_back(',');
        out += std::to_string(s.hourly_blocked[i]);
    }
    return out + "]}";
}

std::string DnsFilterEngine::recent_log_json(std::size_t max_entries) const {
    if (!impl_ || max_entries == 0) return "[]";
    std::vector<DnsLogEntry> snap;
    {
        std::lock_guard<std::mutex> lock(impl_->stats_mtx);
        const std::size_t n = std::min(max_entries, impl_->ring_count);
        snap.reserve(n);
        for (std::size_t i = 0; i < n; ++i) {
            snap.push_back(impl_->ring[(impl_->ring_head + Impl::kRingCapacity - 1 - i) % Impl::kRingCapacity]);
        }
    }
    std::string out = "[";
    for (std::size_t i = 0; i < snap.size(); ++i) {
        if (i > 0) out.push_back(',');
        const auto& e = snap[i];
        out += "{\"ts_ms\":" + std::to_string(e.ts_ms) + ",\"qname\":";
        json_escape_append(e.qname, out);
        out += ",\"qtype\":" + std::to_string(e.qtype) + ",\"action\":";
        json_escape_append(action_name(e.action), out);
        out += ",\"rule_text\":"; json_escape_append(e.rule_text, out);
        out += ",\"source\":"; json_escape_append(e.source, out);
        out += ",\"elapsed_us\":" + std::to_string(e.elapsed_us) + "}";
    }
    return out + "]";
}

void DnsFilterEngine::clear_volatile_stats() noexcept {
    if (!impl_) return;
    std::lock_guard<std::mutex> lock(impl_->stats_mtx);
    const std::size_t rules = impl_->stats.loaded_rules;
    impl_->stats = FilterStats{};
    impl_->stats.loaded_rules = rules;
    impl_->ring_head = 0;
    impl_->ring_count = 0;
}

std::string DnsFilterEngine::make_user_rule(std::string_view qname, bool block) noexcept {
    const std::string norm = normalize_qname(qname);
    if (norm.empty()) return {};
    return block ? ("||" + norm + "^") : ("@@||" + norm + "^");
}
}  // namespace awgcore::filter
