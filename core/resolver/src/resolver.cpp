#include "resolver/resolver.hpp"
#include <memory>
#include "resolver/learn.hpp"
#include "resolver/unbound_ctx.hpp"

namespace awgcore::resolver {
namespace {
constexpr std::uint16_t rd_u16(std::span<const std::uint8_t> b, std::size_t o) noexcept {
    return static_cast<std::uint16_t>((std::uint16_t{b[o]} << 8) | b[o + 1]);
}
}  // namespace

DnsFront::DnsFront(ports::IResolver& backend, ports::IClock& clock) noexcept : backend_(backend), clock_(clock) {}
std::size_t DnsFront::handle_query(std::span<const std::uint8_t> query, std::span<std::uint8_t> reply) noexcept {
    if (query.size() < 12 || reply.empty()) return 0;
    last_ms_ = clock_.monotonic_ms();
    return backend_.resolve_wire(query, reply);
}
std::int64_t DnsFront::last_query_ms() const noexcept { return last_ms_; }

std::optional<DnsQueryView> parse_dns_query(std::span<const std::uint8_t> query) noexcept {
    if (query.size() < 12 || (query[2] & 0x80U) != 0 || rd_u16(query, 4) != 1U) return std::nullopt;
    DnsQueryView qv{rd_u16(query, 0), (query[2] & 0x01U) != 0, {}, 0, 0, 0};
    std::size_t off = 12, wire_len = 1;
    while (off < query.size()) {
        const std::uint8_t len = query[off];
        if (len == 0) { ++off; break; }
        if ((len & 0xC0U) != 0 || len > 63U || off + 1U + len >= query.size() || wire_len + 1U + len > 255U) return std::nullopt;
        for (std::size_t i = 1; i <= len; ++i) {
            const std::uint8_t ch = query[off + i];
            if (ch <= 0x1FU || ch == 0x7FU || ch == '.') return std::nullopt;
        }
        wire_len += 1U + len;
        if (!qv.qname.empty()) qv.qname.push_back('.');
        qv.qname.append(reinterpret_cast<const char*>(query.data() + off + 1U), len);
        off += 1U + len;
    }
    if (off + 4U > query.size()) return std::nullopt;
    if (qv.qname.empty()) qv.qname = ".";
    qv.qtype = rd_u16(query, off); qv.qclass = rd_u16(query, off + 2U); qv.qd_end = off + 4U;
    return qv;
}

std::vector<std::uint8_t> make_dns_error_reply(
    std::span<const std::uint8_t> query, int rcode, const DnsQueryView* qv) noexcept {
    if (query.size() < 12) return {};
    const bool keep_qd = qv && qv->qd_end >= 12 && qv->qd_end <= query.size();
    std::vector<std::uint8_t> out(query.begin(), query.begin() + (keep_qd ? qv->qd_end : 12));
    out[2] = static_cast<std::uint8_t>((query[2] & 0x79U) | 0x80U);
    out[3] = static_cast<std::uint8_t>(0x80U | (static_cast<unsigned>(rcode) & 0x0FU));
    out[4] = 0; out[5] = keep_qd ? 1 : 0;
    for (std::size_t i = 6; i < 12; ++i) out[i] = 0;
    return out;
}

AsyncDnsFront::AsyncDnsFront(UnboundEventContext& ctx, const LearnEngine* learn,
                             ILearnSink* sink, bool kill_switch) noexcept
    : ctx_(ctx), learn_(learn), sink_(sink), kill_switch_(kill_switch) {}

bool AsyncDnsFront::resolve_wire_async(std::span<const std::uint8_t> query, WireReplyCallback cb) noexcept {
    if (query.size() < 12) { if (cb) cb({}); return false; }
    auto qv = parse_dns_query(query);
    if (!qv) { if (cb) cb(make_dns_error_reply(query, 1)); return false; }
    auto state = std::make_shared<std::pair<WireReplyCallback, bool>>(std::move(cb), false);
    std::vector<std::uint8_t> raw_q(query.begin(), query.begin() + qv->qd_end);
    const LearnEngine* learn = learn_; ILearnSink* sink = sink_; const bool ks = kill_switch_;
    const bool ok = ctx_.resolve_event(qv->qname, qv->qtype, qv->qclass,
        [state, raw_q, qv = *qv, learn, sink, ks](ResolveResult res) mutable {
            if (state->second) return;
            state->second = true;
            if (res.rcode == 0 && res.sec != 1 && res.packet.size() >= 12) {
                res.packet[0] = raw_q[0]; res.packet[1] = raw_q[1];
                res.packet[2] = static_cast<std::uint8_t>((res.packet[2] & ~0x01U) | (raw_q[2] & 0x01U));
                if (learn && sink) res.packet.resize(learn->on_wire_reply(qv.qname, res.packet, ks, *sink));
                if (state->first) state->first(std::move(res.packet));
            } else if (state->first) {
                state->first(make_dns_error_reply(raw_q, (res.sec != 1 && res.rcode != 0) ? (res.rcode & 0x0F) : 2, &qv));
            }
        });
    if (!ok && !state->second && state->first) { state->second = true; state->first(make_dns_error_reply(raw_q, 2, &*qv)); }
    return ok;
}

CrossLoopAsyncResolver::CrossLoopAsyncResolver(AsyncDnsFront& front, PostFn post_to_resolver, PostFn post_to_caller) noexcept
    : front_(front), post_to_resolver_(std::move(post_to_resolver)), post_to_caller_(std::move(post_to_caller)) {}

CrossLoopAsyncResolver::~CrossLoopAsyncResolver() { alive_.reset(); }

bool CrossLoopAsyncResolver::resolve_wire_async(std::span<const std::uint8_t> query, WireCb cb) noexcept {
    if (!post_to_resolver_ || !post_to_caller_) return false;
    std::vector<std::uint8_t> q(query.begin(), query.end());
    std::weak_ptr<int> weak = alive_;
    AsyncDnsFront* front = &front_;
    PostFn to_caller = post_to_caller_;
    return post_to_resolver_([weak, front, q = std::move(q), to_caller = std::move(to_caller), cb = std::move(cb)]() mutable {
        if (weak.expired()) return;
        (void)front->resolve_wire_async(q, [weak, to_caller, cb = std::move(cb)](std::vector<std::uint8_t> rep) mutable {
            if (weak.expired() || !cb) return;
            (void)to_caller([weak, cb = std::move(cb), rep = std::move(rep)]() mutable {
                if (!weak.expired() && cb) cb(std::move(rep));
            });
        });
    });
}
}  // namespace awgcore::resolver
