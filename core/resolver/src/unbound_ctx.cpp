#include "resolver/unbound_ctx.hpp"
#include <algorithm>
#include <atomic>
#include <fcntl.h>
#include <sys/stat.h>
#include <unbound-event.h>
#include <unbound.h>
#include <unistd.h>

namespace awgcore::resolver {
namespace {
std::atomic<std::size_t> g_active_ctxs{0};
std::atomic<std::uint64_t> g_cfg_seq{0};
bool write_cfg_file(std::string_view text, std::string_view dir, std::string& out_path) noexcept {
    struct stat st{}; std::string dstr(dir);
    if (dir.empty() || ::lstat(dstr.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) return false;
    out_path = dstr + "/.ubcfg." + std::to_string(::getpid()) + "." + std::to_string(g_cfg_seq.fetch_add(1, std::memory_order_relaxed));
    const int fd = ::open(out_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    std::size_t off = 0;
    while (off < text.size()) {
        const ssize_t n = ::write(fd, text.data() + off, text.size() - off);
        if (n <= 0) { ::close(fd); ::unlink(out_path.c_str()); return false; }
        off += static_cast<std::size_t>(n);
    }
    ::close(fd); return true;
}
}  // namespace

struct UnboundEventContext::Impl {
    struct Slot { Impl* owner{nullptr}; ResolveCallback cb; int async_id{0}; bool done{false}, in_call{false}; };
    EventLoop& loop; CacheProfile profile; bool disable_v6; ProtectMode mode;
    ports::IProtectFd* protect_fd; std::atomic<std::uint64_t> net_handle;
    ub_ctx* ctx{nullptr}; bool slot_acquired{false}, finalized{false};
    std::atomic<std::uint64_t> flushes{0};
    std::string saved_cfg, saved_dir, saved_ta, saved_ta_file;
    std::vector<std::pair<std::string, std::string>> saved_opts, saved_zones;
    std::vector<std::shared_ptr<Slot>> inflight;
    Impl(EventLoop& l, CacheProfile p, bool dv6, ProtectMode m, ports::IProtectFd* pf, std::uint64_t nh) noexcept
        : loop(l), profile(p), disable_v6(dv6), mode(m), protect_fd(pf), net_handle(nh) {}
    static int protect_cb(int fd, void* arg) noexcept {
        auto* s = static_cast<Impl*>(arg);
        const std::uint64_t nh = s ? s->net_handle.load(std::memory_order_acquire) : 0ULL;
        return (s && fd >= 0 && s->protect_fd && nh != 0 && s->protect_fd->protect_and_bind(fd, nh)) ? 1 : 0;
    }
    static void on_ub_event(void* mydata, int rcode, void* pkt, int pkt_len, int sec, char* why, int rl) noexcept {
        auto* s = static_cast<Slot*>(mydata); ResolveResult res{rcode, {}, sec, why ? why : "", rl != 0};
        if (pkt && pkt_len > 0) { const auto* b = static_cast<const std::uint8_t*>(pkt); res.packet.assign(b, b + pkt_len); }
        auto cb = std::move(s->cb); s->done = true;
        if (!s->in_call && s->owner) { auto& v = s->owner->inflight; v.erase(std::remove_if(v.begin(), v.end(), [&](const auto& p) { return p.get() == s; }), v.end()); }
        if (cb) cb(std::move(res));
    }
    bool apply_cfg_raw(std::string_view cfg, std::string_view dir) noexcept {
        std::string path; if (!write_cfg_file(cfg, dir, path)) return false;
        const int rc = ub_ctx_config(ctx, path.c_str()); ::unlink(path.c_str()); return rc == UB_NOERROR;
    }
    bool init_ctx() noexcept {
        ctx = ub_ctx_create_event(static_cast<event_base*>(loop.native_handle())); if (!ctx) return false;
        if (mode == ProtectMode::DirectProtected && ub_ctx_set_fd_protect_cb(ctx, &protect_cb, this) != UB_NOERROR) return false;
        for (const auto& o : baseline_options(profile, disable_v6)) if (ub_ctx_set_option(ctx, o.key.data(), o.val.data()) != UB_NOERROR) return false;
        if (!saved_cfg.empty() && !apply_cfg_raw(saved_cfg, saved_dir)) return false;
        for (const auto& [k, v] : saved_opts) if (ub_ctx_set_option(ctx, k.c_str(), v.c_str()) != UB_NOERROR) return false;
        if (!saved_ta.empty() && ub_ctx_add_ta_autr(ctx, saved_ta.c_str()) != UB_NOERROR) return false;
        if (!saved_ta_file.empty() && ub_ctx_add_ta_file(ctx, saved_ta_file.c_str()) != UB_NOERROR) return false;
        for (const auto& [z, t] : saved_zones) if (ub_ctx_zone_add(ctx, z.c_str(), t.c_str()) != UB_NOERROR) return false;
        finalized = false; return true;
    }
    void destroy_ctx() noexcept {
        if (ctx) { for (const auto& s : inflight) if (s->async_id != 0) (void)ub_cancel(ctx, s->async_id); ub_ctx_delete(ctx); ctx = nullptr; }
        inflight.clear();
    }
    void shutdown() noexcept { destroy_ctx(); if (slot_acquired) { g_active_ctxs.fetch_sub(1, std::memory_order_acq_rel); slot_acquired = false; } }
};

UnboundEventContext::UnboundEventContext(EventLoop& loop, CacheProfile profile, bool disable_ipv6,
                                         ProtectMode protect_mode, ports::IProtectFd* protect_fd, std::uint64_t net_handle) noexcept {
    if (!loop.ok() || !loop.on_loop_thread() || (protect_mode == ProtectMode::DirectProtected && (!protect_fd || net_handle == 0))) return;
    std::size_t cur = g_active_ctxs.load(std::memory_order_acquire);
    while (cur < kMaxContexts && !g_active_ctxs.compare_exchange_weak(cur, cur + 1, std::memory_order_acq_rel)) {}
    if (cur >= kMaxContexts) return;
    impl_ = std::make_shared<Impl>(loop, profile, disable_ipv6, protect_mode, protect_fd, net_handle);
    impl_->slot_acquired = true;
    if (!impl_->init_ctx()) { impl_->shutdown(); impl_.reset(); }
}
UnboundEventContext::~UnboundEventContext() noexcept { if (impl_) impl_->shutdown(); }
bool UnboundEventContext::ok() const noexcept { return impl_ && impl_->ctx != nullptr; }
std::size_t UnboundEventContext::active_contexts() noexcept { return g_active_ctxs.load(std::memory_order_acquire); }
bool UnboundEventContext::set_option(std::string_view k, std::string_view v) noexcept {
    if (!ok() || !impl_->loop.on_loop_thread()) return false;
    std::string ks(k), vs(v); if (ub_ctx_set_option(impl_->ctx, ks.c_str(), vs.c_str()) != UB_NOERROR) return false;
    impl_->saved_opts.emplace_back(std::move(ks), std::move(vs)); return true;
}
bool UnboundEventContext::zone_add(std::string_view z, std::string_view t) noexcept {
    if (!ok() || !impl_->loop.on_loop_thread()) return false;
    std::string zs(z), ts(t); if (ub_ctx_zone_add(impl_->ctx, zs.c_str(), ts.c_str()) != UB_NOERROR) return false;
    impl_->finalized = true; impl_->saved_zones.emplace_back(std::move(zs), std::move(ts)); return true;
}
bool UnboundEventContext::add_ta_autr(std::string_view p) noexcept {
    if (!ok() || !impl_->loop.on_loop_thread()) return false;
    std::string ps(p); if (ub_ctx_add_ta_autr(impl_->ctx, ps.c_str()) != UB_NOERROR) return false;
    impl_->saved_ta = std::move(ps); return true;
}
bool UnboundEventContext::add_ta_file(std::string_view p) noexcept {
    if (!ok() || !impl_->loop.on_loop_thread()) return false;
    std::string ps(p); if (ub_ctx_add_ta_file(impl_->ctx, ps.c_str()) != UB_NOERROR) return false;
    impl_->saved_ta_file = std::move(ps); return true;
}
bool UnboundEventContext::configure_from_text(std::string_view cfg, std::string_view dir) noexcept {
    if (!ok() || !impl_->loop.on_loop_thread() || impl_->finalized || !impl_->apply_cfg_raw(cfg, dir)) return false;
    impl_->saved_cfg = std::string(cfg); impl_->saved_dir = std::string(dir); return true;
}
bool UnboundEventContext::reconfigure_from_text(std::string_view cfg, std::string_view dir) noexcept {
    if (!ok() || !impl_->loop.on_loop_thread() || !impl_->ctx) return false;
    auto old_inflight = std::move(impl_->inflight);
    impl_->inflight.clear();
    for (const auto& s : old_inflight) if (s->async_id != 0) (void)ub_cancel(impl_->ctx, s->async_id);
    ub_ctx_delete(impl_->ctx); impl_->ctx = nullptr;
    const std::string prev_cfg = impl_->saved_cfg;
    const std::string prev_dir = impl_->saved_dir;
    impl_->saved_cfg = std::string(cfg);
    impl_->saved_dir = std::string(dir);
    bool reinit_ok = impl_->init_ctx();
    if (!reinit_ok) {
        impl_->destroy_ctx();
        impl_->saved_cfg = prev_cfg;
        impl_->saved_dir = prev_dir;
        (void)impl_->init_ctx();
    } else {
        impl_->finalized = true;
        impl_->flushes.fetch_add(1, std::memory_order_relaxed);
    }
    for (auto& s : old_inflight) if (s->cb && !s->done) { auto cb = std::move(s->cb); s->done = true; cb(ResolveResult{2, {}, 0, "reconfigured", false}); }
    return reinit_ok;
}
bool UnboundEventContext::resolve_event(std::string_view qname, int rrtype, int rrclass, ResolveCallback cb) noexcept {
    if (!ok() || !impl_->loop.on_loop_thread() || qname.empty()) return false;
    auto pin = impl_; pin->finalized = true;
    auto slot = std::make_shared<Impl::Slot>(); slot->owner = pin.get(); slot->cb = std::move(cb); slot->in_call = true;
    pin->inflight.push_back(slot);
    std::string name(qname); int async_id = 0;
    const int rc = ub_resolve_event(pin->ctx, name.c_str(), rrtype, rrclass, slot.get(), &Impl::on_ub_event, &async_id);
    slot->in_call = false;
    if (rc != UB_NOERROR || slot->done) { const bool was_done = slot->done; auto& v = pin->inflight; v.erase(std::remove_if(v.begin(), v.end(), [&](const auto& p) { return p.get() == slot.get(); }), v.end()); return rc == UB_NOERROR && was_done; }
    slot->async_id = async_id; return true;
}
bool UnboundEventContext::flush_negative() noexcept {
    if (!ok() || !impl_->loop.on_loop_thread() || !impl_->finalized || !impl_->ctx) return false;
    auto old_inflight = std::move(impl_->inflight);
    impl_->inflight.clear();
    for (const auto& s : old_inflight) if (s->async_id != 0) (void)ub_cancel(impl_->ctx, s->async_id);
    ub_ctx_delete(impl_->ctx); impl_->ctx = nullptr;
    const bool reinit_ok = impl_->init_ctx();
    if (reinit_ok) { impl_->finalized = true; impl_->flushes.fetch_add(1, std::memory_order_relaxed); }
    else impl_->destroy_ctx();
    for (auto& s : old_inflight) if (s->cb && !s->done) { auto cb = std::move(s->cb); s->done = true; cb(ResolveResult{2, {}, 0, "flushed", false}); }
    return reinit_ok;
}
bool UnboundEventContext::flush_infra_all() noexcept { return flush_negative(); }
void UnboundEventContext::set_net_handle(std::uint64_t net_handle) noexcept {
    if (impl_) impl_->net_handle.store(net_handle, std::memory_order_release);
}
std::uint64_t UnboundEventContext::flush_count() const noexcept {
    return impl_ ? impl_->flushes.load(std::memory_order_acquire) : 0ULL;
}
}  // namespace awgcore::resolver
