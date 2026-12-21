#include "resolver/unbound_opts.hpp"

#include <array>
#include <event2/event.h>
#include <unbound.h>
#include <unbound-event.h>

namespace awgcore::resolver {
namespace {

constexpr std::array<UnboundOption, 14> make_options(
    const char* msg_cache, const char* rrset_cache, bool disable_ipv6) noexcept {
    return {{
        {"edns-buffer-size:", "1232"},
        {"qname-minimisation:", "yes"},
        {"prefetch:", "yes"},
        {"serve-expired:", "yes"},
        {"serve-expired-ttl:", "86400"},
        {"cache-min-ttl:", "60"},
        {"cache-max-ttl:", "86400"},
        {"cache-max-negative-ttl:", "300"},
        {"harden-glue:", "yes"},
        {"harden-dnssec-stripped:", "yes"},
        {"harden-below-nxdomain:", "yes"},
        {"do-ip6:", disable_ipv6 ? "no" : "yes"},
        {"msg-cache-size:", msg_cache},
        {"rrset-cache-size:", rrset_cache},
    }};
}

constexpr auto kPrimary4m8mNoV6 = make_options("4m", "8m", true);
constexpr auto kPrimary4m8mV6 = make_options("4m", "8m", false);
constexpr auto kPrimary2m4mNoV6 = make_options("2m", "4m", true);
constexpr auto kPrimary2m4mV6 = make_options("2m", "4m", false);
constexpr auto kSecondaryNoV6 = make_options("256k", "512k", true);
constexpr auto kSecondaryV6 = make_options("256k", "512k", false);

int smoke_protect_cb(int fd, void* arg) {
    (void)fd;
    (void)arg;
    return 1;
}

}  // namespace

std::string_view unbound_version() noexcept {
    const char* ver = ub_version();
    return ver ? std::string_view(ver) : std::string_view{};
}

std::span<const UnboundOption> baseline_options(CacheProfile profile, bool disable_ipv6) noexcept {
    switch (profile) {
        case CacheProfile::Primary4m8m:
            return disable_ipv6 ? kPrimary4m8mNoV6 : kPrimary4m8mV6;
        case CacheProfile::PrimaryCompact2m4m:
            return disable_ipv6 ? kPrimary2m4mNoV6 : kPrimary2m4mV6;
        case CacheProfile::Secondary256k512k:
            return disable_ipv6 ? kSecondaryNoV6 : kSecondaryV6;
    }
    return kPrimary4m8mNoV6;
}

VendorSmokeReport run_vendor_unbound_smoke(CacheProfile profile, bool disable_ipv6) noexcept {
    VendorSmokeReport rep{};
    rep.version = unbound_version();

    event_base* base = event_base_new();
    if (!base) {
        return rep;
    }
    ub_ctx* ctx = ub_ctx_create_event(base);
    if (!ctx) {
        event_base_free(base);
        return rep;
    }
    rep.event_ctx_created = true;

    int dummy = 0;
    rep.protect_cb_before_finalize = ub_ctx_set_fd_protect_cb(ctx, &smoke_protect_cb, &dummy);
    for (const auto& opt : baseline_options(profile, disable_ipv6)) {
        if (ub_ctx_set_option(ctx, opt.key.data(), opt.val.data()) == UB_NOERROR) {
            ++rep.options_applied;
        } else {
            ++rep.options_failed;
        }
    }
    if (ub_ctx_zone_add(ctx, "smoke.invalid.", "always_nxdomain") == UB_NOERROR) {
        rep.protect_cb_after_finalize = ub_ctx_set_fd_protect_cb(ctx, &smoke_protect_cb, &dummy);
    }

    ub_ctx_delete(ctx);
    event_base_free(base);
    return rep;
}

}  // namespace awgcore::resolver
