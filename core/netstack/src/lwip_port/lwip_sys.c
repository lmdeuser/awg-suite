#include <stddef.h>
#include <stdint.h>
#include <sys/random.h>
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif

struct netif;
struct ip4_addr;
typedef struct netif* (*awg_route_src_fn)(const struct ip4_addr* src, const struct ip4_addr* dest, void* ctx);

static awg_route_src_fn g_route_src_fn = NULL;
static void* g_route_src_ctx = NULL;

void awg_lwip_set_route_src_hook(awg_route_src_fn fn, void* ctx) {
    g_route_src_fn = fn;
    g_route_src_ctx = ctx;
}

struct netif* awg_lwip_route_src(const struct ip4_addr* src, const struct ip4_addr* dest) {
    if (g_route_src_fn != NULL) {
        return g_route_src_fn(src, dest, g_route_src_ctx);
    }
    return NULL;
}

uint32_t sys_now(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0U;
    }
    const uint64_t ms = (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000LL);
    return (uint32_t)ms;
}

uint32_t awg_lwip_rand(void) {
    uint32_t val = 0U;
    if (getrandom(&val, sizeof(val), 0) != (ssize_t)sizeof(val)) {
        val = sys_now() ^ 0x9E3779B9U;
    }
    return val;
}

#ifdef __cplusplus
}
#endif
