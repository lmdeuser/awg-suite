#ifndef AWG_LWIP_ARCH_CC_H
#define AWG_LWIP_ARCH_CC_H

#include <stdint.h>
#include <stdlib.h>

#ifndef BYTE_ORDER
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
#define BYTE_ORDER BIG_ENDIAN
#else
#define BYTE_ORDER LITTLE_ENDIAN
#endif
#endif

#define LWIP_NO_INTTYPES_H 0
#define LWIP_PLATFORM_DIAG(x) do { (void)0; } while (0)
#define LWIP_PLATFORM_ASSERT(x) do { abort(); } while (0)

#define PACK_STRUCT_FIELD(x) x
#define PACK_STRUCT_STRUCT __attribute__((packed))
#define PACK_STRUCT_BEGIN
#define PACK_STRUCT_END

#ifdef __cplusplus
extern "C" {
#endif
uint32_t awg_lwip_rand(void);
#ifdef __cplusplus
}
#endif

#define LWIP_RAND() awg_lwip_rand()

#endif /* AWG_LWIP_ARCH_CC_H */
