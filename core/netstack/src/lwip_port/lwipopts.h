#ifndef AWG_LWIPOPTS_H
#define AWG_LWIPOPTS_H

#define NO_SYS 1
#define SYS_LIGHTWEIGHT_PROT 0
#define MEM_LIBC_MALLOC 1
#define MEMP_MEM_MALLOC 1
#define MEM_ALIGNMENT 8

#define LWIP_IPV4 1
#define LWIP_IPV6 0
#define LWIP_ARP 0
#define LWIP_ETHERNET 0
#define LWIP_RAW 0
#define LWIP_ICMP 0
#define LWIP_IGMP 0
#define LWIP_DHCP 0
#define LWIP_AUTOIP 0
#define LWIP_ACD 0
#define LWIP_DNS 0
#define LWIP_UDP 0
#define LWIP_UDPLITE 0
#define LWIP_TCP 1
#define LWIP_ALTCP 0
#define LWIP_NETCONN 0
#define LWIP_SOCKET 0

#define LWIP_STATS 0
#define LWIP_STATS_DISPLAY 0
#define LWIP_NETIF_LOOPBACK 0
#define LWIP_HAVE_LOOPIF 0
#define LWIP_SINGLE_NETIF 0
#define LWIP_TIMERS 1
#define LWIP_TIMERS_CUSTOM 0

#define IP_FORWARD 0
#define IP_REASSEMBLY 0
#define IP_FRAG 0
#define SO_REUSE 1

#define TCP_MSS 1240
#define TCP_WND (16 * TCP_MSS)
#define LWIP_WND_SCALE 1
#define TCP_RCV_SCALE 2
#define TCP_SND_BUF (16 * TCP_MSS)
#define TCP_SND_QUEUELEN 64
#define TCP_SNDQUEUELOWAT (TCP_SND_QUEUELEN / 2)
#define TCP_LISTEN_BACKLOG 1
#define TCP_OVERSIZE TCP_MSS
#define LWIP_TCP_KEEPALIVE 1
#define LWIP_CHECKSUM_ON_COPY 0

#define CHECKSUM_GEN_IP 1
#define CHECKSUM_GEN_TCP 1
#define CHECKSUM_CHECK_IP 1
#define CHECKSUM_CHECK_TCP 1

#define LWIP_ERRNO_STDINCLUDE 1
#define LWIP_POSIX_SOCKETS_IO_NAMES 0
#define LWIP_DONT_PROVIDE_BYTEORDER_FUNCTIONS 1

#ifdef __cplusplus
extern "C" {
#endif
struct netif;
struct ip4_addr;
struct netif* awg_lwip_route_src(const struct ip4_addr* src, const struct ip4_addr* dest);
#ifdef __cplusplus
}
#endif

#define LWIP_HOOK_IP4_ROUTE_SRC(src, dest) awg_lwip_route_src((src), (dest))

#endif /* AWG_LWIPOPTS_H */
