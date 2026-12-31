#ifndef KERNOX_NETWORK_HEADERS_H
#define KERNOX_NETWORK_HEADERS_H

#include <linux/types.h>

enum network_protocol {
    NETWORK_OTHER, NETWORK_IPV4_TCP, NETWORK_IPV4_UDP, NETWORK_IPV6_TCP, NETWORK_IPV6_UDP,
    NETWORK_PROTOCOL_COUNT,
};

enum { NETWORK_IP_OPTIONS = 8 };

struct network_counts {
    __u64 packets[NETWORK_PROTOCOL_COUNT];
    __u64 ipv4_options;
    __u64 ipv4_tcp_options;
};

#ifdef __BPF__
#define NETWORK_INLINE static __inline __attribute__((always_inline))
#else
#define NETWORK_INLINE static inline
#endif

NETWORK_INLINE int network_read(const void *packet, unsigned int offset, void *header, unsigned int size)
{
#ifdef __BPF__
    return bpf_skb_load_bytes(packet, offset, header, size) == 0;
#else
    __builtin_memcpy(header, (const unsigned char *)packet + offset, size);
    return 1;
#endif
}

NETWORK_INLINE unsigned int network_classify(const void *packet, unsigned int length)
{
    unsigned char frame[14];
    if (length < sizeof(frame) || !network_read(packet, 0, frame, sizeof(frame)))
        return NETWORK_OTHER;
    unsigned int ether_type = (frame[12] << 8) | frame[13];
    unsigned int offset = sizeof(frame);

    /* shortcut: classify up to two on-wire VLAN tags; deeper encapsulation needs its own parser. */
#ifdef __BPF__
#pragma unroll
#endif
    for (int tag = 0; tag < 2; ++tag) {
        if (ether_type != 0x8100 && ether_type != 0x88a8)
            break;
        unsigned char vlan[4];
        if (length < offset + sizeof(vlan) || !network_read(packet, offset, vlan, sizeof(vlan)))
            return NETWORK_OTHER;
        ether_type = (vlan[2] << 8) | vlan[3];
        offset += sizeof(vlan);
    }

    if (ether_type == 0x0800) {
        unsigned char ip[20];
        if (length < offset + sizeof(ip) || !network_read(packet, offset, ip, sizeof(ip)) || ip[0] >> 4 != 4)
            return NETWORK_OTHER;
        unsigned int header_size = (ip[0] & 15) * 4;
        if (header_size < sizeof(ip) || length < offset + header_size)
            return NETWORK_OTHER;
        unsigned int category = ip[9] == 6 ? NETWORK_IPV4_TCP :
                                ip[9] == 17 ? NETWORK_IPV4_UDP : NETWORK_OTHER;
        return category | (header_size > 20 ? NETWORK_IP_OPTIONS : 0);
    }
    if (ether_type == 0x86dd) {
        unsigned char ip[40];
        if (length < offset + sizeof(ip) || !network_read(packet, offset, ip, sizeof(ip)) || ip[0] >> 4 != 6)
            return NETWORK_OTHER;
        /* shortcut: count direct IPv6 TCP/UDP only until extension headers are supported. */
        if (ip[6] == 6)
            return NETWORK_IPV6_TCP;
        if (ip[6] == 17)
            return NETWORK_IPV6_UDP;
    }
    return NETWORK_OTHER;
}

#undef NETWORK_INLINE
#endif
