// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <linux/if_packet.h>
#include <bpf/bpf_helpers.h>

#include "network_headers.h"

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct network_counts);
} network_counts SEC(".maps");

SEC("socket")
int count_inbound(struct __sk_buff *packet)
{
    if (packet->pkt_type == PACKET_OUTGOING)
        return 0;

    __u32 key = 0;
    struct network_counts *counts = bpf_map_lookup_elem(&network_counts, &key);
    if (counts) {
        unsigned int flags = network_classify(packet, packet->len);
        unsigned int protocol = flags & ~NETWORK_IP_OPTIONS;
        if (protocol < NETWORK_PROTOCOL_COUNT)
            ++counts->packets[protocol];
        if (flags & NETWORK_IP_OPTIONS) {
            ++counts->ipv4_options;
            if (protocol == NETWORK_IPV4_TCP)
                ++counts->ipv4_tcp_options;
        }
    }

    /* Zero discards the private packet-socket copy; the network stack still receives it. */
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
