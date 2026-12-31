#define _GNU_SOURCE
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <inttypes.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "network_headers.h"
#include "network_object.h"

static int monitor(const char *name, unsigned int seconds)
{
    unsigned int index = if_nametoindex(name);
    if (!index) {
        fprintf(stderr, "Interface unavailable: %s\n", name);
        return 1;
    }

    int fd = -1, query = -1, result = 1;
    struct bpf_object *object = NULL;
    struct network_counts *per_cpu = NULL;
    const char *stage = "query interface type";
    struct ifreq interface = {0};
    memcpy(interface.ifr_name, name, strlen(name) + 1);
    query = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (query < 0 || ioctl(query, SIOCGIFHWADDR, &interface))
        goto done;
    if (interface.ifr_hwaddr.sa_family != ARPHRD_ETHER &&
        interface.ifr_hwaddr.sa_family != ARPHRD_LOOPBACK) {
        fprintf(stderr, "Unsupported link type: use Ethernet or loopback.\n");
        goto cleanup;
    }

    stage = "open packet socket (requires CAP_NET_RAW)";
    fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);
    if (fd < 0)
        goto done;
    stage = "open embedded network sensor";
    object = bpf_object__open_mem(network_object, sizeof(network_object), NULL);
    if (!object)
        goto done;
    stage = "load network sensor (requires BPF privileges)";
    int error = bpf_object__load(object);
    if (error) {
        errno = -error;
        goto done;
    }

    stage = "find compiled filter and counters";
    struct bpf_program *filter = bpf_object__find_program_by_name(object, "count_inbound");
    int counter = bpf_object__find_map_fd_by_name(object, "network_counts");
    if (!filter || counter < 0) {
        errno = ENOENT;
        goto done;
    }
    stage = "read the number of possible CPUs";
    int cpus = libbpf_num_possible_cpus();
    if (cpus <= 0) {
        errno = cpus < 0 ? -cpus : EINVAL;
        goto done;
    }
    stage = "allocate counters";
    per_cpu = calloc((size_t)cpus, sizeof(*per_cpu));
    if (!per_cpu)
        goto done;

    stage = "attach observation filter";
    int program_fd = bpf_program__fd(filter);
    if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_BPF, &program_fd, sizeof(program_fd)))
        goto done;
    stage = "bind packet socket to interface";
    struct sockaddr_ll scope = {
        .sll_family = AF_PACKET,
        .sll_protocol = htons(ETH_P_ALL),
        .sll_ifindex = (int)index,
    };
    if (bind(fd, (struct sockaddr *)&scope, sizeof(scope)))
        goto done;
    fprintf(stderr, "Monitoring %s for %u seconds\n", name, seconds);
    unsigned int remaining = seconds;
    while (remaining)
        remaining = sleep(remaining);
    close(fd);
    fd = -1;

    if (if_nametoindex(name) != index) {
        fprintf(stderr, "Interface changed during capture; counters are incomplete.\n");
        goto cleanup;
    }
    stage = "read counters";
    __u32 key = 0;
    if (bpf_map_lookup_elem(counter, &key, per_cpu))
        goto done;
    struct network_counts counts = {0};
    for (int cpu = 0; cpu < cpus; ++cpu) {
        for (int protocol = 0; protocol < NETWORK_PROTOCOL_COUNT; ++protocol)
            counts.packets[protocol] += per_cpu[cpu].packets[protocol];
        counts.ipv4_options += per_cpu[cpu].ipv4_options;
        counts.ipv4_tcp_options += per_cpu[cpu].ipv4_tcp_options;
    }
    printf("{\"ifindex\":%u,\"seconds\":%u,\"ipv4_tcp\":%" PRIu64
           ",\"ipv4_udp\":%" PRIu64 ",\"ipv6_tcp\":%" PRIu64 ",\"ipv6_udp\":%" PRIu64
           ",\"ipv4_with_ip_options\":%" PRIu64 ",\"ipv4_tcp_with_ip_options\":%" PRIu64
           ",\"other\":%" PRIu64 "}\n", index, seconds,
           (uint64_t)counts.packets[NETWORK_IPV4_TCP], (uint64_t)counts.packets[NETWORK_IPV4_UDP],
           (uint64_t)counts.packets[NETWORK_IPV6_TCP], (uint64_t)counts.packets[NETWORK_IPV6_UDP],
           (uint64_t)counts.ipv4_options, (uint64_t)counts.ipv4_tcp_options,
           (uint64_t)counts.packets[NETWORK_OTHER]);
    result = 0;
    goto cleanup;

done:
    fprintf(stderr, "Cannot %s: %s\n", stage, strerror(errno));
cleanup:
    free(per_cpu);
    if (fd >= 0)
        close(fd);
    if (query >= 0)
        close(query);
    bpf_object__close(object);
    return result;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--help")) {
        puts("Usage: kernox-network INTERFACE [SECONDS]");
        return 0;
    }
    unsigned long seconds = 5;
    if (argc == 3 && argv[2][0] && strspn(argv[2], "0123456789") == strlen(argv[2]))
        seconds = strtoul(argv[2], NULL, 10);
    else if (argc != 2)
        seconds = 0;
    if (!seconds || seconds > 3600 || !argv[1][0] || strlen(argv[1]) >= IF_NAMESIZE) {
        fputs("Usage: kernox-network INTERFACE [SECONDS from 1 to 3600]\n", stderr);
        return 2;
    }
    return monitor(argv[1], (unsigned int)seconds);
}
