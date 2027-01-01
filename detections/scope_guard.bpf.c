// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <linux/un.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "prevention_policy.h"

enum {
    KERNOX_AF_INET = 2, KERNOX_AF_INET6 = 10, KERNOX_AF_PPPOX = 24,
    KERNOX_AF_BLUETOOTH = 31, KERNOX_IPPROTO_TCP = 6, KERNOX_SOL_SOCKET = 1,
    KERNOX_SO_ATTACH_FILTER = 26, KERNOX_PPP_PROTO_OE = 0, KERNOX_BTPROTO_L2CAP = 0,
};
enum { CREATE = 1, OPEN, ATTACH, ATTACH_QUEUE, CONNECT, BIND, SETSOCKOPT };

struct {
    __uint(type, BPF_MAP_TYPE_CGROUP_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} boundaries SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 65536);
} decisions SEC(".maps");

__u64 dropped_decisions;
__u64 scope_errors;

static __always_inline int in_scope(void)
{
    long inside = bpf_current_task_under_cgroup(&boundaries, 0);
    if (inside < 0)
        __sync_fetch_and_add(&scope_errors, 1);
    return inside == 1;
}

static __always_inline int deny(int operation)
{
    struct scoped_policy_event *event = bpf_ringbuf_reserve(&decisions, sizeof(*event), 0);
    if (event) {
        *event = (struct scoped_policy_event) {
            .monotonic_ns = bpf_ktime_get_ns(),
            .cgroup_id = bpf_get_current_cgroup_id(),
            .pid = bpf_get_current_pid_tgid() >> 32,
            .uid = (__u32)bpf_get_current_uid_gid(),
            .value = operation,
            .decision = -EACCES,
        };
        bpf_ringbuf_submit(event, 0);
    } else {
        __sync_fetch_and_add(&dropped_decisions, 1);
    }
    return -EACCES;
}

struct sock_common___kernox {
    unsigned short skc_family;
} __attribute__((preserve_access_index));

struct sock___kernox {
    struct sock_common___kernox __sk_common;
    unsigned short sk_protocol;
} __attribute__((preserve_access_index));

struct socket___kernox {
    struct sock___kernox *sk;
} __attribute__((preserve_access_index));

#if defined(KERNOX_SCOPE_TCP_FILTER)
SEC("lsm/socket_setsockopt")
int BPF_PROG(scope_setsockopt, struct socket___kernox *socket, int level, int option, int prior)
{
    (void)ctx;
    if (prior || level != KERNOX_SOL_SOCKET || option != KERNOX_SO_ATTACH_FILTER)
        return prior;

    struct sock___kernox *sk = BPF_CORE_READ(socket, sk);
    unsigned short family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if ((family != KERNOX_AF_INET && family != KERNOX_AF_INET6) ||
        BPF_CORE_READ_BITFIELD_PROBED(sk, sk_protocol) != KERNOX_IPPROTO_TCP)
        return 0;
    return in_scope() ? deny(SETSOCKOPT) : 0;
}
#endif

#if defined(KERNOX_SCOPE_LIBVIRT_RO)
struct unix_address___kernox {
    int len;
    struct sockaddr_un name[];
} __attribute__((preserve_access_index));

struct unix_sock___kernox {
    struct unix_address___kernox *addr;
} __attribute__((preserve_access_index));

static __always_inline int libvirt_prefix(const char *path)
{
    /* Compare bytes directly so Clang cannot add a string data map to the policy ABI. */
    return path[0] == '/' && path[1] == 'r' && path[2] == 'u' && path[3] == 'n' &&
           path[4] == '/' && path[5] == 'l' && path[6] == 'i' && path[7] == 'b' &&
           path[8] == 'v' && path[9] == 'i' && path[10] == 'r' && path[11] == 't' &&
           path[12] == '/';
}

SEC("lsm/unix_stream_connect")
int BPF_PROG(scope_unix_connect, struct sock___kernox *client, struct sock___kernox *peer,
             struct sock___kernox *accepted, int prior)
{
    (void)ctx;
    (void)client;
    (void)accepted;
    if (prior || !in_scope())
        return prior;

    struct unix_address___kernox *address = BPF_CORE_READ((struct unix_sock___kernox *)peer, addr);
    if (!address)
        return 0;
    char path[sizeof(((struct sockaddr_un *)0)->sun_path)] = {};
    const int path_offset = __builtin_offsetof(struct sockaddr_un, sun_path);
    int length = BPF_CORE_READ(address, len);
    if (length <= path_offset || length > (int)sizeof(struct sockaddr_un))
        return 0;
    const char *bound = (const char *)address +
        bpf_core_field_offset(struct unix_address___kernox, name) + path_offset;
    long size = bpf_probe_read_kernel_str(path, length - path_offset, bound);
    if (size <= 0) {
        __sync_fetch_and_add(&scope_errors, 1);
        return 0;
    }

    const int prefix = sizeof("/run/libvirt/") - 1;
    const int old_prefix = sizeof("/var/run/libvirt/") - 1;
    const int suffix = sizeof("-sock-ro") - 1;
    if (size <= prefix + suffix + 1 || size > (long)sizeof(path))
        return 0;
    if (!libvirt_prefix(path) &&
        (size <= old_prefix + suffix + 1 || path[0] != '/' || path[1] != 'v' ||
         path[2] != 'a' || path[3] != 'r' || !libvirt_prefix(path + 4)))
        return 0;
    unsigned int last = (unsigned int)size - suffix - 1;
    if (last > sizeof(path) - suffix - 1)
        return 0;
    const char *end = path + last;
    if (end[0] != '-' || end[1] != 's' || end[2] != 'o' || end[3] != 'c' ||
        end[4] != 'k' || end[5] != '-' || end[6] != 'r' || end[7] != 'o')
        return 0;
    return deny(CONNECT);
}
#endif

#if defined(KERNOX_SCOPE_TUN)
SEC("lsm/tun_dev_create")
int BPF_PROG(scope_tun_create, int prior)
{
    (void)ctx;
    return prior || !in_scope() ? prior : deny(CREATE);
}

SEC("lsm/tun_dev_open")
int BPF_PROG(scope_tun_open, void *security, int prior)
{
    (void)ctx;
    (void)security;
    return prior || !in_scope() ? prior : deny(OPEN);
}

SEC("lsm/tun_dev_attach")
int BPF_PROG(scope_tun_attach, struct sock___kernox *sk, void *security, int prior)
{
    (void)ctx;
    (void)sk;
    (void)security;
    return prior || !in_scope() ? prior : deny(ATTACH);
}

SEC("lsm/tun_dev_attach_queue")
int BPF_PROG(scope_tun_queue, void *security, int prior)
{
    (void)ctx;
    (void)security;
    return prior || !in_scope() ? prior : deny(ATTACH_QUEUE);
}
#endif

#if defined(KERNOX_SCOPE_PPPOE) || defined(KERNOX_SCOPE_L2CAP)
static __always_inline int matches_protocol(unsigned int family, unsigned int protocol)
{
#ifdef KERNOX_SCOPE_PPPOE
    return family == KERNOX_AF_PPPOX && protocol == KERNOX_PPP_PROTO_OE;
#else
    return family == KERNOX_AF_BLUETOOTH && protocol == KERNOX_BTPROTO_L2CAP;
#endif
}

SEC("lsm/socket_create")
int BPF_PROG(scope_socket_create, int family, int type, int protocol, int kern, int prior)
{
    (void)ctx;
    (void)type;
    if (prior || kern || !matches_protocol((unsigned int)family, (unsigned int)protocol))
        return prior;
    return in_scope() ? deny(CREATE) : 0;
}

static __always_inline int socket_operation(struct socket___kernox *socket, int prior, int operation)
{
    if (prior)
        return prior;
    struct sock___kernox *sk = BPF_CORE_READ(socket, sk);
    if (!sk || !matches_protocol(BPF_CORE_READ(sk, __sk_common.skc_family),
                                 BPF_CORE_READ_BITFIELD_PROBED(sk, sk_protocol)))
        return 0;
    return in_scope() ? deny(operation) : 0;
}

SEC("lsm/socket_connect")
int BPF_PROG(scope_socket_connect, struct socket___kernox *socket, void *address, int length, int prior)
{
    (void)ctx;
    (void)address;
    (void)length;
    return socket_operation(socket, prior, CONNECT);
}

#ifdef KERNOX_SCOPE_L2CAP
SEC("lsm/socket_bind")
int BPF_PROG(scope_socket_bind, struct socket___kernox *socket, void *address, int length, int prior)
{
    (void)ctx;
    (void)address;
    (void)length;
    return socket_operation(socket, prior, BIND);
}
#endif
#endif

char LICENSE[] SEC("license") = "GPL";
