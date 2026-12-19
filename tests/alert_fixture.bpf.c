// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include "alert_event.h"

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 4096);
} events SEC(".maps");

__u64 dropped;
__u64 evidence_errors;

/* A harmless executable-name filter exercises the ABI without a CVE claim. */
SEC("tracepoint/sched/sched_process_exec")
int observe_fixture(void *ctx)
{
    (void)ctx;
    char comm[16];
    if (bpf_get_current_comm(comm, sizeof(comm))) {
        __sync_fetch_and_add(&evidence_errors, 1);
        return 0;
    }
    if (__builtin_memcmp(comm, "kernox-fixture", sizeof("kernox-fixture")))
        return 0;
    __u64 id = bpf_get_current_pid_tgid();
    struct alert_event event = {
        .monotonic_ns = bpf_ktime_get_ns(),
        .pid = id >> 32, .tid = (__u32)id, .uid = (__u32)bpf_get_current_uid_gid(),
        .evidence = 1,
    };
    if (bpf_ringbuf_output(&events, &event, sizeof(event), 0))
        __sync_fetch_and_add(&dropped, 1);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
