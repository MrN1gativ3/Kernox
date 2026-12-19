// SPDX-License-Identifier: GPL-2.0
#include <stdbool.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "alert_event.h"
#include "kasan_match.h"

struct fault_context {
    __u32 outer;
    __u32 inner;
};

struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct fault_context);
} contexts SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 4096);
} events SEC(".maps");

__u64 dropped;
__u64 evidence_errors;

SEC("fentry/" OUTER_FUNCTION)
int enter_outer(void *ctx)
{
    (void)ctx;
    struct fault_context *state = bpf_task_storage_get(&contexts, bpf_get_current_task_btf(),
                                                      0, BPF_LOCAL_STORAGE_GET_F_CREATE);
    if (state)
        ++state->outer;
    else
        __sync_fetch_and_add(&evidence_errors, 1);
    return 0;
}

SEC("fexit/" OUTER_FUNCTION)
int leave_outer(void *ctx)
{
    (void)ctx;
    struct task_struct *task = bpf_get_current_task_btf();
    struct fault_context *state = bpf_task_storage_get(&contexts, task, 0, 0);
    if (state && state->outer && !--state->outer)
        bpf_task_storage_delete(&contexts, task);
    return 0;
}

SEC("fentry/" INNER_FUNCTION)
int enter_inner(void *ctx)
{
    (void)ctx;
    struct fault_context *state = bpf_task_storage_get(&contexts, bpf_get_current_task_btf(), 0, 0);
    if (state && state->outer)
        ++state->inner;
    return 0;
}

SEC("fexit/" INNER_FUNCTION)
int leave_inner(void *ctx)
{
    (void)ctx;
    struct fault_context *state = bpf_task_storage_get(&contexts, bpf_get_current_task_btf(), 0, 0);
    if (state && state->inner)
        --state->inner;
    return 0;
}

SEC("fexit/kasan_report")
int BPF_PROG(report_fault, const void *address, unsigned long size, bool write,
             unsigned long instruction, bool reported)
{
    (void)ctx;
    (void)address;
    (void)instruction;
    // shortcut: this correlates active frames, so unrelated nested faults can match;
    // add fault-site validation if deployment evidence shows overlap.
    struct fault_context *state = bpf_task_storage_get(&contexts, bpf_get_current_task_btf(), 0, 0);
    if (!state || !kasan_matches(state->outer, state->inner, size, write, reported,
                                 FAULT_SIZE, FAULT_WRITE))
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
