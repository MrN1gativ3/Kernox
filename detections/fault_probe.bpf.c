// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include "alert_event.h"
#include "fault_signature.h"
#include "process_context.bpf.h"

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 4096);
} events SEC(".maps");

__u64 dropped;
__u64 evidence_errors;

const volatile struct fault_signature signature = FAULT_SIGNATURE;

struct x86_fault {
    __u64 trace_header;
    __u64 address, ip, error_code;
};

SEC("tracepoint/exceptions/page_fault_kernel")
int observe_fault(struct x86_fault *fault)
{
    if (fault->address != signature.address || fault->error_code ||
        !fault_in_symbol(&signature, 0, fault->ip))
        return 0;

    __u64 stack[FAULT_STACK] = {};
    long size = bpf_get_stack(fault, stack, sizeof(stack), 0);
    if (size <= 0) {
        __sync_fetch_and_add(&evidence_errors, 1);
        return 0;
    }
    if (!fault_matches(&signature, stack, (unsigned int)size / sizeof(stack[0])))
        return 0;

    __u64 id = bpf_get_current_pid_tgid();
    struct {
        struct alert_event event;
        struct process_context process;
    } alert = {
        .event = {
            .monotonic_ns = bpf_ktime_get_ns(),
            .pid = id >> 32, .tid = (__u32)id, .uid = (__u32)bpf_get_current_uid_gid(),
            .evidence = 1,
        },
    };
    capture_process_context(&alert.process);
    if (bpf_ringbuf_output(&events, &alert, sizeof(alert), 0))
        __sync_fetch_and_add(&dropped, 1);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
