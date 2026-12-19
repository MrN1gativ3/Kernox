// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include "web_shell.h"

struct task_struct {
    struct task_struct *real_parent;
    int tgid;
    char comm[WEB_TASK_COMM];
} __attribute__((preserve_access_index));

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

__u64 dropped;
__u64 evidence_errors;

SEC("tracepoint/sched/sched_process_exec")
int observe_web_shell(void *ctx)
{
    (void)ctx;
    char name[WEB_TASK_COMM];
    if (bpf_get_current_comm(name, sizeof(name))) {
        __sync_fetch_and_add(&evidence_errors, 1);
        return 0;
    }
    enum shell_kind shell = classify_shell(name);
    if (!shell)
        return 0;

    struct task_struct *task = (void *)bpf_get_current_task_btf();
    struct task_struct *parent_task;
    if (BPF_CORE_READ_INTO(&parent_task, task, real_parent) || !parent_task ||
        BPF_CORE_READ_INTO(&name, parent_task, comm)) {
        __sync_fetch_and_add(&evidence_errors, 1);
        return 0;
    }
    enum web_parent parent = classify_web_parent(name);
    if (!parent)
        return 0;

    int ppid;
    if (BPF_CORE_READ_INTO(&ppid, parent_task, tgid) || ppid <= 0) {
        __sync_fetch_and_add(&evidence_errors, 1);
        return 0;
    }
    struct web_shell_event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        __sync_fetch_and_add(&dropped, 1);
        return 0;
    }
    __u64 pid_tid = bpf_get_current_pid_tgid();
    *event = (struct web_shell_event) {
        .monotonic_ns = bpf_ktime_get_ns(),
        .pid = pid_tid >> 32,
        .tid = (__u32)pid_tid,
        .uid = (__u32)bpf_get_current_uid_gid(),
        .ppid = (__u32)ppid,
        .parent = parent,
        .shell = shell,
    };
    bpf_ringbuf_submit(event, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
