#ifndef KERNOX_PROCESS_CONTEXT_BPF_H
#define KERNOX_PROCESS_CONTEXT_BPF_H

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include "process_context.h"

struct task_struct___kernox {
    struct task_struct___kernox *real_parent;
    int tgid;
    char comm[KERNOX_TASK_NAME];
} __attribute__((preserve_access_index));

static __always_inline void capture_process_context(struct process_context *process)
{
    *process = (struct process_context){
        .cpu = bpf_get_smp_processor_id(),
        .present = KERNOX_PROCESS_CONTEXT_PRESENT,
    };
    if (bpf_get_current_comm(process->task, sizeof(process->task)))
        process->task[0] = 0;
    struct task_struct___kernox *task = (void *)bpf_get_current_task_btf();
    struct task_struct___kernox *parent;
    int ppid;
    if (!BPF_CORE_READ_INTO(&parent, task, real_parent) && parent &&
        !BPF_CORE_READ_INTO(&ppid, parent, tgid) && ppid > 0) {
        process->ppid = (__u32)ppid;
        if (BPF_CORE_READ_INTO(&process->parent, parent, comm))
            process->parent[0] = 0;
    }
}

#endif
