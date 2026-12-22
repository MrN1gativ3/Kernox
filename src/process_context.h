#ifndef KERNOX_PROCESS_CONTEXT_H
#define KERNOX_PROCESS_CONTEXT_H

#include <linux/types.h>

#define KERNOX_TASK_NAME 16
#define KERNOX_PROCESS_CONTEXT_PRESENT 1

/* Optional fixed-size trailer on an alert ring record. */
struct process_context {
    char task[KERNOX_TASK_NAME];
    char parent[KERNOX_TASK_NAME];
    __u32 ppid;
    __u32 cpu;
    __u32 present;
    __u32 reserved;
};

#endif
