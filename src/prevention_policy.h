#ifndef KERNOX_PREVENTION_POLICY_H
#define KERNOX_PREVENTION_POLICY_H

#include <linux/errno.h>
#include <linux/types.h>

struct scoped_policy_event {
    __u64 monotonic_ns;
    __u64 cgroup_id;
    __u32 pid;
    __u32 uid;
    __s32 value;
    __s32 decision;
};

static inline int prevention_scope_name(const char *name)
{
    const char *prefix = "kernox-protect-";
    while (*prefix)
        if (*name++ != *prefix++)
            return 0;

    unsigned int suffix = 0;
    for (const char *p = name; *p; ++p) {
        if (++suffix > 40 || !((*p >= 'a' && *p <= 'z') ||
                              (*p >= '0' && *p <= '9') || *p == '-'))
            return 0;
    }
    return suffix != 0;
}
#endif
