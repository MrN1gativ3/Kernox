#ifndef KERNOX_ALERT_EVENT_H
#define KERNOX_ALERT_EVENT_H

#include <linux/types.h>

/* The signed package supplies the source ID. Evidence codes are rule-local. */
struct alert_event {
    __u64 monotonic_ns;
    __u32 pid, tid, uid, evidence;
};

#endif
