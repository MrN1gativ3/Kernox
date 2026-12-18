#ifndef KERNOX_DASHBOARD_MODEL_H
#define KERNOX_DASHBOARD_MODEL_H

#include <glib.h>

enum { DASHBOARD_MAX_ALERTS = 16 };

struct dashboard_alert {
    char id[64];
    guint64 sequence, version, monotonic_ns, received_ms, pid, tid, old_euid, new_euid, ktls_age_ns;
};

struct dashboard_snapshot {
    guint64 instance_ns, now_ns, read_failures, counters_unavailable, dropped, correlation_errors;
    gboolean monitored;
    guint alert_count;
    char load_gap[160];
    struct dashboard_alert alerts[DASHBOARD_MAX_ALERTS];
};

gboolean dashboard_parse_snapshot(const char *text, struct dashboard_snapshot *snapshot);

#endif
