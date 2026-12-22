#ifndef KERNOX_DASHBOARD_MODEL_H
#define KERNOX_DASHBOARD_MODEL_H

#include <glib.h>
#include "alert_text.h"
#include "process_context.h"

enum { DASHBOARD_MAX_ALERTS = 16 };

struct dashboard_alert {
    char id[64];
    struct alert_text text;
    struct process_context process;
    guint64 sequence, version, monotonic_ns, received_ms, pid, tid, old_euid, new_euid, ktls_age_ns;
    guint64 uid, ppid;
    guint parent, shell;
    gboolean web_shell, generic_alert;
    guint64 evidence;
};

struct dashboard_snapshot {
    guint64 instance_ns, now_ns, read_failures, counters_unavailable, dropped, correlation_errors;
    gboolean monitored;
    guint alert_count;
    char load_gap[160];
    struct dashboard_alert alerts[DASHBOARD_MAX_ALERTS];
};

gboolean dashboard_parse_snapshot(const char *text, struct dashboard_snapshot *snapshot);

enum dashboard_alert_view {
    DASHBOARD_WAITING, DASHBOARD_DISCONNECTED, DASHBOARD_NO_COVERAGE,
    DASHBOARD_QUIET, DASHBOARD_HISTORY,
};

enum dashboard_alert_view dashboard_alert_view(const struct dashboard_snapshot *snapshot,
                                                gboolean checked, gboolean connected);

enum prevention_state {
    PREVENTION_UNKNOWN, PREVENTION_NOT_INSTALLED, PREVENTION_OFF,
    PREVENTION_CHANGING, PREVENTION_ATTACHED, PREVENTION_FAILED,
};

enum prevention_state dashboard_prevention_state(const char *status);

#endif
