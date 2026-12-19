#include <errno.h>
#include <string.h>

#include "dashboard_model.h"

enum dashboard_alert_view dashboard_alert_view(const struct dashboard_snapshot *snapshot,
                                                gboolean checked, gboolean connected)
{
    if (snapshot->alert_count)
        return DASHBOARD_HISTORY;
    if (!checked)
        return DASHBOARD_WAITING;
    if (!connected)
        return DASHBOARD_DISCONNECTED;
    return snapshot->monitored ? DASHBOARD_QUIET : DASHBOARD_NO_COVERAGE;
}

static gboolean unsigned_field(const char *text, guint64 *value)
{
    if (!*text || strspn(text, "0123456789") != strlen(text))
        return FALSE;
    errno = 0;
    *value = g_ascii_strtoull(text, NULL, 10);
    return errno == 0;
}

static gboolean source_id(const char *value, char id[64])
{
    if (!*value || strspn(value, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")
                    != strlen(value))
        return FALSE;
    return g_strlcpy(id, value, 64) < 64;
}

static gboolean parse_alert(char **field, struct dashboard_alert *alert)
{
    return unsigned_field(field[1], &alert->sequence) && alert->sequence > 0 &&
           source_id(field[2], alert->id) &&
           unsigned_field(field[3], &alert->version) && alert->version > 0 &&
           unsigned_field(field[4], &alert->monotonic_ns) &&
           unsigned_field(field[5], &alert->received_ms) &&
           unsigned_field(field[6], &alert->pid) && unsigned_field(field[7], &alert->tid) &&
           unsigned_field(field[8], &alert->old_euid) && alert->old_euid > 0 &&
           unsigned_field(field[9], &alert->new_euid) && alert->new_euid == 0 &&
           unsigned_field(field[10], &alert->ktls_age_ns);
}

gboolean dashboard_parse_snapshot(const char *text, struct dashboard_snapshot *snapshot)
{
    size_t length = strlen(text);
    if (!length || length >= 16384 || text[length - 1] != '\n' || !g_utf8_validate(text, -1, NULL))
        return FALSE;

    g_auto(GStrv) lines = g_strsplit(text, "\n", -1);
    g_auto(GStrv) header = g_strsplit(lines[0], "\t", -1);
    struct dashboard_snapshot next = {0};
    gboolean coverage_seen = FALSE;
    if (g_strv_length(header) != 3 || strcmp(header[0], "kernox-alerts-v1") ||
        !unsigned_field(header[1], &next.instance_ns) || !unsigned_field(header[2], &next.now_ns) ||
        !next.instance_ns || next.now_ns < next.instance_ns)
        return FALSE;

    for (guint i = 1; lines[i] && lines[i + 1]; ++i) {
        g_auto(GStrv) field = g_strsplit(lines[i], "\t", -1);
        guint count = g_strv_length(field);
        if (count == 11 && !strcmp(field[0], "alert") && next.alert_count < DASHBOARD_MAX_ALERTS) {
            struct dashboard_alert *alert = &next.alerts[next.alert_count];
            if (!parse_alert(field, alert) ||
                (next.alert_count && alert[-1].sequence >= alert->sequence))
                return FALSE;
            ++next.alert_count;
        } else if (count == 2 && !strcmp(field[0], "load-gap") && !next.load_gap[0]) {
            if (g_strlcpy(next.load_gap, field[1], sizeof(next.load_gap)) >= sizeof(next.load_gap))
                return FALSE;
        } else if (count == 6 && !strcmp(field[0], "coverage") && !coverage_seen) {
            next.monitored = !strcmp(field[1], "1");
            if ((!next.monitored && strcmp(field[1], "0")) ||
                !unsigned_field(field[2], &next.read_failures) ||
                !unsigned_field(field[3], &next.counters_unavailable) ||
                !unsigned_field(field[4], &next.dropped) ||
                !unsigned_field(field[5], &next.correlation_errors))
                return FALSE;
            coverage_seen = TRUE;
        } else {
            return FALSE;
        }
    }
    if (!coverage_seen)
        return FALSE;
    *snapshot = next;
    return TRUE;
}
