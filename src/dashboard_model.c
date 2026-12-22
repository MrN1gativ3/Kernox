#include <errno.h>
#include <string.h>

#include "dashboard_model.h"
#include "web_shell_history.h"

enum prevention_state dashboard_prevention_state(const char *status)
{
    g_auto(GStrv) lines = g_strsplit(status, "\n", -1);
    const char *load = NULL, *active = NULL;
    for (guint i = 0; lines[i]; ++i) {
        if (g_str_has_prefix(lines[i], "LoadState="))
            load = lines[i] + strlen("LoadState=");
        else if (g_str_has_prefix(lines[i], "ActiveState="))
            active = lines[i] + strlen("ActiveState=");
    }
    if (!g_strcmp0(load, "not-found"))
        return PREVENTION_NOT_INSTALLED;
    if (g_strcmp0(load, "loaded"))
        return PREVENTION_UNKNOWN;
    if (!g_strcmp0(active, "active"))
        return PREVENTION_ATTACHED;
    if (!g_strcmp0(active, "inactive"))
        return PREVENTION_OFF;
    if (!g_strcmp0(active, "failed"))
        return PREVENTION_FAILED;
    if (!g_strcmp0(active, "activating") || !g_strcmp0(active, "deactivating"))
        return PREVENTION_CHANGING;
    return PREVENTION_UNKNOWN;
}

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
    if (!(unsigned_field(field[1], &alert->sequence) && alert->sequence > 0 &&
           source_id(field[2], alert->id) &&
           unsigned_field(field[3], &alert->version) && alert->version > 0 &&
           unsigned_field(field[4], &alert->monotonic_ns) &&
           unsigned_field(field[5], &alert->received_ms) &&
           unsigned_field(field[6], &alert->pid) && unsigned_field(field[7], &alert->tid)))
        return FALSE;
    if (!strcmp(field[0], "signed-alert")) {
        alert->generic_alert = TRUE;
        return alert->monotonic_ns && unsigned_field(field[8], &alert->uid) &&
               unsigned_field(field[9], &alert->evidence) && alert->evidence;
    }
    if (!strcmp(field[0], "web-alert")) {
        guint64 parent, shell;
        if (strcmp(alert->id, WEB_SHELL_ID) || !alert->pid ||
            !unsigned_field(field[8], &alert->uid) ||
            !unsigned_field(field[9], &alert->ppid) || !alert->ppid ||
            !unsigned_field(field[10], &parent) || parent > WEB_NGINX || !web_parent_name(parent) ||
            !unsigned_field(field[11], &shell) || shell > SHELL_FISH || !web_shell_name(shell))
            return FALSE;
        alert->web_shell = TRUE;
        alert->parent = (guint)parent;
        alert->shell = (guint)shell;
        return TRUE;
    }
    return strcmp(alert->id, WEB_SHELL_ID) &&
           unsigned_field(field[8], &alert->old_euid) && alert->old_euid > 0 &&
           unsigned_field(field[9], &alert->new_euid) && alert->new_euid == 0 &&
           unsigned_field(field[10], &alert->ktls_age_ns);
}

static gboolean copy_rule_text(const char *value, char destination[MAX_RULE_TEXT + 1])
{
    if (!*value || strlen(value) > MAX_RULE_TEXT)
        return FALSE;
    for (const char *p = value; *p; ++p) {
        if (*p < ' ' || *p > '~')
            return FALSE;
    }
    g_strlcpy(destination, value, MAX_RULE_TEXT + 1);
    return TRUE;
}

static gboolean copy_task_name(const char *value, char name[KERNOX_TASK_NAME])
{
    if (strlen(value) >= KERNOX_TASK_NAME)
        return FALSE;
    for (const char *p = value; *p; ++p) {
        if (*p < ' ' || *p > '~')
            return FALSE;
    }
    g_strlcpy(name, value, KERNOX_TASK_NAME);
    return TRUE;
}

static gboolean parse_process(char **fields, struct process_context *process)
{
    guint64 ppid, cpu;
    if (!copy_task_name(fields[0], process->task) || !copy_task_name(fields[1], process->parent) ||
        !unsigned_field(fields[2], &ppid) || ppid > G_MAXUINT32 ||
        !unsigned_field(fields[3], &cpu) || cpu > G_MAXUINT32)
        return FALSE;
    process->ppid = (__u32)ppid;
    process->cpu = (__u32)cpu;
    process->present = KERNOX_PROCESS_CONTEXT_PRESENT;
    return TRUE;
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
        guint fields = !strcmp(field[0], "alert") ? 11 :
            !strcmp(field[0], "signed-alert") ? 10 : !strcmp(field[0], "web-alert") ? 12 : 0;
        if (fields && (count == fields || count == fields + 2 || count == fields + 6) &&
            next.alert_count < DASHBOARD_MAX_ALERTS) {
            struct dashboard_alert *alert = &next.alerts[next.alert_count];
            if (!parse_alert(field, alert) ||
                (count >= fields + 2 &&
                 (!copy_rule_text(field[fields], alert->text.description) ||
                  !copy_rule_text(field[fields + 1], alert->text.potential))) ||
                (count == fields + 6 && !parse_process(field + fields + 2, &alert->process)) ||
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
