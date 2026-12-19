#define _POSIX_C_SOURCE 200809L
#include <gtk/gtk.h>
#include <string.h>
#include <unistd.h>

#include "dashboard_model.h"
#include "web_shell.h"

#define LOGO "/org/kernox/icons/scalable/apps/kernox.svg"
#define DIRTY_WRAP "CVE-2026-145930"
#define UBUNTU_ADVISORY "https://ubuntu.com/security/CVE-2026-145930"
#define RED_HAT_ADVISORY "https://access.redhat.com/security/cve/cve-2026-145930"

struct dashboard_ui {
    const char *directory;
    char *client;
    GtkWidget *connection, *coverage, *freshness, *list, *detail;
    GtkWidget *alert_views, *empty_title, *empty_body, *empty_action;
    GtkWidget *count, *pause, *refresh_button;
    GtkWidget *views, *rules;
    GCancellable *cancel;
    guint timer;
    gboolean pending, manual_refresh, paused, connected, checked, alerts_connected, alerts_checked;
    gboolean rendering, requesting_rules, synthetic;
    gint64 received_us, rules_received_us;
    guint64 selected;
    struct dashboard_snapshot snapshot;
};

static const char css[] =
    "window.kernox { background: #141817; color: #eaf0ed; font-family: Sans; font-size: 14px; }"
    ".brandmark { background: #e4efea; border-radius: 11px; padding: 8px; }"
    ".brand { font-size: 17px; font-weight: 700; letter-spacing: 2px; }"
    ".muted { color: #aeb8bf; }"
    ".caption { color: #aeb8bf; font-size: 12px; }"
    ".status { color: #f0bb7e; font-weight: 600; }"
    ".connected { color: #67d5b2; }"
    ".heading { font-size: 27px; font-weight: 600; }"
    ".subheading { font-size: 17px; font-weight: 600; }"
    ".evidence { font-size: 14px; }"
    ".detail { background: #1c2220; border-radius: 12px; padding: 20px; }"
    ".quiet { background: #1a211e; border-radius: 12px; padding: 20px; }"
    ".alert-label { color: #fac48b; font-size: 12px; font-weight: 700; }"
    ".mono { font-family: Monospace; font-size: 12px; }"
    ".statusbar { background: #1a201e; border-radius: 9px; padding: 10px 15px; }"
    ".navigation button { color: #b5c3bc; background: #1a201e; border: 0; box-shadow: none; padding: 5px 18px; }"
    ".navigation button:checked { color: #edf5f0; background: #2d4238; }"
    ".alert-list { background: transparent; }"
    ".alert-list row { border-bottom: 1px solid #282f36; padding: 13px 9px; outline-offset: -3px; }"
    ".alert-list row label { color: #eaf0ed; }"
    ".alert-list row label.caption { color: #aeb8bf; }"
    ".alert-list row label.alert-label { color: #fac48b; }"
    ".alert-list row:hover { background: #21272d; }"
    ".alert-list row:selected { background: #26332f; color: #e9ecef; border-radius: 7px; }"
    ".kernox separator { background: #282f36; min-width: 1px; min-height: 1px; }"
    ".kernox scrollbar, .kernox scrollbar trough { background: #1a201e; }"
    ".kernox scrollbar slider { background: #64746b; border-color: #1a201e; }"
    ".kernox button.control { background: #20262b; color: #e9ecef; border: 1px solid #323b41;"
    " border-radius: 7px; padding: 7px 12px; box-shadow: none; }"
    ".kernox button.control:hover, .kernox button.control:checked { background: #2b3a34; }"
    ".kernox button.control:disabled { color: #9aa5ad; }"
    ".kernox button.link { color: #8bddc2; padding: 0; }";

static void style(GtkWidget *widget, const char *name)
{
#if GTK_MAJOR_VERSION >= 4
    gtk_widget_add_css_class(widget, name);
#else
    gtk_style_context_add_class(gtk_widget_get_style_context(widget), name);
#endif
}

static void unstyle(GtkWidget *widget, const char *name)
{
#if GTK_MAJOR_VERSION >= 4
    gtk_widget_remove_css_class(widget, name);
#else
    gtk_style_context_remove_class(gtk_widget_get_style_context(widget), name);
#endif
}

static void append(GtkWidget *box, GtkWidget *child, gboolean expand)
{
#if GTK_MAJOR_VERSION >= 4
    if (gtk_orientable_get_orientation(GTK_ORIENTABLE(box)) == GTK_ORIENTATION_HORIZONTAL)
        gtk_widget_set_hexpand(child, expand);
    else
        gtk_widget_set_vexpand(child, expand);
    gtk_box_append(GTK_BOX(box), child);
#else
    gtk_box_pack_start(GTK_BOX(box), child, expand, expand, 0);
    gtk_widget_show(child);
#endif
}

static void margins(GtkWidget *widget, int sides, int top, int bottom)
{
    gtk_widget_set_margin_start(widget, sides);
    gtk_widget_set_margin_end(widget, sides);
    gtk_widget_set_margin_top(widget, top);
    gtk_widget_set_margin_bottom(widget, bottom);
}

static GtkWidget *label(const char *text, const char *appearance)
{
    GtkWidget *widget = gtk_label_new(text);
    gtk_label_set_xalign(GTK_LABEL(widget), 0);
    gtk_label_set_width_chars(GTK_LABEL(widget), 1);
    gtk_label_set_max_width_chars(GTK_LABEL(widget), 72);
#if GTK_MAJOR_VERSION >= 4
    gtk_label_set_wrap(GTK_LABEL(widget), TRUE);
    gtk_label_set_wrap_mode(GTK_LABEL(widget), PANGO_WRAP_WORD_CHAR);
#else
    gtk_label_set_line_wrap(GTK_LABEL(widget), TRUE);
    gtk_label_set_line_wrap_mode(GTK_LABEL(widget), PANGO_WRAP_WORD_CHAR);
#endif
    if (appearance)
        style(widget, appearance);
    return widget;
}

static void set_text(GtkWidget *widget, const char *text)
{
    gtk_label_set_text(GTK_LABEL(widget), text);
}

static GtkWidget *scroll_area(GtkWidget *child)
{
#if GTK_MAJOR_VERSION >= 4
    GtkWidget *scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), child);
#else
    GtkWidget *scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_container_add(GTK_CONTAINER(scroll), child);
    gtk_widget_show(child);
#endif
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_overlay_scrolling(GTK_SCROLLED_WINDOW(scroll), FALSE);
    return scroll;
}

static GtkWidget *first_child(GtkWidget *widget)
{
#if GTK_MAJOR_VERSION >= 4
    return gtk_widget_get_first_child(widget);
#else
    GList *children = gtk_container_get_children(GTK_CONTAINER(widget));
    GtkWidget *child = children ? children->data : NULL;
    g_list_free(children);
    return child;
#endif
}

static void clear_box(GtkWidget *box)
{
    GtkWidget *child;
    while ((child = first_child(box))) {
#if GTK_MAJOR_VERSION >= 4
        gtk_box_remove(GTK_BOX(box), child);
#else
        gtk_container_remove(GTK_CONTAINER(box), child);
#endif
    }
}

static void fact(GtkGrid *grid, int row, const char *name, const char *value)
{
    GtkWidget *key = label(name, "caption");
    GtkWidget *text = label(value, NULL);
    gtk_label_set_selectable(GTK_LABEL(text), TRUE);
    gtk_widget_set_hexpand(text, TRUE);
    gtk_grid_attach(grid, key, 0, row, 1, 1);
    gtk_grid_attach(grid, text, 1, row, 1, 1);
#if GTK_MAJOR_VERSION < 4
    gtk_widget_show(key);
    gtk_widget_show(text);
#endif
}

static const char *alert_title(const struct dashboard_alert *alert)
{
    if (alert->generic_alert)
        return "Potential security-relevant activity";
    if (alert->web_shell)
        return "Potential unexpected shell activity";
    return "Potential privilege escalation after kTLS";
}

static void render_detail(struct dashboard_ui *ui, const struct dashboard_alert *alert)
{
    clear_box(ui->detail);
    if (!alert)
        return;

    append(ui->detail, label("OBSERVED ALERT", "alert-label"), FALSE);
    append(ui->detail, label(alert_title(alert), "heading"), FALSE);
    const char *description = alert->text.description[0] ? alert->text.description :
        alert->generic_alert ? "The signed eBPF rule reported a match. Consult its documentation for the evidence code." :
        alert->web_shell ? "A shell executed with an immediate parent matching a web service task name." :
        "A process changed to effective UID 0 after a recent kTLS configuration attempt.";
    const char *potential = alert->text.potential[0] ? alert->text.potential :
        "Review the recorded evidence and rule context before attributing this activity.";
    append(ui->detail, label("Rule description", "subheading"), FALSE);
    append(ui->detail, label(description, "evidence"), FALSE);
    append(ui->detail, label("Possible interpretation", "subheading"), FALSE);
    append(ui->detail, label(potential, "muted"), FALSE);

    GtkWidget *grid = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(grid), 9);
    gtk_grid_set_column_spacing(GTK_GRID(grid), 20);
    append(ui->detail, grid, FALSE);
    g_autofree char *source = g_strdup_printf("%s · v%" G_GUINT64_FORMAT, alert->id, alert->version);
    g_autofree char *process = g_strdup_printf("PID %" G_GUINT64_FORMAT " · TID %" G_GUINT64_FORMAT, alert->pid, alert->tid);
    g_autofree char *uids = g_strdup_printf("%" G_GUINT64_FORMAT " → %" G_GUINT64_FORMAT, alert->old_euid, alert->new_euid);
    g_autofree char *mono = g_strdup_printf("%" G_GUINT64_FORMAT ".%09" G_GUINT64_FORMAT " s",
        alert->monotonic_ns / G_GUINT64_CONSTANT(1000000000), alert->monotonic_ns % G_GUINT64_CONSTANT(1000000000));
    g_autofree char *prior = g_strdup_printf("%.3f s before credential change", (double)alert->ktls_age_ns / 1000000000.0);
    g_autoptr(GDateTime) wall = alert->received_ms > 0 && alert->received_ms < G_GUINT64_CONSTANT(253402214400000)
        ? g_date_time_new_from_unix_local((gint64)(alert->received_ms / 1000)) : NULL;
    g_autofree char *wall_time = wall ? g_date_time_format(wall, "%Y-%m-%d %H:%M:%S %Z") : g_strdup("Unavailable");
    fact(GTK_GRID(grid), 0, "Source detection", source);
    fact(GTK_GRID(grid), 1, "Triggering process", process);
    if (alert->generic_alert) {
        g_autofree char *uid = g_strdup_printf("%" G_GUINT64_FORMAT, alert->uid);
        g_autofree char *evidence = g_strdup_printf("%" G_GUINT64_FORMAT, alert->evidence);
        fact(GTK_GRID(grid), 2, "UID", uid);
        fact(GTK_GRID(grid), 3, "Rule evidence code", evidence);
    } else if (alert->web_shell) {
        g_autofree char *parent = g_strdup_printf("%s · PPID %" G_GUINT64_FORMAT,
                                                web_parent_name(alert->parent), alert->ppid);
        g_autofree char *shell = g_strdup_printf("%s · UID %" G_GUINT64_FORMAT,
                                               web_shell_name(alert->shell), alert->uid);
        fact(GTK_GRID(grid), 2, "Shell", shell);
        fact(GTK_GRID(grid), 3, "Immediate parent", parent);
    } else {
        fact(GTK_GRID(grid), 2, "Effective UID", uids);
        fact(GTK_GRID(grid), 3, "Prior kTLS attempt", prior);
    }
    fact(GTK_GRID(grid), 4, "Kernel monotonic time", mono);
    fact(GTK_GRID(grid), 5, "Daemon receipt", wall_time);

    append(ui->detail, gtk_separator_new(GTK_ORIENTATION_HORIZONTAL), FALSE);
    append(ui->detail, label("Process context", "subheading"), FALSE);
    append(ui->detail, label(
        alert->web_shell ?
        "Shell and parent families are based on kernel task names. Arguments, paths and descendants are not collected." :
        "Executable, arguments, parent and children are unavailable. This sensor records the triggering PID and TID. Kernox avoids looking up later processes that may have reused those IDs.",
        "muted"), FALSE);
    append(ui->detail, gtk_separator_new(GTK_ORIENTATION_HORIZONTAL), FALSE);
    append(ui->detail, label("Vulnerability context", "subheading"), FALSE);
    if (alert->generic_alert) {
        append(ui->detail, label("See the signed rule documentation for vulnerability attribution and limits.", "muted"), FALSE);
    } else if (alert->web_shell) {
        append(ui->detail, label("This behavioral alert does not identify a specific vulnerability.", "muted"), FALSE);
    } else if (!strcmp(alert->id, DIRTY_WRAP)) {
        append(ui->detail, label("Dirty Wrap · " DIRTY_WRAP, "evidence"), FALSE);
        append(ui->detail, label(
            "The Linux kernel TLS flaw can let a local unprivileged user modify cached contents of a read-only file. This alert records a credential transition correlated with kTLS activity. Dirty Wrap attribution remains unverified.",
            "muted"), FALSE);
        GtkWidget *links = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 16);
        append(links, gtk_link_button_new_with_label(UBUNTU_ADVISORY, "Ubuntu advisory"), FALSE);
        append(links, gtk_link_button_new_with_label(RED_HAT_ADVISORY, "Red Hat advisory"), FALSE);
        append(ui->detail, links, FALSE);
    } else {
        append(ui->detail, label("Related CVE unavailable for this source. CVE attribution remains unverified.", "muted"), FALSE);
    }
#if GTK_MAJOR_VERSION < 4
    gtk_widget_show_all(ui->detail);
#endif
}

static void render_alert_view(struct dashboard_ui *ui);

static void selected(GtkListBox *list, GtkListBoxRow *row, gpointer user_data)
{
    (void)list;
    struct dashboard_ui *ui = user_data;
    if (ui->rendering)
        return;
    guint position = row ? GPOINTER_TO_UINT(g_object_get_data(G_OBJECT(row), "position")) : 0;
    const struct dashboard_alert *alert = position ? &ui->snapshot.alerts[position - 1] : NULL;
    ui->selected = alert ? alert->sequence : 0;
    render_detail(ui, alert);
    render_alert_view(ui);
}

static void back_to_alerts(GtkButton *button, gpointer user_data)
{
    (void)button;
    struct dashboard_ui *ui = user_data;
    selected(GTK_LIST_BOX(ui->list), NULL, ui);
    GtkListBoxRow *row = gtk_list_box_get_selected_row(GTK_LIST_BOX(ui->list));
    if (row)
        gtk_widget_grab_focus(GTK_WIDGET(row));
}

static char *age_text(guint64 now, guint64 then)
{
    if (!then || then > now)
        return g_strdup("Time unavailable");
    guint64 seconds = (now - then) / G_GUINT64_CONSTANT(1000000000);
    if (seconds < 5)
        return g_strdup("Just now");
    if (seconds < 60)
        return g_strdup_printf("%" G_GUINT64_FORMAT "s ago", seconds);
    if (seconds < 3600)
        return g_strdup_printf("%" G_GUINT64_FORMAT "m ago", seconds / 60);
    if (seconds < 86400)
        return g_strdup_printf("%" G_GUINT64_FORMAT "h ago", seconds / 3600);
    return g_strdup_printf("%" G_GUINT64_FORMAT "d ago", seconds / 86400);
}

static void render_queue(struct dashboard_ui *ui, gboolean rebuild)
{
    guint count = ui->snapshot.alert_count;
    g_autofree char *summary = g_strdup_printf("%u retained %s", count, count == 1 ? "alert" : "alerts");
    set_text(ui->count, summary);
    if (!rebuild) {
        for (guint i = 0; i < count; ++i) {
            GtkListBoxRow *row = gtk_list_box_get_row_at_index(GTK_LIST_BOX(ui->list), (int)i);
            GtkWidget *time = g_object_get_data(G_OBJECT(row), "age");
            g_autofree char *age = age_text((guint64)g_get_real_time() * 1000,
                                                ui->snapshot.alerts[count - i - 1].received_ms * 1000000);
            set_text(time, age);
        }
        return;
    }

    ui->rendering = TRUE;
    GtkWidget *child;
    while ((child = first_child(ui->list))) {
#if GTK_MAJOR_VERSION >= 4
        gtk_list_box_remove(GTK_LIST_BOX(ui->list), child);
#else
        gtk_container_remove(GTK_CONTAINER(ui->list), child);
#endif
    }

    GtkListBoxRow *selection = NULL;
    for (guint position = count; position > 0; --position) {
        const struct dashboard_alert *alert = &ui->snapshot.alerts[position - 1];
        GtkWidget *row = gtk_list_box_row_new();
        GtkWidget *content = gtk_box_new(GTK_ORIENTATION_VERTICAL, 5);
        GtkWidget *top = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
        GtkWidget *time = label("", "caption");
        g_autofree char *age = age_text((guint64)g_get_real_time() * 1000, alert->received_ms * 1000000);
        set_text(time, age);
        append(top, label("ALERT", "alert-label"), TRUE);
        append(top, time, FALSE);
        append(content, top, FALSE);
        append(content, label(alert_title(alert), "subheading"), FALSE);
        g_autofree char *identity = alert->generic_alert ?
            g_strdup_printf("PID %" G_GUINT64_FORMAT " · Evidence %" G_GUINT64_FORMAT, alert->pid, alert->evidence) :
            alert->web_shell ?
            g_strdup_printf("%s · PID %" G_GUINT64_FORMAT " · UID %" G_GUINT64_FORMAT,
                            web_shell_name(alert->shell), alert->pid, alert->uid) :
            g_strdup_printf("PID %" G_GUINT64_FORMAT " · EUID %" G_GUINT64_FORMAT " → %" G_GUINT64_FORMAT,
                            alert->pid, alert->old_euid, alert->new_euid);
        append(content, label(identity, "mono"), FALSE);
        g_autofree char *source = g_strdup_printf("%s · v%" G_GUINT64_FORMAT, alert->id, alert->version);
        GtkWidget *source_label = label(source, "caption");
#if GTK_MAJOR_VERSION >= 4
        gtk_label_set_wrap(GTK_LABEL(source_label), FALSE);
#else
        gtk_label_set_line_wrap(GTK_LABEL(source_label), FALSE);
#endif
        gtk_label_set_ellipsize(GTK_LABEL(source_label), PANGO_ELLIPSIZE_MIDDLE);
        gtk_widget_set_tooltip_text(source_label, source);
        append(content, source_label, FALSE);
#if GTK_MAJOR_VERSION >= 4
        gtk_list_box_row_set_child(GTK_LIST_BOX_ROW(row), content);
#else
        gtk_container_add(GTK_CONTAINER(row), content);
        gtk_widget_show_all(row);
#endif
        g_object_set_data(G_OBJECT(row), "position", GUINT_TO_POINTER(position));
        g_object_set_data(G_OBJECT(row), "age", time);
        gtk_list_box_insert(GTK_LIST_BOX(ui->list), row, -1);
        if (ui->selected == alert->sequence)
            selection = GTK_LIST_BOX_ROW(row);
    }
    gtk_list_box_select_row(GTK_LIST_BOX(ui->list), selection);
    ui->rendering = FALSE;
    if (!selection) {
        ui->selected = 0;
        render_detail(ui, NULL);
    }
}

static gboolean showing_rules(struct dashboard_ui *ui)
{
    return !g_strcmp0(gtk_stack_get_visible_child_name(GTK_STACK(ui->views)), "rules");
}

static void render_alert_view(struct dashboard_ui *ui)
{
    enum dashboard_alert_view view = dashboard_alert_view(&ui->snapshot, ui->alerts_checked,
                                                          ui->alerts_connected);
    gtk_stack_set_visible_child_name(GTK_STACK(ui->alert_views),
        view == DASHBOARD_HISTORY ? (ui->selected ? "detail" : "history") : "empty");
    if (view == DASHBOARD_HISTORY)
        return;
    switch (view) {
    case DASHBOARD_DISCONNECTED:
        set_text(ui->empty_title, "Daemon unavailable");
        set_text(ui->empty_body, "The daemon status socket is unavailable. Check the Kernox service log for startup errors. On a fresh install, configure trusted signer and dashboard access before starting the service.");
        break;
    case DASHBOARD_NO_COVERAGE:
        set_text(ui->empty_title, "No active alert coverage");
        set_text(ui->empty_body, "Check Rules for an enabled alert-producing package. Telemetry-only rules do not produce alerts.");
        break;
    case DASHBOARD_QUIET:
        set_text(ui->empty_title, "No recent alerts");
        set_text(ui->empty_body, "Alert coverage is active. New alerts will appear here.");
        break;
    case DASHBOARD_WAITING:
        set_text(ui->empty_title, "Waiting for the daemon");
        set_text(ui->empty_body, "Alert coverage will appear after the first status update.");
        break;
    case DASHBOARD_HISTORY:
        break;
    }
    gtk_widget_set_visible(ui->empty_action, view == DASHBOARD_NO_COVERAGE);
}

static void render_status(struct dashboard_ui *ui)
{
    gint64 received = showing_rules(ui) ? ui->rules_received_us : ui->received_us;
    const char *connection = ui->connected ? "Connected" : ui->checked ? "Disconnected" : "Connecting";
    set_text(ui->connection, connection);
    if (ui->connected)
        style(ui->connection, "connected");
    else
        unstyle(ui->connection, "connected");

    struct dashboard_snapshot *data = &ui->snapshot;
    g_autoptr(GString) coverage = g_string_new(NULL);
    if (!data->instance_ns) {
        g_string_append(coverage, "Coverage unknown");
    } else {
        if (!data->monitored)
            g_string_append(coverage, "No detection coverage");
        if (data->read_failures || data->counters_unavailable || data->dropped || data->correlation_errors) {
            if (coverage->len)
                g_string_append(coverage, " · ");
            g_string_append_printf(coverage, "Coverage gaps · %" G_GUINT64_FORMAT " dropped, %" G_GUINT64_FORMAT
                " evidence errors, %" G_GUINT64_FORMAT " read failures, %" G_GUINT64_FORMAT " unavailable counters",
                data->dropped, data->correlation_errors, data->read_failures, data->counters_unavailable);
        }
        if (data->load_gap[0]) {
            if (coverage->len)
                g_string_append(coverage, " · ");
            g_string_append_printf(coverage, "Last sensor operation failure: %s", data->load_gap);
        }
        if (!coverage->len)
            g_string_append(coverage, "No coverage gaps reported");
    }
    set_text(ui->coverage, coverage->str);
    /* Empty states already explain routine coverage; keep actionable gaps visible. */
    gtk_widget_set_visible(ui->coverage, !showing_rules(ui) &&
        (data->alert_count || data->read_failures || data->counters_unavailable ||
         data->dropped || data->correlation_errors || data->load_gap[0]));
    render_alert_view(ui);

    guint64 elapsed_us = received ? (guint64)(g_get_monotonic_time() - received) : 0;
    g_autofree char *age = age_text(elapsed_us * 1000 + 1, 1);
    g_autofree char *freshness = received ?
        g_strdup_printf("%s%s", ui->paused ? "Paused · Updated " : !ui->connected ? "Stale · Updated " : "Updated ", age) :
        g_strdup(ui->paused ? "Paused · No snapshot" : "No snapshot yet");
    set_text(ui->freshness, freshness);
}

static void refresh(struct dashboard_ui *ui, gboolean manual);

static void read_snapshot(GObject *object, GAsyncResult *result, gpointer user_data)
{
    struct dashboard_ui *ui = user_data;
    g_autofree char *output = NULL;
    ui->pending = FALSE;
    gboolean received = g_subprocess_communicate_utf8_finish(G_SUBPROCESS(object), result, &output, NULL, NULL);
    if (g_cancellable_is_cancelled(ui->cancel))
        return;
    gtk_widget_set_sensitive(ui->refresh_button, TRUE);
    if (ui->paused && !ui->manual_refresh)
        return;
    if (ui->requesting_rules != showing_rules(ui)) {
        refresh(ui, ui->manual_refresh);
        return;
    }
    ui->checked = TRUE;
    if (ui->requesting_rules) {
        ui->connected = received && g_subprocess_get_successful(G_SUBPROCESS(object)) && output;
        if (ui->connected)
            ui->rules_received_us = g_get_monotonic_time();
        set_text(ui->rules, ui->connected ? g_strchomp(output) : "Rule status unavailable");
        render_status(ui);
        return;
    }

    struct dashboard_snapshot next;
    ui->connected = received && g_subprocess_get_successful(G_SUBPROCESS(object)) &&
                    output && dashboard_parse_snapshot(output, &next);
    ui->alerts_checked = TRUE;
    ui->alerts_connected = ui->connected;
    if (ui->connected) {
        gboolean new_instance = next.instance_ns != ui->snapshot.instance_ns;
        gboolean rebuild = new_instance || next.alert_count != ui->snapshot.alert_count ||
            (next.alert_count && next.alerts[next.alert_count - 1].sequence !=
                                 ui->snapshot.alerts[next.alert_count - 1].sequence);
        if (new_instance)
            ui->selected = 0;
        ui->snapshot = next;
        ui->received_us = g_get_monotonic_time();
        render_queue(ui, rebuild);
        if (new_instance && ui->synthetic && next.alert_count)
            selected(GTK_LIST_BOX(ui->list), gtk_list_box_get_row_at_index(GTK_LIST_BOX(ui->list), 0), ui);
    }
    render_status(ui);
}

static void refresh(struct dashboard_ui *ui, gboolean manual)
{
    if (ui->pending)
        return;
    gboolean rules = showing_rules(ui);
    g_autoptr(GSubprocess) client = g_subprocess_new(
        G_SUBPROCESS_FLAGS_STDOUT_PIPE | G_SUBPROCESS_FLAGS_STDERR_SILENCE,
        NULL, ui->client, rules ? "rules" : "dashboard", ui->directory, rules ? NULL : "--snapshot", NULL);
    if (!client) {
        ui->checked = TRUE;
        ui->connected = FALSE;
        if (!rules) {
            ui->alerts_checked = TRUE;
            ui->alerts_connected = FALSE;
        } else {
            set_text(ui->rules, "Rule status unavailable");
        }
        render_status(ui);
        return;
    }
    ui->pending = TRUE;
    ui->requesting_rules = rules;
    ui->manual_refresh = manual;
    gtk_widget_set_sensitive(ui->refresh_button, FALSE);
    g_subprocess_communicate_utf8_async(client, NULL, ui->cancel, read_snapshot, ui);
}

static void view_changed(GObject *object, GParamSpec *property, gpointer user_data)
{
    (void)object;
    (void)property;
    struct dashboard_ui *ui = user_data;
    render_status(ui);
    if (!ui->paused)
        refresh(ui, FALSE);
}

static void open_rules(GtkButton *button, gpointer user_data)
{
    (void)button;
    struct dashboard_ui *ui = user_data;
    gtk_stack_set_visible_child_name(GTK_STACK(ui->views), "rules");
}

static gboolean tick(gpointer user_data)
{
    struct dashboard_ui *ui = user_data;
    render_status(ui);
    if (!ui->paused)
        refresh(ui, FALSE);
    return G_SOURCE_CONTINUE;
}

static void clicked(GtkButton *button, gpointer user_data)
{
    (void)button;
    refresh(user_data, TRUE);
}

static void pause_toggled(GtkToggleButton *button, gpointer user_data)
{
    struct dashboard_ui *ui = user_data;
    ui->paused = gtk_toggle_button_get_active(button);
    gtk_button_set_label(GTK_BUTTON(button), ui->paused ? "Resume" : "Pause");
    render_status(ui);
    if (!ui->paused)
        refresh(ui, FALSE);
}

#if GTK_MAJOR_VERSION >= 4
static gboolean closing(GtkWindow *window, gpointer user_data)
#else
static gboolean closing(GtkWindow *window, GdkEvent *event, gpointer user_data)
#endif
{
    (void)window;
#if GTK_MAJOR_VERSION < 4
    (void)event;
#endif
    struct dashboard_ui *ui = user_data;
    g_source_remove(ui->timer);
    g_cancellable_cancel(ui->cancel);
    return FALSE;
}

static void activate(GtkApplication *app, gpointer user_data)
{
    struct dashboard_ui *ui = user_data;
    GList *windows = gtk_application_get_windows(app);
    if (windows) {
        gtk_window_present(GTK_WINDOW(windows->data));
        return;
    }
    GtkWidget *window = gtk_application_window_new(app);
    gtk_window_set_title(GTK_WINDOW(window), ui->synthetic ? "Kernox — Synthetic test" : "Kernox");
    gtk_window_set_default_size(GTK_WINDOW(window), 768, 520);
    gtk_widget_set_size_request(window, 440, 380);
    style(window, "kernox");

    GtkWidget *page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    margins(page, 20, 18, 18);
#if GTK_MAJOR_VERSION >= 4
    gtk_window_set_child(GTK_WINDOW(window), page);
    GtkIconTheme *theme = gtk_icon_theme_get_for_display(gtk_widget_get_display(window));
    gtk_icon_theme_add_resource_path(theme, "/org/kernox/icons");
    gtk_window_set_icon_name(GTK_WINDOW(window), "kernox");
#else
    gtk_container_add(GTK_CONTAINER(window), page);
    g_autoptr(GdkPixbuf) icon = gdk_pixbuf_new_from_resource_at_scale(LOGO, 48, 48, TRUE, NULL);
    if (icon)
        gtk_window_set_icon(GTK_WINDOW(window), icon);
#endif

    GtkWidget *header = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    g_autoptr(GdkPixbuf) image = gdk_pixbuf_new_from_resource_at_scale(LOGO, 26, 26, TRUE, NULL);
#if GTK_MAJOR_VERSION >= 4
    g_autoptr(GdkTexture) texture = image ? gdk_texture_new_for_pixbuf(image) : NULL;
    GtkWidget *mark = gtk_image_new_from_paintable(texture ? GDK_PAINTABLE(texture) : NULL);
#else
    GtkWidget *mark = gtk_image_new_from_pixbuf(image);
#endif
    style(mark, "brandmark");
    append(header, mark, FALSE);
    GtkWidget *brand = gtk_box_new(GTK_ORIENTATION_VERTICAL, 1);
    append(brand, label("KERNOX", "brand"), FALSE);
    append(brand, label("Alert console", "caption"), FALSE);
    append(header, brand, TRUE);
    ui->pause = gtk_toggle_button_new_with_label("Pause");
    style(ui->pause, "control");
    g_signal_connect(ui->pause, "toggled", G_CALLBACK(pause_toggled), ui);
    append(header, ui->pause, FALSE);
    ui->refresh_button = gtk_button_new_with_label("Refresh now");
    style(ui->refresh_button, "control");
    g_signal_connect(ui->refresh_button, "clicked", G_CALLBACK(clicked), ui);
    append(header, ui->refresh_button, FALSE);
    append(page, header, FALSE);

    GtkWidget *status = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 16);
    style(status, "statusbar");
    ui->connection = label("Waiting for daemon", "status");
    ui->freshness = label("No snapshot yet", "caption");
    append(status, ui->connection, FALSE);
    append(status, ui->freshness, TRUE);
    append(status, label("Blocking disabled", "caption"), FALSE);
    append(page, status, FALSE);
    ui->coverage = label("Coverage unknown", "caption");
    append(page, ui->coverage, FALSE);

    GtkWidget *queue = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    append(queue, label("Alerts", "heading"), FALSE);
    ui->count = label("0 retained alerts", "caption");
    append(queue, ui->count, FALSE);
    ui->list = gtk_list_box_new();
    style(ui->list, "alert-list");
    g_signal_connect(ui->list, "row-activated", G_CALLBACK(selected), ui);
    append(queue, scroll_area(ui->list), TRUE);
    GtkWidget *details = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    GtkWidget *back = gtk_button_new_with_label("Back to alerts");
    style(back, "control");
    gtk_widget_set_halign(back, GTK_ALIGN_START);
    g_signal_connect(back, "clicked", G_CALLBACK(back_to_alerts), ui);
    append(details, back, FALSE);
    ui->detail = gtk_box_new(GTK_ORIENTATION_VERTICAL, 14);
    style(ui->detail, "detail");
    append(details, scroll_area(ui->detail), TRUE);

    GtkWidget *empty = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    style(empty, "quiet");
    gtk_widget_set_valign(empty, GTK_ALIGN_START);
    ui->empty_title = label("Waiting for the daemon", "subheading");
    ui->empty_body = label("Alert coverage will appear after the first status update.", "muted");
    ui->empty_action = gtk_button_new_with_label("View rules");
    style(ui->empty_action, "control");
    gtk_widget_set_halign(ui->empty_action, GTK_ALIGN_START);
    g_signal_connect(ui->empty_action, "clicked", G_CALLBACK(open_rules), ui);
    append(empty, ui->empty_title, FALSE);
    append(empty, ui->empty_body, FALSE);
    append(empty, ui->empty_action, FALSE);

    ui->alert_views = gtk_stack_new();
    gtk_stack_set_hhomogeneous(GTK_STACK(ui->alert_views), FALSE);
    gtk_stack_set_vhomogeneous(GTK_STACK(ui->alert_views), FALSE);
    gtk_stack_add_named(GTK_STACK(ui->alert_views), empty, "empty");
    gtk_stack_add_named(GTK_STACK(ui->alert_views), queue, "history");
    gtk_stack_add_named(GTK_STACK(ui->alert_views), details, "detail");
    ui->views = gtk_stack_new();
    gtk_stack_set_hhomogeneous(GTK_STACK(ui->views), FALSE);
    gtk_stack_set_vhomogeneous(GTK_STACK(ui->views), FALSE);
    gtk_stack_add_titled(GTK_STACK(ui->views), ui->alert_views, "alerts", "Alerts");
    GtkWidget *rules_page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 15);
    style(rules_page, "detail");
    append(rules_page, label("Verified rules", "heading"), FALSE);
    append(rules_page, label("Only rules verified and loaded by this daemon appear here.", "muted"), FALSE);
    ui->rules = label("Waiting for rule status", "mono");
    gtk_label_set_selectable(GTK_LABEL(ui->rules), TRUE);
    append(rules_page, ui->rules, FALSE);
    append(rules_page, gtk_separator_new(GTK_ORIENTATION_HORIZONTAL), FALSE);
    append(rules_page, label("Change rule state from an administrator terminal", "subheading"), FALSE);
    GtkWidget *command = label("sudo /absolute/path/to/kernox rule /run/kernox/control disable RULE_ID\n"
                               "sudo /absolute/path/to/kernox rule /run/kernox/control enable RULE_ID", "mono");
    gtk_label_set_selectable(GTK_LABEL(command), TRUE);
    append(rules_page, command, FALSE);
    append(rules_page, label("Use the daemon’s control directory and the ID shown above. Kernox returns confirmation or an error.", "muted"), FALSE);
    gtk_stack_add_titled(GTK_STACK(ui->views), scroll_area(rules_page), "rules", "Rules");
    GtkWidget *navigation = gtk_stack_switcher_new();
    gtk_stack_switcher_set_stack(GTK_STACK_SWITCHER(navigation), GTK_STACK(ui->views));
    style(navigation, "navigation");
    gtk_widget_set_halign(navigation, GTK_ALIGN_START);
    append(page, navigation, FALSE);
    append(page, ui->views, TRUE);
    g_signal_connect(ui->views, "notify::visible-child-name", G_CALLBACK(view_changed), ui);

    GtkCssProvider *provider = gtk_css_provider_new();
#if GTK_MAJOR_VERSION >= 4
#if GTK_CHECK_VERSION(4, 12, 0)
    gtk_css_provider_load_from_string(provider, css);
#else
    gtk_css_provider_load_from_data(provider, css, -1);
#endif
    gtk_style_context_add_provider_for_display(gtk_widget_get_display(window),
        GTK_STYLE_PROVIDER(provider), GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    g_signal_connect(window, "close-request", G_CALLBACK(closing), ui);
#else
    gtk_css_provider_load_from_data(provider, css, -1, NULL);
    gtk_style_context_add_provider_for_screen(gtk_widget_get_screen(window),
        GTK_STYLE_PROVIDER(provider), GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    g_signal_connect(window, "delete-event", G_CALLBACK(closing), ui);
    gtk_widget_show_all(window);
#endif
    g_object_unref(provider);
    render_detail(ui, NULL);
    gtk_stack_set_visible_child_name(GTK_STACK(ui->views), "alerts");
    render_status(ui);
    ui->timer = g_timeout_add_seconds(2, tick, ui);
    refresh(ui, FALSE);
    gtk_window_present(GTK_WINDOW(window));
}

static void quit_dashboard(GSimpleAction *action, GVariant *parameter, gpointer app)
{
    (void)action;
    (void)parameter;
    g_application_quit(G_APPLICATION(app));
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--quit") && getuid() && geteuid()) {
        g_autoptr(GtkApplication) app = gtk_application_new("local.kernox.Dashboard", 0);
        if (!g_application_register(G_APPLICATION(app), NULL, NULL))
            return 1;
        if (g_application_get_is_remote(G_APPLICATION(app)))
            g_action_group_activate_action(G_ACTION_GROUP(app), "quit", NULL);
        return 0;
    }
    gboolean synthetic = argc == 3 && !strcmp(argv[1], "--synthetic");
    if ((!synthetic && argc > 2) || !getuid() || !geteuid()) {
        g_printerr("Run as a normal user: kernox-dashboard [DASHBOARD_DIR | --synthetic DASHBOARD_DIR]\n");
        return 2;
    }
    g_autofree char *self = g_file_read_link("/proc/self/exe", NULL);
    if (!self)
        return 1;
    g_autofree char *bin = g_path_get_dirname(self);
    struct dashboard_ui ui = {
        .directory = synthetic ? argv[2] : argc == 2 ? argv[1] : "/run/kernox/dashboard",
        .synthetic = synthetic,
        .client = g_build_filename(bin, "kernox", NULL),
        .cancel = g_cancellable_new(),
    };
    g_autoptr(GtkApplication) app = gtk_application_new(synthetic ? "local.kernox.SyntheticDashboard" : "local.kernox.Dashboard",
                                                        synthetic ? G_APPLICATION_NON_UNIQUE : 0);
    g_autoptr(GSimpleAction) quit = g_simple_action_new("quit", NULL);
    g_signal_connect(quit, "activate", G_CALLBACK(quit_dashboard), app);
    g_action_map_add_action(G_ACTION_MAP(app), G_ACTION(quit));
    g_signal_connect(app, "activate", G_CALLBACK(activate), &ui);
    int status = g_application_run(G_APPLICATION(app), 1, argv);
    g_cancellable_cancel(ui.cancel);
    while (ui.pending)
        g_main_context_iteration(NULL, TRUE);
    g_object_unref(ui.cancel);
    g_free(ui.client);
    return status;
}
