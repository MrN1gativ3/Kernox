#define _POSIX_C_SOURCE 200809L
#include <gtk/gtk.h>
#include <string.h>
#include <unistd.h>

#include "dashboard_model.h"
#include "prevention_allowlist.h"
#include "web_shell_history.h"
#include "../detections/rule_catalog.h"

#define LOGO "/org/kernox/icons/scalable/apps/kernox.svg"
#define DIRTY_WRAP "CVE-2026-145930"

enum alert_filter { ALERT_ALL, ALERT_CREDENTIALS, ALERT_RULE, ALERT_SHELL, ALERT_FILTERS };

static const char *const filter_names[ALERT_FILTERS] = {
    "All", "Credentials", "Rule match", "Shell",
};

struct prevention_control {
    struct dashboard_ui *ui;
    GtkWidget *card, *status, *button, *selection;
    char unit[96];
    gboolean checking, changing, stale;
    enum prevention_state state;
};

struct dashboard_ui {
    const char *directory;
    char *client;
    GtkWidget *connection, *connection_light, *monitoring, *monitor_strip, *coverage, *list;
    GtkWidget *alert_views, *empty_title, *empty_body, *empty_action;
    GtkWidget *count, *pause, *refresh_button;
    GtkWidget *filters[ALERT_FILTERS];
    enum alert_filter filter;
    gboolean changing_filter;
    char *query;
    GtkWidget *views, *rules;
    struct prevention_control controls[G_N_ELEMENTS(prevention_ids)];
    GtkWidget *bulk, *select_all, *enable_selected, *disable_selected;
    GtkWidget *prevention_message, *prevention_empty;
    gboolean prevention_pending;
    char *rules_text;
    GHashTable *expanded_rules;
    GCancellable *cancel;
    guint timer;
    gboolean pending, manual_refresh, paused, connected, checked, alerts_connected, alerts_checked;
    gboolean requesting_rules, isolated;
    struct dashboard_snapshot snapshot;
};

static const char css[] =
    ".kernox { background: #191c21; color: #edf0f2; font-family: Sans; font-size: 15px; border-radius: 0; }"
    "window.kernox decoration { border-radius: 0; }"
    ".console-page { background: #191c21; padding: 10px 12px; }"
    ".brand { font-size: 17px; font-weight: 700; letter-spacing: 2px; }"
    ".muted { color: #aeb8bf; }"
    ".caption { color: #aeb8bf; font-size: 14px; }"
    ".status { color: #f0bb7e; font-weight: 600; }"
    ".monitor-strip { background: #23282e; border: 1px solid #3b434a; border-left: 3px solid #77828a; padding: 9px 11px; }"
    ".monitor-strip.online { border-left-color: #70cdb5; }"
    ".monitor-strip.offline { border-left-color: #ff8c9c; }"
    ".monitor-title { font-weight: 600; }"
    ".monitor-strip.online .monitor-title { color: #a1e0ce; }"
    ".monitor-strip.offline .monitor-title { color: #ffc0ca; }"
    ".connection-light { border-radius: 0; background: #8b9691; }"
    ".connection-light.online { background: #67d5b2; }"
    ".connection-light.offline { background: #ff7e7e; }"
    ".subheading { font-size: 17px; font-weight: 600; }"
    ".evidence { font-size: 15px; }"
    ".rule-card { background: #242930; border-bottom: 1px solid #3b434a; border-radius: 0; padding: 7px 9px; }"
    ".rule-title { color: #eaf0ed; font-size: 15px; font-weight: 400; }"
    ".rule-meta, .rule-details { color: #aeb8bf; font-size: 14px; }"
    ".rule-state { color: #87cdb5; font-size: 14px; }"
    ".rule-count { color: #c1d2cb; font-size: 14px; }"
    ".rule-bar { border-bottom: 1px solid #3b434a; padding-bottom: 4px; }"
    ".kernox button.control.rule-button { font-size: 14px; font-weight: 400; padding: 3px 7px; }"
    ".report-section { border-top: 1px solid #3b434a; padding: 9px 0 3px; }"
    ".quiet { background: #23282e; border-radius: 0; padding: 12px; }"
    ".detected { background: #2c3f3d; color: #aee4d6; font-size: 13px; font-weight: 600; padding: 3px 6px; }"
    ".credential .detected { background: #453a2c; color: #f7cf9b; }"
    ".mono { font-family: Monospace; font-size: 14px; }"
    ".rule-count.rule-hit-count { color: #fac48b; }"
    ".navigation button { color: #bfc8cf; background: #22272d; border: 0; border-radius: 0; box-shadow: none; font-size: 15px; padding: 4px 10px; }"
    ".navigation button:checked { color: #ccf2e7; background: #2b4240; }"
    ".alert-list { background: transparent; }"
    ".alert-list row { padding: 0 0 8px; background: transparent; }"
    ".alert-card { background: #252a31; border: 1px solid #3b434a; border-left: 3px solid #609789; padding: 9px 11px; }"
    ".alert-card.credential { border-left-color: #d7a361; }"
    ".evidence-cell { background: #20252b; padding: 5px 7px; }"
    ".report-toggle title { color: #a5d6cb; padding: 3px 0; }"
    ".kernox entry.alert-search { background: #22272d; color: #edf0f2; border: 1px solid #434c55; border-radius: 0; padding: 5px 8px; }"
    ".kernox entry.alert-search:focus { border-color: #75a99d; }"
    ".kernox separator { background: #3b434a; min-width: 1px; min-height: 1px; }"
    ".kernox scrollbar, .kernox scrollbar trough { background: #22272d; }"
    ".kernox scrollbar slider { background: #68747e; border-color: #22272d; }"
    ".kernox button.control { background: #282e35; color: #edf0f2; border: 1px solid #434c55;"
    " border-radius: 0; padding: 5px 8px; box-shadow: none; }"
    ".kernox button.control:hover { background: #343e46; }"
    ".kernox button.control:checked { background: #2b4240; border-color: #609789; color: #ccf2e7; }"
    ".kernox button.prevention { color: #b3e3d8; }"
    ".kernox .filters button.control { padding: 3px 7px; font-size: 14px; }"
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

static const struct rule_display *rule_display(const char *id)
{
    for (guint i = 0; i < G_N_ELEMENTS(rule_catalog); ++i)
        if (!strcmp(id, rule_catalog[i].id))
            return &rule_catalog[i];
    return NULL;
}

static char *rule_number(const char *id)
{
    const struct rule_display *rule = rule_display(id);
    guint64 number;
    if (rule) {
        number = rule->number;
    } else {
        /* Keep custom IDs consistent across sessions without consuming catalog numbers. */
        g_autofree char *digest = g_compute_checksum_for_string(G_CHECKSUM_SHA256, id, -1);
        digest[12] = '\0';
        number = 1000 + g_ascii_strtoull(digest, NULL, 16);
    }
    return g_strdup_printf("Rule ID %03" G_GUINT64_FORMAT, number);
}

static GtkWidget *rule_id_label(const char *id)
{
    g_autofree char *text = rule_number(id);
    GtkWidget *widget = label(text, "caption");
    gtk_widget_set_tooltip_text(widget, id);
    return widget;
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

static char *alert_title(const struct dashboard_alert *alert)
{
    if (!alert->generic_alert && !alert->web_shell)
        return g_strdup("Potential privilege escalation after kTLS");
    const struct rule_display *rule = rule_display(alert->id);
    if (rule)
        return g_strdup_printf("Potential %s", rule->name);
    return g_strdup(alert->web_shell ? "Potential unexpected shell activity" :
                    "Potential security-relevant activity");
}

static const char *related_cve(const char *id)
{
    if (g_str_has_prefix(id, "candidate-"))
        id += strlen("candidate-");
    size_t length = strlen(id);
    if (length < 13 || !g_str_has_prefix(id, "CVE-") || id[8] != '-' ||
        strspn(id + 4, "0123456789") != 4 || strspn(id + 9, "0123456789") != length - 9)
        return NULL;
    return id;
}

static const char *alert_observation(const struct dashboard_alert *alert)
{
    return alert->text.description[0] ? alert->text.description :
        alert->generic_alert ? "The signed eBPF rule reported a match. Consult its documentation for the evidence code." :
        alert->web_shell ? "A shell executed with an immediate parent matching a web service task name." :
        "A process changed to effective UID 0 after a recent kTLS configuration attempt.";
}

static void render_detail(GtkWidget *detail, const struct dashboard_alert *alert,
                          const char *received)
{
    const char *potential = alert->text.potential[0] ? alert->text.potential :
        "Review the recorded evidence and rule context before attributing this activity.";

    GtkWidget *interpretation = gtk_box_new(GTK_ORIENTATION_VERTICAL, 7);
    style(interpretation, "report-section");
    append(interpretation, label("Possible interpretation", "subheading"), FALSE);
    append(interpretation, label(potential, "evidence"), FALSE);
    append(detail, interpretation, FALSE);

    GtkWidget *evidence_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    style(evidence_box, "report-section");
    append(evidence_box, label("Recorded evidence", "subheading"), FALSE);
    GtkWidget *grid = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(grid), 7);
    gtk_grid_set_column_spacing(GTK_GRID(grid), 16);
    append(evidence_box, grid, FALSE);
    append(detail, evidence_box, FALSE);
    int row = 0;
    if (received)
        fact(GTK_GRID(grid), row++, "Received", received);
    const struct process_context *captured = &alert->process;
    if (alert->pid) {
        g_autofree char *ids = g_strdup_printf("PID %" G_GUINT64_FORMAT " · TID %" G_GUINT64_FORMAT,
                                               alert->pid, alert->tid);
        g_autofree char *process = captured->task[0] ?
            g_strdup_printf("%s · %s", captured->task, ids) : g_strdup(ids);
        fact(GTK_GRID(grid), row++, "Process", process);
    }
    if (captured->parent[0] || captured->ppid) {
        g_autofree char *parent = captured->parent[0] ?
            g_strdup_printf("%s · PID %u", captured->parent, captured->ppid) :
            g_strdup_printf("PID %u", captured->ppid);
        fact(GTK_GRID(grid), row++, "Parent process", parent);
    }
    if (captured->present) {
        g_autofree char *cpu = g_strdup_printf("%u", captured->cpu);
        fact(GTK_GRID(grid), row++, "CPU at event", cpu);
    }
    if (alert->generic_alert) {
        if (alert->pid) {
            g_autofree char *uid = g_strdup_printf("%" G_GUINT64_FORMAT, alert->uid);
            fact(GTK_GRID(grid), row++, "UID", uid);
        }
        g_autofree char *code = g_strdup_printf("%" G_GUINT64_FORMAT, alert->evidence);
        fact(GTK_GRID(grid), row++, "Evidence code", code);
    } else if (alert->web_shell) {
        g_autofree char *uid = g_strdup_printf("%" G_GUINT64_FORMAT, alert->uid);
        if (!captured->task[0])
            fact(GTK_GRID(grid), row++, "Shell task", web_shell_name(alert->shell));
        if (!captured->ppid) {
            g_autofree char *parent = g_strdup_printf("%s · PID %" G_GUINT64_FORMAT,
                                                      web_parent_name(alert->parent), alert->ppid);
            fact(GTK_GRID(grid), row++, "Parent process", parent);
        }
        fact(GTK_GRID(grid), row++, "UID", uid);
    } else {
        g_autofree char *uids = g_strdup_printf("%" G_GUINT64_FORMAT " → %" G_GUINT64_FORMAT,
                                                alert->old_euid, alert->new_euid);
        g_autofree char *prior = g_strdup_printf("%.3f s before the credential change",
                                                 (double)alert->ktls_age_ns / 1000000000.0);
        fact(GTK_GRID(grid), row++, "Effective UID", uids);
        fact(GTK_GRID(grid), row++, "kTLS setup attempt", prior);
    }


    const char *cve = related_cve(alert->id);
    if (cve) {
        GtkWidget *references = gtk_box_new(GTK_ORIENTATION_VERTICAL, 7);
        style(references, "report-section");
        append(references, label("Vendor advisories", "subheading"), FALSE);
        if (!alert->generic_alert && !strcmp(cve, DIRTY_WRAP))
            append(references, label(
                "The advisory describes a Linux kTLS file-cache integrity flaw. Attribution of this alert remains unverified.",
                "muted"), FALSE);

        GtkWidget *links = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
        g_autofree char *ubuntu = g_strdup_printf("https://ubuntu.com/security/%s", cve);
        g_autofree char *lower_cve = g_ascii_strdown(cve, -1);
        g_autofree char *redhat = g_strdup_printf("https://access.redhat.com/security/cve/%s", lower_cve);
        g_autofree char *record = g_strdup_printf("https://www.cve.org/CVERecord?id=%s", cve);
        append(links, gtk_link_button_new_with_label(ubuntu, "Ubuntu"), FALSE);
        append(links, gtk_link_button_new_with_label(redhat, "Red Hat"), FALSE);
        append(links, gtk_link_button_new_with_label(record, "CVE record"), FALSE);
        append(references, links, FALSE);
        append(detail, references, FALSE);
    }
}

static GtkWidget *evidence_cell(const char *name, const char *value)
{
    GtkWidget *cell = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    style(cell, "evidence-cell");
    append(cell, label(name, "caption"), FALSE);
    GtkWidget *text = label(value, "mono");
    gtk_label_set_selectable(GTK_LABEL(text), TRUE);
    append(cell, text, FALSE);
    return cell;
}

static gboolean matches_search(GtkListBoxRow *row, const struct dashboard_ui *ui)
{
    const char *searchable = g_object_get_data(G_OBJECT(row), "searchable");
    return !ui->query || !ui->query[0] || (searchable && strstr(searchable, ui->query));
}

static enum alert_filter row_filter(GtkListBoxRow *row)
{
    return GPOINTER_TO_UINT(g_object_get_data(G_OBJECT(row), "category"));
}

static gboolean filter_row(GtkListBoxRow *row, gpointer user_data)
{
    struct dashboard_ui *ui = user_data;
    return (ui->filter == ALERT_ALL || ui->filter == row_filter(row)) && matches_search(row, ui);
}

static void apply_filters(struct dashboard_ui *ui)
{
    guint counts[ALERT_FILTERS] = {0};
    gboolean has_shell = FALSE;
    for (guint i = 0; i < ui->snapshot.alert_count; ++i) {
        GtkListBoxRow *row = gtk_list_box_get_row_at_index(GTK_LIST_BOX(ui->list), (int)i);
        if (!row)
            continue;
        enum alert_filter category = row_filter(row);
        has_shell |= category == ALERT_SHELL;
        if (matches_search(row, ui)) {
            ++counts[ALERT_ALL];
            ++counts[category];
        }
    }
    for (guint i = 0; i < ALERT_FILTERS; ++i) {
        g_autofree char *text = g_strdup_printf("%s (%u)", filter_names[i], counts[i]);
        gtk_button_set_label(GTK_BUTTON(ui->filters[i]), text);
    }
    gtk_widget_set_visible(ui->filters[ALERT_SHELL], has_shell || ui->filter == ALERT_SHELL);
    guint shown = counts[ui->filter];
    g_autofree char *summary = shown == ui->snapshot.alert_count ?
        g_strdup_printf("%u retained", shown) :
        g_strdup_printf("%u of %u retained", shown, ui->snapshot.alert_count);
    set_text(ui->count, summary);
    gtk_list_box_invalidate_filter(GTK_LIST_BOX(ui->list));
}

static void search_changed(GtkEditable *entry, gpointer user_data)
{
    struct dashboard_ui *ui = user_data;
#if GTK_MAJOR_VERSION >= 4
    const char *text = gtk_editable_get_text(entry);
#else
    const char *text = gtk_entry_get_text(GTK_ENTRY(entry));
#endif
    g_free(ui->query);
    ui->query = g_utf8_casefold(text, -1);
    g_strstrip(ui->query);
    apply_filters(ui);
}

static void filter_changed(GtkToggleButton *button, gpointer user_data)
{
    struct dashboard_ui *ui = user_data;
    if (ui->changing_filter)
        return;
    ui->changing_filter = TRUE;
    ui->filter = GPOINTER_TO_UINT(g_object_get_data(G_OBJECT(button), "category"));
    for (guint i = 0; i < ALERT_FILTERS; ++i)
        gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(ui->filters[i]), i == (guint)ui->filter);
    ui->changing_filter = FALSE;
    apply_filters(ui);
}

static void render_queue(struct dashboard_ui *ui, gboolean keep_open)
{
    guint64 expanded[DASHBOARD_MAX_ALERTS] = {0};
    for (guint i = 0; keep_open && i < G_N_ELEMENTS(expanded); ++i) {
        GtkListBoxRow *row = gtk_list_box_get_row_at_index(GTK_LIST_BOX(ui->list), (int)i);
        if (!row)
            break;
        GtkExpander *report = g_object_get_data(G_OBJECT(row), "report");
        const guint64 *sequence = g_object_get_data(G_OBJECT(row), "sequence");
        if (gtk_expander_get_expanded(report))
            expanded[i] = *sequence;
    }
    GtkListBoxRow *child;
    while ((child = gtk_list_box_get_row_at_index(GTK_LIST_BOX(ui->list), 0))) {
#if GTK_MAJOR_VERSION >= 4
        gtk_list_box_remove(GTK_LIST_BOX(ui->list), GTK_WIDGET(child));
#else
        gtk_container_remove(GTK_CONTAINER(ui->list), GTK_WIDGET(child));
#endif
    }

    for (guint position = ui->snapshot.alert_count; position > 0; --position) {
        const struct dashboard_alert *alert = &ui->snapshot.alerts[position - 1];
        enum alert_filter category = alert->generic_alert ? ALERT_RULE :
            alert->web_shell ? ALERT_SHELL : ALERT_CREDENTIALS;
        GtkWidget *row = gtk_list_box_row_new();
        gtk_list_box_row_set_activatable(GTK_LIST_BOX_ROW(row), FALSE);
        GtkWidget *card = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
        style(card, "alert-card");
        if (category == ALERT_CREDENTIALS)
            style(card, "credential");
        GtkWidget *top = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
        append(top, label("Detected", "detected"), FALSE);

        g_autofree char *number = rule_number(alert->id);
        g_autofree char *source = g_strdup_printf("%s · %s", number, alert->id);
        GtkWidget *rule = label(source, "caption");
#if GTK_MAJOR_VERSION >= 4
        gtk_label_set_wrap(GTK_LABEL(rule), FALSE);
#else
        gtk_label_set_line_wrap(GTK_LABEL(rule), FALSE);
#endif
        gtk_label_set_ellipsize(GTK_LABEL(rule), PANGO_ELLIPSIZE_END);
        gtk_widget_set_tooltip_text(rule, source);
        append(top, rule, TRUE);
        g_autoptr(GDateTime) wall = alert->received_ms &&
            alert->received_ms < G_GUINT64_CONSTANT(253402214400000) ?
            g_date_time_new_from_unix_local((gint64)(alert->received_ms / 1000)) : NULL;
        g_autofree char *received = wall ? g_date_time_format(wall, "%b %e, %Y · %H:%M:%S %Z") : NULL;
        if (wall) {
            g_autofree char *time = g_date_time_format(wall, "%b %e · %H:%M");
            GtkWidget *time_label = label(time, "caption");
            gtk_widget_set_tooltip_text(time_label, received);
            append(top, time_label, FALSE);
        }
        append(card, top, FALSE);
        g_autofree char *title = alert_title(alert);
        const char *observation = alert_observation(alert);
        append(card, label(title, "subheading"), FALSE);
        append(card, label(observation, "evidence"), FALSE);

        const char *task = alert->process.task[0] ? alert->process.task :
            alert->web_shell ? web_shell_name(alert->shell) : "";
        g_autofree char *process = alert->pid ?
            g_strdup_printf("%s%sPID %" G_GUINT64_FORMAT, task, *task ? " · " : "", alert->pid) : NULL;
        const char *identity_name = category == ALERT_CREDENTIALS ? "Effective UID" :
            alert->pid ? "UID" : "Evidence code";
        g_autofree char *identity = category == ALERT_CREDENTIALS ?
            g_strdup_printf("%" G_GUINT64_FORMAT " → %" G_GUINT64_FORMAT, alert->old_euid, alert->new_euid) :
            g_strdup_printf("%" G_GUINT64_FORMAT, alert->pid ? alert->uid : alert->evidence);
        GtkWidget *facts = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
        gtk_box_set_homogeneous(GTK_BOX(facts), TRUE);
        if (process)
            append(facts, evidence_cell("Process", process), TRUE);
        append(facts, evidence_cell(identity_name, identity), TRUE);
        append(card, facts, FALSE);

        GtkWidget *report = gtk_expander_new("Alert details");
        style(report, "report-toggle");
        GtkWidget *detail = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
        render_detail(detail, alert, received);
#if GTK_MAJOR_VERSION >= 4
        gtk_expander_set_child(GTK_EXPANDER(report), detail);
#else
        gtk_container_add(GTK_CONTAINER(report), detail);
#endif
        for (guint i = 0; i < G_N_ELEMENTS(expanded); ++i)
            if (expanded[i] == alert->sequence)
                gtk_expander_set_expanded(GTK_EXPANDER(report), TRUE);
        append(card, report, FALSE);

        g_autofree char *searchable = g_strdup_printf("%s %s %s %s %s %s %s %s",
            source, title, observation, process ? process : "", identity_name, identity,
            alert->process.parent, alert->text.potential);
        g_object_set_data_full(G_OBJECT(row), "searchable", g_utf8_casefold(searchable, -1), g_free);
        g_object_set_data(G_OBJECT(row), "category", GUINT_TO_POINTER(category));
        g_object_set_data(G_OBJECT(row), "report", report);
        guint64 *sequence = g_new(guint64, 1);
        *sequence = alert->sequence;
        g_object_set_data_full(G_OBJECT(row), "sequence", sequence, g_free);
#if GTK_MAJOR_VERSION >= 4
        gtk_list_box_row_set_child(GTK_LIST_BOX_ROW(row), card);
#else
        gtk_container_add(GTK_CONTAINER(row), card);
        gtk_widget_show_all(row);
#endif
        gtk_list_box_insert(GTK_LIST_BOX(ui->list), row, -1);
    }
    apply_filters(ui);
}

static gboolean showing_rules(struct dashboard_ui *ui)
{
    const char *view = gtk_stack_get_visible_child_name(GTK_STACK(ui->views));
    return !g_strcmp0(view, "alert-rules") || !g_strcmp0(view, "prevention-rules");
}

static void render_alert_view(struct dashboard_ui *ui)
{
    enum dashboard_alert_view view = dashboard_alert_view(&ui->snapshot, ui->alerts_checked,
                                                          ui->alerts_connected);
    gtk_stack_set_visible_child_name(GTK_STACK(ui->alert_views),
        view == DASHBOARD_HISTORY ? "history" : "empty");
    if (view == DASHBOARD_HISTORY)
        return;
    switch (view) {
    case DASHBOARD_DISCONNECTED:
        set_text(ui->empty_title, "Daemon unavailable");
        set_text(ui->empty_body, "The daemon status socket is unavailable. Check the Kernox service log for startup errors. On a fresh install, configure trusted signer and dashboard access before starting the service.");
        break;
    case DASHBOARD_NO_COVERAGE:
        set_text(ui->empty_title, "No active alert coverage");
        set_text(ui->empty_body, "Check Alert rules for an enabled alert-producing package. Telemetry-only rules do not produce alerts.");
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
    set_text(ui->connection, ui->connected ? "Connected" : ui->checked ? "Disconnected" : "Connecting");
    const char *monitoring = ui->paused ? "Refresh paused" :
        !ui->checked ? "Checking the local daemon" :
        !ui->connected ? "Live alert status unavailable" :
        showing_rules(ui) || !ui->alerts_checked ? "Local daemon responding" :
        ui->snapshot.monitored ? "Monitoring active" : "No alert rules active";
    set_text(ui->monitoring, monitoring);
    unstyle(ui->connection_light, "online");
    unstyle(ui->connection_light, "offline");
    unstyle(ui->monitor_strip, "online");
    unstyle(ui->monitor_strip, "offline");
    if (ui->connected) {
        style(ui->connection_light, "online");
        style(ui->monitor_strip, "online");
    } else if (ui->checked) {
        style(ui->connection_light, "offline");
        style(ui->monitor_strip, "offline");
    }

    struct dashboard_snapshot *data = &ui->snapshot;
    g_autoptr(GString) coverage = g_string_new(NULL);
    if (data->read_failures || data->counters_unavailable || data->dropped || data->correlation_errors) {
        g_string_append_printf(coverage, "Coverage gaps · %" G_GUINT64_FORMAT " dropped, %" G_GUINT64_FORMAT
            " evidence errors, %" G_GUINT64_FORMAT " read failures, %" G_GUINT64_FORMAT " unavailable counters",
            data->dropped, data->correlation_errors, data->read_failures, data->counters_unavailable);
    }
    if (data->load_gap[0]) {
        if (coverage->len)
            g_string_append(coverage, " · ");
        g_string_append(coverage, data->load_gap);
    }
    set_text(ui->coverage, coverage->str);
    gtk_widget_set_visible(ui->coverage, !showing_rules(ui) && coverage->len > 0);
    render_alert_view(ui);
}

static char *rule_title(const char *id)
{
    const struct rule_display *rule = rule_display(id);
    if (rule)
        return g_strdup_printf("Potential %s [%s]", rule->name, rule->cve);
    if (g_str_has_prefix(id, "CVE-"))
        return g_strdup_printf("Potential kernel fault [%s]", id);
    return g_strdup(id);
}

static gboolean prevention_selected(struct prevention_control *control)
{
#if GTK_MAJOR_VERSION >= 4
    return gtk_check_button_get_active(GTK_CHECK_BUTTON(control->selection));
#else
    return gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(control->selection));
#endif
}

static void select_prevention(struct prevention_control *control, gboolean selected)
{
#if GTK_MAJOR_VERSION >= 4
    gtk_check_button_set_active(GTK_CHECK_BUTTON(control->selection), selected);
#else
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(control->selection), selected);
#endif
}

static gboolean prevention_can_change(const struct prevention_control *control, gboolean enable)
{
    return control->card && gtk_widget_get_visible(control->card) && !control->changing &&
        (enable ? control->state == PREVENTION_OFF || control->state == PREVENTION_FAILED :
                  control->state == PREVENTION_ATTACHED);
}

static void update_prevention_selection(struct dashboard_ui *ui)
{
    if (!ui->bulk)
        return;
    gboolean any = FALSE, all = TRUE, can_enable = FALSE, can_disable = FALSE;
    for (guint i = 0; i < G_N_ELEMENTS(ui->controls); ++i) {
        struct prevention_control *control = &ui->controls[i];
        if (!control->card || !gtk_widget_get_visible(control->card))
            continue;
        any = TRUE;
        gtk_widget_set_sensitive(control->selection, !ui->prevention_pending);
        gtk_widget_set_sensitive(control->button, !ui->prevention_pending &&
            (prevention_can_change(control, TRUE) || prevention_can_change(control, FALSE)));
        if (!prevention_selected(control)) {
            all = FALSE;
            continue;
        }
        can_enable |= prevention_can_change(control, TRUE);
        can_disable |= prevention_can_change(control, FALSE);
    }
    gtk_widget_set_visible(ui->bulk, any);
    set_text(ui->prevention_empty, ui->connected ? "No approved prevention rules." :
             ui->checked ? "Rule status unavailable." : "Waiting for rule status.");
    gtk_widget_set_visible(ui->prevention_empty, !any);
    gtk_button_set_label(GTK_BUTTON(ui->select_all), all ? "Clear selection" : "Select all");
    gtk_widget_set_sensitive(ui->select_all, any && !ui->prevention_pending);
    gtk_widget_set_sensitive(ui->enable_selected, can_enable && !ui->prevention_pending);
    gtk_widget_set_sensitive(ui->disable_selected, can_disable && !ui->prevention_pending);
}

static void refresh_prevention(struct prevention_control *control);

static void prevention_visibility(struct dashboard_ui *ui, char **lines)
{
    for (guint i = 0; i < G_N_ELEMENTS(ui->controls); ++i) {
        struct prevention_control *control = &ui->controls[i];
        if (!control->card)
            continue;
        g_autofree char *entry = g_strdup_printf("prevention\t%s", prevention_ids[i]);
        gboolean visible = g_strv_contains((const gchar *const *)lines, entry);
        if (visible != gtk_widget_get_visible(control->card)) {
            gtk_widget_set_visible(control->card, visible);
            if (visible)
                refresh_prevention(control);
            else
                select_prevention(control, FALSE);
        }
    }
    update_prevention_selection(ui);
}

static GtkWidget *rule_details(GtkWidget *card)
{
    GtkWidget *expander = gtk_expander_new("Details");
    style(expander, "rule-details");
    GtkWidget *body = gtk_box_new(GTK_ORIENTATION_VERTICAL, 3);
    margins(body, 3, 4, 0);
#if GTK_MAJOR_VERSION >= 4
    gtk_expander_set_child(GTK_EXPANDER(expander), body);
#else
    gtk_container_add(GTK_CONTAINER(expander), body);
    gtk_widget_show(body);
#endif
    append(card, expander, FALSE);
    return expander;
}

static GtkWidget *rule_detail_body(GtkWidget *details)
{
#if GTK_MAJOR_VERSION >= 4
    return gtk_expander_get_child(GTK_EXPANDER(details));
#else
    return gtk_bin_get_child(GTK_BIN(details));
#endif
}

static void remember_rule_details(GObject *object, GParamSpec *property, gpointer user_data)
{
    (void)property;
    struct dashboard_ui *ui = user_data;
    const char *id = g_object_get_data(object, "rule-id");
    if (gtk_expander_get_expanded(GTK_EXPANDER(object)))
        g_hash_table_add(ui->expanded_rules, g_strdup(id));
    else
        g_hash_table_remove(ui->expanded_rules, id);
}

static void render_rules(struct dashboard_ui *ui, const char *text)
{
    if (!g_strcmp0(ui->rules_text, text))
        return;
    g_free(ui->rules_text);
    ui->rules_text = g_strdup(text);
    clear_box(ui->rules);
    g_auto(GStrv) lines = g_strsplit(text, "\n", -1);
    prevention_visibility(ui, lines);
    GtkWidget *details = NULL, *count = NULL;
    const char *count_prefix = "  Alerts retained: ";
    for (guint i = 0; lines[i]; ++i) {
        const char *line = lines[i];
        if (!*line || g_str_has_prefix(line, "prevention\t"))
            continue;
        if (g_str_has_prefix(line, count_prefix) && count) {
            const char *number = line + strlen(count_prefix);
            if (*number && strspn(number, "0123456789") == strlen(number)) {
                g_autofree char *hits = g_strdup_printf("%s %s", number, !strcmp(number, "1") ? "alert" : "alerts");
                set_text(count, hits);
                if (g_ascii_strtoull(number, NULL, 10))
                    style(count, "rule-hit-count");
            }
        } else if (!g_str_has_prefix(line, "  ") &&
                   (g_str_has_suffix(line, "  ·  Enabled") || g_str_has_suffix(line, "  ·  Disabled"))) {
            g_auto(GStrv) fields = g_strsplit(line, "  ·  ", 3);
            if (g_strv_length(fields) != 3)
                continue;
            GtkWidget *card = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
            style(card, "rule-card");
            GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
            GtkWidget *summary = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
            g_autofree char *title = rule_title(fields[0]);
            append(summary, rule_id_label(fields[0]), FALSE);
            append(summary, label(title, "rule-title"), FALSE);
            g_autofree char *metadata = g_strdup_printf("%s · %s", fields[1], fields[2]);
            append(summary, label(metadata, "rule-meta"), FALSE);
            append(row, summary, TRUE);
            count = label("— alerts", "rule-count");
            gtk_widget_set_valign(count, GTK_ALIGN_CENTER);
            append(row, count, FALSE);
            append(card, row, FALSE);
            GtkWidget *expander = rule_details(card);
            details = rule_detail_body(expander);
            g_object_set_data_full(G_OBJECT(expander), "rule-id", g_strdup(fields[0]), g_free);
            gtk_expander_set_expanded(GTK_EXPANDER(expander),
                                      g_hash_table_contains(ui->expanded_rules, fields[0]));
            g_signal_connect(expander, "notify::expanded", G_CALLBACK(remember_rule_details), ui);
            append(ui->rules, card, FALSE);
        } else if (details && (
                   g_str_has_prefix(line, "  Watches:") || g_str_has_prefix(line, "  May indicate:") ||
                   g_str_has_prefix(line, "  Events observed:") || g_str_has_prefix(line, "  Output:") ||
                   g_str_has_prefix(line, "  Coverage:"))) {
            append(details, label(line + 2, "rule-meta"), FALSE);
        } else if (!g_str_has_prefix(line, "  ")) {
            details = NULL;
            count = NULL;
            const char *appearance = g_str_has_prefix(line, "Last rule operation failure:") ? "status" : "muted";
            append(ui->rules, label(line, appearance), FALSE);
        }
    }
#if GTK_MAJOR_VERSION < 4
    gtk_widget_show_all(ui->rules);
#endif
}

static void refresh(struct dashboard_ui *ui, gboolean manual);

static void render_prevention(struct prevention_control *control)
{
    static const char *const states[] = {
        [PREVENTION_UNKNOWN] = "Status unavailable",
        [PREVENTION_NOT_INSTALLED] = "Service unavailable",
        [PREVENTION_OFF] = "Disabled",
        [PREVENTION_CHANGING] = "Applying change…",
        [PREVENTION_ATTACHED] = "Attached",
        [PREVENTION_FAILED] = "Service failed",
    };
    gboolean attached = control->state == PREVENTION_ATTACHED;
    if (attached)
        style(control->status, "rule-state");
    else
        unstyle(control->status, "rule-state");
    set_text(control->status,
             control->changing ? "Waiting for authorization or service…" : states[control->state]);
    gtk_button_set_label(GTK_BUTTON(control->button),
                         attached ? "Disable" : "Enable");
    update_prevention_selection(control->ui);
}

static void refresh_prevention(struct prevention_control *control);

static void prevention_status_read(GObject *object, GAsyncResult *result, gpointer user_data)
{
    struct prevention_control *control = user_data;
    control->checking = FALSE;
    g_autofree char *output = NULL;
    gboolean received = g_subprocess_communicate_utf8_finish(G_SUBPROCESS(object), result,
                                                             &output, NULL, NULL);
    if (g_cancellable_is_cancelled(control->ui->cancel) || control->changing)
        return;
    if (control->stale) {
        refresh_prevention(control);
        return;
    }
    /* systemctl reports missing units via LoadState even when it exits nonzero. */
    enum prevention_state state = received && output ?
        dashboard_prevention_state(output) : PREVENTION_UNKNOWN;
    control->state = (received && g_subprocess_get_successful(G_SUBPROCESS(object))) ||
        state == PREVENTION_NOT_INSTALLED ? state : PREVENTION_UNKNOWN;
    render_prevention(control);
}

static void refresh_prevention(struct prevention_control *control)
{
    if (!control->card || !gtk_widget_get_visible(control->card) || control->checking || control->changing)
        return;
    g_autoptr(GSubprocess) query = g_subprocess_new(
        G_SUBPROCESS_FLAGS_STDOUT_PIPE | G_SUBPROCESS_FLAGS_STDERR_SILENCE, NULL,
        "/usr/bin/systemctl", "show", "--property=LoadState,ActiveState", control->unit, NULL);
    if (!query) {
        control->state = PREVENTION_UNKNOWN;
        render_prevention(control);
        return;
    }
    control->checking = TRUE;
    control->stale = FALSE;
    g_subprocess_communicate_utf8_async(query, NULL, control->ui->cancel, prevention_status_read, control);
}

static void prevention_changed(GObject *object, GAsyncResult *result, gpointer user_data)
{
    struct dashboard_ui *ui = user_data;
    gboolean success = g_subprocess_wait_check_finish(G_SUBPROCESS(object), result, NULL);
    ui->prevention_pending = FALSE;
    if (g_cancellable_is_cancelled(ui->cancel))
        return;
    set_text(ui->prevention_message, success ? "" :
             "Request failed or was cancelled. Check each rule's status for any changes.");
    gtk_widget_set_visible(ui->prevention_message, !success);
    for (guint i = 0; i < G_N_ELEMENTS(ui->controls); ++i) {
        struct prevention_control *control = &ui->controls[i];
        if (control->changing) {
            control->changing = FALSE;
            refresh_prevention(control);
        }
    }
    update_prevention_selection(ui);
}

static void change_prevention(struct dashboard_ui *ui, struct prevention_control *only,
                              gboolean enable)
{
    if (ui->prevention_pending)
        return;
    const char *arguments[6 + G_N_ELEMENTS(prevention_ids)] = {
        "/usr/bin/pkexec", "--disable-internal-agent", "/usr/bin/systemctl",
        enable ? "start" : "stop", "--",
    };
    guint count = 5;
    for (guint i = 0; i < G_N_ELEMENTS(ui->controls); ++i) {
        struct prevention_control *control = &ui->controls[i];
        if (prevention_can_change(control, enable) &&
            (only ? control == only : prevention_selected(control)))
            arguments[count++] = control->unit;
    }
    if (count == 5)
        return;
    g_autoptr(GSubprocess) command = g_subprocess_newv(arguments,
        G_SUBPROCESS_FLAGS_STDOUT_SILENCE | G_SUBPROCESS_FLAGS_STDERR_SILENCE, NULL);
    if (!command) {
        set_text(ui->prevention_message, "Could not start administrator authentication.");
        gtk_widget_set_visible(ui->prevention_message, TRUE);
        return;
    }
    ui->prevention_pending = TRUE;
    gtk_widget_set_visible(ui->prevention_message, FALSE);
    for (guint i = 0; i < G_N_ELEMENTS(ui->controls); ++i) {
        struct prevention_control *control = &ui->controls[i];
        if (prevention_can_change(control, enable) &&
            (only ? control == only : prevention_selected(control))) {
            control->changing = TRUE;
            control->stale = control->checking;
            control->state = PREVENTION_CHANGING;
            render_prevention(control);
        }
    }
    g_subprocess_wait_check_async(command, ui->cancel, prevention_changed, ui);
}

static void toggle_prevention(GtkButton *button, gpointer user_data)
{
    (void)button;
    struct prevention_control *control = user_data;
    change_prevention(control->ui, control, control->state != PREVENTION_ATTACHED);
}

static void change_selected(GtkButton *button, gpointer user_data)
{
    struct dashboard_ui *ui = user_data;
    change_prevention(ui, NULL, GTK_WIDGET(button) == ui->enable_selected);
}

static void selection_changed(GtkWidget *widget, gpointer user_data)
{
    (void)widget;
    update_prevention_selection(user_data);
}

static void toggle_all_prevention(GtkButton *button, gpointer user_data)
{
    struct dashboard_ui *ui = user_data;
    gboolean selected = !strcmp(gtk_button_get_label(button), "Select all");
    for (guint i = 0; i < G_N_ELEMENTS(ui->controls); ++i) {
        struct prevention_control *control = &ui->controls[i];
        if (control->card && gtk_widget_get_visible(control->card))
            select_prevention(control, selected);
    }
}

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
        render_rules(ui, ui->connected ? g_strchomp(output) : "Rule status unavailable");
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
        ui->snapshot = next;
        if (rebuild)
            render_queue(ui, !new_instance);
    }
    render_status(ui);
}

static void refresh(struct dashboard_ui *ui, gboolean manual)
{
    if (ui->pending)
        return;
    gboolean rules = showing_rules(ui);
    if (!g_strcmp0(gtk_stack_get_visible_child_name(GTK_STACK(ui->views)), "prevention-rules"))
        for (guint i = 0; i < G_N_ELEMENTS(ui->controls); ++i)
            refresh_prevention(&ui->controls[i]);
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
            render_rules(ui, "Rule status unavailable");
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
    gtk_stack_set_visible_child_name(GTK_STACK(ui->views), "alert-rules");
}

static void open_prevention(GtkButton *button, gpointer user_data)
{
    (void)button;
    struct dashboard_ui *ui = user_data;
    gtk_stack_set_visible_child_name(GTK_STACK(ui->views), "prevention-rules");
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

static GtkWidget *build_prevention_page(struct dashboard_ui *ui)
{
    GtkWidget *rules_page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    if (!strcmp(ui->directory, "/run/kernox/dashboard") && !ui->isolated) {
        ui->prevention_empty = label("Waiting for rule status.", "rule-meta");
        append(rules_page, ui->prevention_empty, FALSE);
#if GTK_MAJOR_VERSION < 4
        gtk_widget_set_no_show_all(ui->prevention_empty, TRUE);
#endif
        ui->bulk = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
        GtkWidget *bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
        ui->select_all = gtk_button_new_with_label("Select all");
        ui->enable_selected = gtk_button_new_with_label("Enable");
        ui->disable_selected = gtk_button_new_with_label("Disable");
        gtk_widget_set_tooltip_text(ui->enable_selected, "Enable selected prevention rules");
        gtk_widget_set_tooltip_text(ui->disable_selected, "Disable selected prevention rules");
        style(ui->select_all, "control");
        style(ui->enable_selected, "control");
        style(ui->disable_selected, "control");
        style(ui->select_all, "rule-button");
        style(ui->enable_selected, "rule-button");
        style(ui->disable_selected, "rule-button");
        style(bar, "rule-bar");
        append(bar, ui->select_all, FALSE);
        append(bar, gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0), TRUE);
        append(bar, ui->enable_selected, FALSE);
        append(bar, ui->disable_selected, FALSE);
        append(ui->bulk, bar, FALSE);
        ui->prevention_message = label("", "status");
        append(ui->bulk, ui->prevention_message, FALSE);
        g_signal_connect(ui->select_all, "clicked", G_CALLBACK(toggle_all_prevention), ui);
        g_signal_connect(ui->enable_selected, "clicked", G_CALLBACK(change_selected), ui);
        g_signal_connect(ui->disable_selected, "clicked", G_CALLBACK(change_selected), ui);
#if GTK_MAJOR_VERSION < 4
        gtk_widget_set_no_show_all(ui->prevention_message, TRUE);
        gtk_widget_show_all(ui->bulk);
        gtk_widget_set_no_show_all(ui->bulk, TRUE);
#endif
        gtk_widget_set_visible(ui->prevention_message, FALSE);
        append(rules_page, ui->bulk, FALSE);
        gtk_widget_set_visible(ui->bulk, FALSE);
        for (guint i = 0; i < G_N_ELEMENTS(ui->controls); ++i) {
            struct prevention_control *control = &ui->controls[i];
            const char *id = prevention_ids[i];
            control->ui = ui;
            g_snprintf(control->unit, sizeof(control->unit), "kernox-prevention@%s.service", id);
            control->card = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
            style(control->card, "rule-card");
            GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 9);
            control->selection = gtk_check_button_new();
            g_autofree char *name = rule_title(id);
            g_autofree char *select_label = g_strdup_printf("Select %s", name);
            gtk_widget_set_tooltip_text(control->selection, select_label);
#if GTK_MAJOR_VERSION >= 4
            gtk_accessible_update_property(GTK_ACCESSIBLE(control->selection),
                                           GTK_ACCESSIBLE_PROPERTY_LABEL, select_label, -1);
#else
            atk_object_set_name(gtk_widget_get_accessible(control->selection), select_label);
#endif
            gtk_widget_set_valign(control->selection, GTK_ALIGN_CENTER);
            g_signal_connect(control->selection, "toggled", G_CALLBACK(selection_changed), ui);
            append(row, control->selection, FALSE);
            GtkWidget *summary = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
            append(summary, rule_id_label(id), FALSE);
            append(summary, label(name, "rule-title"), FALSE);
            control->status = label("Checking status…", "rule-meta");
            append(summary, control->status, FALSE);
            append(row, summary, TRUE);
            control->button = gtk_button_new_with_label("Enable");
            style(control->button, "control");
            style(control->button, "rule-button");
            gtk_widget_set_valign(control->button, GTK_ALIGN_CENTER);
            gtk_widget_set_sensitive(control->button, FALSE);
            g_signal_connect(control->button, "clicked", G_CALLBACK(toggle_prevention), control);
            append(row, control->button, FALSE);
            append(control->card, row, FALSE);
            GtkWidget *details = rule_detail_body(rule_details(control->card));
            g_autofree char *scope = g_strdup_printf("Workload cgroup: kernox-protect-%s", id);
            append(details, label(scope, "rule-meta"), FALSE);
            const struct rule_display *rule = rule_display(id);
            if (rule && rule->operation)
                append(details, label(rule->operation, "rule-meta"), FALSE);
#if GTK_MAJOR_VERSION < 4
            gtk_widget_show_all(control->card);
            gtk_widget_set_no_show_all(control->card, TRUE);
#endif
            append(rules_page, control->card, FALSE);
            gtk_widget_set_visible(control->card, FALSE);
        }
    } else {
        append(rules_page, label("Prevention controls are available in the system dashboard.",
                                 "rule-meta"), FALSE);
    }
    return scroll_area(rules_page);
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
    const char *title = ui->isolated ? "Kernox — Isolated test" : "Kernox";
    gtk_window_set_title(GTK_WINDOW(window), title);
    gtk_window_set_default_size(GTK_WINDOW(window), 790, 580);
    gtk_widget_set_size_request(window, 440, 380);
    style(window, "kernox");

    GtkWidget *page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    style(page, "console-page");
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

    GtkWidget *header = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    g_autoptr(GdkPixbuf) image = gdk_pixbuf_new_from_resource_at_scale(LOGO, 32, 32, TRUE, NULL);
#if GTK_MAJOR_VERSION >= 4
    g_autoptr(GdkTexture) texture = image ? gdk_texture_new_for_pixbuf(image) : NULL;
    GtkWidget *mark = gtk_image_new_from_paintable(texture ? GDK_PAINTABLE(texture) : NULL);
#else
    GtkWidget *mark = gtk_image_new_from_pixbuf(image);
#endif
    append(header, mark, FALSE);
    GtkWidget *brand = gtk_box_new(GTK_ORIENTATION_VERTICAL, 1);
    append(brand, label("KERNOX", "brand"), FALSE);
    append(brand, label("Alert console", "caption"), FALSE);
    append(header, brand, TRUE);
    ui->pause = gtk_toggle_button_new_with_label("Pause");
    style(ui->pause, "control");
    g_signal_connect(ui->pause, "toggled", G_CALLBACK(pause_toggled), ui);
    append(header, ui->pause, FALSE);
    ui->refresh_button = gtk_button_new_with_label("Refresh");
    style(ui->refresh_button, "control");
    gtk_widget_set_tooltip_text(ui->refresh_button, "Refresh now");
    g_signal_connect(ui->refresh_button, "clicked", G_CALLBACK(clicked), ui);
    append(header, ui->refresh_button, FALSE);
    append(page, header, FALSE);

    GtkWidget *status = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
    ui->monitor_strip = status;
    style(status, "monitor-strip");
    ui->connection_light = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_widget_set_size_request(ui->connection_light, 8, 8);
    gtk_widget_set_valign(ui->connection_light, GTK_ALIGN_CENTER);
    style(ui->connection_light, "connection-light");
    append(status, ui->connection_light, FALSE);
    GtkWidget *monitor = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    ui->connection = label("Connecting", "monitor-title");
    ui->monitoring = label("", "caption");
    append(monitor, ui->connection, FALSE);
    append(monitor, ui->monitoring, FALSE);
    append(status, monitor, TRUE);
    append(status, gtk_separator_new(GTK_ORIENTATION_VERTICAL), FALSE);
    GtkWidget *prevention = gtk_button_new_with_label("Prevention rules");
    style(prevention, "control");
    style(prevention, "prevention");
    gtk_widget_set_valign(prevention, GTK_ALIGN_CENTER);
    gtk_widget_set_tooltip_text(prevention, "Review scoped prevention and its current state");
    g_signal_connect(prevention, "clicked", G_CALLBACK(open_prevention), ui);
    append(status, prevention, FALSE);
    append(page, status, FALSE);
    ui->coverage = label("", "status");
    append(page, ui->coverage, FALSE);

    GtkWidget *queue = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    GtkWidget *search_bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    GtkWidget *search = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(search), "Search alerts");
    gtk_entry_set_icon_from_icon_name(GTK_ENTRY(search), GTK_ENTRY_ICON_PRIMARY, "system-search-symbolic");
    style(search, "alert-search");
    g_signal_connect(search, "changed", G_CALLBACK(search_changed), ui);
    append(search_bar, search, TRUE);
    ui->count = label("0 retained", "caption");
    gtk_widget_set_valign(ui->count, GTK_ALIGN_CENTER);
    append(search_bar, ui->count, FALSE);
    append(queue, search_bar, FALSE);
    GtkWidget *filters = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 5);
    style(filters, "filters");
    for (guint i = 0; i < ALERT_FILTERS; ++i) {
        ui->filters[i] = gtk_toggle_button_new();
        style(ui->filters[i], "control");
        g_object_set_data(G_OBJECT(ui->filters[i]), "category", GUINT_TO_POINTER(i));
        append(filters, ui->filters[i], FALSE);
    }
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(ui->filters[ALERT_ALL]), TRUE);
    for (guint i = 0; i < ALERT_FILTERS; ++i)
        g_signal_connect(ui->filters[i], "toggled", G_CALLBACK(filter_changed), ui);
    append(queue, filters, FALSE);
    ui->list = gtk_list_box_new();
    style(ui->list, "alert-list");
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(ui->list), GTK_SELECTION_NONE);
    gtk_list_box_set_filter_func(GTK_LIST_BOX(ui->list), filter_row, ui, NULL);
    GtkWidget *no_matches = label("No alerts match this search or filter.", "quiet");
    gtk_list_box_set_placeholder(GTK_LIST_BOX(ui->list), no_matches);

    GtkWidget *empty = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    style(empty, "quiet");
    gtk_widget_set_valign(empty, GTK_ALIGN_START);
    ui->empty_title = label("Waiting for the daemon", "subheading");
    ui->empty_body = label("Alert coverage will appear after the first status update.", "muted");
    ui->empty_action = gtk_button_new_with_label("View alert rules");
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
    gtk_stack_add_named(GTK_STACK(ui->alert_views), scroll_area(ui->list), "history");
    append(queue, ui->alert_views, TRUE);
    ui->views = gtk_stack_new();
    gtk_stack_set_hhomogeneous(GTK_STACK(ui->views), FALSE);
    gtk_stack_set_vhomogeneous(GTK_STACK(ui->views), FALSE);
    gtk_stack_add_titled(GTK_STACK(ui->views), queue, "alerts", "Alerts");
    ui->rules = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_stack_add_titled(GTK_STACK(ui->views), scroll_area(ui->rules), "alert-rules", "Alert rules");
    gtk_stack_add_titled(GTK_STACK(ui->views), build_prevention_page(ui),
                        "prevention-rules", "Prevention rules");
    render_rules(ui, "Waiting for rule status");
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
    apply_filters(ui);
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
    gboolean isolated = argc == 3 && !strcmp(argv[1], "--isolated");
    if ((!isolated && (argc > 2 || (argc == 2 && argv[1][0] == '-'))) || !getuid() || !geteuid()) {
        g_printerr("Run as a normal user: kernox-dashboard [DASHBOARD_DIR | --isolated DASHBOARD_DIR]\n");
        return 2;
    }
    g_autofree char *self = g_file_read_link("/proc/self/exe", NULL);
    if (!self)
        return 1;
    g_autofree char *bin = g_path_get_dirname(self);
    struct dashboard_ui ui = {
        .directory = isolated ? argv[2] : argc == 2 ? argv[1] : "/run/kernox/dashboard",
        .isolated = isolated,
        .client = g_build_filename(bin, "kernox", NULL),
        .cancel = g_cancellable_new(),
        .expanded_rules = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL),
    };
    g_autoptr(GtkApplication) app = gtk_application_new(isolated ? "local.kernox.TestDashboard" : "local.kernox.Dashboard",
                                                        isolated ? G_APPLICATION_NON_UNIQUE : 0);
    g_autoptr(GSimpleAction) quit = g_simple_action_new("quit", NULL);
    g_signal_connect(quit, "activate", G_CALLBACK(quit_dashboard), app);
    g_action_map_add_action(G_ACTION_MAP(app), G_ACTION(quit));
    g_signal_connect(app, "activate", G_CALLBACK(activate), &ui);
    int status = g_application_run(G_APPLICATION(app), 1, argv);
    g_cancellable_cancel(ui.cancel);
    while (ui.pending || ui.prevention_pending)
        g_main_context_iteration(NULL, TRUE);
    for (guint i = 0; i < G_N_ELEMENTS(ui.controls); ++i)
        while (ui.controls[i].checking || ui.controls[i].changing)
            g_main_context_iteration(NULL, TRUE);
    g_object_unref(ui.cancel);
    g_hash_table_unref(ui.expanded_rules);
    g_free(ui.rules_text);
    g_free(ui.query);
    g_free(ui.client);
    return status;
}
