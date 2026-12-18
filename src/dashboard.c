#define _POSIX_C_SOURCE 200809L
#include <gtk/gtk.h>
#include <string.h>
#include <unistd.h>

#include "dashboard_model.h"

#define LOGO "/org/kernox/icons/scalable/apps/kernox.svg"
#define DIRTY_WRAP "CVE-2026-145930"
#define UBUNTU_ADVISORY "https://ubuntu.com/security/CVE-2026-145930"
#define RED_HAT_ADVISORY "https://access.redhat.com/security/cve/cve-2026-145930"

struct dashboard_ui {
    const char *directory;
    char *client;
    GtkWidget *connection, *coverage, *freshness, *list, *empty, *detail;
    GtkWidget *count, *pause, *refresh_button;
    GCancellable *cancel;
    guint timer;
    gboolean pending, manual_refresh, paused, connected, rendering;
    gint64 received_us;
    guint64 selected;
    struct dashboard_snapshot snapshot;
};

static const char css[] =
    "window.kernox { background: #14171b; color: #e9ecef; font-family: Sans; font-size: 14px; }"
    ".brandmark { background: #e7ecea; border-radius: 9px; padding: 8px; }"
    ".brand { font-size: 18px; font-weight: 700; letter-spacing: 2px; }"
    ".muted { color: #aeb8bf; }"
    ".caption { color: #aeb8bf; font-size: 12px; }"
    ".status { color: #f0bb7e; font-weight: 600; }"
    ".connected { color: #67d5b2; }"
    ".heading { font-size: 27px; font-weight: 600; }"
    ".subheading { font-size: 17px; font-weight: 600; }"
    ".evidence { font-size: 14px; }"
    ".detail { background: #191d22; border-radius: 10px; padding: 22px; }"
    ".alert-label { color: #fac48b; font-size: 12px; font-weight: 700; }"
    ".mono { font-family: Monospace; font-size: 12px; }"
    ".statusbar { background: #181c20; border-radius: 9px; padding: 12px 15px; }"
    ".alert-list { background: transparent; }"
    ".alert-list row { border-bottom: 1px solid #282f36; padding: 13px 9px; outline-offset: -3px; }"
    ".alert-list row:hover { background: #21272d; }"
    ".alert-list row:selected { background: #26332f; color: #e9ecef; border-radius: 7px; }"
    ".kernox separator { background: #282f36; min-width: 1px; min-height: 1px; }"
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

static void render_detail(struct dashboard_ui *ui, const struct dashboard_alert *alert)
{
    clear_box(ui->detail);
    if (!alert) {
        append(ui->detail, label("Alert details", "subheading"), FALSE);
        append(ui->detail, label("Select an alert to inspect the credential change and its evidence.", "muted"), FALSE);
        return;
    }

    append(ui->detail, label("OBSERVED ALERT", "alert-label"), FALSE);
    append(ui->detail, label("Privilege change after kTLS", "heading"), FALSE);
    append(ui->detail, label(
        "Kernox observed an incoming effective UID of 0 at commit_creds after a recent kTLS setup attempt in the same process. Authorized transitions can produce this alert.",
        "evidence"), FALSE);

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
    fact(GTK_GRID(grid), 2, "Effective UID", uids);
    fact(GTK_GRID(grid), 3, "Prior kTLS attempt", prior);
    fact(GTK_GRID(grid), 4, "Kernel monotonic time", mono);
    fact(GTK_GRID(grid), 5, "Daemon receipt", wall_time);

    append(ui->detail, gtk_separator_new(GTK_ORIENTATION_HORIZONTAL), FALSE);
    append(ui->detail, label("Process context", "subheading"), FALSE);
    append(ui->detail, label(
        "Executable, arguments, parent and children are unavailable. This sensor records the triggering PID and TID. Kernox avoids looking up later processes that may have reused those IDs.",
        "muted"), FALSE);
    append(ui->detail, gtk_separator_new(GTK_ORIENTATION_HORIZONTAL), FALSE);
    append(ui->detail, label("Vulnerability context", "subheading"), FALSE);
    if (!strcmp(alert->id, DIRTY_WRAP)) {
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
            g_autofree char *age = age_text(ui->snapshot.now_ns, ui->snapshot.alerts[count - i - 1].monotonic_ns);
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
        g_autofree char *age = age_text(ui->snapshot.now_ns, alert->monotonic_ns);
        set_text(time, age);
        append(top, label("ALERT", "alert-label"), TRUE);
        append(top, time, FALSE);
        append(content, top, FALSE);
        append(content, label("Privilege change after kTLS", "subheading"), FALSE);
        g_autofree char *identity = g_strdup_printf("PID %" G_GUINT64_FORMAT "  ·  EUID %" G_GUINT64_FORMAT " → %" G_GUINT64_FORMAT,
                                                   alert->pid, alert->old_euid, alert->new_euid);
        append(content, label(identity, "mono"), FALSE);
        g_autofree char *source = g_strdup_printf("%s · v%" G_GUINT64_FORMAT, alert->id, alert->version);
        append(content, label(source, "caption"), FALSE);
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
    if (!selection && count)
        selection = gtk_list_box_get_row_at_index(GTK_LIST_BOX(ui->list), 0);
    gtk_list_box_select_row(GTK_LIST_BOX(ui->list), selection);
    ui->rendering = FALSE;
    gtk_widget_set_visible(ui->empty, count == 0);
    set_text(ui->empty, !ui->snapshot.instance_ns ? "Waiting for the first daemon snapshot." :
        !ui->snapshot.monitored ? "No alerts. Detection coverage is inactive." :
        "No alerts in recent history. Routine kTLS telemetry stays outside this view.");
    selected(GTK_LIST_BOX(ui->list), selection, ui);
}

static void render_status(struct dashboard_ui *ui)
{
    const char *connection = ui->connected ? "Connected" : ui->received_us ? "Disconnected" : "Waiting for daemon";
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
                " correlation errors, %" G_GUINT64_FORMAT " read failures, %" G_GUINT64_FORMAT " unavailable counters",
                data->dropped, data->correlation_errors, data->read_failures, data->counters_unavailable);
        }
        if (data->load_gap[0]) {
            if (coverage->len)
                g_string_append(coverage, " · ");
            g_string_append_printf(coverage, "Last load failure: %s", data->load_gap);
        }
        if (!coverage->len)
            g_string_append(coverage, "No coverage gaps reported");
    }
    set_text(ui->coverage, coverage->str);

    guint64 elapsed_us = ui->received_us ? (guint64)(g_get_monotonic_time() - ui->received_us) : 0;
    g_autofree char *age = age_text(elapsed_us * 1000 + 1, 1);
    g_autofree char *freshness = ui->received_us ?
        g_strdup_printf("%s%s", ui->paused ? "Paused · Updated " : !ui->connected ? "Stale · Updated " : "Updated ", age) :
        g_strdup(ui->paused ? "Paused · No snapshot" : "No snapshot yet");
    set_text(ui->freshness, freshness);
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

    struct dashboard_snapshot next;
    ui->connected = received && g_subprocess_get_successful(G_SUBPROCESS(object)) &&
                    output && dashboard_parse_snapshot(output, &next);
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
    }
    render_status(ui);
}

static void refresh(struct dashboard_ui *ui, gboolean manual)
{
    if (ui->pending)
        return;
    g_autoptr(GSubprocess) client = g_subprocess_new(
        G_SUBPROCESS_FLAGS_STDOUT_PIPE | G_SUBPROCESS_FLAGS_STDERR_SILENCE,
        NULL, ui->client, "dashboard", ui->directory, "--snapshot", NULL);
    if (!client) {
        ui->connected = FALSE;
        render_status(ui);
        return;
    }
    ui->pending = TRUE;
    ui->manual_refresh = manual;
    gtk_widget_set_sensitive(ui->refresh_button, FALSE);
    g_subprocess_communicate_utf8_async(client, NULL, ui->cancel, read_snapshot, ui);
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
    GtkWidget *window = gtk_application_window_new(app);
    gtk_window_set_title(GTK_WINDOW(window), "Kernox");
    gtk_window_set_default_size(GTK_WINDOW(window), 1080, 748);
    gtk_widget_set_size_request(window, 760, 520);
    style(window, "kernox");

    GtkWidget *page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 16);
    margins(page, 26, 22, 22);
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

    GtkWidget *body = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 20);
    GtkWidget *queue = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_set_size_request(queue, 280, -1);
    append(queue, label("Alerts", "heading"), FALSE);
    ui->count = label("0 retained alerts", "caption");
    append(queue, ui->count, FALSE);
    ui->empty = label("Waiting for the first daemon snapshot.", "muted");
    append(queue, ui->empty, FALSE);
    ui->list = gtk_list_box_new();
    style(ui->list, "alert-list");
    g_signal_connect(ui->list, "row-selected", G_CALLBACK(selected), ui);
    append(queue, scroll_area(ui->list), TRUE);
    append(body, queue, FALSE);
    ui->detail = gtk_box_new(GTK_ORIENTATION_VERTICAL, 14);
    style(ui->detail, "detail");
    render_detail(ui, NULL);
    append(body, scroll_area(ui->detail), TRUE);
    append(page, body, TRUE);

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
    ui->timer = g_timeout_add_seconds(2, tick, ui);
    refresh(ui, FALSE);
    gtk_window_present(GTK_WINDOW(window));
}

int main(int argc, char **argv)
{
    if (argc != 2 || !getuid() || !geteuid()) {
        g_printerr("Run as a normal user: kernox-dashboard DASHBOARD_DIR\n");
        return 2;
    }
    g_autofree char *self = g_file_read_link("/proc/self/exe", NULL);
    if (!self)
        return 1;
    g_autofree char *bin = g_path_get_dirname(self);
    struct dashboard_ui ui = {
        .directory = argv[1],
        .client = g_build_filename(bin, "kernox", NULL),
        .cancel = g_cancellable_new(),
    };
    g_autoptr(GtkApplication) app = gtk_application_new("local.kernox.Dashboard", G_APPLICATION_NON_UNIQUE);
    g_signal_connect(app, "activate", G_CALLBACK(activate), &ui);
    int status = g_application_run(G_APPLICATION(app), 1, argv);
    g_cancellable_cancel(ui.cancel);
    while (ui.pending)
        g_main_context_iteration(NULL, TRUE);
    g_object_unref(ui.cancel);
    g_free(ui.client);
    return status;
}
