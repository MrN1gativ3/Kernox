#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "daemon.h"
#include "report.h"
#include "sensor.h"

enum { REQUEST_DASHBOARD = 1, REQUEST_LOAD, REQUEST_EVENTS, REQUEST_SNAPSHOT,
       REQUEST_RULES, REQUEST_ENABLE, REQUEST_DISABLE,
       MAX_ALERTS = 16, MAX_EVENTS = 32 };
struct request { uint32_t operation, count; };
struct response { int ok; char text[16384]; };

struct active {
    struct detection detection;
    struct sensor *sensor;
    uint64_t total;
    int read_failed;
    struct ktls_event last_setup;
};

struct recorded_event {
    char id[64];
    uint64_t sequence;
    uint64_t received_ms;
    unsigned int version;
    struct ktls_event event;
};

struct daemon_state {
    int keyring;
    size_t count;
    struct active active[MAX_ACTIVE];
    struct package packages[MAX_ACTIVE];
    struct recorded_event alerts[MAX_ALERTS];
    size_t next_alert;
    size_t alert_count;
    struct ktls_event events[MAX_EVENTS];
    size_t next_event;
    size_t event_count;
    char last_gap[160];
    uint64_t started_ns;
    uint64_t sequence;
};

static struct daemon_state state;
static volatile sig_atomic_t stopping;

static uint64_t clock_ns(clockid_t clock)
{
    struct timespec time;
    if (clock_gettime(clock, &time))
        return 0;
    return (uint64_t)time.tv_sec * UINT64_C(1000000000) + (uint64_t)time.tv_nsec;
}

static void stop_daemon(int signal_number)
{
    (void)signal_number;
    stopping = 1;
}

static int remember_event(void *context, void *data, size_t size)
{
    struct active *active = context;
    const struct ktls_event *event = data;
    if (size != sizeof(*event) ||
        (event->kind != KTLS_SETUP_ATTEMPT && event->kind != KTLS_PRIVILEGE_CHANGE))
        return -EPROTO;
    if (event->kind == KTLS_PRIVILEGE_CHANGE &&
        (!active->detection.privilege || !event->old_euid || event->new_euid ||
         event->ktls_age_ns > KTLS_PRIVILEGE_WINDOW_NS))
        return -EPROTO;
    ++active->total;
    state.events[state.next_event] = *event;
    state.next_event = (state.next_event + 1) % MAX_EVENTS;
    if (state.event_count < MAX_EVENTS)
        ++state.event_count;
    if (event->kind == KTLS_SETUP_ATTEMPT) {
        active->last_setup = *event;
    } else {
        struct recorded_event *alert = &state.alerts[state.next_alert];
        memcpy(alert->id, active->detection.id, sizeof(alert->id));
        alert->sequence = ++state.sequence;
        alert->received_ms = clock_ns(CLOCK_REALTIME) / UINT64_C(1000000);
        alert->version = active->detection.version;
        alert->event = *event;
        state.next_alert = (state.next_alert + 1) % MAX_ALERTS;
        if (state.alert_count < MAX_ALERTS)
            ++state.alert_count;
    }
    return 0;
}

static void dashboard(FILE *out)
{
    size_t enabled = 0;
    for (size_t i = 0; i < state.count; ++i)
        enabled += state.active[i].sensor != NULL;
    fprintf(out, "Kernox dashboard\n\nActive sensors (%zu)\n", enabled);
    for (size_t i = 0; i < state.count; ++i) {
        struct active *active = &state.active[i];
        if (!active->sensor)
            continue;
        fprintf(out, "  %s v%u | %s | %" PRIu64 " events\n", active->detection.id,
                active->detection.version, active->detection.privilege ? "privilege" : "telemetry",
                active->total);
        if (active->last_setup.kind == KTLS_SETUP_ATTEMPT && active->last_setup.monotonic_ns) {
            fprintf(out, "    Latest kTLS attempt: PID %u, %s configuration\n",
                    active->last_setup.pid, active->last_setup.optname == TLS_TX ? "TX" : "RX");
        }
    }
    fputs("\nRecent alerts\n", out);
    if (!state.alert_count)
        fputs("  None observed since startup\n", out);
    for (size_t i = 0; i < state.alert_count; ++i) {
        size_t index = (state.next_alert + MAX_ALERTS - state.alert_count + i) % MAX_ALERTS;
        struct recorded_event *alert = &state.alerts[index];
        fprintf(out, "  %s: Privilege change after kTLS\n"
                     "    PID %u, TID %u · EUID %u to %u · kTLS age %.3f s\n",
                alert->id, alert->event.pid, alert->event.tid,
                alert->event.old_euid, alert->event.new_euid,
                (double)alert->event.ktls_age_ns / 1000000000);
    }
    fputs("\nCoverage gaps\n", out);
    if (state.last_gap[0])
        fprintf(out, "  Last sensor operation failure: %s\n", state.last_gap);
    if (!enabled)
        fputs("  No active sensors\n", out);
    for (size_t i = 0; i < state.count; ++i) {
        struct active *active = &state.active[i];
        if (!active->sensor)
            continue;
        uint64_t counts[2];
        if (active->read_failed)
            fprintf(out, "  %s: event read failed\n", active->detection.id);
        if (sensor_counters(active->sensor, counts))
            fprintf(out, "  %s: coverage counters unavailable\n", active->detection.id);
        else if (counts[0] || counts[1])
            fprintf(out, "  %s: %" PRIu64 " dropped events, %" PRIu64 " correlation errors\n",
                    active->detection.id, counts[0], counts[1]);
    }
}

static void snapshot(FILE *out)
{
    fprintf(out, "kernox-alerts-v1\t%" PRIu64 "\t%" PRIu64 "\n",
            state.started_ns, clock_ns(CLOCK_MONOTONIC));
    if (state.last_gap[0])
        fprintf(out, "load-gap\t%s\n", state.last_gap);

    uint64_t dropped = 0, correlation_errors = 0;
    unsigned int read_failures = 0, counters_unavailable = 0;
    int alert_coverage = 0;
    for (size_t i = 0; i < state.count; ++i) {
        struct active *active = &state.active[i];
        if (!active->sensor)
            continue;
        uint64_t counts[2];
        alert_coverage |= active->detection.privilege && !active->read_failed;
        read_failures += active->read_failed != 0;
        if (sensor_counters(active->sensor, counts)) {
            ++counters_unavailable;
        } else {
            dropped += counts[0];
            correlation_errors += counts[1];
        }
    }
    fprintf(out, "coverage\t%d\t%u\t%u\t%" PRIu64 "\t%" PRIu64 "\n",
            alert_coverage, read_failures, counters_unavailable, dropped, correlation_errors);

    /* This operation has no access to the telemetry ring or the sensor inventory. */
    for (size_t i = 0; i < state.alert_count; ++i) {
        const struct recorded_event *record =
            &state.alerts[(state.next_alert + MAX_ALERTS - state.alert_count + i) % MAX_ALERTS];
        const struct ktls_event *event = &record->event;
        fprintf(out, "alert\t%" PRIu64 "\t%s\t%u\t%" PRIu64 "\t%" PRIu64
                "\t%u\t%u\t%u\t%u\t%" PRIu64 "\n", record->sequence, record->id,
                record->version, (uint64_t)event->monotonic_ns, record->received_ms, event->pid,
                event->tid, event->old_euid, event->new_euid, (uint64_t)event->ktls_age_ns);
    }
}

static int exact_packet(int fd, void *data, size_t size)
{
    return recv(fd, data, size, MSG_TRUNC) == (ssize_t)size;
}

static int send_packet(int fd, const void *data, size_t size)
{
    return send(fd, data, size, MSG_NOSIGNAL) == (ssize_t)size;
}

static const char *load_batch(int fd, size_t count)
{
    if (!count || count > MAX_BATCH || count > MAX_ACTIVE - state.count)
        return "batch or active sensor limit exceeded";

    const char *failure = NULL;
    size_t attached = 0;
    size_t base = state.count;
    /* Slots remain private until the whole batch has verified and attached. */
    struct package *packages = &state.packages[base];
    for (size_t i = 0; i < count; ++i) {
        if (!exact_packet(fd, &packages[i], sizeof(packages[i]))) {
            failure = "incomplete package";
            goto rollback;
        }
    }

    for (size_t i = 0; i < count; ++i) {
        struct detection *detection = &state.active[base + i].detection;
        failure = verify_package(state.keyring, &packages[i], PACKAGE_ALERT, detection);
        if (failure)
            goto rollback;
        for (size_t prior = 0; prior < base + i; ++prior) {
            if (!strcmp(state.active[prior].detection.id, detection->id)) {
                failure = "duplicate detection ID (existing version is retained)";
                goto rollback;
            }
        }
    }

    for (; attached < count; ++attached) {
        struct active *active = &state.active[base + attached];
        failure = sensor_start(&active->sensor, &packages[attached], &active->detection,
                               remember_event, active);
        if (failure)
            goto rollback;
    }
    state.count += count;
    return NULL;

rollback:
    while (attached)
        sensor_stop(state.active[base + --attached].sensor);
    memset(&state.active[base], 0, count * sizeof(state.active[0]));
    memset(packages, 0, count * sizeof(*packages));
    return failure;
}

static void list_rules(FILE *out)
{
    if (!state.count)
        fputs("No verified rules loaded.\n", out);
    for (size_t i = 0; i < state.count; ++i) {
        const struct active *active = &state.active[i];
        fprintf(out, "%s  ·  v%u  ·  %s  ·  %s\n", active->detection.id, active->detection.version,
                active->detection.privilege ? "Privilege correlation" : "Telemetry",
                active->sensor ? "Enabled" : "Disabled");
    }
}

static const char *change_rule(int fd, int enable)
{
    char id[64];
    if (!exact_packet(fd, id, sizeof(id)) || !memchr(id, 0, sizeof(id)) || !id[0])
        return "invalid detection ID";
    for (size_t i = 0; i < state.count; ++i) {
        struct active *active = &state.active[i];
        if (strcmp(active->detection.id, id))
            continue;
        if (enable && !active->sensor) {
            const char *error = sensor_start(&active->sensor, &state.packages[i],
                                             &active->detection, remember_event, active);
            if (error) {
                snprintf(state.last_gap, sizeof(state.last_gap), "%s", error);
                return error;
            }
            active->read_failed = 0;
            active->last_setup = (struct ktls_event){0};
        } else if (!enable && active->sensor) {
            sensor_stop(active->sensor);
            active->sensor = NULL;
        }
        return NULL;
    }
    return "no verified rule with that ID";
}

static int prepare_peer(int fd, int uid_policy, struct timeval timeout)
{
    struct ucred peer;
    socklen_t size = sizeof(peer);
    return !getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &size) &&
           size == sizeof(peer) &&
           (!uid_policy || peer.uid == geteuid() || (uid_policy == 2 && !peer.uid)) &&
           !setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) &&
           !setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
}

static void handle_client(int fd, int read_only)
{
    struct request request;
    struct timeval timeout = read_only ? (struct timeval){ .tv_usec = 50000 }
                                       : (struct timeval){ .tv_sec = 2 };
    if (!prepare_peer(fd, read_only ? 0 : 1, timeout) || !exact_packet(fd, &request, sizeof(request)))
        return;
    struct response response = {};
    if ((request.operation == REQUEST_DASHBOARD || request.operation == REQUEST_EVENTS ||
         request.operation == REQUEST_SNAPSHOT || request.operation == REQUEST_RULES) &&
        !request.count) {
        FILE *out = fmemopen(response.text, sizeof(response.text), "w");
        if (!out)
            return;
        if (request.operation == REQUEST_DASHBOARD) {
            dashboard(out);
        } else if (request.operation == REQUEST_SNAPSHOT) {
            snapshot(out);
        } else if (request.operation == REQUEST_RULES) {
            list_rules(out);
        } else {
            for (size_t i = 0; i < state.event_count; ++i) {
                size_t index = (state.next_event + MAX_EVENTS - state.event_count + i) % MAX_EVENTS;
                emit_ktls_event(out, &state.events[index], sizeof(state.events[index]));
            }
        }
        response.ok = !fclose(out);
    } else if (request.operation == REQUEST_LOAD && !read_only) {
        const char *error = load_batch(fd, request.count);
        if (error) {
            snprintf(state.last_gap, sizeof(state.last_gap), "%s", error);
            snprintf(response.text, sizeof(response.text), "Batch rejected: %s\n", error);
        } else {
            response.ok = 1;
            snprintf(response.text, sizeof(response.text), "Loaded %u detection(s)\n", request.count);
        }
    } else if (!read_only && !request.count &&
               (request.operation == REQUEST_ENABLE || request.operation == REQUEST_DISABLE)) {
        const char *error = change_rule(fd, request.operation == REQUEST_ENABLE);
        if (error) {
            snprintf(response.text, sizeof(response.text), "Rule unchanged: %s\n", error);
        } else {
            response.ok = 1;
            snprintf(response.text, sizeof(response.text), "Rule %s\n",
                     request.operation == REQUEST_ENABLE ? "enabled" : "disabled");
        }
    } else {
        snprintf(response.text, sizeof(response.text), "Invalid request\n");
    }
    send_packet(fd, &response, sizeof(response));
}

static int socket_address(struct sockaddr_un *address, const char *directory, const char *name)
{
    address->sun_family = AF_UNIX;
    int length = snprintf(address->sun_path, sizeof(address->sun_path), "%s/%s", directory, name);
    return length > 0 && (size_t)length < sizeof(address->sun_path);
}

static int open_directory(const char *path, mode_t forbidden)
{
    struct stat info;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
    if (fd >= 0 && (fstat(fd, &info) || info.st_uid != geteuid() || (info.st_mode & forbidden))) {
        close(fd);
        return -1;
    }
    return fd;
}

static int open_listener(int dirfd, const char *name, mode_t mode)
{
    struct sockaddr_un address = {};
    char directory_fd[64];
    snprintf(directory_fd, sizeof(directory_fd), "/proc/self/fd/%d", dirfd);
    if (!socket_address(&address, directory_fd, name))
        return -1;

    int listener = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (listener < 0)
        return -1;
    if (bind(listener, (struct sockaddr *)&address, sizeof(address))) {
        perror("bind Unix socket");
        close(listener);
        return -1;
    }
    struct stat info;
    if (fstat(dirfd, &info) || fchownat(dirfd, name, (uid_t)-1, info.st_gid, 0) ||
        fchmodat(dirfd, name, mode, 0) || listen(listener, 8)) {
        perror("configure Unix socket");
        unlinkat(dirfd, name, 0);
        close(listener);
        return -1;
    }
    return listener;
}

static int run_daemon(const char *directory, const char *key_path, const char *dashboard_path)
{
    int status = 1;
    int dirfd = open_directory(directory, 077);
    int dashboard_fd = open_directory(dashboard_path, 027);
    struct pollfd listeners[] = {
        { .fd = -1, .events = POLLIN }, { .fd = -1, .events = POLLIN },
    };
    state.keyring = -1;

    if (dirfd < 0 || dashboard_fd < 0) {
        fputs("Use daemon-owned directories: control mode 0700, dashboard mode 0750 or 0700\n", stderr);
        goto cleanup;
    }

    state.keyring = open_keyring(key_path);
    if (state.keyring < 0) {
        fputs("Cannot snapshot trusted public keyring\n", stderr);
        goto cleanup;
    }

    struct sigaction stop = { .sa_handler = stop_daemon };
    sigemptyset(&stop.sa_mask);
    if (sigaction(SIGINT, &stop, NULL) || sigaction(SIGTERM, &stop, NULL)) {
        perror("shutdown handlers");
        goto cleanup;
    }
    umask(077);
    listeners[0].fd = open_listener(dirfd, "control.sock", 0600);
    if (listeners[0].fd < 0)
        goto cleanup;
    listeners[1].fd = open_listener(dashboard_fd, "status.sock", 0660);
    if (listeners[1].fd < 0)
        goto cleanup;
    state.started_ns = clock_ns(CLOCK_MONOTONIC);
    fputs("Kernox daemon ready\n", stderr);

    while (!stopping) {
        for (size_t i = 0; i < state.count; ++i) {
            struct active *active = &state.active[i];
            if (active->sensor && sensor_drain(active->sensor) < 0)
                active->read_failed = 1;
        }
        int ready = poll(listeners, 2, 50);
        if (ready < 0 && errno != EINTR) {
            perror("poll control socket");
            goto cleanup;
        }
        for (size_t i = 0; ready > 0 && i < 2; ++i) {
            if (!(listeners[i].revents & POLLIN))
                continue;
            int client = accept4(listeners[i].fd, NULL, NULL, SOCK_CLOEXEC);
            if (client >= 0) {
                handle_client(client, i == 1);
                close(client);
            }
        }
    }
    status = 0;

cleanup:
    for (size_t i = 0; i < state.count; ++i)
        sensor_stop(state.active[i].sensor);
    if (listeners[0].fd >= 0) {
        close(listeners[0].fd);
        unlinkat(dirfd, "control.sock", 0);
    }
    if (listeners[1].fd >= 0) {
        close(listeners[1].fd);
        unlinkat(dashboard_fd, "status.sock", 0);
    }
    if (dirfd >= 0)
        close(dirfd);
    if (dashboard_fd >= 0)
        close(dashboard_fd);
    if (state.keyring >= 0)
        close(state.keyring);
    return status;
}

static int request_daemon(const char *directory, uint32_t operation, uint32_t count, char **paths)
{
    struct sockaddr_un address = {};
    int fd = -1, status = 1;
    struct package *packages = NULL;

    if (count) {
        packages = calloc(count, sizeof(*packages));
        if (!packages)
            goto cleanup;
        for (uint32_t i = 0; i < count; ++i) {
            if (read_package(paths[i], &packages[i])) {
                fputs("Cannot read bounded detection package\n", stderr);
                goto cleanup;
            }
        }
    }

    fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    int changing_rule = operation == REQUEST_ENABLE || operation == REQUEST_DISABLE;
    int read_only = operation != REQUEST_LOAD && !changing_rule;
    if (!socket_address(&address, directory, read_only ? "status.sock" : "control.sock") || fd < 0 ||
        connect(fd, (struct sockaddr *)&address, sizeof(address)) ||
        !prepare_peer(fd, read_only ? 2 : 1, (struct timeval){ .tv_sec = read_only ? 3 : 60 })) {
        fputs("Cannot connect to the Kernox Unix socket\n", stderr);
        goto cleanup;
    }

    struct request request = { .operation = operation, .count = count };
    if (!send_packet(fd, &request, sizeof(request)))
        goto transport_failed;
    if (changing_rule) {
        char id[64] = {};
        if (snprintf(id, sizeof(id), "%s", paths[0]) >= (int)sizeof(id) ||
            !send_packet(fd, id, sizeof(id)))
            goto transport_failed;
    }
    for (uint32_t i = 0; i < count; ++i) {
        if (!send_packet(fd, &packages[i], sizeof(packages[i])))
            break;
    }

    struct response response;
    if (!exact_packet(fd, &response, sizeof(response)) ||
        !memchr(response.text, 0, sizeof(response.text)))
        goto transport_failed;
    fputs(response.text, response.ok ? stdout : stderr);
    status = response.ok ? 0 : 1;
    goto cleanup;

transport_failed:
    fputs("Kernox control request failed\n", stderr);
cleanup:
    if (fd >= 0)
        close(fd);
    free(packages);
    return status;
}

void daemon_usage(FILE *out)
{
    fputs("  kernox daemon STATE_DIR TRUSTED_KEYRING DASHBOARD_DIR\n"
          "  kernox load STATE_DIR PACKAGE_DIR [PACKAGE_DIR ...]\n"
          "  kernox dashboard DASHBOARD_DIR [--snapshot]\n"
          "  kernox events DASHBOARD_DIR\n"
          "  kernox rules DASHBOARD_DIR\n"
          "  kernox rule CONTROL_DIR enable|disable ID\n", out);
}

int daemon_command(int argc, char **argv)
{
    if (argc < 2)
        return -1;
    if (!strcmp(argv[1], "daemon") && argc == 5)
        return run_daemon(argv[2], argv[3], argv[4]);
    if (!strcmp(argv[1], "load") && argc >= 4 && argc - 3 <= MAX_BATCH)
        return request_daemon(argv[2], REQUEST_LOAD, (uint32_t)(argc - 3), argv + 3);
    if (!strcmp(argv[1], "dashboard") && argc == 3)
        return request_daemon(argv[2], REQUEST_DASHBOARD, 0, NULL);
    if (!strcmp(argv[1], "dashboard") && argc == 4 && !strcmp(argv[3], "--snapshot"))
        return request_daemon(argv[2], REQUEST_SNAPSHOT, 0, NULL);
    if (!strcmp(argv[1], "events") && argc == 3)
        return request_daemon(argv[2], REQUEST_EVENTS, 0, NULL);
    if (!strcmp(argv[1], "rules") && argc == 3)
        return request_daemon(argv[2], REQUEST_RULES, 0, NULL);
    if (!strcmp(argv[1], "rule") && argc == 5) {
        if (!strcmp(argv[3], "enable"))
            return request_daemon(argv[2], REQUEST_ENABLE, 0, argv + 4);
        if (!strcmp(argv[3], "disable"))
            return request_daemon(argv[2], REQUEST_DISABLE, 0, argv + 4);
    }
    return -1;
}
