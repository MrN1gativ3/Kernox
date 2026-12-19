#include <stdlib.h>
#include <string.h>

#include "alert_event.h"
#include "kasan_match.h"
#include "kasan_profiles.h"
#include "sensor.h"
#include "web_shell.h"

/* Only linked into build/kernox-test. Exercises the daemon without BPF privileges. */
static const struct {
    const char *id;
    unsigned long size;
    int write;
} fault_profiles[] = {
    { "candidate-CVE-2026-99513", LOCKD_FAULT_SIZE, LOCKD_FAULT_WRITE },
    { "candidate-CVE-2026-99362", NFSD_FAULT_SIZE, NFSD_FAULT_WRITE },
    { "candidate-CVE-2026-143152", KTLS_FAULT_SIZE, KTLS_FAULT_WRITE },
};

struct sensor {
    event_fn emit;
    void *context;
    int sent;
    int privilege;
    int web_shell, generic_alert;
    unsigned long fault_size;
    int fault_write;
};

const char *sensor_start(struct sensor **out, const struct package *package,
                         const struct detection *detection, event_fn emit, void *context)
{
    (void)package;
    if (!strcmp(detection->id, "attach-failure"))
        return "simulated attachment failure";
    static int second_starts;
    if (!strcmp(detection->id, "second") && ++second_starts == 3)
        return "simulated reattachment failure";
    struct sensor *sensor = calloc(1, sizeof(*sensor));
    if (!sensor)
        return "out of memory";
    sensor->emit = emit;
    sensor->context = context;
    sensor->generic_alert = detection->generic_alert;
    sensor->web_shell = detection->web_shell;
    sensor->privilege = detection->privilege || !strcmp(detection->id, "invalid-alert");
    for (size_t i = 0; i < sizeof(fault_profiles) / sizeof(fault_profiles[0]); ++i) {
        if (strcmp(detection->id, fault_profiles[i].id))
            continue;
        sensor->fault_size = fault_profiles[i].size;
        sensor->fault_write = fault_profiles[i].write;
        break;
    }
    *out = sensor;
    return NULL;
}

void sensor_stop(struct sensor *sensor)
{
    free(sensor);
}

int sensor_drain(struct sensor *sensor)
{
    if (sensor->sent++)
        return 0;
    if (sensor->generic_alert) {
        struct alert_event event = {
            .monotonic_ns = 400, .pid = 12, .tid = 12, .uid = 1000, .evidence = 1,
        };
        if (!sensor->fault_size)
            return sensor->emit(sensor->context, &event, sizeof(event));

        const struct {
            unsigned int outer, inner;
            unsigned long size;
            int write, reported;
        } cases[] = {
            { 0, 1, sensor->fault_size, sensor->fault_write, 1 },
            { 1, 0, sensor->fault_size, sensor->fault_write, 1 },
            { 1, 1, sensor->fault_size + 1, sensor->fault_write, 1 },
            { 1, 1, sensor->fault_size, !sensor->fault_write, 1 },
            { 1, 1, sensor->fault_size, sensor->fault_write, 0 },
            { 1, 1, sensor->fault_size, sensor->fault_write, 1 },
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
            if (!kasan_matches(cases[i].outer, cases[i].inner, cases[i].size, cases[i].write,
                               cases[i].reported, sensor->fault_size, sensor->fault_write))
                continue;
            event.monotonic_ns = 401 + i;
            int result = sensor->emit(sensor->context, &event, sizeof(event));
            if (result)
                return result;
        }
        return 0;
    }
    if (sensor->web_shell) {
        struct web_shell_event event = {
            .monotonic_ns = 300, .pid = 23, .tid = 23, .uid = 33, .ppid = 21,
            .parent = WEB_PHP_FPM, .shell = SHELL_DASH,
        };
        return sensor->emit(sensor->context, &event, sizeof(event));
    }
    struct ktls_event event = {
        .kind = sensor->privilege ? KTLS_PRIVILEGE_CHANGE : KTLS_SETUP_ATTEMPT,
        .monotonic_ns = 200, .ktls_age_ns = 100, .pid = 12, .tid = 12,
        .optname = 1, .old_euid = 1000,
    };
    return sensor->emit(sensor->context, &event, sizeof(event));
}

int sensor_counters(struct sensor *sensor, uint64_t counts[2])
{
    (void)sensor;
    counts[0] = 0;
    counts[1] = 0;
    return 0;
}
