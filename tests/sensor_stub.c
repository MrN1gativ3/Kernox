#include <stdlib.h>
#include <string.h>

#include "alert_event.h"
#include "process_context.h"
#include "sensor.h"

/* Only linked into build/kernox-test. Exercises the daemon without BPF privileges. */
struct sensor {
    event_fn emit;
    void *context;
    int sent;
    int privilege;
    int generic_alert, dirty_wrap;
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
    sensor->dirty_wrap = detection->privilege && !strcmp(detection->id, "CVE-2026-145930");
    sensor->privilege = detection->privilege || !strcmp(detection->id, "invalid-alert");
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
        struct {
            struct alert_event event;
            struct process_context process;
        } sample = {
            .event = {.monotonic_ns = 400, .pid = 12, .tid = 12, .uid = 1000, .evidence = 1},
            .process = {
                .task = "fixture\tworker", .parent = "fixture-parent", .ppid = 8, .cpu = 3,
                .present = KERNOX_PROCESS_CONTEXT_PRESENT,
            },
        };
        return sensor->emit(sensor->context, &sample, sizeof(sample));
    }
    if (sensor->dirty_wrap) {
        struct ktls_event telemetry = {
            .kind = KTLS_SETUP_ATTEMPT, .monotonic_ns = 100, .pid = 12, .tid = 12, .optname = 1,
        };
        int result = sensor->emit(sensor->context, &telemetry, sizeof(telemetry));
        if (result)
            return result;

        struct {
            struct ktls_event event;
            struct process_context process;
        } sample = {
            .event = {.kind = KTLS_PRIVILEGE_CHANGE, .monotonic_ns = 200,
                      .ktls_age_ns = 100, .pid = 12, .tid = 12, .old_euid = 1000},
            .process = {.task = "fixture-worker", .parent = "fixture-parent", .ppid = 8, .cpu = 3,
                        .present = KERNOX_PROCESS_CONTEXT_PRESENT},
        };
        return sensor->emit(sensor->context, &sample, sizeof(sample));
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
