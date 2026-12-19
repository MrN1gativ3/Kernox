#include <stdlib.h>
#include <string.h>

#include "sensor.h"

/* Only linked into build/kernox-test. Exercises the daemon without BPF privileges. */
struct sensor {
    event_fn emit;
    void *context;
    int sent;
    int privilege;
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
