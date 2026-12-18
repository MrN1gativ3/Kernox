#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <stdlib.h>
#include <string.h>

#include "sensor.h"

struct sensor {
    struct bpf_object *object;
    struct ring_buffer *ring;
    struct bpf_link *links[2];
    int counters_fd;
};

void sensor_stop(struct sensor *sensor)
{
    if (!sensor)
        return;
    for (size_t i = 0; i < 2; ++i)
        bpf_link__destroy(sensor->links[i]);
    ring_buffer__free(sensor->ring);
    bpf_object__close(sensor->object);
    free(sensor);
}

const char *sensor_start(struct sensor **out, const struct package *package,
                         const struct detection *detection, event_fn emit, void *context)
{
    struct sensor *sensor = calloc(1, sizeof(*sensor));
    if (!sensor)
        return "cannot allocate sensor";

    const char *failure = "cannot open signed BPF object";
    LIBBPF_OPTS(bpf_object_open_opts, options, .object_name = "kernox");
    sensor->object = bpf_object__open_mem(package->object, package->object_size, &options);
    if (!sensor->object)
        goto fail;

    failure = "unsupported BPF hooks or maps for kernox-ktls-v1";
    struct bpf_program *setup = NULL, *privilege = NULL, *program;
    bpf_object__for_each_program(program, sensor->object) {
        const char *section = bpf_program__section_name(program);
        if (!strcmp(section, "tracepoint/syscalls/sys_enter_setsockopt") && !setup)
            setup = program;
        else if (!strcmp(section, "fentry/commit_creds") && !privilege)
            privilege = program;
        else
            goto fail;
    }
    if (!setup || (detection->privilege && !privilege))
        goto fail;
    if (privilege && bpf_program__set_autoload(privilege, detection->privilege))
        goto fail;

    struct bpf_map *map;
    bpf_object__for_each_map(map, sensor->object) {
        if (bpf_map__pin_path(map))
            goto fail;
    }
    struct bpf_map *events = bpf_object__find_map_by_name(sensor->object, "events");
    struct bpf_map *settings = bpf_object__find_map_by_name(sensor->object, ".rodata");
    struct bpf_map *counters = bpf_object__find_map_by_name(sensor->object, ".bss");
    uint32_t mode = (uint32_t)detection->privilege;
    if (!events || bpf_map__type(events) != BPF_MAP_TYPE_RINGBUF ||
        !settings || bpf_map__set_initial_value(settings, &mode, sizeof(mode)) ||
        !counters || bpf_map__type(counters) != BPF_MAP_TYPE_ARRAY ||
        bpf_map__key_size(counters) != sizeof(uint32_t) ||
        bpf_map__value_size(counters) != 2 * sizeof(uint64_t))
        goto fail;

    failure = "BPF load failed";
    if (bpf_object__load(sensor->object))
        goto fail;
    sensor->counters_fd = bpf_map__fd(counters);

    failure = "ring buffer setup failed";
    sensor->ring = ring_buffer__new(bpf_map__fd(events), emit, context, NULL);
    if (!sensor->ring)
        goto fail;

    failure = "setsockopt tracepoint attachment failed";
    sensor->links[0] = bpf_program__attach(setup);
    if (!sensor->links[0] || libbpf_get_error(sensor->links[0])) {
        sensor->links[0] = NULL;
        goto fail;
    }
    if (detection->privilege) {
        failure = "commit_creds attachment failed";
        sensor->links[1] = bpf_program__attach(privilege);
        if (!sensor->links[1] || libbpf_get_error(sensor->links[1])) {
            sensor->links[1] = NULL;
            goto fail;
        }
    }
    *out = sensor;
    return NULL;

fail:
    sensor_stop(sensor);
    return failure;
}

int sensor_drain(struct sensor *sensor)
{
    return ring_buffer__consume_n(sensor->ring, 256);
}

int sensor_counters(struct sensor *sensor, uint64_t counts[2])
{
    uint32_t key = 0;
    return bpf_map_lookup_elem(sensor->counters_fd, &key, counts);
}
