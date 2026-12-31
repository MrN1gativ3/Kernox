#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sensor.h"
#include "fault_signature.h"

enum { MAX_HOOKS = 8 };

struct sensor {
    struct bpf_object *object;
    struct ring_buffer *ring;
    struct bpf_link *links[MAX_HOOKS];
    int counters_fd;
};

static const char *bpf_failure(const char *stage, int error)
{
    /* Sensor starts are serialized by the daemon. The caller copies the result. */
    static char message[128];
    char reason[64];
    if (libbpf_strerror(error, reason, sizeof(reason)))
        return stage;
    snprintf(message, sizeof(message), "%s: %s", stage, reason);
    return message;
}

void sensor_stop(struct sensor *sensor)
{
    if (!sensor)
        return;
    for (size_t i = 0; i < MAX_HOOKS; ++i)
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

    failure = "unsupported BPF hooks or maps for signed sensor ABI";
    struct bpf_program *setup = NULL, *privilege = NULL, *program;
    struct bpf_program *hooks[MAX_HOOKS];
    size_t hook_count = 0;
    bpf_object__for_each_program(program, sensor->object) {
        const char *section = bpf_program__section_name(program);
        if (detection->generic_alert) {
            if (detection->fault_alert &&
                (hook_count || strcmp(section, "tracepoint/exceptions/page_fault_kernel")))
                goto fail;
            int tracepoint = bpf_program__type(program) == BPF_PROG_TYPE_TRACEPOINT &&
                             !strncmp(section, "tracepoint/", 11);
            int tracing = bpf_program__type(program) == BPF_PROG_TYPE_TRACING &&
                ((bpf_program__expected_attach_type(program) == BPF_TRACE_FENTRY &&
                  !strncmp(section, "fentry/", 7)) ||
                 (bpf_program__expected_attach_type(program) == BPF_TRACE_FEXIT &&
                  !strncmp(section, "fexit/", 6)));
            if ((!tracepoint && !tracing) || hook_count == MAX_HOOKS)
                goto fail;
            hooks[hook_count++] = program;
        } else if (!strcmp(section, "tracepoint/syscalls/sys_enter_setsockopt") && !setup)
            setup = program;
        else if (!strcmp(section, "fentry/commit_creds") && !privilege)
            privilege = program;
        else
            goto fail;
    }
    if (detection->generic_alert ? !hook_count : (!setup || (detection->privilege && !privilege)))
        goto fail;
    if (!detection->generic_alert) {
        if (privilege && bpf_program__set_autoload(privilege, detection->privilege))
            goto fail;
        hooks[hook_count++] = setup;
        if (detection->privilege)
            hooks[hook_count++] = privilege;
    }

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
        (!detection->generic_alert && (!settings || bpf_map__set_initial_value(settings, &mode, sizeof(mode)))) ||
        !counters || bpf_map__type(counters) != BPF_MAP_TYPE_ARRAY ||
        bpf_map__key_size(counters) != sizeof(uint32_t) ||
        bpf_map__value_size(counters) != 2 * sizeof(uint64_t))
        goto fail;

    if (detection->fault_alert) {
#if defined(__x86_64__)
        struct fault_signature signature;
        size_t size = 0;
        const void *initial = settings ? bpf_map__initial_value(settings, &size) : NULL;
        failure = "invalid signed page fault signature settings";
        if (!initial || size != sizeof(signature))
            goto fail;
        memcpy(&signature, initial, sizeof(signature));
        FILE *symbols = fopen("/proc/kallsyms", "re");
        failure = "kernel fault signature symbols unavailable or incomplete";
        if (!symbols)
            goto fail;
        int resolved = fault_resolve(symbols, &signature);
        fclose(symbols);
        if (resolved || bpf_map__set_initial_value(settings, &signature, sizeof(signature)))
            goto fail;
#else
        failure = "kernel fault signatures require x86-64";
        goto fail;
#endif
    }

    failure = "BPF load failed";
    int error = bpf_object__load(sensor->object);
    if (error) {
        failure = bpf_failure(failure, error);
        goto fail;
    }
    sensor->counters_fd = bpf_map__fd(counters);

    failure = "ring buffer setup failed";
    sensor->ring = ring_buffer__new(bpf_map__fd(events), emit, context, NULL);
    if (!sensor->ring) {
        failure = bpf_failure(failure, -errno);
        goto fail;
    }

    for (size_t i = 0; i < hook_count; ++i) {
        failure = detection->generic_alert ? "signed alert hook attachment failed" :
            i ? "commit_creds attachment failed" : "setsockopt tracepoint attachment failed";
        sensor->links[i] = bpf_program__attach(hooks[i]);
        error = (int)libbpf_get_error(sensor->links[i]);
        if (!sensor->links[i] || error) {
            sensor->links[i] = NULL;
            const char *section = bpf_program__section_name(hooks[i]);
            if (detection->generic_alert && section &&
                strlen(section) <= 52 && strspn(section,
                    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_./-") == strlen(section))
                failure = section;
            if (!error)
                error = -EIO;
            failure = bpf_failure(failure, error);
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
