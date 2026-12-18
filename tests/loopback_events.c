#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "report.h"

int main(int argc, char **argv)
{
    if (argc == 2) {
        if (strcmp(argv[1], "--privilege"))
            return EXIT_FAILURE;
        struct ktls_event event = {
            .kind = KTLS_PRIVILEGE_CHANGE,
            .monotonic_ns = 900,
            .ktls_age_ns = 500,
            .pid = 102,
            .tid = 103,
            .old_euid = 1000,
            .new_euid = 0,
        };
        return emit_ktls_event(stdout, &event, sizeof(event)) == 0
            ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    /* Synthetic IDs and timestamps preserve the observed two-process TX/RX pattern. */
    struct ktls_event baseline[] = {
        { .monotonic_ns = 100, .pid = 101, .tid = 101, .uid = 1000, .optname = TLS_TX },
        { .monotonic_ns = 200, .pid = 101, .tid = 101, .uid = 1000, .optname = TLS_RX },
        { .monotonic_ns = 300, .pid = 102, .tid = 102, .uid = 1000, .optname = TLS_TX },
        { .monotonic_ns = 400, .pid = 102, .tid = 102, .uid = 1000, .optname = TLS_RX },
    };

    for (size_t i = 0; i < sizeof(baseline) / sizeof(baseline[0]); ++i) {
        if (emit_ktls_event(stdout, &baseline[i], sizeof(baseline[i])) != 0)
            return EXIT_FAILURE;
    }
    return emit_ktls_event(stdout, baseline, sizeof(baseline[0]) - 1) == -EPROTO
        ? EXIT_SUCCESS : EXIT_FAILURE;
}
