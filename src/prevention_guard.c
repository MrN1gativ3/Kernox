#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/magic.h>
#include <linux/openat2.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <systemd/sd-daemon.h>

#include "prevention_policy.h"
#include "package.h"
#include "prevention_allowlist.h"

enum { MAX_POLICY_HOOKS = 4 };
struct scope_profile {
    const char *id;
    const char *hooks[MAX_POLICY_HOOKS];
};

static const struct scope_profile *scope_profile(const char *id)
{
#define PROFILE(name, first, second, third, fourth) {name, {first, second, third, fourth}},
    static const struct scope_profile profiles[] = { KERNOX_SCOPED_PROFILES(PROFILE) };
#undef PROFILE
    for (size_t i = 0; i < sizeof(profiles) / sizeof(*profiles); ++i)
        if (!strcmp(id, profiles[i].id))
            return &profiles[i];
    return NULL;
}

static volatile sig_atomic_t stopping;
static int audit_failed;

static void stop(int signal_number)
{
    (void)signal_number;
    stopping = 1;
}

static int handle_decision(void *context, void *data, size_t size)
{
    const struct detection *detection = context;
    int afalg = !strcmp(detection->id, "afalg-deny");
    const struct scoped_policy_event *event = data;
    if (size != sizeof(*event))
        return -EPROTO;
    if (!audit_failed &&
        (printf("{\"event\":\"%s\",\"rule_id\":\"%s\",\"decision\":\"%s\",\"monotonic_ns\":%" PRIu64
                ",\"cgroup_id\":%" PRIu64 ",\"pid\":%u,\"uid\":%u,\"%s\":%d}\n",
                afalg ? "afalg_policy_decision" : "scoped_policy_decision",
                detection->id,
                event->decision ? "deny" : "allow", (uint64_t)event->monotonic_ns,
                (uint64_t)event->cgroup_id, event->pid, event->uid,
                afalg ? "family" : "operation", event->value) < 0 ||
         fflush(stdout) == EOF)) {
        audit_failed = 1;
        fputs("Coverage gap: policy audit output failed; policy is still attached\n", stderr);
    }
    return 0;
}

static int trusted_mode(const struct stat *info)
{
    return info->st_uid == 0 && !(info->st_mode & (S_IWGRP | S_IWOTH));
}

static int open_cgroup(int parent, const char *name)
{
    /* Keep the protected scope in the verified cgroup hierarchy. */
    struct open_how how = {
        .flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC,
        .resolve = RESOLVE_BENEATH | RESOLVE_NO_XDEV | RESOLVE_NO_SYMLINKS,
    };
    int fd = (int)syscall(SYS_openat2, parent, name, &how, sizeof(how));
    if (fd < 0)
        return -1;

    struct stat dir, procs;
    struct statfs fs;
    if (fstat(fd, &dir) || fstatfs(fd, &fs) || fs.f_type != CGROUP2_SUPER_MAGIC ||
        !trusted_mode(&dir) || fstatat(fd, "cgroup.procs", &procs, AT_SYMLINK_NOFOLLOW) ||
        !S_ISREG(procs.st_mode) || !trusted_mode(&procs)) {
        close(fd);
        errno = EINVAL;
        return -1;
    }
    return fd;
}

static int scope_empty(int scope)
{
    int fd = openat(scope, "cgroup.events", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return 0;
    char buffer[256];
    ssize_t count = read(fd, buffer, sizeof(buffer) - 1);
    close(fd);
    if (count <= 0)
        return 0;
    buffer[count] = 0;
    return !strncmp(buffer, "populated 0\n", sizeof("populated 0\n") - 1) ||
           strstr(buffer, "\npopulated 0\n") != NULL;
}

struct guard_counters {
    uint64_t dropped_decisions;
    uint64_t scope_errors;
};

static struct bpf_object *open_guard(const struct package *package, int afalg,
                                     const struct scope_profile *feature)
{
    LIBBPF_OPTS(bpf_object_open_opts, options,
                .object_name = afalg ? "afalg_guard" : "scope_guard");
    struct bpf_object *object = bpf_object__open_mem(package->object, package->object_size, &options);
    if (!object)
        return NULL;
    struct bpf_program *program = bpf_object__next_program(object, NULL);
    struct bpf_map *boundaries = bpf_object__find_map_by_name(object, "boundaries");
    struct bpf_map *decisions = bpf_object__find_map_by_name(object, "decisions");
    struct bpf_map *counters = bpf_object__find_map_by_name(object, ".bss");
    if (!program || !boundaries || bpf_map__type(boundaries) != BPF_MAP_TYPE_CGROUP_ARRAY ||
        bpf_map__max_entries(boundaries) != 1 ||
        !decisions || bpf_map__type(decisions) != BPF_MAP_TYPE_RINGBUF ||
        !counters || bpf_map__type(counters) != BPF_MAP_TYPE_ARRAY ||
        bpf_map__key_size(counters) != sizeof(__u32) ||
        bpf_map__value_size(counters) != sizeof(struct guard_counters))
        goto invalid;

    if (feature) {
        unsigned int required = 0, found = 0;
        for (size_t i = 0; i < MAX_POLICY_HOOKS && feature->hooks[i]; ++i)
            required |= 1U << i;
        bpf_object__for_each_program(program, object) {
            size_t i;
            for (i = 0; i < MAX_POLICY_HOOKS && feature->hooks[i]; ++i)
                if (!strcmp(bpf_program__section_name(program), feature->hooks[i]))
                    break;
            if (!(required & (1U << i)) || (found & (1U << i)) ||
                bpf_program__type(program) != BPF_PROG_TYPE_LSM ||
                bpf_program__expected_attach_type(program) != BPF_LSM_MAC)
                goto invalid;
            found |= 1U << i;
        }
        if (found != required)
            goto invalid;
    } else if (bpf_object__next_program(object, program) ||
               !afalg || strcmp(bpf_program__section_name(program), "lsm/socket_create") ||
               strcmp(bpf_program__name(program), "guard_afalg") ||
               bpf_program__type(program) != BPF_PROG_TYPE_LSM ||
               bpf_program__expected_attach_type(program) != BPF_LSM_MAC)
        goto invalid;

    struct bpf_map *map;
    bpf_object__for_each_map(map, object) {
        if ((map != boundaries && map != decisions && map != counters) || bpf_map__pin_path(map))
            goto invalid;
    }
    return object;

invalid:
    bpf_object__close(object);
    return NULL;
}

static int run(const char *name, struct bpf_object *guard, struct detection *detection)
{
    int root = open("/sys/fs/cgroup", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    int scope = -1;
    struct bpf_link *links[MAX_POLICY_HOOKS] = {0};
    size_t attached = 0;
    struct ring_buffer *reader = NULL;
    int status = 1;
    const char *stage = "open cgroup v2 root";
    if (root < 0)
        goto cleanup;
    stage = "open non-delegated scope";
    scope = open_cgroup(root, name);
    if (scope < 0)
        goto cleanup;

    stage = "verify subtree is empty";
    if (!scope_empty(scope)) {
        errno = EBUSY;
        goto cleanup;
    }

    struct sigaction action = { .sa_handler = stop };
    struct sigaction ignore = { .sa_handler = SIG_IGN };
    sigemptyset(&action.sa_mask);
    sigemptyset(&ignore.sa_mask);
    stage = "configure shutdown signals";
    if (sigaction(SIGINT, &action, NULL) || sigaction(SIGTERM, &action, NULL) ||
        sigaction(SIGPIPE, &ignore, NULL))
        goto cleanup;

    struct bpf_program *program;
    struct bpf_map *boundaries = bpf_object__find_map_by_name(guard, "boundaries");
    struct bpf_map *decisions = bpf_object__find_map_by_name(guard, "decisions");
    struct bpf_map *counters = bpf_object__find_map_by_name(guard, ".bss");

    stage = "load policy (requires BPF LSM, BTF and cgroup helpers)";
    int error = bpf_object__load(guard);
    if (error) {
        errno = -error;
        goto cleanup;
    }

    stage = "configure cgroup boundaries";
    int map = bpf_map__fd(boundaries);
    int counter_map = bpf_map__fd(counters);
    __u32 scope_index = 0;
    if (bpf_map_update_elem(map, &scope_index, &scope, BPF_ANY))
        goto cleanup;

    stage = "open policy audit ring";
    reader = ring_buffer__new(bpf_map__fd(decisions), handle_decision, detection, NULL);
    if (!reader)
        goto cleanup;

    stage = "recheck subtree before attachment";
    if (!scope_empty(scope)) {
        errno = EBUSY;
        goto cleanup;
    }
    bpf_object__for_each_program(program, guard) {
        stage = bpf_program__section_name(program);
        struct bpf_link *link = bpf_program__attach_lsm(program);
        int link_error = (int)libbpf_get_error(link);
        if (!link || link_error) {
            errno = link_error ? -link_error : EINVAL;
            goto cleanup;
        }
        links[attached++] = link;
    }
    stage = "notify service manager that the guard is attached";
    error = sd_notify(1, "READY=1");
    if (error < 0) {
        errno = -error;
        goto cleanup;
    }
    stage = NULL;
    fprintf(stderr, "Enforcing %s v%u policy in %s", detection->id, detection->version, name);
    fprintf(stderr, " (sha256 %s)\n", detection->digest);
    int ring_failed = 0, scope_warned = 0, drops_warned = 0, counters_failed = 0;
    __u32 counter_key = 0;
    struct guard_counters counts = {};
    while (!stopping) {
        if (bpf_map_lookup_elem(counter_map, &counter_key, &counts)) {
            if (!counters_failed)
                fputs("Coverage gap: policy counters unavailable\n", stderr);
            counters_failed = 1;
        } else {
            if (!scope_warned && counts.scope_errors) {
                fputs("Coverage gap: scope or policy lookup failed; stop the workload and investigate\n", stderr);
                scope_warned = 1;
            }
            if (!drops_warned && counts.dropped_decisions) {
                fputs("Coverage gap: policy audit records were dropped\n", stderr);
                drops_warned = 1;
            }
        }
        error = ring_buffer__poll(reader, 250);
        if (error < 0 && error != -EINTR) {
            if (!ring_failed)
                fputs("Coverage gap: audit ring read failed; policy is still attached\n", stderr);
            ring_failed = 1;
            sleep(1);
        }
    }
    while (attached)
        bpf_link__destroy(links[--attached]);
    if (ring_buffer__consume(reader) < 0)
        ring_failed = 1;
    if (bpf_map_lookup_elem(counter_map, &counter_key, &counts)) {
        fputs("Coverage gap: final policy counters unavailable\n", stderr);
        counters_failed = 1;
    } else {
        fprintf(stderr, "Policy shutdown: %" PRIu64 " audit records dropped, %" PRIu64 " scope lookup errors\n",
                counts.dropped_decisions, counts.scope_errors);
    }
    status = audit_failed || ring_failed || counters_failed || counts.dropped_decisions || counts.scope_errors;

cleanup:
    if (stage)
        fprintf(stderr, "Policy unavailable: cannot %s: %s\n", stage, strerror(errno));
    ring_buffer__free(reader);
    while (attached)
        bpf_link__destroy(links[--attached]);
    if (scope >= 0)
        close(scope);
    if (root >= 0)
        close(root);
    return status;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--help")) {
        puts("Usage:\n"
             "  kernox-ktls-guard --verify-package TRUST_FILE PACKAGE_DIR\n"
             "  kernox-ktls-guard --protect-listed PROFILE_ID\n"
             "  kernox-ktls-guard --protect-afalg kernox-protect-NAME PACKAGE_DIR\n"
             "  kernox-ktls-guard --protect-feature kernox-protect-NAME PACKAGE_DIR");
        return 0;
    }

    int identity = argc == 5 && !strcmp(argv[4], "--identity");
    int verify_only = (argc == 4 || identity) && !strcmp(argv[1], "--verify-package");
    int listed = argc == 3 && !strcmp(argv[1], "--protect-listed") && prevention_known(argv[2]);
    char installed_package[256], installed_scope[64];
    if (listed) {
        snprintf(installed_package, sizeof(installed_package), PREVENTION_CONFIG "/prevention/%s", argv[2]);
        snprintf(installed_scope, sizeof(installed_scope), "kernox-protect-%s", argv[2]);
    }
    int protect_afalg = argc == 4 && !strcmp(argv[1], "--protect-afalg") &&
                        prevention_scope_name(argv[2]);
    int protect_feature = argc == 4 && !strcmp(argv[1], "--protect-feature") &&
                          prevention_scope_name(argv[2]);
    if (!verify_only && !listed && !protect_afalg && !protect_feature) {
        fputs("Choose an allowlisted profile or a dedicated kernox-protect-NAME cgroup and signed package\n", stderr);
        return 2;
    }

    if (!verify_only) {
        struct stat trust_dir;
        if (geteuid() != 0 || lstat("/etc/kernox", &trust_dir) ||
            !S_ISDIR(trust_dir.st_mode) || !trusted_mode(&trust_dir)) {
            fputs("Enforcement requires root and a root-controlled /etc/kernox trust directory\n", stderr);
            return 1;
        }
    }
    const char *roots = PREVENTION_CONFIG "/attestation-roots.jsonl";
    struct stat trust_info;
    const char *keyring = verify_only ? argv[2] :
        lstat(roots, &trust_info) && errno == ENOENT ? PREVENTION_CONFIG "/maintainers.gpg" : roots;
    struct package package;
    struct detection detection;
    if (read_verified_package(keyring, listed ? installed_package : argv[3],
                              PACKAGE_ENFORCEMENT, &package, &detection))
        return 1;

    int afalg = !strcmp(detection.id, "afalg-deny");
    const struct scope_profile *feature = scope_profile(detection.id);
    if ((listed && strcmp(argv[2], detection.id)) ||
        (!listed && !verify_only && (afalg != protect_afalg || (feature != NULL) != protect_feature))) {
        fputs("Package rejected: enforcement profile does not match the selected scope mode\n", stderr);
        return 1;
    }
    if (!verify_only && !prevention_authorized(PREVENTION_CONFIG, detection.id)) {
        fputs("Package rejected: profile is not on the administrator prevention allowlist\n", stderr);
        return 1;
    }
    struct bpf_object *guard = open_guard(&package, afalg, feature);
    if (!guard || (identity && !prevention_known(detection.id))) {
        bpf_object__close(guard);
        fputs("Package rejected: unsupported enforcement object ABI\n", stderr);
        return 1;
    }
    int status = 0;
    if (verify_only) {
        if (identity)
            puts(detection.id);
        else
            printf("Verified enforcement package %s v%u\n", detection.id, detection.version);
    } else {
        if (listed) {
            char scope_path[128];
            snprintf(scope_path, sizeof(scope_path), "/sys/fs/cgroup/%s", installed_scope);
            if (mkdir(scope_path, 0755) && errno != EEXIST) {
                perror("Cannot create protected scope");
                status = 1;
            }
        }
        if (!status)
            status = run(listed ? installed_scope : argv[2], guard, &detection);
    }
    bpf_object__close(guard);
    return status;
}
