#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "package.h"
#include "scope_profiles.h"

#ifndef KERNOX_ATTESTATION_VERIFIER
#define KERNOX_ATTESTATION_VERIFIER "/usr/bin/gh"
#endif

static ssize_t read_bounded(int fd, void *buffer, size_t capacity)
{
    struct stat info;
    if (fstat(fd, &info) || !S_ISREG(info.st_mode) || info.st_size <= 0 ||
        (uintmax_t)info.st_size > capacity)
        return -1;

    size_t length = 0;
    while (length < (size_t)info.st_size) {
        ssize_t count = read(fd, (char *)buffer + length, (size_t)info.st_size - length);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            return -1;
        length += (size_t)count;
    }
    char excess;
    return read(fd, &excess, 1) == 0 ? (ssize_t)length : -1;
}

static int read_member(int directory, const char *name, void *buffer, size_t capacity,
                       uint32_t *size)
{
    int fd = openat(directory, name, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0)
        return -1;
    ssize_t count = read_bounded(fd, buffer, capacity);
    close(fd);
    if (count < 0)
        return -1;
    *size = (uint32_t)count;
    return 0;
}

int read_package(const char *directory, struct package *package)
{
    int fd = open(directory, O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
    if (fd < 0)
        return -1;
    memset(package, 0, sizeof(*package));
    struct stat proof;
    int error = 0;
    if (!fstatat(fd, "attestation.jsonl", &proof, AT_SYMLINK_NOFOLLOW)) {
        package->attested = 1;
        if (!fstatat(fd, "manifest.sig", &proof, AT_SYMLINK_NOFOLLOW) || errno != ENOENT)
            error = -1;
    } else if (errno != ENOENT) {
        error = -1;
    }
    error = error || read_member(fd, "manifest", package->manifest, sizeof(package->manifest),
                            &package->manifest_size) ||
                read_member(fd, package->attested ? "attestation.jsonl" : "manifest.sig", package->signature,
                            package->attested ? MAX_ATTESTATION : MAX_LEGACY_SIGNATURE,
                            &package->signature_size) ||
                read_member(fd, "sensor.bpf.o", package->object, sizeof(package->object),
                            &package->object_size);
    if (!error) {
        struct stat catalog;
        if (!fstatat(fd, "catalog", &catalog, AT_SYMLINK_NOFOLLOW))
            error = read_member(fd, "catalog", package->catalog, sizeof(package->catalog),
                                &package->catalog_size);
        else if (errno != ENOENT)
            error = -1;
    }
    close(fd);
    return error ? -1 : 0;
}

static int sealed_bytes(const char *name, const void *data, size_t size)
{
    int fd = memfd_create(name, MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fd < 0)
        return -1;
    if (write(fd, data, size) != (ssize_t)size || lseek(fd, 0, SEEK_SET) < 0 ||
        fcntl(fd, F_ADD_SEALS, F_SEAL_SEAL | F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

int open_keyring(const char *path)
{
    unsigned char data[64 * 1024];
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0)
        return -1;
    struct stat info;
    ssize_t size = -1;
    if (!fstat(fd, &info) && info.st_uid == geteuid() && !(info.st_mode & 022))
        size = read_bounded(fd, data, sizeof(data));
    close(fd);
    return size > 0 ? sealed_bytes("kernox-keyring", data, (size_t)size) : -1;
}

static int good_signature(int keyring, const struct package *package)
{
    unsigned char first;
    if (pread(keyring, &first, 1, 0) != 1 || (first == '{') != package->attested)
        return 0;
    int manifest = package->catalog_size ?
        sealed_bytes("kernox-catalog", package->catalog, package->catalog_size) :
        sealed_bytes("kernox-manifest", package->manifest, package->manifest_size);
    int signature = sealed_bytes("kernox-signature", package->signature, package->signature_size);
    int valid = 0;
    if (manifest >= 0 && signature >= 0) {
        char keys_path[64], manifest_path[64], signature_path[64];
        snprintf(keys_path, sizeof(keys_path), "/proc/self/fd/%d", keyring);
        snprintf(manifest_path, sizeof(manifest_path), "/proc/self/fd/%d", manifest);
        snprintf(signature_path, sizeof(signature_path), "/proc/self/fd/%d", signature);

        char proof_dir[] = "/tmp/kernox-proof.XXXXXX";
        char proof_path[sizeof(proof_dir) + sizeof("/proof.jsonl")];
        if (package->attested) {
            /* GitHub CLI checks the filename suffix before opening the sealed bundle. */
            if (!mkdtemp(proof_dir))
                goto done;
            snprintf(proof_path, sizeof(proof_path), "%s/proof.jsonl", proof_dir);
            if (symlink(signature_path, proof_path)) {
                rmdir(proof_dir);
                goto done;
            }
        }

        pid_t pid = fork();
        if (pid == 0) {
            int sink = open("/dev/null", O_RDWR | O_CLOEXEC);
            if (sink < 0 || dup2(sink, STDIN_FILENO) < 0 || dup2(sink, STDOUT_FILENO) < 0 ||
                dup2(sink, STDERR_FILENO) < 0 ||
                fcntl(keyring, F_SETFD, 0) < 0 || fcntl(manifest, F_SETFD, 0) < 0 ||
                fcntl(signature, F_SETFD, 0) < 0)
                _exit(127);
            char *const env[] = {
                "LC_ALL=C", "GH_PROMPT_DISABLED=1", "GH_NO_UPDATE_NOTIFIER=1", "GH_TELEMETRY=false", NULL,
            };
            if (package->attested) {
                char *const args[] = {
                    "timeout", "-k", "1s", "15s", KERNOX_ATTESTATION_VERIFIER,
                    "attestation", "verify", manifest_path, "--bundle", proof_path,
                    "--custom-trusted-root", keys_path, "--repo", "MrN1gativ3/Kernox",
                    "--cert-identity-regex",
                    "^https://github[.]com/MrN1gativ3/Kernox/[.]github/workflows/release[.]yml@refs/tags/v[0-9]+[.][0-9]+[.][0-9]+(-[A-Za-z0-9.-]+)?$",
                    "--deny-self-hosted-runners", NULL,
                };
                execve("/usr/bin/timeout", args, env);
            } else {
                char *const args[] = { "gpgv", "--keyring", keys_path, signature_path, manifest_path, NULL };
                execve("/usr/bin/gpgv", args, env);
            }
            _exit(127);
        }
        if (pid > 0) {
            int status;
            pid_t observed;
            do {
                observed = waitpid(pid, &status, 0);
            } while (observed < 0 && errno == EINTR);
            valid = observed == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
        }
        if (package->attested) {
            unlink(proof_path);
            rmdir(proof_dir);
        }
    }
done:
    if (signature >= 0)
        close(signature);
    if (manifest >= 0)
        close(manifest);
    return valid;
}

static int catalog_contains_manifest(const struct package *package)
{
    static const char header[] = "kernox-bundle-v1\n";
    if (!package->catalog_size)
        return 1;
    const size_t offset = sizeof(header) - 1;
    if (package->catalog_size <= offset || (package->catalog_size - offset) % 65 ||
        memcmp(package->catalog, header, offset))
        return 0;
    unsigned char hash[32];
    unsigned int size;
    if (EVP_Digest(package->manifest, package->manifest_size, hash, &size, EVP_sha256(), NULL) != 1 ||
        size != sizeof(hash))
        return 0;
    char digest[65];
    for (size_t i = 0; i < sizeof(hash); ++i)
        snprintf(digest + 2 * i, 3, "%02x", hash[i]);
    int found = 0;
    for (size_t i = offset; i < package->catalog_size; i += 65) {
        const unsigned char *entry = package->catalog + i;
        if (entry[64] != '\n')
            return 0;
        for (size_t j = 0; j < 64; ++j)
            if (!memchr("0123456789abcdef", entry[j], 16))
                return 0;
        found |= !memcmp(entry, digest, 64);
    }
    return found;
}

static int read_rule_text(const char **cursor, const char *end, const char *prefix,
                          char output[MAX_RULE_TEXT + 1])
{
    size_t length = strlen(prefix);
    if ((size_t)(end - *cursor) <= length || memcmp(*cursor, prefix, length))
        return 0;
    const char *start = *cursor + length;
    const char *line_end = memchr(start, '\n', (size_t)(end - start));
    if (!line_end || line_end == start || line_end - start > MAX_RULE_TEXT)
        return 0;
    for (const char *p = start; p < line_end; ++p) {
        if (*p < ' ' || *p > '~')
            return 0;
    }
    memcpy(output, start, (size_t)(line_end - start));
    output[line_end - start] = 0;
    *cursor = line_end + 1;
    return 1;
}

const char *verify_package(int keyring, const struct package *package,
                           enum package_lane lane, struct detection *out)
{
    if (!package->manifest_size || package->manifest_size >= MAX_MANIFEST ||
        !package->object_size || package->object_size > MAX_OBJECT ||
        !package->signature_size ||
        package->signature_size > (package->attested ? MAX_ATTESTATION : MAX_LEGACY_SIGNATURE) ||
        (package->attested && !package->catalog_size) ||
        package->catalog_size > MAX_CATALOG)
        return "invalid package sizes";

    if (!good_signature(keyring, package))
        return "signature verification failed";
    if (!catalog_contains_manifest(package))
        return "manifest is not listed in the signed bundle catalog";

    char manifest[MAX_MANIFEST], canonical[MAX_MANIFEST], digest[65], mode[16], abi[32];
    char version[10];
    memcpy(manifest, package->manifest, package->manifest_size);
    manifest[package->manifest_size] = 0;
    if (sscanf(manifest, "%31[a-z0-9-]\nid=%63[A-Za-z0-9._-]\nversion=%9[0-9]\nmode=%15[a-z]\nsha256=%64[0-9a-f]",
               abi, out->id, version, mode, digest) != 5)
        return "invalid manifest";
    out->version = (unsigned int)strtoul(version, NULL, 10);
    out->privilege = !strcmp(mode, "privilege");
    if (!strcmp(out->id, "web-shell"))
        return "web-shell rule is retired";
    if (!strcmp(abi, "kernox-alert-v1") &&
        !strncmp(out->id, "candidate-CVE-2026-", sizeof("candidate-CVE-2026-") - 1))
        return "2026 review candidate rules are retired";
    if (!strcmp(out->id, "ktls-scope") || !strcmp(out->id, "ktls-deny"))
        return "kTLS prevention is retired; Dirty Wrap is alert-only";
    int afalg_scope = !strcmp(out->id, "afalg-deny");
    int scoped_feature = 0;
#define MATCH_SCOPE(name, first, second, third, fourth) scoped_feature |= !strcmp(out->id, name);
    KERNOX_SCOPED_PROFILES(MATCH_SCOPE)
#undef MATCH_SCOPE
    out->fault_alert = !strcmp(abi, "kernox-x86-fault-v1") && !strcmp(mode, "alert");
    out->generic_alert = out->fault_alert || (!strcmp(abi, "kernox-alert-v1") && !strcmp(mode, "alert"));
    int allowed = lane == PACKAGE_ENFORCEMENT ?
        !strcmp(mode, "enforce") &&
        ((!strcmp(abi, "kernox-afalg-deny-v1") && afalg_scope) ||
         (!strcmp(abi, "kernox-scoped-v1") && scoped_feature)) :
        !afalg_scope && !scoped_feature &&
        (out->generic_alert || (!strcmp(abi, "kernox-ktls-v1") &&
        (out->privilege || !strcmp(mode, "telemetry"))));
    int length = snprintf(canonical, sizeof(canonical),
                          "%s\nid=%s\nversion=%u\nmode=%s\nsha256=%s\n",
                          abi, out->id, out->version, mode, digest);
    if (!out->version || !allowed ||
        strlen(digest) != 64 || length < 0 || length > (int)package->manifest_size ||
        memcmp(canonical, manifest, (size_t)length))
        return "unsupported mode or noncanonical manifest";
    out->text = (struct alert_text){0};
    const char *cursor = manifest + length, *end = manifest + package->manifest_size;
    if (cursor != end &&
        (lane != PACKAGE_ALERT ||
         !read_rule_text(&cursor, end, "description=", out->text.description) ||
         !read_rule_text(&cursor, end, "potential=", out->text.potential) || cursor != end))
        return "unsupported mode or noncanonical manifest";

    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int size;
    if (EVP_Digest(package->object, package->object_size, hash, &size, EVP_sha256(), NULL) != 1 ||
        size != 32)
        return "SHA-256 calculation failed";
    char actual[65];
    for (size_t i = 0; i < size; ++i)
        snprintf(actual + 2 * i, 3, "%02x", (unsigned int)hash[i]);
    if (strcmp(actual, digest))
        return "sensor digest mismatch";
    memcpy(out->digest, actual, sizeof(out->digest));
    return NULL;
}

void print_package_identity(FILE *out, const struct detection *detection)
{
    fprintf(out, "%s\t%u\t%s\t%s\n", detection->id, detection->version,
            package_mode(detection), detection->digest);
}

struct alert_text package_alert_text(const struct detection *detection)
{
    if (detection->text.description[0])
        return detection->text;
    if (detection->privilege)
        return (struct alert_text){
            "A process changed to effective UID 0 after a recent kTLS configuration attempt.",
            "Potential privilege escalation. Authorized transitions can also match.",
        };
    if (!detection->generic_alert)
        return (struct alert_text){
            "Records attempts to configure kernel TLS transmit or receive.",
            "Telemetry only. This rule does not generate alerts.",
        };
    return (struct alert_text){
        "The signed rule matched its runtime evidence conditions.",
        "Potential security-relevant activity. Review the rule documentation and recorded evidence.",
    };
}

const char *package_mode(const struct detection *detection)
{
    if (detection->generic_alert)
        return "alert";
    return detection->privilege ? "privilege" : "telemetry";
}

int read_verified_package(const char *key_path, const char *directory, enum package_lane lane,
                          struct package *package, struct detection *detection)
{
    int keyring = open_keyring(key_path);
    if (keyring < 0) {
        fputs("Cannot snapshot trusted verification material\n", stderr);
        return 1;
    }
    const char *error = read_package(directory, package) ? "missing or invalid package member" :
        verify_package(keyring, package, lane, detection);
    close(keyring);
    if (error)
        fprintf(stderr, "Package rejected: %s\n", error);
    return error != NULL;
}
