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
    int error = read_member(fd, "manifest", package->manifest, sizeof(package->manifest),
                            &package->manifest_size) ||
                read_member(fd, "manifest.sig", package->signature, sizeof(package->signature),
                            &package->signature_size) ||
                read_member(fd, "sensor.bpf.o", package->object, sizeof(package->object),
                            &package->object_size);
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
    int manifest = sealed_bytes("kernox-manifest", package->manifest, package->manifest_size);
    int signature = sealed_bytes("kernox-signature", package->signature, package->signature_size);
    int valid = 0;
    if (manifest >= 0 && signature >= 0) {
        char keys_path[64], manifest_path[64], signature_path[64];
        snprintf(keys_path, sizeof(keys_path), "/proc/self/fd/%d", keyring);
        snprintf(manifest_path, sizeof(manifest_path), "/proc/self/fd/%d", manifest);
        snprintf(signature_path, sizeof(signature_path), "/proc/self/fd/%d", signature);

        pid_t pid = fork();
        if (pid == 0) {
            int sink = open("/dev/null", O_RDWR | O_CLOEXEC);
            if (sink < 0 || dup2(sink, STDIN_FILENO) < 0 || dup2(sink, STDOUT_FILENO) < 0 ||
                dup2(sink, STDERR_FILENO) < 0 ||
                fcntl(keyring, F_SETFD, 0) < 0 || fcntl(manifest, F_SETFD, 0) < 0 ||
                fcntl(signature, F_SETFD, 0) < 0)
                _exit(127);
            char *const args[] = { "gpgv", "--keyring", keys_path, signature_path, manifest_path, NULL };
            char *const env[] = { "LC_ALL=C", NULL };
            execve("/usr/bin/gpgv", args, env);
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
    }
    if (signature >= 0)
        close(signature);
    if (manifest >= 0)
        close(manifest);
    return valid;
}

const char *verify_package(int keyring, const struct package *package,
                           enum package_lane lane, struct detection *out)
{
    if (!package->manifest_size || package->manifest_size >= MAX_MANIFEST ||
        !package->object_size || package->object_size > MAX_OBJECT ||
        !package->signature_size || package->signature_size > MAX_SIGNATURE)
        return "invalid package sizes";

    if (!good_signature(keyring, package))
        return "signature verification failed";

    char manifest[MAX_MANIFEST], canonical[MAX_MANIFEST], digest[65], mode[16], abi[32];
    char version[10];
    memcpy(manifest, package->manifest, package->manifest_size);
    manifest[package->manifest_size] = 0;
    if (sscanf(manifest, "%31[a-z0-9-]\nid=%63[A-Za-z0-9._-]\nversion=%9[0-9]\nmode=%15[a-z]\nsha256=%64[0-9a-f]",
               abi, out->id, version, mode, digest) != 5)
        return "invalid manifest";
    out->version = (unsigned int)strtoul(version, NULL, 10);
    out->privilege = !strcmp(mode, "privilege");
    int allowed = lane == PACKAGE_ENFORCEMENT ?
        !strcmp(abi, "kernox-ktls-policy-v1") && !strcmp(mode, "enforce") && !strcmp(out->id, "ktls-scope") :
        !strcmp(abi, "kernox-ktls-v1") && (out->privilege || !strcmp(mode, "telemetry"));
    int length = snprintf(canonical, sizeof(canonical),
                          "%s\nid=%s\nversion=%u\nmode=%s\nsha256=%s\n",
                          abi, out->id, out->version, mode, digest);
    if (!out->version || !allowed ||
        strlen(digest) != 64 || length != (int)package->manifest_size ||
        memcmp(canonical, manifest, package->manifest_size))
        return "unsupported mode or noncanonical manifest";

    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int size;
    if (EVP_Digest(package->object, package->object_size, hash, &size, EVP_sha256(), NULL) != 1 ||
        size != 32)
        return "SHA-256 calculation failed";
    char actual[65];
    for (size_t i = 0; i < size; ++i)
        snprintf(actual + 2 * i, 3, "%02x", (unsigned int)hash[i]);
    return strcmp(actual, digest) ? "sensor digest mismatch" : NULL;
}

int read_verified_package(const char *key_path, const char *directory, enum package_lane lane,
                          struct package *package, struct detection *detection)
{
    int keyring = open_keyring(key_path);
    if (keyring < 0) {
        fputs("Cannot snapshot trusted public keyring\n", stderr);
        return 1;
    }
    const char *error = read_package(directory, package) ? "missing or invalid package member" :
        verify_package(keyring, package, lane, detection);
    close(keyring);
    if (error)
        fprintf(stderr, "Package rejected: %s\n", error);
    return error != NULL;
}
