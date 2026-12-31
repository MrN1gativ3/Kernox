#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>

#include "report.h"
#include "daemon.h"
#include "package.h"
#include "version.h"

static void print_json_string(const char *value)
{
    putchar('"');
    for (const unsigned char *p = (const unsigned char *)value; *p; ++p) {
        if (*p == '"' || *p == '\\')
            putchar('\\');
        if (*p < 32 || *p >= 127)
            printf("\\u%04x", (unsigned int)*p);
        else
            putchar(*p);
    }
    putchar('"');
}

enum { SHA256_BYTES = 32, SHA256_HEX = 2 * SHA256_BYTES };

static int file_sha256(const char *path, unsigned char digest[SHA256_BYTES])
{
    /* Nonblocking open avoids waiting on a FIFO before checking its type. */
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0)
        return -errno;

    struct stat before, after;
    EVP_MD_CTX *hash = NULL;
    int error;
    if (fstat(fd, &before) < 0) {
        error = -errno;
        goto cleanup;
    }
    if (!S_ISREG(before.st_mode)) {
        error = -EINVAL;
        goto cleanup;
    }

    error = -EIO;
    hash = EVP_MD_CTX_new();
    if (!hash || EVP_DigestInit_ex(hash, EVP_sha256(), NULL) != 1)
        goto cleanup;

    unsigned char buffer[16384];
    off_t remaining = before.st_size;
    for (;;) {
        ssize_t count = read(fd, buffer, sizeof(buffer));
        if (count < 0) {
            if (errno == EINTR)
                continue;
            error = -errno;
            goto cleanup;
        }
        if (!count)
            break;
        if (count > remaining) {
            error = -EAGAIN;
            goto cleanup;
        }
        remaining -= count;
        if (EVP_DigestUpdate(hash, buffer, (size_t)count) != 1)
            goto cleanup;
    }

    /* Compare the path again to catch ordinary edits and replacements during the read. */
    if (lstat(path, &after) < 0) {
        error = -errno;
        goto cleanup;
    }
    if (remaining || before.st_dev != after.st_dev || before.st_ino != after.st_ino ||
        before.st_size != after.st_size ||
        before.st_mtim.tv_sec != after.st_mtim.tv_sec ||
        before.st_mtim.tv_nsec != after.st_mtim.tv_nsec ||
        before.st_ctim.tv_sec != after.st_ctim.tv_sec ||
        before.st_ctim.tv_nsec != after.st_ctim.tv_nsec) {
        error = -EAGAIN;
        goto cleanup;
    }

    unsigned char result[EVP_MAX_MD_SIZE];
    unsigned int size;
    if (EVP_DigestFinal_ex(hash, result, &size) == 1 && size == SHA256_BYTES) {
        memcpy(digest, result, SHA256_BYTES);
        error = 0;
    }

cleanup:
    EVP_MD_CTX_free(hash);
    if (close(fd) < 0 && error == 0)
        error = -errno;
    return error;
}

static int integrity(const char *expected, const char *path)
{
    if (strlen(expected) != SHA256_HEX ||
        strspn(expected, "0123456789abcdefABCDEF") != SHA256_HEX) {
        fputs("Expected SHA-256 must contain exactly 64 hexadecimal characters\n", stderr);
        return 2;
    }

    unsigned char digest[SHA256_BYTES];
    int error = file_sha256(path, digest);
    if (error) {
        fprintf(stderr, "Integrity check failed: %s\n",
                error == -EAGAIN ? "file changed or could not be read consistently" : strerror(-error));
        return 1;
    }

    char observed[SHA256_HEX + 1];
    for (size_t i = 0; i < SHA256_BYTES; ++i)
        snprintf(observed + 2 * i, 3, "%02x", (unsigned int)digest[i]);

    int mismatch = strcasecmp(expected, observed) != 0;
    printf("{\"event\":\"file_integrity_check\",\"classification\":\"%s\",\"status\":\"%s\",\"path\":",
           mismatch ? "alert" : "telemetry", mismatch ? "mismatch" : "match");
    print_json_string(path);
    printf(",\"expected_sha256\":\"%s\",\"observed_sha256\":\"%s\"}\n", expected, observed);
    if (fflush(stdout) == EOF || ferror(stdout)) {
        fputs("Integrity check failed: cannot write result\n", stderr);
        return 1;
    }
    return mismatch ? 3 : 0;
}

static int exposure(const char *ubuntu_release, const char *ubuntu_source)
{
    struct utsname host;
    if (uname(&host) < 0) {
        perror("uname");
        return 1;
    }

    printf("{\"cve\":\"" KTLS_CVE "\",\"assessment\":\"unknown\""
           ",\"runtime_attribution\":\"unavailable\",\"running_kernel\":");
    print_json_string(host.release);
    if (ubuntu_release) {
        printf(",\"ubuntu_source_assessment\":\"%s\""
               ",\"basis\":\"operator_supplied_ubuntu_source\""
               ",\"advisory_checked\":\"" DIRTY_WRAP_ADVISORY_CHECKED "\""
               ",\"ubuntu_release\":", ubuntu_source_assessment(ubuntu_release, ubuntu_source));
        print_json_string(ubuntu_release);
        printf(",\"ubuntu_source\":");
        print_json_string(ubuntu_source);
    }
    printf(",\"advisories\":{\"ubuntu\":\"" KTLS_UBUNTU
           "\",\"red_hat\":\"" KTLS_RED_HAT "\"}}\n");
    return fflush(stdout) == EOF ? 1 : 0;
}

static void usage(FILE *out)
{
    fputs("Usage:\n"
          "  kernox exposure " KTLS_CVE " [--ubuntu-source RELEASE SOURCE]\n"
          "  kernox verify-package ALERT_KEYRING PACKAGE_DIR [--identity]\n"
          "  kernox integrity --sha256 DIGEST PATH\n", out);
    daemon_usage(out);
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--version")) {
        puts("Kernox " KERNOX_VERSION);
        return 0;
    }
    if (argc == 2 && (!strcmp(argv[1], "--help") || !strcmp(argv[1], "-h"))) {
        usage(stdout);
        return 0;
    }
    if ((argc == 4 || (argc == 5 && !strcmp(argv[4], "--identity"))) &&
        !strcmp(argv[1], "verify-package")) {
        struct package package;
        struct detection detection;
        if (read_verified_package(argv[2], argv[3], PACKAGE_ALERT, &package, &detection))
            return 1;
        if (argc == 5)
            print_package_identity(stdout, &detection);
        else
            printf("Verified alert package %s v%u (%s)\n", detection.id, detection.version,
                   package_mode(&detection));
        return 0;
    }
    int daemon_status = daemon_command(argc, argv);
    if (daemon_status >= 0)
        return daemon_status;
    if (argc == 5 && !strcmp(argv[1], "integrity") && !strcmp(argv[2], "--sha256"))
        return integrity(argv[3], argv[4]);
    if (argc >= 3 && !strcmp(argv[1], "exposure") && !strcmp(argv[2], KTLS_CVE)) {
        if (argc == 3)
            return exposure(NULL, NULL);
        if (argc == 6 && !strcmp(argv[3], "--ubuntu-source") && *argv[4] && *argv[5])
            return exposure(argv[4], argv[5]);
    }

    usage(stderr);
    return 2;
}
