#ifndef KERNOX_PREVENTION_ALLOWLIST_H
#define KERNOX_PREVENTION_ALLOWLIST_H

#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "scope_profiles.h"

#define PREVENTION_CONFIG "/etc/kernox"
#define PREVENTION_ALLOWLIST "prevention.allow"
#define FEATURE_ENTRY(name, first, second, third, fourth) name,
static const char *const prevention_ids[] = {
    "afalg-deny", KERNOX_SCOPED_PROFILES(FEATURE_ENTRY)
};
#undef FEATURE_ENTRY

static inline int prevention_known(const char *id)
{
    for (size_t i = 0; i < sizeof(prevention_ids) / sizeof(*prevention_ids); ++i)
        if (!strcmp(id, prevention_ids[i]))
            return 1;
    return 0;
}

static inline int prevention_authorized(const char *directory, const char *id)
{
    int dir = open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dir < 0)
        return 0;
    struct stat info;
    int fd = -1;
    if (!fstat(dir, &info) && info.st_uid == 0 && !(info.st_mode & 022))
        fd = openat(dir, PREVENTION_ALLOWLIST, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    close(dir);
    if (fd < 0)
        return 0;
    char limits[1024];
    ssize_t count = -1;
    if (!fstat(fd, &info) && S_ISREG(info.st_mode) && !info.st_uid && !(info.st_mode & 022) &&
        info.st_size > 0 && info.st_size < (off_t)sizeof(limits))
        count = read(fd, limits, sizeof(limits));
    close(fd);
    if (count <= 0 || count >= (ssize_t)sizeof(limits) || limits[count - 1] != '\n' ||
        memchr(limits, 0, (size_t)count))
        return 0;
    limits[count] = '\0';
    char *save;
    for (char *line = strtok_r(limits, "\n", &save); line; line = strtok_r(NULL, "\n", &save))
        if (!strcmp(line, id))
            return 1;
    return 0;
}
#endif
