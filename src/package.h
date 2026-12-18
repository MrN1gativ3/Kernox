#ifndef KERNOX_PACKAGE_H
#define KERNOX_PACKAGE_H

#include <stddef.h>
#include <stdint.h>

enum { MAX_BATCH = 8, MAX_ACTIVE = 16, MAX_MANIFEST = 512,
       MAX_SIGNATURE = 8192, MAX_OBJECT = 128 * 1024 };

struct package {
    uint32_t manifest_size, signature_size, object_size;
    unsigned char manifest[MAX_MANIFEST];
    unsigned char signature[MAX_SIGNATURE];
    unsigned char object[MAX_OBJECT];
};

struct detection {
    char id[64];
    unsigned int version;
    int privilege;
};

int read_package(const char *directory, struct package *package);
int open_keyring(const char *path);
const char *verify_package(int keyring, const struct package *package, struct detection *out);

#endif
