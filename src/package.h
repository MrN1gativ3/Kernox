#ifndef KERNOX_PACKAGE_H
#define KERNOX_PACKAGE_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "alert_text.h"

enum { MAX_ACTIVE = 16, MAX_BATCH = MAX_ACTIVE, MAX_MANIFEST = 512,
       MAX_LEGACY_SIGNATURE = 8192, MAX_ATTESTATION = 64 * 1024,
       MAX_CATALOG = 2048, MAX_OBJECT = 128 * 1024 };
enum package_lane { PACKAGE_ALERT, PACKAGE_ENFORCEMENT };

struct package {
    uint32_t manifest_size, signature_size, catalog_size, object_size;
    int attested;
    unsigned char manifest[MAX_MANIFEST];
    unsigned char signature[MAX_ATTESTATION];
    unsigned char catalog[MAX_CATALOG];
    unsigned char object[MAX_OBJECT];
};

struct detection {
    char id[64];
    unsigned int version;
    int privilege;
    int generic_alert;
    int fault_alert;
    char digest[65];
    struct alert_text text;
};

int read_package(const char *directory, struct package *package);
int open_keyring(const char *path);
const char *verify_package(int keyring, const struct package *package,
                           enum package_lane lane, struct detection *out);
int read_verified_package(const char *key_path, const char *directory, enum package_lane lane,
                          struct package *package, struct detection *detection);
void print_package_identity(FILE *out, const struct detection *detection);
struct alert_text package_alert_text(const struct detection *detection);
const char *package_mode(const struct detection *detection);

#endif
