#include <ctype.h>
#include <stdio.h>
#include <string.h>

#include "fault_signature.h"

static int same_symbol(const char *wanted, const char *name)
{
    size_t size = strlen(wanted);
    if (strncmp(wanted, name, size))
        return 0;
    const char *suffix = name + size;
    if (!*suffix)
        return 1;
    const char *digits = NULL;
    if (!strncmp(suffix, ".isra.", 6) || !strncmp(suffix, ".part.", 6))
        digits = suffix + 6;
    else if (!strncmp(suffix, ".constprop.", 11))
        digits = suffix + 11;
    return digits && *digits && !digits[strspn(digits, "0123456789")];
}

int fault_resolve(FILE *symbols, struct fault_signature *rule)
{
    if (rule->symbols < 3 || rule->symbols > FAULT_SYMBOLS || rule->address >= 4096 ||
        rule->reserved)
        return -1;
    for (unsigned int i = 0; i < rule->symbols; ++i) {
        size_t length = strnlen(rule->names[i], sizeof(rule->names[i]));
        if (!length || length == sizeof(rule->names[i]) ||
            strspn(rule->names[i], "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_") != length)
            return -1;
    }
    memset(rule->ranges, 0, sizeof(rule->ranges));
    unsigned int used[FAULT_SYMBOLS] = {0};
    unsigned int aliases = 0;
    unsigned long long start = 0;
    char line[512];
    while (fgets(line, sizeof(line), symbols)) {
        unsigned long long address;
        char type, name[128], module;
        if (sscanf(line, "%llx %c %127s %c", &address, &type, name, &module) != 3 ||
            !address || tolower((unsigned char)type) != 't')
            continue;
        if (address < start)
            return -1;
        if (address > start) {
            for (unsigned int i = 0; i < rule->symbols; ++i) {
                if (!(aliases & (1U << i)))
                    continue;
                if (used[i] == FAULT_RANGES || address - start > 128 * 1024)
                    return -1;
                rule->ranges[i][used[i]++] = (struct fault_range){start, address};
            }
            start = address;
            aliases = 0;
        }
        for (unsigned int i = 0; i < rule->symbols; ++i)
            if (same_symbol(rule->names[i], name))
                aliases |= 1U << i;
    }
    if (ferror(symbols) || aliases)
        return -1;
    for (unsigned int i = 0; i < rule->symbols; ++i)
        if (!used[i])
            return -1;
    return 0;
}
