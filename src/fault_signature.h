#ifndef KERNOX_FAULT_SIGNATURE_H
#define KERNOX_FAULT_SIGNATURE_H

#include <linux/types.h>

enum { FAULT_SYMBOLS = 5, FAULT_RANGES = 8, FAULT_STACK = 32 };

struct fault_range {
    __u64 start, end;
};

/* Names and address are signed. The loader fills only the running kernel's ranges. */
struct fault_signature {
    __u64 address;
    __u32 symbols, reserved;
    char names[FAULT_SYMBOLS][64];
    struct fault_range ranges[FAULT_SYMBOLS][FAULT_RANGES];
};

static inline int fault_in_symbol(const volatile struct fault_signature *rule,
                                  unsigned int symbol, __u64 ip)
{
    for (unsigned int slot = 0; slot < FAULT_RANGES; ++slot) {
        __u64 start = rule->ranges[symbol][slot].start;
        if (start && ip >= start && ip < rule->ranges[symbol][slot].end)
            return 1;
    }
    return 0;
}

static inline int fault_matches(const volatile struct fault_signature *rule,
                                const __u64 stack[FAULT_STACK], unsigned int count)
{
    unsigned int symbol = 0;
    for (unsigned int frame = 0; frame < FAULT_STACK && frame < count; ++frame) {
        if (!fault_in_symbol(rule, symbol, stack[frame])) {
            if (symbol)
                return 0;
            continue;
        }
        if (++symbol == rule->symbols)
            return 1;
        if (symbol >= FAULT_SYMBOLS)
            return 0;
    }
    return 0;
}

#ifndef __BPF__
#include <stdio.h>
int fault_resolve(FILE *symbols, struct fault_signature *rule);
#endif
#endif
