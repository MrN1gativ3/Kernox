#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "fault_signature.h"

#ifdef FAULT_SIGNATURE
static void check_profile(void)
{
    struct fault_signature rule = FAULT_SIGNATURE;
    FILE *symbols = tmpfile();
    assert(symbols);
    __u64 stack[FAULT_STACK] = {0x80};
    for (unsigned int i = 0; i < rule.symbols; ++i) {
        unsigned int base = 0x1000 + i * 0x100;
        fprintf(symbols, "%x t %s\n%x t unrelated\n", base, rule.names[i], base + 0x80);
        stack[i + 1] = base + 1;
    }
    rewind(symbols);
    assert(fault_resolve(symbols, &rule) == 0);
    fclose(symbols);

    unsigned int count = rule.symbols + 1;
    assert(fault_matches(&rule, stack, count));
    assert(!fault_matches(&rule, stack, count - 1));
    __u64 exact = stack[2];
    stack[2] = stack[3];
    assert(!fault_matches(&rule, stack, count));
    stack[2] = exact;
    stack[1] = 0x1080;
    assert(!fault_matches(&rule, stack, count));
}
#endif

int main(void)
{
    struct fault_signature rule = {
        .address = 0,
        .symbols = 3,
        .names = {"fault_site", "caller", "parent"},
    };
    FILE *symbols = tmpfile();
    assert(symbols);
    fputs("0000000000000100 t fault_site.isra.0\n"
          "0000000000000140 t next\n"
          "0000000000000200 T caller\n"
          "0000000000000240 t next\n"
          "0000000000000300 T parent\n"
          "0000000000000340 t next\n"
          "0000000000000400 t caller [module]\n", symbols);
    rewind(symbols);
    assert(fault_resolve(symbols, &rule) == 0);
    assert(fault_in_symbol(&rule, 0, 0x101));
    assert(!fault_in_symbol(&rule, 0, 0x140));
    assert(!fault_in_symbol(&rule, 1, 0x401));

    __u64 exact[FAULT_STACK] = {0x900, 0x100, 0x201, 0x301};
    __u64 unrelated[FAULT_STACK] = {0x900, 0x100, 0x234, 0x341};
    __u64 wrong_order[FAULT_STACK] = {0x900, 0x100, 0x301, 0x201};
    __u64 split[FAULT_STACK] = {0x100, 0x800, 0x201, 0x301};
    assert(fault_matches(&rule, exact, 4));
    assert(!fault_matches(&rule, exact, 3));
    assert(!fault_matches(&rule, unrelated, 4));
    assert(!fault_matches(&rule, wrong_order, 4));
    assert(!fault_matches(&rule, split, 4));

    strcpy(rule.names[1], "missing");
    rewind(symbols);
    assert(fault_resolve(symbols, &rule) != 0);
    fclose(symbols);
#ifdef FAULT_SIGNATURE
    check_profile();
#endif
}
