#include <stdlib.h>
#include "ktls.h"

int main(void)
{
    if (!ktls_configuration_attempt(282, TLS_TX) ||
        !ktls_configuration_attempt(282, TLS_RX) ||
        ktls_configuration_attempt(281, TLS_TX) ||
        ktls_configuration_attempt(283, TLS_RX) ||
        ktls_configuration_attempt(282, 0) ||
        ktls_configuration_attempt(282, TLS_TX_ZEROCOPY_RO))
        return EXIT_FAILURE;
    const __u64 seen = 100;
    if (!ktls_privilege_transition(1000, 0, seen, seen + KTLS_PRIVILEGE_WINDOW_NS) ||
        ktls_privilege_transition(1000, 0, seen, seen + KTLS_PRIVILEGE_WINDOW_NS + 1) ||
        ktls_privilege_transition(1000, 0, 0, seen) ||
        ktls_privilege_transition(1000, 0, seen, seen - 1) ||
        ktls_privilege_transition(0, 0, seen, seen) ||
        ktls_privilege_transition(1000, 1001, seen, seen) ||
        ktls_privilege_transition(0, 1000, seen, seen))
        return EXIT_FAILURE;
    return EXIT_SUCCESS;
}
