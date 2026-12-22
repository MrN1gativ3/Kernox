#include <assert.h>
#include "policy.h"

int main(void)
{
    assert(!ktls_scope_name("", KTLS_TEST_PREFIX));
    assert(!ktls_scope_name("kernox-lsm-test-", KTLS_TEST_PREFIX));
    assert(!ktls_scope_name("kernox-lsm-test-../other", KTLS_TEST_PREFIX));
    assert(!ktls_scope_name("user.slice", KTLS_TEST_PREFIX));
    assert(ktls_scope_name("kernox-lsm-test-vm1", KTLS_TEST_PREFIX));
    assert(!ktls_scope_name("kernox-lsm-test-vm1", KTLS_PROTECT_PREFIX));
    assert(!ktls_scope_name("kernox-protect-test/other", KTLS_PROTECT_PREFIX));
    assert(ktls_scope_name("kernox-protect-test", KTLS_PROTECT_PREFIX));

    assert(ktls_policy_decision(-EPERM, KTLS_SOL_TLS, 1, 1) == -EPERM);
    assert(ktls_policy_decision(-EOPNOTSUPP, 6, 0, 0) == -EOPNOTSUPP);
    assert(ktls_policy_decision(0, 6, 1, 0) == 0);
    assert(ktls_policy_decision(0, KTLS_SOL_TLS, 0, 0) == 0);
    assert(ktls_policy_decision(0, KTLS_SOL_TLS, -EIO, 0) == 0);
    assert(ktls_policy_decision(0, KTLS_SOL_TLS, 1, 1) == 0);
    assert(ktls_policy_decision(0, KTLS_SOL_TLS, 1, 0) == -EACCES);
    assert(ktls_policy_decision(0, KTLS_SOL_TLS, 1, -ENOENT) == -EACCES);
    /* The deny-only object always passes zero for approved. */
    assert(ktls_policy_decision(-EPERM, KTLS_SOL_TLS, 1, 0) == -EPERM);
    assert(ktls_policy_decision(0, KTLS_SOL_TLS, 1, 0) == -EACCES);
    return 0;
}
