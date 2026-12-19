#include <assert.h>
#include "policy.h"

int main(void)
{
    assert(!ktls_test_scope_name(""));
    assert(!ktls_test_scope_name("kernox-lsm-test-"));
    assert(!ktls_test_scope_name("kernox-lsm-test-../other"));
    assert(!ktls_test_scope_name("user.slice"));
    assert(ktls_test_scope_name("kernox-lsm-test-vm1"));

    assert(ktls_policy_decision(-EPERM, KTLS_SOL_TLS, 1, 1) == -EPERM);
    assert(ktls_policy_decision(-EOPNOTSUPP, 6, 0, 0) == -EOPNOTSUPP);
    assert(ktls_policy_decision(0, 6, 1, 0) == 0);
    assert(ktls_policy_decision(0, KTLS_SOL_TLS, 0, 0) == 0);
    assert(ktls_policy_decision(0, KTLS_SOL_TLS, -EIO, 0) == 0);
    assert(ktls_policy_decision(0, KTLS_SOL_TLS, 1, 1) == 0);
    assert(ktls_policy_decision(0, KTLS_SOL_TLS, 1, 0) == -EACCES);
    assert(ktls_policy_decision(0, KTLS_SOL_TLS, 1, -ENOENT) == -EACCES);
    return 0;
}
