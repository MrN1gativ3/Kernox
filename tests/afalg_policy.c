#include <assert.h>
#include <sys/socket.h>

#include "afalg_policy.h"

int main(void)
{
    assert(AF_ALG == KERNOX_AF_ALG);
    assert(afalg_policy_decision(0, AF_ALG, 0, 1) == -EACCES);
    assert(afalg_policy_decision(-EPERM, AF_ALG, 0, 1) == -EPERM);
    assert(afalg_policy_decision(0, AF_ALG, 0, 0) == 0);
    assert(afalg_policy_decision(0, AF_ALG, 0, -EIO) == 0);
    assert(afalg_policy_decision(0, AF_ALG, 1, 1) == 0);
    assert(afalg_policy_decision(0, AF_INET, 0, 1) == 0);
    assert(afalg_policy_decision(0, AF_INET6, 0, 1) == 0);
    assert(afalg_policy_decision(0, AF_UNIX, 0, 1) == 0);
    return 0;
}
