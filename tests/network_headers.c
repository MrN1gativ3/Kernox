#include <assert.h>
#include <string.h>

#include "network_headers.h"

int main(void)
{
    unsigned char frame[80] = {0};
    assert(network_classify(frame, 13) == NETWORK_OTHER);

    frame[12] = 0x08;
    frame[14] = 0x45;
    frame[23] = 6;
    assert(network_classify(frame, sizeof(frame)) == NETWORK_IPV4_TCP);
    frame[14] = 0x46;
    assert(network_classify(frame, sizeof(frame)) == (NETWORK_IPV4_TCP | NETWORK_IP_OPTIONS));
    assert(network_classify(frame, 37) == NETWORK_OTHER);
    frame[23] = 17;
    assert(network_classify(frame, sizeof(frame)) == (NETWORK_IPV4_UDP | NETWORK_IP_OPTIONS));
    frame[14] = 0x44;
    assert(network_classify(frame, sizeof(frame)) == NETWORK_OTHER);
    frame[14] = 0x45;
    frame[23] = 1;
    assert(network_classify(frame, sizeof(frame)) == NETWORK_OTHER);

    memset(frame, 0, sizeof(frame));
    frame[12] = 0x86;
    frame[13] = 0xdd;
    frame[14] = 0x60;
    frame[20] = 6;
    assert(network_classify(frame, sizeof(frame)) == NETWORK_IPV6_TCP);
    frame[20] = 17;
    assert(network_classify(frame, sizeof(frame)) == NETWORK_IPV6_UDP);
    assert(network_classify(frame, 53) == NETWORK_OTHER);
    frame[20] = 44;
    assert(network_classify(frame, sizeof(frame)) == NETWORK_OTHER);

    memset(frame, 0, sizeof(frame));
    frame[12] = 0x88;
    frame[13] = 0xa8;
    frame[16] = 0x81;
    frame[20] = 0x08;
    frame[22] = 0x45;
    frame[31] = 17;
    assert(network_classify(frame, sizeof(frame)) == NETWORK_IPV4_UDP);
    assert(network_classify(frame, 21) == NETWORK_OTHER);
    return 0;
}
