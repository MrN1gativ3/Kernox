#include <assert.h>
#include "kasan_match.h"

int main(void)
{
    assert(kasan_matches(1, 1, 8, 0, 1, 8, 0));
    assert(kasan_matches(1, 1, 80, 1, 1, 80, 1));
    assert(kasan_matches(1, 1, 4, 0, 1, 4, 0));
    assert(!kasan_matches(0, 1, 8, 0, 1, 8, 0));
    assert(!kasan_matches(1, 0, 8, 0, 1, 8, 0));
    assert(!kasan_matches(1, 1, 4, 0, 1, 8, 0));
    assert(!kasan_matches(1, 1, 8, 1, 1, 8, 0));
    assert(!kasan_matches(1, 1, 8, 0, 0, 8, 0));
    return 0;
}
