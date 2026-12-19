#ifndef KERNOX_KASAN_MATCH_H
#define KERNOX_KASAN_MATCH_H

static inline int kasan_matches(unsigned int outer, unsigned int inner,
                                unsigned long size, int write, int reported,
                                unsigned long expected_size, int expected_write)
{
    return outer && inner && reported && size == expected_size && write == expected_write;
}

#endif
