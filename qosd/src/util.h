#pragma once

#include <stddef.h>
#include <string.h>

static inline void safe_copy(char *dst, const char *src, size_t max)
{
    if (!dst || max == 0)
        return;

    if (!src)
        src = "";

    if (max == 1) {
        dst[0] = '\0';
        return;
    }

    strncpy(dst, src, max - 1);
    dst[max - 1] = '\0';
}
