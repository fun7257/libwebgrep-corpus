#include "core.h"
const char *wg_marker = "WALK_TREE_NEEDLE";
size_t wg_walk_score(const char *buf, size_t len) {
    size_t s = 0;
    for (size_t i = 0; i < len; ++i) s += (unsigned char)buf[i];
    return s;
}
