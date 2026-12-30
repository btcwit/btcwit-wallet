#pragma once
#include "DTypes.h"

// Strict decimal fields from wire headers/cache files: no signs, junk, or wrapping.
static inline DBool DClientParseUnsigned(const char* s, DInt32 len, DUInt64 maxValue, DUInt64* out)
{
    if (s == NULL || len <= 0 || out == NULL) return false;
    DUInt64 v = 0;
    for (DInt32 i = 0; i < len; ++i)
    {
        if (s[i] < '0' || s[i] > '9') return false;
        DUInt64 digit = (DUInt64)(s[i] - '0');
        if (v > maxValue / 10 || (v == maxValue / 10 && digit > maxValue % 10)) return false;
        v = v * 10 + digit;
    }
    *out = v;
    return true;
}

static inline DBool DClientChunkSize(const DByte* p, DInt32 len, DInt64* out)
{
    DInt32 i = 0;
    DInt64 v = 0;
    while (i < len)
    {
        DByte ch = p[i];
        DInt32 d = (ch >= '0' && ch <= '9')   ? ch - '0'
                   : (ch >= 'a' && ch <= 'f') ? ch - 'a' + 10
                   : (ch >= 'A' && ch <= 'F') ? ch - 'A' + 10
                                              : -1;
        if (d < 0) break;
        if (v > (0x7FFFFFFF - 2 - d) / 16) return false;
        v = v * 16 + d;
        i++;
    }
    if (i == 0) return false;
    while (i < len && (p[i] == ' ' || p[i] == '\t'))
        i++;
    if (i < len && p[i] != ';') return false;
    *out = v;
    return true;
}

static inline DInt32 DClientChunkTrailerSize(const DByte* p, DInt32 len)
{
    if (len >= 2 && p[0] == '\r' && p[1] == '\n') return 2;
    for (DInt32 i = 0; i <= len - 4; ++i)
        if (p[i] == '\r' && p[i + 1] == '\n' && p[i + 2] == '\r' && p[i + 3] == '\n') return i + 4;
    return -1;
}
