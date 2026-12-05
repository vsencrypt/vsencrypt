#include "crypto_util.h"

#if defined(_WIN32) || defined(_WIN64)
#include <io.h>
#else
#include <unistd.h>
#endif

int vse_flush_and_sync_output(FILE *fp)
{
    if (fp == NULL)
    {
        return 0;
    }

    if (fflush(fp) != 0)
    {
        return -1;
    }

#if defined(_WIN32) || defined(_WIN64)
    if (_commit(_fileno(fp)) != 0)
    {
        return -1;
    }
#else
    if (fsync(fileno(fp)) != 0)
    {
        return -1;
    }
#endif

    return 0;
}

void vse_secure_zero(void *buf, size_t nbytes)
{
    volatile uint8_t *p = (volatile uint8_t *)buf;

    if (buf == NULL)
    {
        return;
    }

    while (nbytes > 0)
    {
        *p++ = 0;
        nbytes--;
    }
}

int vse_consttime_memcmp(const void *a, const void *b, size_t nbytes)
{
    const volatile uint8_t *pa = (const volatile uint8_t *)a;
    const volatile uint8_t *pb = (const volatile uint8_t *)b;
    uint8_t diff = 0;
    size_t i;

    if (a == NULL || b == NULL)
    {
        return 1;
    }

    for (i = 0; i < nbytes; i++)
    {
        diff |= (uint8_t)(pa[i] ^ pb[i]);
    }

    return diff == 0 ? 0 : 1;
}

void vse_put_le32(uint8_t *out, uint32_t value)
{
    out[0] = (uint8_t)(value & 0xff);
    out[1] = (uint8_t)((value >> 8) & 0xff);
    out[2] = (uint8_t)((value >> 16) & 0xff);
    out[3] = (uint8_t)((value >> 24) & 0xff);
}

uint32_t vse_get_le32(const uint8_t *in)
{
    return ((uint32_t)in[0]) |
           ((uint32_t)in[1] << 8) |
           ((uint32_t)in[2] << 16) |
           ((uint32_t)in[3] << 24);
}
