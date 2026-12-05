#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include "crypto_random.h"

#if defined(_WIN32) || defined(_WIN64)
#include <windows.h>
#include <bcrypt.h>
#if defined(_MSC_VER)
#pragma comment(lib, "bcrypt.lib")
#endif
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || \
    defined(__NetBSD__) || defined(__DragonFly__)
#include <stdlib.h>
#elif defined(__linux__) || defined(__linux)
#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>
#else
#error "crypto_random: unsupported platform"
#endif

#if defined(__linux__) || defined(__linux)
static int vse_random_from_urandom(void *buf, size_t nbytes)
{
    uint8_t *p = (uint8_t *)buf;
    size_t done = 0;
    int fd;

    fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0)
    {
        return -1;
    }

    while (done < nbytes)
    {
        ssize_t n = read(fd, p + done, nbytes - done);
        if (n < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            close(fd);
            return -1;
        }
        if (n == 0)
        {
            close(fd);
            return -1;
        }
        done += (size_t)n;
    }

    close(fd);
    return 0;
}
#endif

int crypto_random(void *buf, size_t nbytes)
{
    if (buf == NULL)
    {
        return -1;
    }

    if (nbytes == 0)
    {
        return 0;
    }

#if defined(_WIN32) || defined(_WIN64)
    {
        NTSTATUS status;
        if (nbytes > (size_t)ULONG_MAX)
        {
            return -1;
        }
        status = BCryptGenRandom(NULL, (PUCHAR)buf, (ULONG)nbytes,
                                 BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        return BCRYPT_SUCCESS(status) ? 0 : -1;
    }
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || \
    defined(__NetBSD__) || defined(__DragonFly__)
    arc4random_buf(buf, nbytes);
    return 0;
#elif defined(__linux__) || defined(__linux)
    {
#ifdef SYS_getrandom
        uint8_t *p = (uint8_t *)buf;
        size_t done = 0;

        while (done < nbytes)
        {
            long n = syscall(SYS_getrandom, p + done, nbytes - done, 0);
            if (n < 0)
            {
                if (errno == EINTR)
                {
                    continue;
                }
                break;
            }
            if (n == 0)
            {
                break;
            }
            done += (size_t)n;
        }
        if (done == nbytes)
        {
            return 0;
        }
#endif
        return vse_random_from_urandom(buf, nbytes);
    }
#else
    (void)buf;
    (void)nbytes;
    return -1;
#endif
}
