#ifndef CRYPTO_UTIL_5C9F2D4E_6B1A_4C07_9E3A_2F8B1D0C7A44_H
#define CRYPTO_UTIL_5C9F2D4E_6B1A_4C07_9E3A_2F8B1D0C7A44_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* Overwrite a buffer with zeros. The compiler does not remove the writes. */
void vse_secure_zero(void *buf, size_t nbytes);

/* Compare two buffers in constant time. Return 0 when equal, 1 otherwise. */
int vse_consttime_memcmp(const void *a, const void *b, size_t nbytes);

/*
 * Flush and sync an output stream to stable storage.
 * Return 0 on success, -1 on failure.
 */
int vse_flush_and_sync_output(FILE *fp);

/* Little-endian 32-bit helpers for the on-disk header. */
void vse_put_le32(uint8_t *out, uint32_t value);
uint32_t vse_get_le32(const uint8_t *in);

#endif
