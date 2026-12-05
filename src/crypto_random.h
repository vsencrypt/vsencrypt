#ifndef CRYPTO_RANDOM_E61CEB7E_6B01_4C44_ACF6_FAF340C4876C_H
#define CRYPTO_RANDOM_E61CEB7E_6B01_4C44_ACF6_FAF340C4876C_H

#include <stdlib.h>

/*
 * Fill the buffer with cryptographically secure random bytes.
 *
 * Return 0 on success and -1 on failure. The caller must stop on failure.
 */
int crypto_random(void *buf, size_t nbytes);

#endif
