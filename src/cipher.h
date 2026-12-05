#ifndef VSE_CIPHER_2B7E1C4A_8D3F_4A91_B6C5_0E7D2F9A1C33_H
#define VSE_CIPHER_2B7E1C4A_8D3F_4A91_B6C5_0E7D2F9A1C33_H

#include <stdint.h>
#include "aes/aes.h"
#include "chacha/chacha.h"
#include "salsa20/salsa20.h"

/* Return 1 when the cipher id is supported, 0 otherwise. */
int vse_cipher_is_valid(int cipher);

/*
 * XOR the buffer with the selected cipher stream.
 * The cipher contexts must be set up before this call.
 */
int vse_block_xcrypt(int cipher,
                     salsa20_ctx_t *salsa20,
                     chacha_ctx_t *chacha,
                     aes_ctx_t *aes,
                     uint8_t *buf,
                     uint32_t buf_nbytes);

#endif
