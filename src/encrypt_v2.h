#ifndef ENCRYPT_V2_8E4C1A7D_3F62_4B09_9D51_6A2C8E0F4B77_H
#define ENCRYPT_V2_8E4C1A7D_3F62_4B09_9D51_6A2C8E0F4B77_H

#include <stddef.h>
#include <stdint.h>
#include "vse.h"
#include "aes/aes.h"
#include "chacha/chacha.h"
#include "salsa20/salsa20.h"

#define V2_LABEL_MAC_KEY "vsencrypt-v2/mac-key"

/* Derive the Argon2id master key from the password and the header salt. */
int vse_gen_key_v2(const char *password, size_t password_nbytes,
                   const vse_header_v2_t *header,
                   uint8_t *key, size_t key_nbytes);

/* Derive one 32-byte subkey with BLAKE2b keyed mode. */
int vse_kdf32(const uint8_t *master_key, const char *label,
              const uint8_t *context, size_t context_nbytes,
              uint8_t out[V2_SUBKEY_LEN]);

void vse_header_v2_serialize(const vse_header_v2_t *header,
                             uint8_t out[V2_HEADER_LEN]);
void vse_header_v2_deserialize(const uint8_t in[V2_HEADER_LEN],
                               vse_header_v2_t *header);

/* Return 0 when the header fields are valid, or an error code. */
int vse_validate_header_v2(const vse_header_v2_t *header);

/* Set up the cipher contexts with domain-separated keys and nonces. */
int vse_setup_cipher_v2(salsa20_ctx_t *salsa20,
                        chacha_ctx_t *chacha,
                        aes_ctx_t *aes,
                        const uint8_t *nonce, size_t nonce_nbytes,
                        const uint8_t *master_key);

int vse_encrypt_file_v2(int cipher,
                        const char *password, size_t password_nbytes,
                        const char *infile, const char *outfile);

#endif
