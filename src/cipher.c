#include "cipher.h"
#include "vse.h"

int vse_cipher_is_valid(int cipher)
{
    switch (cipher)
    {
    case CIPHER_SALSA20:
    case CIPHER_CHACHA20:
    case CIPHER_AES_256_CTR:
    case CIPHER_AES_256_CTR_CHACHA20:
    case CIPHER_CHACHA20_AES_256_CTR:
    case CIPHER_AES_256_CTR_SALSA20:
    case CIPHER_SALSA20_AES_256_CTR:
        return 1;
    default:
        return 0;
    }
}

int vse_block_xcrypt(int cipher,
                     salsa20_ctx_t *salsa20,
                     chacha_ctx_t *chacha,
                     aes_ctx_t *aes,
                     uint8_t *buf,
                     uint32_t buf_nbytes)
{
    int ret = 0;

    switch (cipher)
    {
    case CIPHER_SALSA20:
        salsa20_xcrypt_bytes(salsa20, buf, buf, buf_nbytes);
        break;
    case CIPHER_CHACHA20:
        chacha_xcrypt_bytes(chacha, buf, buf, buf_nbytes);
        break;
    case CIPHER_AES_256_CTR:
        AES_CTR_xcrypt_buffer(aes, buf, buf_nbytes);
        break;
    case CIPHER_AES_256_CTR_CHACHA20:
        AES_CTR_xcrypt_buffer(aes, buf, buf_nbytes);
        chacha_xcrypt_bytes(chacha, buf, buf, buf_nbytes);
        break;
    case CIPHER_CHACHA20_AES_256_CTR:
        chacha_xcrypt_bytes(chacha, buf, buf, buf_nbytes);
        AES_CTR_xcrypt_buffer(aes, buf, buf_nbytes);
        break;
    case CIPHER_AES_256_CTR_SALSA20:
        AES_CTR_xcrypt_buffer(aes, buf, buf_nbytes);
        salsa20_xcrypt_bytes(salsa20, buf, buf, buf_nbytes);
        break;
    case CIPHER_SALSA20_AES_256_CTR:
        salsa20_xcrypt_bytes(salsa20, buf, buf, buf_nbytes);
        AES_CTR_xcrypt_buffer(aes, buf, buf_nbytes);
        break;
    default:
        vse_print_error("Error: Invalid cipher %d\n", cipher);
        ret = ERR_ENCRYPT_V1_STREAM_CRYPT_INVALID_CIPHER;
        break;
    }

    return ret;
}
