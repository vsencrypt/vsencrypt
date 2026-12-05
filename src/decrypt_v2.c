#include <stdio.h>
#include <string.h>
#include <errno.h>
#include "decrypt_v2.h"
#include "encrypt_v2.h"
#include "cipher.h"
#include "crypto_util.h"
#include "argon2/src/blake2/blake2.h"

#define V2_BUF_SIZE 4096

static void vse_print_header_error_v2(int code)
{
    switch (code)
    {
    case ERR_DECRYPT_FILE_INVALID_VERSION:
        vse_print_error("Error: Invalid version in the version 2 header.\n");
        break;
    case ERR_DECRYPT_V2_INVALID_KDF:
        vse_print_error("Error: Unsupported key derivation function in the header.\n");
        break;
    case ERR_DECRYPT_V2_INVALID_CIPHER:
        vse_print_error("Error: Invalid cipher in the header.\n");
        break;
    case ERR_DECRYPT_V2_INVALID_PARAMS:
        vse_print_error("Error: Invalid Argon2 parameters in the header.\n");
        break;
    case ERR_DECRYPT_V2_INVALID_HEADER:
    default:
        vse_print_error("Error: Invalid version 2 header.\n");
        break;
    }
}

static int vse_verify_tag_v2(const vse_header_v2_t *header,
                             const uint8_t *header_bytes,
                             const uint8_t *mac_key,
                             FILE *fp_in)
{
    uint8_t tag[V2_TAG_LEN] = {0};
    uint8_t buf[V2_BUF_SIZE];
    size_t len;
    blake2b_state mac;
    int ret = 0;

    memset(&mac, 0, sizeof(mac));

    if (blake2b_init_key(&mac, V2_TAG_LEN, mac_key, V2_SUBKEY_LEN) != 0 ||
        blake2b_update(&mac, header_bytes, V2_HEADER_MAC_LEN) != 0)
    {
        vse_print_error("Error: Failed to start the MAC check.\n");
        ret = ERR_DECRYPT_V2_MAC_FAILED;
        goto cleanup;
    }

    while ((len = fread(buf, 1, sizeof(buf), fp_in)) > 0)
    {
        if (blake2b_update(&mac, buf, len) != 0)
        {
            vse_print_error("Error: Failed to update the MAC check.\n");
            ret = ERR_DECRYPT_V2_MAC_FAILED;
            goto cleanup;
        }
    }

    if (!feof(fp_in))
    {
        vse_print_error("Error: Failed to read the input file: %s\n",
                        strerror(errno));
        ret = ERR_DECRYPT_V2_FAILED_TO_READ_INFILE;
        goto cleanup;
    }

    if (blake2b_final(&mac, tag, V2_TAG_LEN) != 0)
    {
        vse_print_error("Error: Failed to finalize the MAC check.\n");
        ret = ERR_DECRYPT_V2_MAC_FAILED;
        goto cleanup;
    }

    if (vse_consttime_memcmp(tag, header->tag, V2_TAG_LEN) != 0)
    {
        vse_print_error("Error: Invalid password or corrupted file.\n");
        ret = ERR_DECRYPT_V2_INVALID_TAG;
        goto cleanup;
    }

cleanup:
    vse_secure_zero(tag, sizeof(tag));
    vse_secure_zero(&mac, sizeof(mac));
    return ret;
}

int vse_decrypt_file_v2(const char *password, size_t password_nbytes,
                        FILE *fp_in, FILE *fp_out)
{
    int ret = 0;
    uint8_t header_bytes[V2_HEADER_LEN];
    uint8_t master_key[V2_SUBKEY_LEN] = {0};
    uint8_t mac_key[V2_SUBKEY_LEN] = {0};
    uint8_t buf[V2_BUF_SIZE];
    size_t len;
    aes_ctx_t aes;
    chacha_ctx_t chacha;
    salsa20_ctx_t salsa20;
    vse_header_v2_t header;

    memset(header_bytes, 0, sizeof(header_bytes));
    memset(&aes, 0, sizeof(aes));
    memset(&chacha, 0, sizeof(chacha));
    memset(&salsa20, 0, sizeof(salsa20));
    memset(&header, 0, sizeof(header));

    if (fseek(fp_in, 0, SEEK_SET) != 0)
    {
        vse_print_error("Error: Failed to seek to the file header: %s\n",
                        strerror(errno));
        return ERR_DECRYPT_V2_FAIL_TO_SEEK;
    }

    if (fread(header_bytes, 1, V2_HEADER_LEN, fp_in) != V2_HEADER_LEN)
    {
        vse_print_error("Error: Failed to read the version 2 header.\n");
        return ERR_DECRYPT_V2_FAIL_TO_READ_FILE_HEADER;
    }

    vse_header_v2_deserialize(header_bytes, &header);
    ret = vse_validate_header_v2(&header);
    if (ret != 0)
    {
        vse_print_header_error_v2(ret);
        return ret;
    }

    if (vse_gen_key_v2(password, password_nbytes, &header,
                       master_key, sizeof(master_key)) != 0)
    {
        vse_print_error("Error: Failed to derive the master key.\n");
        ret = ERR_DECRYPT_V2_KDF_FAILED;
        goto cleanup;
    }

    if (vse_kdf32(master_key, V2_LABEL_MAC_KEY,
                  header.nonce, V2_NONCE_LEN, mac_key) != 0)
    {
        vse_print_error("Error: Failed to derive the MAC key.\n");
        ret = ERR_DECRYPT_V2_KDF_FAILED;
        goto cleanup;
    }

    ret = vse_verify_tag_v2(&header, header_bytes, mac_key, fp_in);
    if (ret != 0)
    {
        goto cleanup;
    }

    if (fseek(fp_in, V2_HEADER_LEN, SEEK_SET) != 0)
    {
        vse_print_error("Error: Failed to seek to the ciphertext: %s\n",
                        strerror(errno));
        ret = ERR_DECRYPT_V2_FAIL_TO_SEEK;
        goto cleanup;
    }

    if (vse_setup_cipher_v2(&salsa20, &chacha, &aes,
                            header.nonce, V2_NONCE_LEN, master_key) != 0)
    {
        vse_print_error("Error: Failed to set up the ciphers.\n");
        ret = ERR_DECRYPT_V2_KDF_FAILED;
        goto cleanup;
    }

    while ((len = fread(buf, 1, sizeof(buf), fp_in)) > 0)
    {
        if (vse_block_xcrypt(header.cipher, &salsa20, &chacha, &aes,
                             buf, (uint32_t)len) != 0)
        {
            ret = ERR_DECRYPT_V2_STREAM_CRYPT_FAILED;
            goto cleanup;
        }

        if (fwrite(buf, 1, len, fp_out) != len)
        {
            vse_print_error("Error: Failed to write to the output file: %s\n",
                            strerror(errno));
            ret = ERR_DECRYPT_V2_FAILED_TO_WRITE_OUTFILE;
            goto cleanup;
        }
    }

    if (!feof(fp_in))
    {
        vse_print_error("Error: Failed to read the input file: %s\n",
                        strerror(errno));
        ret = ERR_DECRYPT_V2_FAILED_TO_READ_INFILE;
        goto cleanup;
    }

cleanup:
    vse_secure_zero(master_key, sizeof(master_key));
    vse_secure_zero(mac_key, sizeof(mac_key));
    vse_secure_zero(&aes, sizeof(aes));
    vse_secure_zero(&chacha, sizeof(chacha));
    vse_secure_zero(&salsa20, sizeof(salsa20));
    vse_secure_zero(buf, sizeof(buf));

    return ret;
}
