#include <stdio.h>
#include <string.h>
#include <errno.h>
#include "encrypt_v2.h"
#include "cipher.h"
#include "crypto_random.h"
#include "crypto_util.h"
#include "argon2/include/argon2.h"
#include "argon2/src/blake2/blake2.h"

#define V2_BUF_SIZE 4096

#define V2_LABEL_AES_KEY "vsencrypt-v2/aes-key"
#define V2_LABEL_AES_IV "vsencrypt-v2/aes-iv"
#define V2_LABEL_CHACHA_KEY "vsencrypt-v2/chacha20-key"
#define V2_LABEL_CHACHA_NONCE "vsencrypt-v2/chacha20-nonce"
#define V2_LABEL_SALSA_KEY "vsencrypt-v2/salsa20-key"
#define V2_LABEL_SALSA_NONCE "vsencrypt-v2/salsa20-nonce"

int vse_gen_key_v2(const char *password, size_t password_nbytes,
                   const vse_header_v2_t *header,
                   uint8_t *key, size_t key_nbytes)
{
    int rc;

    if (password == NULL || header == NULL || key == NULL)
    {
        return -1;
    }

    if (key_nbytes != V2_SUBKEY_LEN)
    {
        return -1;
    }

    rc = argon2id_hash_raw(header->time_cost,
                           header->memory_cost,
                           header->parallelism,
                           password, password_nbytes,
                           header->salt, V2_SALT_LEN,
                           key, key_nbytes);
    return rc == ARGON2_OK ? 0 : -1;
}

int vse_kdf32(const uint8_t *master_key, const char *label,
              const uint8_t *context, size_t context_nbytes,
              uint8_t out[V2_SUBKEY_LEN])
{
    blake2b_state state;
    int ret = 0;

    if (master_key == NULL || label == NULL || out == NULL)
    {
        return -1;
    }

    memset(&state, 0, sizeof(state));
    if (blake2b_init_key(&state, V2_SUBKEY_LEN, master_key, V2_SUBKEY_LEN) != 0)
    {
        return -1;
    }
    if (blake2b_update(&state, label, strlen(label)) != 0)
    {
        ret = -1;
    }
    else if (context != NULL && context_nbytes > 0 &&
             blake2b_update(&state, context, context_nbytes) != 0)
    {
        ret = -1;
    }
    else if (blake2b_final(&state, out, V2_SUBKEY_LEN) != 0)
    {
        ret = -1;
    }

    vse_secure_zero(&state, sizeof(state));
    return ret;
}

void vse_header_v2_serialize(const vse_header_v2_t *header,
                             uint8_t out[V2_HEADER_LEN])
{
    memset(out, 0, V2_HEADER_LEN);
    out[0] = header->version;
    out[1] = header->cipher;
    out[2] = header->kdf;
    out[3] = header->reserved;
    vse_put_le32(out + 4, header->time_cost);
    vse_put_le32(out + 8, header->memory_cost);
    vse_put_le32(out + 12, header->parallelism);
    memcpy(out + 16, header->salt, V2_SALT_LEN);
    memcpy(out + 48, header->nonce, V2_NONCE_LEN);
    memcpy(out + 80, header->tag, V2_TAG_LEN);
}

void vse_header_v2_deserialize(const uint8_t in[V2_HEADER_LEN],
                               vse_header_v2_t *header)
{
    memset(header, 0, sizeof(*header));
    header->version = in[0];
    header->cipher = in[1];
    header->kdf = in[2];
    header->reserved = in[3];
    header->time_cost = vse_get_le32(in + 4);
    header->memory_cost = vse_get_le32(in + 8);
    header->parallelism = vse_get_le32(in + 12);
    memcpy(header->salt, in + 16, V2_SALT_LEN);
    memcpy(header->nonce, in + 48, V2_NONCE_LEN);
    memcpy(header->tag, in + 80, V2_TAG_LEN);
}

int vse_validate_header_v2(const vse_header_v2_t *header)
{
    if (header == NULL)
    {
        return ERR_DECRYPT_V2_INVALID_HEADER;
    }

    if (header->version != V2_VERSION)
    {
        return ERR_DECRYPT_FILE_INVALID_VERSION;
    }

    if (header->reserved != 0)
    {
        return ERR_DECRYPT_V2_INVALID_HEADER;
    }

    if (header->kdf != V2_KDF_ARGON2ID)
    {
        return ERR_DECRYPT_V2_INVALID_KDF;
    }

    if (!vse_cipher_is_valid(header->cipher))
    {
        return ERR_DECRYPT_V2_INVALID_CIPHER;
    }

    if (header->time_cost < 1 ||
        header->time_cost > V2_ARGON2_MAX_TIME_COST ||
        header->memory_cost < V2_ARGON2_MIN_MEMORY_COST ||
        header->memory_cost > V2_ARGON2_MAX_MEMORY_COST ||
        header->parallelism < 1 ||
        header->parallelism > V2_ARGON2_MAX_PARALLELISM)
    {
        return ERR_DECRYPT_V2_INVALID_PARAMS;
    }

    return 0;
}

int vse_setup_cipher_v2(salsa20_ctx_t *salsa20,
                        chacha_ctx_t *chacha,
                        aes_ctx_t *aes,
                        const uint8_t *nonce, size_t nonce_nbytes,
                        const uint8_t *master_key)
{
    uint8_t key[V2_SUBKEY_LEN] = {0};
    uint8_t iv[V2_SUBKEY_LEN] = {0};
    int ret = 0;

    if (salsa20 == NULL || chacha == NULL || aes == NULL ||
        nonce == NULL || master_key == NULL)
    {
        return -1;
    }

    if (vse_kdf32(master_key, V2_LABEL_AES_KEY, nonce, nonce_nbytes, key) != 0 ||
        vse_kdf32(master_key, V2_LABEL_AES_IV, nonce, nonce_nbytes, iv) != 0)
    {
        ret = -1;
        goto cleanup;
    }
    AES_init_ctx_iv(aes, key, iv);

    if (vse_kdf32(master_key, V2_LABEL_CHACHA_KEY, nonce, nonce_nbytes, key) != 0 ||
        vse_kdf32(master_key, V2_LABEL_CHACHA_NONCE, nonce, nonce_nbytes, iv) != 0)
    {
        ret = -1;
        goto cleanup;
    }
    chacha_keysetup(chacha, key, 256);
    chacha_ivsetup(chacha, iv, NULL);

    if (vse_kdf32(master_key, V2_LABEL_SALSA_KEY, nonce, nonce_nbytes, key) != 0 ||
        vse_kdf32(master_key, V2_LABEL_SALSA_NONCE, nonce, nonce_nbytes, iv) != 0)
    {
        ret = -1;
        goto cleanup;
    }
    salsa20_keysetup(salsa20, key, 256, 64);
    salsa20_ivsetup(salsa20, iv);

cleanup:
    vse_secure_zero(key, sizeof(key));
    vse_secure_zero(iv, sizeof(iv));
    return ret;
}

int vse_encrypt_file_v2(int cipher,
                        const char *password, size_t password_nbytes,
                        const char *infile, const char *outfile)
{
    int ret = 0;
    uint8_t master_key[V2_SUBKEY_LEN] = {0};
    uint8_t mac_key[V2_SUBKEY_LEN] = {0};
    uint8_t header_bytes[V2_HEADER_LEN];
    uint8_t buf[V2_BUF_SIZE];
    size_t len;
    FILE *fp_in = NULL;
    FILE *fp_out = NULL;
    aes_ctx_t aes;
    chacha_ctx_t chacha;
    salsa20_ctx_t salsa20;
    blake2b_state mac;
    vse_header_v2_t header;

    memset(header_bytes, 0, sizeof(header_bytes));
    memset(&aes, 0, sizeof(aes));
    memset(&chacha, 0, sizeof(chacha));
    memset(&salsa20, 0, sizeof(salsa20));
    memset(&mac, 0, sizeof(mac));
    memset(&header, 0, sizeof(header));

    header.version = V2_VERSION;
    header.cipher = (uint8_t)cipher;
    header.kdf = V2_KDF_ARGON2ID;
    header.reserved = 0;
    header.time_cost = V2_ARGON2_TIME_COST;
    header.memory_cost = V2_ARGON2_MEMORY_COST;
    header.parallelism = V2_ARGON2_PARALLELISM;

    if (!vse_cipher_is_valid(cipher))
    {
        vse_print_error("Error: Invalid cipher %d\n", cipher);
        return ERR_ENCRYPT_V2_INVALID_CIPHER;
    }

    if (password == NULL || password_nbytes == 0)
    {
        vse_print_error("Error: Empty password is not allowed.\n");
        return ERR_ENCRYPT_V2_EMPTY_PASSWORD;
    }

    if (vse_validate_header_v2(&header) != 0)
    {
        vse_print_error("Error: Invalid version 2 header parameters.\n");
        return ERR_ENCRYPT_V2_INVALID_HEADER;
    }

    if (crypto_random(header.salt, V2_SALT_LEN) != 0 ||
        crypto_random(header.nonce, V2_NONCE_LEN) != 0)
    {
        vse_print_error("Error: Failed to generate random salt or nonce.\n");
        return ERR_ENCRYPT_V2_RANDOM_FAILED;
    }

    if (vse_gen_key_v2(password, password_nbytes, &header,
                       master_key, sizeof(master_key)) != 0)
    {
        vse_print_error("Error: Failed to derive the master key.\n");
        ret = ERR_ENCRYPT_V2_KDF_FAILED;
        goto cleanup;
    }

    if (vse_kdf32(master_key, V2_LABEL_MAC_KEY,
                  header.nonce, V2_NONCE_LEN, mac_key) != 0)
    {
        vse_print_error("Error: Failed to derive the MAC key.\n");
        ret = ERR_ENCRYPT_V2_KDF_FAILED;
        goto cleanup;
    }

    fp_in = fopen(infile, "rb");
    if (fp_in == NULL)
    {
        vse_print_error("Error: Failed to open input file %s: %s\n",
                        infile, strerror(errno));
        ret = ERR_ENCRYPT_V2_FAIL_TO_OPEN_INPUT_FILE;
        goto cleanup;
    }

    fp_out = fopen(outfile, "wb");
    if (fp_out == NULL)
    {
        vse_print_error("Error: Failed to open output file %s: %s\n",
                        outfile, strerror(errno));
        ret = ERR_ENCRYPT_V2_FAIL_TO_OPEN_OUTPUT_FILE;
        goto cleanup;
    }

    vse_header_v2_serialize(&header, header_bytes);
    if (fwrite(header_bytes, 1, V2_HEADER_LEN, fp_out) != V2_HEADER_LEN)
    {
        vse_print_error("Error: Failed to write the header: %s\n",
                        strerror(errno));
        ret = ERR_ENCRYPT_V2_FAIL_TO_WRITE_HEADER;
        goto cleanup;
    }

    if (vse_setup_cipher_v2(&salsa20, &chacha, &aes,
                            header.nonce, V2_NONCE_LEN, master_key) != 0)
    {
        vse_print_error("Error: Failed to set up the ciphers.\n");
        ret = ERR_ENCRYPT_V2_KDF_FAILED;
        goto cleanup;
    }

    if (blake2b_init_key(&mac, V2_TAG_LEN, mac_key, V2_SUBKEY_LEN) != 0 ||
        blake2b_update(&mac, header_bytes, V2_HEADER_MAC_LEN) != 0)
    {
        vse_print_error("Error: Failed to start the MAC.\n");
        ret = ERR_ENCRYPT_V2_MAC_FAILED;
        goto cleanup;
    }

    while ((len = fread(buf, 1, sizeof(buf), fp_in)) > 0)
    {
        if (vse_block_xcrypt(cipher, &salsa20, &chacha, &aes,
                             buf, (uint32_t)len) != 0)
        {
            ret = ERR_ENCRYPT_V2_STREAM_CRYPT_FAILED;
            goto cleanup;
        }

        if (blake2b_update(&mac, buf, len) != 0)
        {
            vse_print_error("Error: Failed to update the MAC.\n");
            ret = ERR_ENCRYPT_V2_MAC_FAILED;
            goto cleanup;
        }

        if (fwrite(buf, 1, len, fp_out) != len)
        {
            vse_print_error("Error: Failed to write to the output file: %s\n",
                            strerror(errno));
            ret = ERR_ENCRYPT_V2_FAILED_TO_WRITE_OUTFILE;
            goto cleanup;
        }
    }

    if (!feof(fp_in))
    {
        vse_print_error("Error: Failed to read the input file: %s\n",
                        strerror(errno));
        ret = ERR_ENCRYPT_V2_FAILED_TO_READ_INFILE;
        goto cleanup;
    }

    if (blake2b_final(&mac, header.tag, V2_TAG_LEN) != 0)
    {
        vse_print_error("Error: Failed to finalize the MAC.\n");
        ret = ERR_ENCRYPT_V2_MAC_FAILED;
        goto cleanup;
    }

    vse_header_v2_serialize(&header, header_bytes);
    if (fseek(fp_out, 0, SEEK_SET) != 0)
    {
        vse_print_error("Error: Failed to seek to the file header: %s\n",
                        strerror(errno));
        ret = ERR_ENCRYPT_V2_FAIL_TO_SEEK;
        goto cleanup;
    }

    if (fwrite(header_bytes, 1, V2_HEADER_LEN, fp_out) != V2_HEADER_LEN)
    {
        vse_print_error("Error: Failed to write the final header: %s\n",
                        strerror(errno));
        ret = ERR_ENCRYPT_V2_FAIL_TO_WRITE_HEADER;
        goto cleanup;
    }

cleanup:
    vse_secure_zero(master_key, sizeof(master_key));
    vse_secure_zero(mac_key, sizeof(mac_key));
    vse_secure_zero(&mac, sizeof(mac));
    vse_secure_zero(&aes, sizeof(aes));
    vse_secure_zero(&chacha, sizeof(chacha));
    vse_secure_zero(&salsa20, sizeof(salsa20));
    vse_secure_zero(buf, sizeof(buf));

    if (fp_in != NULL)
    {
        fclose(fp_in);
    }
    if (fp_out != NULL)
    {
        if (vse_flush_and_sync_output(fp_out) != 0 && ret == 0)
        {
            vse_print_error("Error: Failed to flush the output file: %s\n", strerror(errno));
            ret = ERR_ENCRYPT_V2_FAILED_TO_CLOSE_OUTPUT_FILE;
        }
        if (fclose(fp_out) != 0 && ret == 0)
        {
            vse_print_error("Error: Failed to close the output file: %s\n", strerror(errno));
            ret = ERR_ENCRYPT_V2_FAILED_TO_CLOSE_OUTPUT_FILE;
        }
    }

    return ret;
}
