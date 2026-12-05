#ifndef DECRYPT_V2_4A9D2F6B_1C83_4E57_8B0A_3D6F9E2C5A11_H
#define DECRYPT_V2_4A9D2F6B_1C83_4E57_8B0A_3D6F9E2C5A11_H

#include <stddef.h>
#include <stdio.h>

int vse_decrypt_file_v2(const char *password, size_t password_nbytes,
                        FILE *fp_in, FILE *fp_out);

#endif
