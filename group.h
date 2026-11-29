#ifndef GROUP_H
#define GROUP_H

#include <stdbool.h>
#include <stdint.h>
#include <openssl/evp.h>

#define SECP256R1_ID 23
#define SECP256R1_LEN_PUBLIC_KEY 65
#define SECP256R1_LEN_SHARED_SECRET 32

#define SECP384R1_ID 24
#define SECP384R1_LEN_PUBLIC_KEY 97
#define SECP384R1_LEN_SHARED_SECRET 32

#define SECP521R1_ID 25
#define SECP521R1_LEN_PUBLIC_KEY 133
#define SECP521R1_LEN_SHARED_SECRET 32

#define X25519_ID 29
#define X25519_LEN_PUBLIC_KEY 32
#define X25519_LEN_SHARED_SECRET 32

#define X448_ID 30
#define X448_LEN_PUBLIC_KEY 56
#define X448_LEN_SHARED_SECRET 56

#define MLKEM512_ID 512
#define MLKEM512_LEN_PUBLIC_KEY 800
#define MLKEM512_LEN_CIPHERTEXT 768
#define MLKEM512_LEN_SHARED_SECRET 32

#define MLKEM768_ID 513
#define MLKEM768_LEN_PUBLIC_KEY 1184
#define MLKEM768_LEN_CIPHERTEXT 1088
#define MLKEM768_LEN_SHARED_SECRET 32

#define MLKEM1024_ID 514
#define MLKEM1024_LEN_PUBLIC_KEY 1568
#define MLKEM1024_LEN_CIPHERTEXT 1568
#define MLKEM1024_LEN_SHARED_SECRET 32

#define SECP256R1MLKEM768_ID 4587
#define SECP256R1MLKEM768_LEN_CLIENT_SHARE 1249
#define SECP256R1MLKEM768_LEN_SERVER_SHARE 1153
#define SECP256R1MLKEM768_LEN_SHARED_SECRET 64

#define X25519MLKEM768_ID 4588
#define X25519MLKEM768_LEN_CLIENT_SHARE 1216
#define X25519MLKEM768_LEN_SERVER_SHARE 1120
#define X25519MLKEM768_LEN_SHARED_SECRET 64

#define SECP384R1MLKEM1024_ID 4589
#define SECP384R1MLKEM1024_LEN_CLIENT_SHARE 1665
#define SECP384R1MLKEM1024_LEN_SERVER_SHARE 1665
#define SECP384R1MLKEM1024_LEN_SHARED_SECRET 64

typedef struct
{
    int id;
    const char *kem;
    const char *dh;
    const char *dh_curve;
    EVP_PKEY *kem_pkey;
    EVP_PKEY *dh_pkey;
    size_t kem_len_pk;
    size_t kem_len_ct;
    size_t kem_len_ss;
    size_t dh_len_pk;
    size_t dh_len_ss;
    size_t len_req;
    size_t len_res;
    size_t len_ss;
} group_t;

group_t *group_new(int id);

bool group_create_req(group_t *g, uint8_t *req);

bool group_process_req(
    group_t *g,
    uint8_t *ss,
    uint8_t *res,
    const uint8_t *req);

bool group_process_res(const group_t *g, uint8_t *ss, const uint8_t *res);

void group_free(group_t *g);

#endif
