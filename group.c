#include <openssl/core_names.h>
#include "group.h"

static bool kem_keygen(group_t *g, uint8_t *pk)
{
    EVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, g->kem);
    if (pkey == NULL)
    {
        return false;
    }
    size_t len_pk = g->kem_len_pk;
    if (EVP_PKEY_get_raw_public_key(pkey, pk, &len_pk) != 1)
    {
        EVP_PKEY_free(pkey);
        return false;
    }
    g->kem_pkey = pkey;
    return true;
}

static bool kem_encaps(
    const group_t *g,
    uint8_t *ss,
    uint8_t *ct,
    const uint8_t *pk)
{
    EVP_PKEY *pkey = EVP_PKEY_new_raw_public_key_ex(
        NULL,
        g->kem,
        NULL,
        pk,
        g->kem_len_pk);
    if (pkey == NULL)
    {
        return false;
    }
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    if (ctx == NULL)
    {
        EVP_PKEY_free(pkey);
        return false;
    }
    size_t len_ct = g->kem_len_ct, len_ss = g->kem_len_ss;
    bool ok = true;
    if (EVP_PKEY_encapsulate_init(ctx, NULL) != 1 ||
        EVP_PKEY_encapsulate(ctx, ct, &len_ct, ss, &len_ss) != 1)
    {
        ok = false;
    }
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

static bool kem_decaps(const group_t *g, uint8_t *ss, const uint8_t *ct)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, g->kem_pkey, NULL);
    if (ctx == NULL)
    {
        return false;
    }
    size_t len_ss = g->kem_len_ss;
    bool ok = true;
    if (EVP_PKEY_decapsulate_init(ctx, NULL) != 1 ||
        EVP_PKEY_decapsulate(ctx, ss, &len_ss, ct, g->kem_len_ct) != 1)
    {
        ok = false;
    }
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

static bool dh_keygen(group_t *g, uint8_t *pk)
{
    EVP_PKEY *pkey;
    if (g->dh_curve != NULL)
    {
        pkey = EVP_PKEY_Q_keygen(NULL, NULL, g->dh, g->dh_curve);
    }
    else
    {
        pkey = EVP_PKEY_Q_keygen(NULL, NULL, g->dh);
    }
    if (pkey == NULL)
    {
        return false;
    }
    size_t len_pk = g->dh_len_pk;
    if (EVP_PKEY_get_octet_string_param(
            pkey,
            OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
            pk,
            len_pk,
            &len_pk) != 1)
    {
        EVP_PKEY_free(pkey);
        return false;
    }
    g->dh_pkey = pkey;
    return true;
}

static bool dh_derive(const group_t *g, uint8_t *ss, const uint8_t *peer_pk)
{
    EVP_PKEY *peer_pkey = EVP_PKEY_new();
    if (peer_pkey == NULL)
    {
        return false;
    }
    if (EVP_PKEY_copy_parameters(peer_pkey, g->dh_pkey) != 1 ||
        EVP_PKEY_set1_encoded_public_key(
            peer_pkey,
            peer_pk,
            g->dh_len_pk) != 1)
    {
        EVP_PKEY_free(peer_pkey);
        return false;
    }
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, g->dh_pkey, NULL);
    if (ctx == NULL)
    {
        EVP_PKEY_free(peer_pkey);
        return false;
    }
    size_t len_ss = g->dh_len_ss;
    bool ok = true;
    if (EVP_PKEY_derive_init(ctx) != 1 ||
        EVP_PKEY_derive_set_peer(ctx, peer_pkey) != 1 ||
        EVP_PKEY_derive(ctx, ss, &len_ss) != 1)
    {
        ok = false;
    }
    EVP_PKEY_free(peer_pkey);
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

group_t *group_new(int id)
{
    group_t *g = malloc(sizeof(group_t));
    if (g == NULL)
    {
        return NULL;
    }
    if (id == SECP256R1_ID)
    {
        g->kem = NULL;
        g->dh = "EC";
        g->dh_curve = "P-256";
        g->kem_len_pk = 0;
        g->kem_len_ct = 0;
        g->kem_len_ss = 0;
        g->dh_len_pk = SECP256R1_LEN_PUBLIC_KEY;
        g->dh_len_ss = SECP256R1_LEN_SHARED_SECRET;
        g->len_req = SECP256R1_LEN_PUBLIC_KEY;
        g->len_res = SECP256R1_LEN_PUBLIC_KEY;
        g->len_ss = SECP256R1_LEN_SHARED_SECRET;
    }
    else if (id == SECP384R1_ID)
    {
        g->kem = NULL;
        g->dh = "EC";
        g->dh_curve = "P-384";
        g->kem_len_pk = 0;
        g->kem_len_ct = 0;
        g->kem_len_ss = 0;
        g->dh_len_pk = SECP384R1_LEN_PUBLIC_KEY;
        g->dh_len_ss = SECP384R1_LEN_SHARED_SECRET;
        g->len_req = SECP384R1_LEN_PUBLIC_KEY;
        g->len_res = SECP384R1_LEN_PUBLIC_KEY;
        g->len_ss = SECP384R1_LEN_SHARED_SECRET;
    }
    else if (id == SECP521R1_ID)
    {
        g->kem = NULL;
        g->dh = "EC";
        g->dh_curve = "P-521";
        g->kem_len_pk = 0;
        g->kem_len_ct = 0;
        g->kem_len_ss = 0;
        g->dh_len_pk = SECP521R1_LEN_PUBLIC_KEY;
        g->dh_len_ss = SECP521R1_LEN_SHARED_SECRET;
        g->len_req = SECP521R1_LEN_PUBLIC_KEY;
        g->len_res = SECP521R1_LEN_PUBLIC_KEY;
        g->len_ss = SECP521R1_LEN_SHARED_SECRET;
    }
    else if (id == X25519_ID)
    {
        g->kem = NULL;
        g->dh = "X25519";
        g->dh_curve = NULL;
        g->kem_len_pk = 0;
        g->kem_len_ct = 0;
        g->kem_len_ss = 0;
        g->dh_len_pk = X25519_LEN_PUBLIC_KEY;
        g->dh_len_ss = X25519_LEN_SHARED_SECRET;
        g->len_req = X25519_LEN_PUBLIC_KEY;
        g->len_res = X25519_LEN_PUBLIC_KEY;
        g->len_ss = X25519_LEN_SHARED_SECRET;
    }
    else if (id == X448_ID)
    {
        g->kem = NULL;
        g->dh = "X448";
        g->dh_curve = NULL;
        g->kem_len_pk = 0;
        g->kem_len_ct = 0;
        g->kem_len_ss = 0;
        g->dh_len_pk = X448_LEN_PUBLIC_KEY;
        g->dh_len_ss = X448_LEN_SHARED_SECRET;
        g->len_req = X448_LEN_PUBLIC_KEY;
        g->len_res = X448_LEN_PUBLIC_KEY;
        g->len_ss = X448_LEN_SHARED_SECRET;
    }
    else if (id == MLKEM512_ID)
    {
        g->kem = "ML-KEM-512";
        g->dh = NULL;
        g->dh_curve = NULL;
        g->kem_len_pk = MLKEM512_LEN_PUBLIC_KEY;
        g->kem_len_ct = MLKEM512_LEN_CIPHERTEXT;
        g->kem_len_ss = MLKEM512_LEN_SHARED_SECRET;
        g->dh_len_pk = 0;
        g->dh_len_ss = 0;
        g->len_req = MLKEM512_LEN_PUBLIC_KEY;
        g->len_res = MLKEM512_LEN_CIPHERTEXT;
        g->len_ss = MLKEM512_LEN_SHARED_SECRET;
    }
    else if (id == MLKEM768_ID)
    {
        g->kem = "ML-KEM-768";
        g->dh = NULL;
        g->dh_curve = NULL;
        g->kem_len_pk = MLKEM768_LEN_PUBLIC_KEY;
        g->kem_len_ct = MLKEM768_LEN_CIPHERTEXT;
        g->kem_len_ss = MLKEM768_LEN_SHARED_SECRET;
        g->dh_len_pk = 0;
        g->dh_len_ss = 0;
        g->len_req = MLKEM768_LEN_PUBLIC_KEY;
        g->len_res = MLKEM768_LEN_CIPHERTEXT;
        g->len_ss = MLKEM768_LEN_SHARED_SECRET;
    }
    else if (id == MLKEM1024_ID)
    {
        g->kem = "ML-KEM-1024";
        g->dh = NULL;
        g->dh_curve = NULL;
        g->kem_len_pk = MLKEM1024_LEN_PUBLIC_KEY;
        g->kem_len_ct = MLKEM1024_LEN_CIPHERTEXT;
        g->kem_len_ss = MLKEM1024_LEN_SHARED_SECRET;
        g->dh_len_pk = 0;
        g->dh_len_ss = 0;
        g->len_req = MLKEM1024_LEN_PUBLIC_KEY;
        g->len_res = MLKEM1024_LEN_CIPHERTEXT;
        g->len_ss = MLKEM1024_LEN_SHARED_SECRET;
    }
    else if (id == SECP256R1MLKEM768_ID)
    {
        g->kem = "ML-KEM-768";
        g->dh = "EC";
        g->dh_curve = "P-256";
        g->kem_len_pk = MLKEM768_LEN_PUBLIC_KEY;
        g->kem_len_ct = MLKEM768_LEN_CIPHERTEXT;
        g->kem_len_ss = MLKEM768_LEN_SHARED_SECRET;
        g->dh_len_pk = SECP256R1_LEN_PUBLIC_KEY;
        g->dh_len_ss = SECP256R1_LEN_SHARED_SECRET;
        g->len_req = SECP256R1MLKEM768_LEN_CLIENT_SHARE;
        g->len_res = SECP256R1MLKEM768_LEN_SERVER_SHARE;
        g->len_ss = SECP256R1MLKEM768_LEN_SHARED_SECRET;
    }
    else if (id == X25519MLKEM768_ID)
    {
        g->kem = "ML-KEM-768";
        g->dh = "X25519";
        g->dh_curve = NULL;
        g->kem_len_pk = MLKEM768_LEN_PUBLIC_KEY;
        g->kem_len_ct = MLKEM768_LEN_CIPHERTEXT;
        g->kem_len_ss = MLKEM768_LEN_SHARED_SECRET;
        g->dh_len_pk = X25519_LEN_PUBLIC_KEY;
        g->dh_len_ss = X25519_LEN_SHARED_SECRET;
        g->len_req = X25519MLKEM768_LEN_CLIENT_SHARE;
        g->len_res = X25519MLKEM768_LEN_SERVER_SHARE;
        g->len_ss = X25519MLKEM768_LEN_SHARED_SECRET;
    }
    else if (id == SECP384R1MLKEM1024_ID)
    {
        g->kem = "ML-KEM-1024";
        g->dh = "EC";
        g->dh_curve = "P-384";
        g->kem_len_pk = MLKEM1024_LEN_PUBLIC_KEY;
        g->kem_len_ct = MLKEM1024_LEN_CIPHERTEXT;
        g->kem_len_ss = MLKEM1024_LEN_SHARED_SECRET;
        g->dh_len_pk = SECP384R1_LEN_PUBLIC_KEY;
        g->dh_len_ss = SECP384R1_LEN_SHARED_SECRET;
        g->len_req = SECP384R1MLKEM1024_LEN_CLIENT_SHARE;
        g->len_res = SECP384R1MLKEM1024_LEN_SERVER_SHARE;
        g->len_ss = SECP384R1MLKEM1024_LEN_SHARED_SECRET;
    }
    else
    {
        free(g);
        return NULL;
    }
    g->id = id;
    g->kem_pkey = NULL;
    g->dh_pkey = NULL;
    return g;
}

bool group_create_req(group_t *g, uint8_t *req)
{
    if (g->kem != NULL && !kem_keygen(g, req))
    {
        return false;
    }
    if (g->kem == NULL && g->dh != NULL && !dh_keygen(g, req))
    {
        return false;
    }
    if (g->kem != NULL && g->dh != NULL && !dh_keygen(g, req + g->kem_len_pk))
    {
        return false;
    }
    return true;
}

bool group_process_req(
    group_t *g,
    uint8_t *ss,
    uint8_t *res,
    const uint8_t *req)
{
    if (g->kem != NULL && !kem_encaps(g, ss, res, req))
    {
        return false;
    }
    if (g->kem == NULL &&
        g->dh != NULL &&
        (!dh_keygen(g, res) || !dh_derive(g, ss, req)))
    {
        return false;
    }
    if (g->kem != NULL &&
        g->dh != NULL &&
        (!dh_keygen(g, res + g->kem_len_ct) ||
         !dh_derive(g, ss + g->kem_len_ss, req + g->kem_len_pk)))
    {
        return false;
    }
    return true;
}

bool group_process_res(const group_t *g, uint8_t *ss, const uint8_t *res)
{
    if (g->kem != NULL && !kem_decaps(g, ss, res))
    {
        return false;
    }
    if (g->kem == NULL && g->dh != NULL && !dh_derive(g, ss, res))
    {
        return false;
    }
    if (g->kem != NULL &&
        g->dh != NULL &&
        !dh_derive(g, ss + g->kem_len_ss, res + g->kem_len_ct))
    {
        return false;
    }
    return true;
}

void group_free(group_t *g)
{
    if (g->kem_pkey != NULL)
    {
        EVP_PKEY_free(g->kem_pkey);
    }
    if (g->dh_pkey != NULL)
    {
        EVP_PKEY_free(g->dh_pkey);
    }
    free(g);
}
