#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <openssl/opensslv.h>
#include <openssl/err.h>
#include "group.h"

#define RUNS 10000

static bool group_test(int id)
{
    group_t *ga = group_new(id);
    if (ga == NULL)
    {
        return false;
    }
    group_t *gb = group_new(id);
    if (gb == NULL)
    {
        group_free(ga);
        return false;
    }
    uint8_t *req = malloc(ga->len_req);
    if (req == NULL)
    {
        group_free(ga);
        group_free(gb);
        return false;
    }
    uint8_t *res = malloc(gb->len_res);
    if (res == NULL)
    {
        group_free(ga);
        group_free(gb);
        free(req);
        return false;
    }
    uint8_t *ssa = malloc(ga->len_ss);
    if (ssa == NULL)
    {
        group_free(ga);
        group_free(gb);
        free(req);
        free(res);
        return false;
    }
    uint8_t *ssb = malloc(gb->len_ss);
    if (ssb == NULL)
    {
        group_free(ga);
        group_free(gb);
        free(req);
        free(res);
        free(ssa);
        return false;
    }
    bool ok = group_create_req(ga, req) &&
              group_process_req(gb, ssb, res, req) &&
              group_process_res(ga, ssa, res) &&
              memcmp(ssa, ssb, ga->len_ss) == 0;
    group_free(ga);
    group_free(gb);
    free(req);
    free(res);
    free(ssa);
    free(ssb);
    return ok;
}

static bool test_secp256r1()
{
    return group_test(SECP256R1_ID);
}

static bool test_secp384r1()
{
    return group_test(SECP384R1_ID);
}

static bool test_secp521r1()
{
    return group_test(SECP521R1_ID);
}

static bool test_mlkem512()
{
    return group_test(MLKEM512_ID);
}

static bool test_mlkem768()
{
    return group_test(MLKEM768_ID);
}

static bool test_mlkem1024()
{
    return group_test(MLKEM1024_ID);
}

static bool test_x25519()
{
    return group_test(X25519_ID);
}

static bool test_x448()
{
    return group_test(X448_ID);
}

static bool test_secp256r1mlkem768()
{
    return group_test(SECP256R1MLKEM768_ID);
}

static bool test_x25519mlkem768()
{
    return group_test(X25519MLKEM768_ID);
}

static bool test_secp384r1mlkem1024()
{
    return group_test(SECP384R1MLKEM1024_ID);
}

static bool test_run(const char *name, bool f())
{
    printf("%s: ", name);
    fflush(stdout);
    for (int i = 0; i < RUNS; i++)
    {
        if (!f())
        {
            printf("fail (%d/%d)\n", i, RUNS);
            return false;
        }
    }
    printf("ok\n");
    return true;
}

int main()
{
    printf("%s\n", OPENSSL_VERSION_TEXT);
    printf("N = %d\n", RUNS);
    if (test_run("secp256r1", test_secp256r1) &&
        test_run("secp384r1", test_secp384r1) &&
        test_run("secp521r1", test_secp521r1) &&
        test_run("mlkem512", test_mlkem512) &&
        test_run("mlkem768", test_mlkem768) &&
        test_run("mlkem1024", test_mlkem1024) &&
        test_run("x25519", test_x25519) &&
        test_run("x448", test_x448) &&
        test_run("secp256r1mlkem768", test_secp256r1mlkem768) &&
        test_run("x25519mlkem768", test_x25519mlkem768) &&
        test_run("secp384r1mlkem1024", test_secp384r1mlkem1024))
    {
        return EXIT_SUCCESS;
    }
    ERR_print_errors_fp(stderr);
    return EXIT_FAILURE;
}
