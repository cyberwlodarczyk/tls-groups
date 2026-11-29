#define _POSIX_C_SOURCE 199309L
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <openssl/opensslv.h>
#include <openssl/err.h>
#include "group.h"

#define WARMUP_RUNS 100
#define RUNS 10000

static uint64_t time_ns()
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint64_t perf_create_req(int id)
{
    group_t *g = group_new(id);
    if (g == NULL)
    {
        return 0;
    }
    uint8_t *req = malloc(g->len_req);
    if (req == NULL)
    {
        group_free(g);
        return 0;
    }
    uint64_t start = time_ns();
    bool ok = group_create_req(g, req);
    uint64_t diff = time_ns() - start;
    group_free(g);
    free(req);
    return diff * ok;
}

static uint64_t perf_secp256r1_create_req()
{
    return perf_create_req(SECP256R1_ID);
}

static uint64_t perf_secp384r1_create_req()
{
    return perf_create_req(SECP384R1_ID);
}

static uint64_t perf_secp521r1_create_req()
{
    return perf_create_req(SECP521R1_ID);
}

static uint64_t perf_x25519_create_req()
{
    return perf_create_req(X25519_ID);
}

static uint64_t perf_x448_create_req()
{
    return perf_create_req(X448_ID);
}

static uint64_t perf_mlkem512_create_req()
{
    return perf_create_req(MLKEM512_ID);
}

static uint64_t perf_mlkem768_create_req()
{
    return perf_create_req(MLKEM768_ID);
}

static uint64_t perf_mlkem1024_create_req()
{
    return perf_create_req(MLKEM1024_ID);
}

static uint64_t perf_secp256r1mlkem768_create_req()
{
    return perf_create_req(SECP256R1MLKEM768_ID);
}

static uint64_t perf_x25519mlkem768_create_req()
{
    return perf_create_req(X25519MLKEM768_ID);
}

static uint64_t perf_secp384r1mlkem1024_create_req()
{
    return perf_create_req(SECP384R1MLKEM1024_ID);
}

static uint64_t perf_process_req(int id)
{
    group_t *ga = group_new(id);
    if (ga == NULL)
    {
        return 0;
    }
    uint8_t *req = malloc(ga->len_req);
    if (req == NULL)
    {
        group_free(ga);
        return 0;
    }
    if (!group_create_req(ga, req))
    {
        group_free(ga);
        free(req);
        return 0;
    }
    group_t *gb = group_new(id);
    if (gb == NULL)
    {
        group_free(ga);
        free(req);
        return 0;
    }
    uint8_t *res = malloc(gb->len_res);
    if (res == NULL)
    {
        group_free(ga);
        group_free(gb);
        free(req);
        return 0;
    }
    uint8_t *ss = malloc(gb->len_ss);
    if (ss == NULL)
    {
        group_free(ga);
        group_free(gb);
        free(req);
        free(res);
        return 0;
    }
    uint64_t start = time_ns();
    bool ok = group_process_req(gb, ss, res, req);
    uint64_t diff = time_ns() - start;
    group_free(ga);
    group_free(gb);
    free(req);
    free(res);
    free(ss);
    return diff * ok;
}

static uint64_t perf_secp256r1_process_req()
{
    return perf_process_req(SECP256R1_ID);
}

static uint64_t perf_secp384r1_process_req()
{
    return perf_process_req(SECP384R1_ID);
}

static uint64_t perf_secp521r1_process_req()
{
    return perf_process_req(SECP521R1_ID);
}

static uint64_t perf_x25519_process_req()
{
    return perf_process_req(X25519_ID);
}

static uint64_t perf_x448_process_req()
{
    return perf_process_req(X448_ID);
}

static uint64_t perf_mlkem512_process_req()
{
    return perf_process_req(MLKEM512_ID);
}

static uint64_t perf_mlkem768_process_req()
{
    return perf_process_req(MLKEM768_ID);
}

static uint64_t perf_mlkem1024_process_req()
{
    return perf_process_req(MLKEM1024_ID);
}

static uint64_t perf_secp256r1mlkem768_process_req()
{
    return perf_process_req(SECP256R1MLKEM768_ID);
}

static uint64_t perf_x25519mlkem768_process_req()
{
    return perf_process_req(X25519MLKEM768_ID);
}

static uint64_t perf_secp384r1mlkem1024_process_req()
{
    return perf_process_req(SECP384R1MLKEM1024_ID);
}

static uint64_t perf_process_res(int id)
{
    group_t *ga = group_new(id);
    if (ga == NULL)
    {
        return 0;
    }
    uint8_t *req = malloc(ga->len_req);
    if (req == NULL)
    {
        group_free(ga);
        return 0;
    }
    if (!group_create_req(ga, req))
    {
        group_free(ga);
        free(req);
        return 0;
    }
    group_t *gb = group_new(id);
    if (gb == NULL)
    {
        group_free(ga);
        free(req);
        return 0;
    }
    uint8_t *res = malloc(gb->len_res);
    if (res == NULL)
    {
        group_free(ga);
        group_free(gb);
        free(req);
        return 0;
    }
    uint8_t *ssb = malloc(gb->len_ss);
    if (ssb == NULL)
    {
        group_free(ga);
        group_free(gb);
        free(req);
        free(res);
        return 0;
    }
    if (!group_process_req(gb, ssb, res, req))
    {
        group_free(ga);
        group_free(gb);
        free(req);
        free(res);
        free(ssb);
        return 0;
    }
    uint8_t *ssa = malloc(gb->len_ss);
    if (ssa == NULL)
    {
        group_free(ga);
        group_free(gb);
        free(req);
        free(res);
        free(ssb);
        return 0;
    }
    uint64_t start = time_ns();
    bool ok = group_process_res(ga, ssa, res);
    uint64_t diff = time_ns() - start;
    group_free(ga);
    group_free(gb);
    free(req);
    free(res);
    free(ssa);
    free(ssb);
    return diff * ok;
}

static uint64_t perf_secp256r1_process_res()
{
    return perf_process_res(SECP256R1_ID);
}

static uint64_t perf_secp384r1_process_res()
{
    return perf_process_res(SECP384R1_ID);
}

static uint64_t perf_secp521r1_process_res()
{
    return perf_process_res(SECP521R1_ID);
}

static uint64_t perf_x25519_process_res()
{
    return perf_process_res(X25519_ID);
}

static uint64_t perf_x448_process_res()
{
    return perf_process_res(X448_ID);
}

static uint64_t perf_mlkem512_process_res()
{
    return perf_process_res(MLKEM512_ID);
}

static uint64_t perf_mlkem768_process_res()
{
    return perf_process_res(MLKEM768_ID);
}

static uint64_t perf_mlkem1024_process_res()
{
    return perf_process_res(MLKEM1024_ID);
}

static uint64_t perf_secp256r1mlkem768_process_res()
{
    return perf_process_res(SECP256R1MLKEM768_ID);
}

static uint64_t perf_x25519mlkem768_process_res()
{
    return perf_process_res(X25519MLKEM768_ID);
}

static uint64_t perf_secp384r1mlkem1024_process_res()
{
    return perf_process_res(SECP384R1MLKEM1024_ID);
}

static void perf_run(const char *name, uint64_t f())
{
    printf("%s: ", name);
    fflush(stdout);
    uint64_t total = 0;
    for (int i = 0; i < WARMUP_RUNS + RUNS; i++)
    {
        uint64_t ns = f();
        if (ns == 0)
        {
            printf("fail\n");
            return;
        }
        if (i >= WARMUP_RUNS)
        {
            total += ns;
        }
    }
    uint64_t avg = total / RUNS;
    printf("%.2fµs\n", (double)avg / 1000);
}

int main()
{
    printf("%s\n", OPENSSL_VERSION_TEXT);
    printf("N warmup = %d\n", WARMUP_RUNS);
    printf("N        = %d\n", RUNS);
    perf_run("secp256r1_create_req", perf_secp256r1_create_req);
    perf_run("secp256r1_process_req", perf_secp256r1_process_req);
    perf_run("secp256r1_process_res", perf_secp256r1_process_res);
    perf_run("secp384r1_create_req", perf_secp384r1_create_req);
    perf_run("secp384r1_process_req", perf_secp384r1_process_req);
    perf_run("secp384r1_process_res", perf_secp384r1_process_res);
    perf_run("secp521r1_create_req", perf_secp521r1_create_req);
    perf_run("secp521r1_process_req", perf_secp521r1_process_req);
    perf_run("secp521r1_process_res", perf_secp521r1_process_res);
    perf_run("x25519_create_req", perf_x25519_create_req);
    perf_run("x25519_process_req", perf_x25519_process_req);
    perf_run("x25519_process_res", perf_x25519_process_res);
    perf_run("x448_create_req", perf_x448_create_req);
    perf_run("x448_process_req", perf_x448_process_req);
    perf_run("x448_process_res", perf_x448_process_res);
    perf_run("mlkem512_create_req", perf_mlkem512_create_req);
    perf_run("mlkem512_process_req", perf_mlkem512_process_req);
    perf_run("mlkem512_process_res", perf_mlkem512_process_res);
    perf_run("mlkem768_create_req", perf_mlkem768_create_req);
    perf_run("mlkem768_process_req", perf_mlkem768_process_req);
    perf_run("mlkem768_process_res", perf_mlkem768_process_res);
    perf_run("mlkem1024_create_req", perf_mlkem1024_create_req);
    perf_run("mlkem1024_process_req", perf_mlkem1024_process_req);
    perf_run("mlkem1024_process_res", perf_mlkem1024_process_res);
    perf_run("secp256r1mlkem768_create_req", perf_secp256r1mlkem768_create_req);
    perf_run("secp256r1mlkem768_process_req", perf_secp256r1mlkem768_process_req);
    perf_run("secp256r1mlkem768_process_res", perf_secp256r1mlkem768_process_res);
    perf_run("x25519mlkem768_create_req", perf_x25519mlkem768_create_req);
    perf_run("x25519mlkem768_process_req", perf_x25519mlkem768_process_req);
    perf_run("x25519mlkem768_process_res", perf_x25519mlkem768_process_res);
    perf_run("secp384r1mlkem1024_create_req", perf_secp384r1mlkem1024_create_req);
    perf_run("secp384r1mlkem1024_process_req", perf_secp384r1mlkem1024_process_req);
    perf_run("secp384r1mlkem1024_process_res", perf_secp384r1mlkem1024_process_res);
    return EXIT_SUCCESS;
}
