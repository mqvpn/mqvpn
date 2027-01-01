// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * test_capsule_reader.c — unit tests for the capsule reader shared by the
 * client and server CONNECT-IP streams.
 */

/* Keep assert() live even in Release builds (CI-checked). */
#undef NDEBUG
#include <assert.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "capsule_reader.h"

static int g_run = 0;
#define RUN(fn)                  \
    do {                         \
        printf("  %-40s ", #fn); \
        fn();                    \
        g_run++;                 \
        printf("PASS\n");        \
    } while (0)

#define HANDLED   0x01
#define HANDLED_2 0x03
#define UNKNOWN   0x17 /* reserved (0x29 * N + 0x17), so never handled */

static const uint64_t types[] = {HANDLED, HANDLED_2};

typedef struct {
    int n;
    uint64_t type[8];
    size_t len[8];
    uint8_t first[8], last[8];
    int reject; /* return nonzero from the callback */
} rec_t;

static int
on_capsule(void *ctx, uint64_t type, const uint8_t *payload, size_t len)
{
    rec_t *r = ctx;
    assert(r->n < 8);
    r->type[r->n] = type;
    r->len[r->n] = len;
    r->first[r->n] = len ? payload[0] : 0;
    r->last[r->n] = len ? payload[len - 1] : 0;
    r->n++;
    return r->reject;
}

static const mqvpn_capsule_handler_t handler = {
    .types = types, .n_types = 2, .on_capsule = on_capsule};

/* QUIC varint of the given size (1, 2, 4 or 8). */
static size_t
put_varint(uint8_t *p, uint64_t v, size_t size)
{
    static const uint8_t prefix[9] = {[1] = 0x00, [2] = 0x40, [4] = 0x80, [8] = 0xc0};
    for (size_t i = 0; i < size; i++)
        p[i] = (uint8_t)(v >> (8 * (size - 1 - i)));
    p[0] |= prefix[size];
    return size;
}

/* A capsule whose payload is 0, 1, 2, ... (mod 251). Caller frees. */
static uint8_t *
capsule(uint64_t type, size_t payload_len, size_t len_size, size_t *out_len)
{
    uint8_t *b = malloc(16 + payload_len);
    assert(b);
    size_t n = put_varint(b, type, 1);
    n += put_varint(b + n, payload_len, len_size);
    for (size_t i = 0; i < payload_len; i++)
        b[n + i] = (uint8_t)(i % 251);
    *out_len = n + payload_len;
    return b;
}

static mqvpn_capsule_status_t
feed_in_chunks(mqvpn_capsule_reader_t *r, rec_t *rec, const uint8_t *p, size_t len,
               size_t chunk)
{
    while (len > 0) {
        size_t k = len < chunk ? len : chunk;
        mqvpn_capsule_status_t st = mqvpn_capsule_reader_feed(r, &handler, rec, p, k);
        if (st != MQVPN_CAPSULE_OK) return st;
        p += k;
        len -= k;
    }
    return MQVPN_CAPSULE_OK;
}

static void
split_across_one_byte_reads(void)
{
    size_t len;
    uint8_t *c = capsule(HANDLED, 300, 2, &len);
    mqvpn_capsule_reader_t r = {0};
    rec_t rec = {0};
    assert(feed_in_chunks(&r, &rec, c, len, 1) == MQVPN_CAPSULE_OK);
    assert(rec.n == 1 && rec.type[0] == HANDLED && rec.len[0] == 300);
    assert(rec.first[0] == 0 && rec.last[0] == 299 % 251);
    free(c);
    mqvpn_capsule_reader_free(&r);
}

static void
split_across_many_reads(void)
{
    size_t len;
    uint8_t *c = capsule(HANDLED_2, 10000, 4, &len);
    for (size_t chunk = 2; chunk < 20; chunk += 3) {
        mqvpn_capsule_reader_t r = {0};
        rec_t rec = {0};
        assert(feed_in_chunks(&r, &rec, c, len, chunk) == MQVPN_CAPSULE_OK);
        assert(rec.n == 1 && rec.type[0] == HANDLED_2 && rec.len[0] == 10000);
        assert(rec.last[0] == 9999 % 251);
        mqvpn_capsule_reader_free(&r);
    }
    free(c);
}

static void
two_capsules_in_one_read(void)
{
    size_t a_len, b_len;
    uint8_t *a = capsule(HANDLED, 5, 1, &a_len);
    uint8_t *b = capsule(HANDLED_2, 0, 1, &b_len);
    uint8_t buf[64];
    memcpy(buf, a, a_len);
    memcpy(buf + a_len, b, b_len);
    mqvpn_capsule_reader_t r = {0};
    rec_t rec = {0};
    assert(mqvpn_capsule_reader_feed(&r, &handler, &rec, buf, a_len + b_len) ==
           MQVPN_CAPSULE_OK);
    assert(rec.n == 2);
    assert(rec.type[0] == HANDLED && rec.len[0] == 5 && rec.last[0] == 4);
    assert(rec.type[1] == HANDLED_2 && rec.len[1] == 0);
    free(a);
    free(b);
    mqvpn_capsule_reader_free(&r);
}

/* An unknown type over the cap is skipped, not buffered, and the capsule
 * after it still parses. */
static void
large_unknown_skipped_across_reads(void)
{
    size_t u_len, k_len;
    uint8_t *u = capsule(UNKNOWN, 3 * MQVPN_CAPSULE_MAX, 4, &u_len);
    uint8_t *k = capsule(HANDLED, 7, 1, &k_len);
    mqvpn_capsule_reader_t r = {0};
    rec_t rec = {0};
    assert(feed_in_chunks(&r, &rec, u, u_len, 4096) == MQVPN_CAPSULE_OK);
    assert(rec.n == 0 && r.cap < MQVPN_CAPSULE_MAX);
    assert(feed_in_chunks(&r, &rec, k, k_len, 3) == MQVPN_CAPSULE_OK);
    assert(rec.n == 1 && rec.type[0] == HANDLED && rec.len[0] == 7);
    free(u);
    free(k);
    mqvpn_capsule_reader_free(&r);
}

/* A small unknown capsule between two known ones in one read. */
static void
small_unknown_between_known(void)
{
    size_t a_len, u_len;
    uint8_t *a = capsule(HANDLED, 2, 1, &a_len);
    uint8_t *u = capsule(UNKNOWN, 3, 1, &u_len);
    uint8_t buf[64];
    size_t n = 0;
    memcpy(buf + n, a, a_len), n += a_len;
    memcpy(buf + n, u, u_len), n += u_len;
    memcpy(buf + n, a, a_len), n += a_len;
    mqvpn_capsule_reader_t r = {0};
    rec_t rec = {0};
    assert(mqvpn_capsule_reader_feed(&r, &handler, &rec, buf, n) == MQVPN_CAPSULE_OK);
    assert(rec.n == 2 && rec.type[0] == HANDLED && rec.type[1] == HANDLED);
    free(a);
    free(u);
    mqvpn_capsule_reader_free(&r);
}

/* A handled capsule of exactly the cap (header included) fits; one byte more
 * fails once the cap is buffered. */
static void
handled_capsule_cap(void)
{
    size_t len;
    uint8_t *fit = capsule(HANDLED, MQVPN_CAPSULE_MAX - 5, 4, &len);
    assert(len == MQVPN_CAPSULE_MAX);
    mqvpn_capsule_reader_t r = {0};
    rec_t rec = {0};
    assert(feed_in_chunks(&r, &rec, fit, len, 4096) == MQVPN_CAPSULE_OK);
    assert(rec.n == 1 && rec.len[0] == MQVPN_CAPSULE_MAX - 5);
    mqvpn_capsule_reader_free(&r);
    free(fit);

    uint8_t *over = capsule(HANDLED, MQVPN_CAPSULE_MAX - 4, 4, &len);
    rec = (rec_t){0};
    assert(feed_in_chunks(&r, &rec, over, MQVPN_CAPSULE_MAX - 1, 4096) ==
           MQVPN_CAPSULE_OK);
    assert(feed_in_chunks(&r, &rec, over + MQVPN_CAPSULE_MAX - 1, 1, 1) ==
           MQVPN_CAPSULE_TOO_LARGE);
    assert(rec.n == 0);
    mqvpn_capsule_reader_free(&r);
    free(over);
}

/* Every varint size for the length, including an 8-byte one that encodes a
 * small value, and the largest 1-byte value. */
static void
varint_length_sizes(void)
{
    static const size_t sizes[] = {1, 2, 4, 8};
    for (size_t i = 0; i < 4; i++) {
        size_t len;
        uint8_t *c = capsule(HANDLED, 63, sizes[i], &len);
        mqvpn_capsule_reader_t r = {0};
        rec_t rec = {0};
        assert(feed_in_chunks(&r, &rec, c, len, 1) == MQVPN_CAPSULE_OK);
        assert(rec.n == 1 && rec.len[0] == 63);
        free(c);
        mqvpn_capsule_reader_free(&r);
    }

    /* 2-byte type varint: 0x41 0x00 = type 256, unknown, skipped */
    uint8_t buf[] = {0x41, 0x00, 0x02, 0xaa, 0xbb, HANDLED, 0x01, 0x7f};
    mqvpn_capsule_reader_t r = {0};
    rec_t rec = {0};
    assert(feed_in_chunks(&r, &rec, buf, sizeof(buf), 1) == MQVPN_CAPSULE_OK);
    assert(rec.n == 1 && rec.type[0] == HANDLED && rec.first[0] == 0x7f);
    mqvpn_capsule_reader_free(&r);
}

static void
callback_rejects(void)
{
    size_t len;
    uint8_t *c = capsule(HANDLED, 1, 1, &len);
    mqvpn_capsule_reader_t r = {0};
    rec_t rec = {.reject = 1};
    assert(mqvpn_capsule_reader_feed(&r, &handler, &rec, c, len) ==
           MQVPN_CAPSULE_REJECTED);
    assert(rec.n == 1);
    /* The framing is lost: a later, valid capsule is not parsed. */
    assert(mqvpn_capsule_reader_feed(&r, &handler, &rec, c, len) ==
           MQVPN_CAPSULE_REJECTED);
    assert(rec.n == 1);
    free(c);
    mqvpn_capsule_reader_free(&r);
}

/* 8-byte length at the varint maximum, 2^62 - 1. */
static void
max_varint_length(void)
{
    const uint64_t max = ((uint64_t)1 << 62) - 1;
    uint8_t hdr[9];
    hdr[0] = UNKNOWN;
    put_varint(hdr + 1, max, 8);

    /* Unknown type: skipped, nothing buffered, the counter counts down. */
    mqvpn_capsule_reader_t r = {0};
    rec_t rec = {0};
    assert(mqvpn_capsule_reader_feed(&r, &handler, &rec, hdr, sizeof(hdr)) ==
           MQVPN_CAPSULE_OK);
    assert(r.skip == max && r.len == 0);
    static uint8_t body[70000];
    assert(mqvpn_capsule_reader_feed(&r, &handler, &rec, body, sizeof(body)) ==
           MQVPN_CAPSULE_OK);
    assert(r.skip == max - sizeof(body) && r.len == 0 && rec.n == 0);
    mqvpn_capsule_reader_free(&r);

    /* Handled type: fails at the cap, and stays failed. */
    hdr[0] = HANDLED;
    mqvpn_capsule_reader_t h = {0};
    assert(mqvpn_capsule_reader_feed(&h, &handler, &rec, hdr, sizeof(hdr)) ==
           MQVPN_CAPSULE_OK);
    /* The claimed length alone reserves nothing beyond the first block. */
    assert(mqvpn_capsule_reader_feed(&h, &handler, &rec, body, 1) == MQVPN_CAPSULE_OK);
    assert(h.cap == 4096);
    assert(mqvpn_capsule_reader_feed(&h, &handler, &rec, body, sizeof(body)) ==
           MQVPN_CAPSULE_TOO_LARGE);
    assert(h.len == MQVPN_CAPSULE_MAX && rec.n == 0);
    assert(mqvpn_capsule_reader_feed(&h, &handler, &rec, body, 1) ==
           MQVPN_CAPSULE_TOO_LARGE);
    mqvpn_capsule_reader_free(&h);
}

int
main(void)
{
    printf("test_capsule_reader:\n");
    RUN(split_across_one_byte_reads);
    RUN(split_across_many_reads);
    RUN(two_capsules_in_one_read);
    RUN(large_unknown_skipped_across_reads);
    RUN(small_unknown_between_known);
    RUN(handled_capsule_cap);
    RUN(varint_length_sizes);
    RUN(callback_rejects);
    RUN(max_varint_length);
    printf("%d tests passed\n", g_run);
    return 0;
}
