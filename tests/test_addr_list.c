// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * test_addr_list.c — unit tests for the CONNECT-IP address list codec
 * (RFC 9484 §4.7).
 */

/* Keep assert() live even in Release builds (CI-checked). */
#undef NDEBUG
#include <assert.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <xquic/xquic.h>
#include <xquic/xqc_http3.h>

#include "addr_list.h"

static int g_run = 0;
#define RUN(fn)                  \
    do {                         \
        printf("  %-40s ", #fn); \
        fn();                    \
        g_run++;                 \
        printf("PASS\n");        \
    } while (0)

static const uint8_t HOST4[4] = {10, 0, 0, 2};
static const uint8_t HOST6[16] = {0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
static const uint8_t ZERO[16];

static mqvpn_addr_list_t
list_v4(void)
{
    mqvpn_addr_list_t l;
    memset(&l, 0, sizeof(l));
    l.has_v4 = 1;
    memcpy(l.v4, HOST4, 4);
    return l;
}

static mqvpn_addr_list_t
list_dual(void)
{
    mqvpn_addr_list_t l = list_v4();
    l.has_v6 = 1;
    memcpy(l.v6, HOST6, 16);
    return l;
}

/* v4 + v6 + 16 LANs 192.168.<i>.0/24 */
static mqvpn_addr_list_t
list_max(void)
{
    mqvpn_addr_list_t l = list_dual();
    l.n_lan = MQVPN_ADDR_LIST_MAX_LAN;
    for (int i = 0; i < l.n_lan; i++) {
        l.lan[i] = (mqvpn_lan_prefix_t){{192, 168, (uint8_t)i, 0}, 24};
    }
    return l;
}

static mqvpn_addr_req_t
req(uint64_t id, uint8_t ip_ver, const uint8_t *addr)
{
    mqvpn_addr_req_t r;
    memset(&r, 0, sizeof(r));
    r.id = id;
    r.ip_ver = ip_ver;
    memcpy(r.addr, addr, ip_ver == 4 ? 4 : 16);
    r.prefix = ip_ver == 4 ? 32 : 128;
    return r;
}

/* One entry with a 1-byte ID, written by hand. */
static size_t
put4(uint8_t *p, uint8_t id, uint8_t a, uint8_t b, uint8_t c, uint8_t d, uint8_t prefix)
{
    const uint8_t e[7] = {id, 4, a, b, c, d, prefix};
    memcpy(p, e, sizeof(e));
    return sizeof(e);
}

static size_t
put6(uint8_t *p, uint8_t id, const uint8_t addr[16], uint8_t prefix)
{
    p[0] = id;
    p[1] = 6;
    memcpy(p + 2, addr, 16);
    p[18] = prefix;
    return 19;
}

typedef struct {
    uint64_t id;
    uint8_t ver;
    uint8_t addr[16];
    uint8_t prefix;
} ent_t;

/* Split a payload into entries with xquic's parser; asserts it is whole. */
static int
split(const uint8_t *p, size_t len, ent_t *e, int max)
{
    int n = 0;
    while (len > 0) {
        size_t alen, used;
        assert(n < max);
        memset(&e[n], 0, sizeof(e[n]));
        assert(xqc_h3_ext_connectip_parse_address_assign(p, len, &e[n].id, &e[n].ver,
                                                         e[n].addr, &alen, &e[n].prefix,
                                                         &used) == XQC_OK);
        p += used;
        len -= used;
        n++;
    }
    return n;
}

static int
ent_is(const ent_t *e, uint64_t id, uint8_t ver, const uint8_t *addr, uint8_t prefix)
{
    return e->id == id && e->ver == ver && e->prefix == prefix &&
           memcmp(e->addr, addr, ver == 4 ? 4 : 16) == 0;
}

static void
encode_host_only(void)
{
    mqvpn_addr_list_t l = list_v4();
    uint8_t buf[MQVPN_ADDR_LIST_PAYLOAD_MAX];
    const uint8_t want[] = {0x00, 0x04, 0x0a, 0x00, 0x00, 0x02, 0x20};
    assert(mqvpn_addr_list_encode(&l, NULL, 0, buf, sizeof(buf)) == sizeof(want));
    assert(memcmp(buf, want, sizeof(want)) == 0);
}

static void
encode_dual_stack_one_payload(void)
{
    mqvpn_addr_list_t l = list_dual();
    uint8_t buf[MQVPN_ADDR_LIST_PAYLOAD_MAX];
    ent_t e[2];
    size_t n = mqvpn_addr_list_encode(&l, NULL, 0, buf, sizeof(buf));
    assert(n == 7 + 19);
    assert(split(buf, n, e, 2) == 2);
    assert(ent_is(&e[0], 0, 4, HOST4, 32));
    assert(ent_is(&e[1], 0, 6, HOST6, 128));
}

static void
encode_max_is_138(void)
{
    mqvpn_addr_list_t l = list_max();
    uint8_t buf[MQVPN_ADDR_LIST_PAYLOAD_MAX];
    assert(mqvpn_addr_list_encode(&l, NULL, 0, buf, sizeof(buf)) == 138);
}

static void
encode_answers_request(void)
{
    mqvpn_addr_list_t l = list_dual();
    mqvpn_addr_req_t r = req(1, 4, ZERO);
    uint8_t buf[MQVPN_ADDR_LIST_PAYLOAD_MAX];
    ent_t e[4];
    size_t n = mqvpn_addr_list_encode(&l, &r, 1, buf, sizeof(buf));
    assert(split(buf, n, e, 4) == 2); /* the IPv4 host appears once */
    assert(ent_is(&e[0], 1, 4, HOST4, 32));
    assert(ent_is(&e[1], 0, 6, HOST6, 128));
}

static void
encode_exact_match_wins_over_order(void)
{
    mqvpn_addr_list_t l = list_v4();
    const uint8_t other[4] = {10, 9, 9, 9};
    mqvpn_addr_req_t r[2] = {req(1, 4, other), req(2, 4, HOST4)};
    uint8_t buf[MQVPN_ADDR_LIST_PAYLOAD_MAX];
    ent_t e[4];
    size_t n = mqvpn_addr_list_encode(&l, r, 2, buf, sizeof(buf));
    assert(split(buf, n, e, 4) == 2);
    assert(ent_is(&e[0], 1, 4, ZERO, 32));
    assert(ent_is(&e[1], 2, 4, HOST4, 32));
}

static void
encode_specific_mismatch_denied(void)
{
    mqvpn_addr_list_t l = list_v4();
    const uint8_t other[4] = {10, 9, 9, 9};
    mqvpn_addr_req_t r = req(1, 4, other);
    uint8_t buf[MQVPN_ADDR_LIST_PAYLOAD_MAX];
    ent_t e[4];
    size_t n = mqvpn_addr_list_encode(&l, &r, 1, buf, sizeof(buf));
    assert(split(buf, n, e, 4) == 2);
    assert(ent_is(&e[0], 1, 4, ZERO, 32));
    assert(ent_is(&e[1], 0, 4, HOST4, 32));
}

static void
encode_second_any_denied(void)
{
    mqvpn_addr_list_t l = list_v4();
    mqvpn_addr_req_t r[2] = {req(1, 4, ZERO), req(2, 4, ZERO)};
    uint8_t buf[MQVPN_ADDR_LIST_PAYLOAD_MAX];
    ent_t e[4];
    size_t n = mqvpn_addr_list_encode(&l, r, 2, buf, sizeof(buf));
    assert(split(buf, n, e, 4) == 2);
    assert(ent_is(&e[0], 1, 4, HOST4, 32));
    assert(ent_is(&e[1], 2, 4, ZERO, 32));
}

static void
encode_v6_request_without_v6(void)
{
    mqvpn_addr_list_t l = list_v4();
    mqvpn_addr_req_t r = req(2, 6, ZERO);
    uint8_t buf[MQVPN_ADDR_LIST_PAYLOAD_MAX];
    ent_t e[4];
    size_t n = mqvpn_addr_list_encode(&l, &r, 1, buf, sizeof(buf));
    assert(split(buf, n, e, 4) == 2);
    assert(ent_is(&e[0], 2, 6, ZERO, 128));
    assert(ent_is(&e[1], 0, 4, HOST4, 32));
}

static void
encode_large_id(void)
{
    mqvpn_addr_list_t l = list_v4(), back;
    mqvpn_addr_req_t r = req(0x3fffffffffffffffULL, 4, ZERO);
    uint8_t buf[MQVPN_ADDR_LIST_PAYLOAD_MAX];
    const uint8_t id8[8] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    size_t n = mqvpn_addr_list_encode(&l, &r, 1, buf, sizeof(buf));
    assert(n == 8 + 6);
    assert(memcmp(buf, id8, 8) == 0);
    assert(mqvpn_addr_list_decode(buf, n, &back) == 0);
    assert(mqvpn_addr_list_equal(&l, &back));
}

/* 2^62 and up is not a varint: nothing is written. */
static void
encode_rejects_non_varint_id(void)
{
    mqvpn_addr_list_t l = list_v4();
    mqvpn_addr_req_t r[2] = {req(1, 4, ZERO), req(0x4000000000000000ULL, 4, ZERO)};
    uint8_t buf[MQVPN_ADDR_LIST_PAYLOAD_MAX];
    assert(mqvpn_addr_list_encode(&l, r, 2, buf, sizeof(buf)) == 0);
    r[1].id = UINT64_MAX;
    assert(mqvpn_addr_list_encode(&l, r, 2, buf, sizeof(buf)) == 0);
    assert(mqvpn_addr_request_encode_v4_any(0x4000000000000000ULL, buf, sizeof(buf)) ==
           0);
    assert(mqvpn_addr_request_encode_v4_any(UINT64_MAX, buf, sizeof(buf)) == 0);
    assert(mqvpn_addr_request_encode_v4_any(0, buf, sizeof(buf)) == 0);
    assert(mqvpn_addr_request_encode_v4_any(0x3fffffffffffffffULL, buf, sizeof(buf)) ==
           8 + 6);
}

/* IDs in the 2-byte and 4-byte varint forms survive parse and answer. */
static void
request_id_varint_widths(void)
{
    const uint8_t pay[] = {0x40, 0x40, 4,    0,    0, 0, 0, 32,         /* ID 64 */
                           0x80, 0x00, 0x40, 0x00, 4, 0, 0, 0,  0, 32}; /* ID 16384 */
    mqvpn_addr_list_t l = list_v4();
    mqvpn_addr_req_t out[2];
    uint8_t buf[MQVPN_ADDR_LIST_PAYLOAD_MAX];
    ent_t e[2];
    int n_out = 0;
    assert(mqvpn_addr_request_parse(pay, sizeof(pay), out,
                                    MQVPN_ADDR_REQ_MAX_ENTRIES(sizeof(pay)),
                                    &n_out) == 0);
    assert(n_out == 2 && out[0].id == 64 && out[1].id == 16384);

    size_t n = mqvpn_addr_list_encode(&l, out, 2, buf, sizeof(buf));
    assert(n == sizeof(pay));
    assert(memcmp(buf, pay, 2) == 0 && memcmp(buf + 8, pay + 8, 4) == 0);
    assert(split(buf, n, e, 2) == 2);
    assert(ent_is(&e[0], 64, 4, HOST4, 32));
    assert(ent_is(&e[1], 16384, 4, ZERO, 32));
}

/* An IPv6 request naming the host gets it, ahead of an earlier "any". */
static void
encode_v6_exact_match(void)
{
    mqvpn_addr_list_t l = list_dual();
    mqvpn_addr_req_t r[2] = {req(1, 6, ZERO), req(2, 6, HOST6)};
    uint8_t buf[MQVPN_ADDR_LIST_PAYLOAD_MAX];
    ent_t e[3];
    size_t n = mqvpn_addr_list_encode(&l, r, 2, buf, sizeof(buf));
    assert(split(buf, n, e, 3) == 3);
    assert(ent_is(&e[0], 1, 6, ZERO, 128));
    assert(ent_is(&e[1], 2, 6, HOST6, 128));
    assert(ent_is(&e[2], 0, 4, HOST4, 32));
}

static void
encode_capacity(void)
{
    enum { N = 2000 };
    mqvpn_addr_list_t l = list_v4();
    uint8_t small[7];
    assert(mqvpn_addr_list_encode(&l, NULL, 0, small, 6) == 0);
    assert(mqvpn_addr_list_encode(&l, NULL, 0, small, 7) == 7);

    l = list_max();
    mqvpn_addr_req_t *r = calloc(N, sizeof(*r));
    ent_t *e = calloc(N + 18, sizeof(*e));
    size_t cap = (size_t)N * 26 + MQVPN_ADDR_LIST_PAYLOAD_MAX;
    uint8_t *buf = malloc(cap);
    assert(r && e && buf);
    for (int i = 0; i < N; i++)
        r[i] = req((1ULL << 30) + (uint64_t)i, 6, ZERO); /* 8-byte varint */

    size_t n = mqvpn_addr_list_encode(&l, r, N, buf, cap);
    assert(n == (size_t)N * 26 + 138 - 19); /* the IPv6 host went to a request */
    assert(split(buf, n, e, N + 18) == N + 17);
    assert(ent_is(&e[0], r[0].id, 6, HOST6, 128));
    for (int i = 1; i < N; i++)
        assert(ent_is(&e[i], r[i].id, 6, ZERO, 128));
    assert(ent_is(&e[N], 0, 4, HOST4, 32));
    for (int i = 0; i < MQVPN_ADDR_LIST_MAX_LAN; i++)
        assert(ent_is(&e[N + 1 + i], 0, 4, l.lan[i].addr, 24));

    assert(mqvpn_addr_list_encode(&l, r, N, buf, n - 1) == 0);
    assert(mqvpn_addr_list_encode(&l, r, N, buf, n) == n);

    free(buf);
    free(e);
    free(r);
}

static void
decode_roundtrip(void)
{
    mqvpn_addr_list_t in[3] = {list_v4(), list_dual(), list_max()};
    for (int i = 0; i < 3; i++) {
        uint8_t buf[MQVPN_ADDR_LIST_PAYLOAD_MAX];
        mqvpn_addr_list_t back;
        size_t n = mqvpn_addr_list_encode(&in[i], NULL, 0, buf, sizeof(buf));
        assert(n > 0);
        assert(mqvpn_addr_list_decode(buf, n, &back) == 0);
        assert(mqvpn_addr_list_equal(&in[i], &back));
    }
}

static void
decode_any_order(void)
{
    mqvpn_addr_list_t want = list_dual(), got;
    want.n_lan = 2;
    want.lan[0] = (mqvpn_lan_prefix_t){{192, 168, 1, 0}, 24};
    want.lan[1] = (mqvpn_lan_prefix_t){{172, 16, 0, 0}, 12};

    uint8_t buf[64];
    size_t n = 0;
    n += put4(buf + n, 0, 172, 16, 0, 0, 12);
    n += put6(buf + n, 0, HOST6, 128);
    n += put4(buf + n, 0, 192, 168, 1, 0, 24);
    n += put4(buf + n, 0, 10, 0, 0, 2, 32);
    assert(mqvpn_addr_list_decode(buf, n, &got) == 0);
    assert(got.has_v4 && got.has_v6 && got.n_lan == 2);
    assert(mqvpn_addr_list_equal(&want, &got));
}

static void
decode_slash0(void)
{
    mqvpn_addr_list_t got;
    uint8_t buf[64];
    size_t n = 0;
    n += put4(buf + n, 1, 0, 0, 0, 0, 32);
    n += put4(buf + n, 0, 0, 0, 0, 0, 0);
    n += put6(buf + n, 2, ZERO, 128);
    assert(mqvpn_addr_list_decode(buf, n, &got) == 0);
    assert(!got.has_v4 && !got.has_v6 && got.n_lan == 1);
    assert(got.lan[0].prefix == 0 && memcmp(got.lan[0].addr, ZERO, 4) == 0);
}

static void
assert_rejected(const uint8_t *p, size_t n)
{
    mqvpn_addr_list_t out, before;
    memset(&out, 0xAB, sizeof(out));
    before = out;
    assert(mqvpn_addr_list_decode(p, n, &out) == -1);
    assert(memcmp(&out, &before, sizeof(out)) == 0);
}

static void
decode_rejects(void)
{
    uint8_t buf[256];
    const uint8_t net6[16] = {0xfd};
    const uint8_t host6b[16] = {0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3};
    size_t n;

    n = put4(buf, 0, 10, 0, 0, 2, 32);
    n += put4(buf + n, 0, 10, 0, 0, 3, 32);
    assert_rejected(buf, n); /* two IPv4 /32 */

    n = put6(buf, 0, HOST6, 128);
    n += put6(buf + n, 0, host6b, 128);
    assert_rejected(buf, n); /* two IPv6 /128 */

    n = put6(buf, 0, net6, 64);
    assert_rejected(buf, n); /* IPv6 LAN */

    n = 0;
    for (int i = 0; i < MQVPN_ADDR_LIST_MAX_LAN + 1; i++)
        n += put4(buf + n, 0, 192, 168, (uint8_t)i, 0, 24);
    assert_rejected(buf, n); /* 17 LANs */

    n = put4(buf, 0, 192, 168, 1, 1, 24);
    assert_rejected(buf, n); /* host bits set */

    n = put4(buf, 0, 10, 0, 0, 0, 33);
    assert_rejected(buf, n); /* prefix longer than the address */

    n = put4(buf, 0, 10, 0, 0, 2, 32);
    n += put4(buf + n, 0, 192, 168, 1, 0, 24);
    assert_rejected(buf, n - 1); /* truncated last entry */
}

static void
decode_empty(void)
{
    mqvpn_addr_list_t out;
    memset(&out, 0xAB, sizeof(out));
    assert(mqvpn_addr_list_decode(NULL, 0, &out) == 0);
    assert(out.has_v4 == 0 && out.has_v6 == 0 && out.n_lan == 0);
}

static void
equal_ignores_order_not_content(void)
{
    mqvpn_addr_list_t a = list_dual(), b;
    a.n_lan = 3;
    a.lan[0] = (mqvpn_lan_prefix_t){{192, 168, 1, 0}, 24};
    a.lan[1] = (mqvpn_lan_prefix_t){{192, 168, 2, 0}, 24};
    a.lan[2] = (mqvpn_lan_prefix_t){{172, 16, 0, 0}, 12};

    b = a;
    b.lan[0] = a.lan[2];
    b.lan[1] = a.lan[0];
    b.lan[2] = a.lan[1];
    assert(mqvpn_addr_list_equal(&a, &b));
    assert(mqvpn_addr_list_equal(&b, &a));

    b.lan[0].prefix = 13;
    assert(!mqvpn_addr_list_equal(&a, &b));

    b = a;
    b.has_v6 = 0;
    assert(!mqvpn_addr_list_equal(&a, &b));

    b = a;
    b.v4[3] = 3;
    assert(!mqvpn_addr_list_equal(&a, &b));

    b = a;
    b.n_lan = 2;
    assert(!mqvpn_addr_list_equal(&a, &b));

    b = a;
    b.lan[1] = b.lan[0]; /* a repeated LAN does not stand in for a missing one */
    assert(!mqvpn_addr_list_equal(&b, &a));

    b = a;
    b.lan[b.n_lan++] = a.lan[0]; /* the same set, one LAN listed twice */
    assert(mqvpn_addr_list_equal(&a, &b));
    assert(mqvpn_addr_list_equal(&b, &a));
}

static void
src_allowed(void)
{
    mqvpn_addr_list_t l = list_v4();
    const uint8_t in[4] = {192, 168, 100, 5}, out[4] = {192, 168, 101, 1};
    const uint8_t lo[4] = {192, 168, 100, 0}, hi[4] = {192, 168, 100, 255};

    assert(mqvpn_addr_list_src_allowed_v4(&l, HOST4));
    assert(!mqvpn_addr_list_src_allowed_v4(&l, in)); /* host-only list */

    l.n_lan = 1;
    l.lan[0] = (mqvpn_lan_prefix_t){{192, 168, 100, 0}, 24};
    assert(mqvpn_addr_list_src_allowed_v4(&l, HOST4));
    assert(mqvpn_addr_list_src_allowed_v4(&l, in));
    assert(!mqvpn_addr_list_src_allowed_v4(&l, out));
    assert(mqvpn_addr_list_src_allowed_v4(&l, lo));
    assert(mqvpn_addr_list_src_allowed_v4(&l, hi));

    l.lan[0] = (mqvpn_lan_prefix_t){{0, 0, 0, 0}, 0};
    assert(mqvpn_addr_list_src_allowed_v4(&l, out));
    assert(mqvpn_addr_list_src_allowed_v4(&l, hi));

    /* A prefix no decoder produces matches nothing (and shifts nothing). */
    l.lan[0] = (mqvpn_lan_prefix_t){{192, 168, 100, 0}, 33};
    assert(!mqvpn_addr_list_src_allowed_v4(&l, lo));
    l.lan[0].prefix = 255;
    assert(!mqvpn_addr_list_src_allowed_v4(&l, lo));
}

static void
assert_req_malformed(const uint8_t *p, size_t n, int max)
{
    mqvpn_addr_req_t out[8];
    int n_out = 0;
    assert(max <= 8);
    assert(mqvpn_addr_request_parse(p, n, out, max, &n_out) == MQVPN_ADDR_REQ_MALFORMED);
}

static void
request_parse(void)
{
    uint8_t buf[33 * 7];
    mqvpn_addr_req_t out[33];
    int n_out = -1;
    size_t n;

    n = put4(buf, 7, 10, 0, 0, 0, 24);
    assert(mqvpn_addr_request_parse(buf, n, out, MQVPN_ADDR_REQ_MAX_ENTRIES(n), &n_out) ==
           0);
    assert(n_out == 1);
    assert(out[0].id == 7 && out[0].ip_ver == 4 && out[0].prefix == 24);
    assert(memcmp(out[0].addr, (const uint8_t[4]){10, 0, 0, 0}, 4) == 0);

    n += put6(buf + n, 9, HOST6, 128);
    assert(mqvpn_addr_request_parse(buf, n, out, MQVPN_ADDR_REQ_MAX_ENTRIES(n), &n_out) ==
           0);
    assert(n_out == 2);
    assert(out[0].id == 7 && out[0].ip_ver == 4);
    assert(out[1].id == 9 && out[1].ip_ver == 6 && out[1].prefix == 128);
    assert(memcmp(out[1].addr, HOST6, 16) == 0);

    assert_req_malformed(NULL, 0, 8); /* no entry */
    n = put4(buf, 0, 0, 0, 0, 0, 32);
    assert_req_malformed(buf, n, 8); /* ID 0 */
    n = put4(buf, 1, 0, 0, 0, 0, 32);
    buf[1] = 5;
    assert_req_malformed(buf, n, 8); /* IP version 5 */
    n = put4(buf, 1, 0, 0, 0, 0, 33);
    assert_req_malformed(buf, n, 8); /* prefix longer than the address */
    n = put4(buf, 1, 10, 0, 0, 1, 24);
    assert_req_malformed(buf, n, 8); /* host bits set */
    n = put4(buf, 1, 0, 0, 0, 0, 32);
    assert_req_malformed(buf, n - 1, 8); /* truncated */

    n = 0;
    for (int i = 0; i < 3; i++)
        n += put4(buf + n, (uint8_t)(i + 1), 0, 0, 0, 0, 32);
    assert_req_malformed(buf, n, 2); /* more than max */

    n = put4(buf, 4, 0, 0, 0, 0, 32);
    n += put4(buf + n, 4, 0, 0, 0, 0, 32);
    assert(mqvpn_addr_request_parse(buf, n, out, MQVPN_ADDR_REQ_MAX_ENTRIES(n), &n_out) ==
           0);
    assert(n_out == 2 && out[0].id == 4 && out[1].id == 4); /* reuse is not tracked */

    n = 0;
    for (int i = 0; i < 33; i++)
        n += put4(buf + n, (uint8_t)(i + 1), 0, 0, 0, 0, 32);
    assert(MQVPN_ADDR_REQ_MAX_ENTRIES(n) == 33);
    assert(mqvpn_addr_request_parse(buf, n, out, MQVPN_ADDR_REQ_MAX_ENTRIES(n), &n_out) ==
           0);
    assert(n_out == 33 && out[32].id == 33);
}

static void
request_answer(void)
{
    mqvpn_addr_list_t l = {.has_v4 = 1, .v4 = {10, 0, 0, 2}};
    uint8_t req[2 * 7], want[2 * 7], *out = NULL;
    size_t out_len = 99;
    mqvpn_addr_req_t first = {0};

    /* the host goes to the first request without a preference */
    size_t n = put4(req, 7, 0, 0, 0, 0, 32);
    n += put4(req + n, 9, 0, 0, 0, 0, 32);
    assert(mqvpn_addr_request_answer(&l, req, n, &out, &out_len, &first) == 0);
    size_t w = put4(want, 7, 10, 0, 0, 2, 32);
    w += put4(want + w, 9, 0, 0, 0, 0, 32);
    assert(out && out_len == w && memcmp(out, want, w) == 0);
    assert(first.id == 7 && first.ip_ver == 4);
    free(out);

    /* nothing to assign: every request is denied */
    const mqvpn_addr_list_t none = {0};
    assert(mqvpn_addr_request_answer(&none, req, 7, &out, &out_len, NULL) == 0);
    assert(out && out_len == 7 && memcmp(out, req, 7) == 0);
    free(out);

    /* malformed: nothing to free, and first is left alone */
    out = (uint8_t *)req;
    first.id = 42;
    assert(mqvpn_addr_request_answer(&l, NULL, 0, &out, &out_len, &first) ==
           MQVPN_ADDR_REQ_MALFORMED);
    assert(out == NULL && out_len == 0 && first.id == 42);
    out = (uint8_t *)req;
    assert(mqvpn_addr_request_answer(&l, req, n - 1, &out, &out_len, NULL) ==
           MQVPN_ADDR_REQ_MALFORMED);
    assert(out == NULL && out_len == 0);
}

static void
request_encode_v4_any(void)
{
    uint8_t buf[16];
    const uint8_t want[] = {0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x20};
    mqvpn_addr_req_t out[1];
    int n_out = 0;
    assert(mqvpn_addr_request_encode_v4_any(1, buf, sizeof(buf)) == sizeof(want));
    assert(memcmp(buf, want, sizeof(want)) == 0);
    assert(mqvpn_addr_request_parse(buf, sizeof(want), out, 1, &n_out) == 0);
    assert(n_out == 1 && out[0].id == 1 && out[0].ip_ver == 4 && out[0].prefix == 32);
    assert(memcmp(out[0].addr, ZERO, 4) == 0);
    assert(mqvpn_addr_request_encode_v4_any(1, buf, 6) == 0);
}

static void
route_adv(void)
{
    uint8_t buf[64];
    const uint8_t v4[] = {0x04, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00};
    uint8_t v6[34];
    v6[0] = 6;
    memset(v6 + 1, 0x00, 16);
    memset(v6 + 17, 0xff, 16);
    v6[33] = 0;

    assert(mqvpn_route_adv_encode_all(0, buf, sizeof(buf)) == 10);
    assert(memcmp(buf, v4, 10) == 0);
    assert(xqc_h3_ext_connectip_validate_route_advertisement(buf, 10) == XQC_OK);

    assert(mqvpn_route_adv_encode_all(1, buf, sizeof(buf)) == 10 + 34);
    assert(memcmp(buf, v4, 10) == 0);
    assert(memcmp(buf + 10, v6, 34) == 0);
    assert(xqc_h3_ext_connectip_validate_route_advertisement(buf, 44) == XQC_OK);

    assert(mqvpn_route_adv_encode_all(0, buf, 9) == 0);
    assert(mqvpn_route_adv_encode_all(1, buf, 43) == 0);

    /* One family at a time: the capsules a stream without the list gets. */
    assert(mqvpn_route_adv_encode_family(4, buf, sizeof(buf)) == 10);
    assert(memcmp(buf, v4, 10) == 0);
    assert(mqvpn_route_adv_encode_family(6, buf, sizeof(buf)) == 34);
    assert(memcmp(buf, v6, 34) == 0);
    assert(xqc_h3_ext_connectip_validate_route_advertisement(buf, 34) == XQC_OK);
    assert(mqvpn_route_adv_encode_family(4, buf, 9) == 0);
    assert(mqvpn_route_adv_encode_family(6, buf, 33) == 0);
}

static void
header(void)
{
    assert(mqvpn_addr_list_header_name("mqvpn-addr-list", 15) == 1);
    assert(mqvpn_addr_list_header_name("mqvpn-addr-lists", 16) == 0);
    assert(mqvpn_addr_list_header_name("mqvpn-addr-lis", 14) == 0);
    assert(mqvpn_addr_list_header_value_ok("1", 1) == 1);
    assert(mqvpn_addr_list_header_value_ok("2", 1) == 0);
    assert(mqvpn_addr_list_header_value_ok("1 ", 2) == 0);
    assert(mqvpn_addr_list_header_value_ok("", 0) == 0);
}

int
main(void)
{
    printf("test_addr_list\n");
    RUN(encode_host_only);
    RUN(encode_dual_stack_one_payload);
    RUN(encode_max_is_138);
    RUN(encode_answers_request);
    RUN(encode_exact_match_wins_over_order);
    RUN(encode_specific_mismatch_denied);
    RUN(encode_second_any_denied);
    RUN(encode_v6_request_without_v6);
    RUN(encode_large_id);
    RUN(encode_rejects_non_varint_id);
    RUN(request_id_varint_widths);
    RUN(encode_v6_exact_match);
    RUN(encode_capacity);
    RUN(decode_roundtrip);
    RUN(decode_any_order);
    RUN(decode_slash0);
    RUN(decode_rejects);
    RUN(decode_empty);
    RUN(equal_ignores_order_not_content);
    RUN(src_allowed);
    RUN(request_parse);
    RUN(request_answer);
    RUN(request_encode_v4_any);
    RUN(route_adv);
    RUN(header);
    printf("%d tests passed\n", g_run);
    return 0;
}
