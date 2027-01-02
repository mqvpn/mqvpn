// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* test_user_routes.c — unit tests for the UserRoutes prefix table. */

/* Keep assert() live even in Release builds (CI-checked). */
#undef NDEBUG
#include <assert.h>

#include <stdio.h>
#include <string.h>

#include "user_routes.h"

static int g_run = 0;
#define RUN(fn)                  \
    do {                         \
        printf("  %-40s ", #fn); \
        fn();                    \
        g_run++;                 \
        printf("PASS\n");        \
    } while (0)

#define IP(a, b, c, d) \
    ((uint32_t)(a) << 24 | (uint32_t)(b) << 16 | (uint32_t)(c) << 8 | (uint32_t)(d))

static mqvpn_route_table_t g_t;

static uint32_t
mask_of(int len)
{
    return len ? 0xFFFFFFFFu << (32 - len) : 0;
}

/* addr is cut to len. */
static mqvpn_user_route_t
row(uint32_t addr, int len, int slot)
{
    addr &= mask_of(len);
    return (mqvpn_user_route_t){
        .net = {.addr = {(uint8_t)(addr >> 24), (uint8_t)(addr >> 16),
                         (uint8_t)(addr >> 8), (uint8_t)addr},
                .prefix = (uint8_t)len},
        .slot = (uint8_t)slot,
    };
}

static uint32_t
row_start(const mqvpn_user_route_t *r)
{
    return IP(r->net.addr[0], r->net.addr[1], r->net.addr[2], r->net.addr[3]);
}

static uint32_t
row_end(const mqvpn_user_route_t *r)
{
    return row_start(r) | ~mask_of(r->net.prefix);
}

static int
owner(uint32_t addr)
{
    const uint8_t a[4] = {(uint8_t)(addr >> 24), (uint8_t)(addr >> 16),
                          (uint8_t)(addr >> 8), (uint8_t)addr};
    return mqvpn_route_table_lookup(&g_t, a);
}

static void
parse(void)
{
    static const struct {
        const char *s;
        uint8_t addr[4];
        uint8_t prefix;
    } ok[] = {
        {"0.0.0.0/0", {0, 0, 0, 0}, 0},
        {"10.0.0.0/8", {10, 0, 0, 0}, 8},
        {"192.168.100.0/24", {192, 168, 100, 0}, 24},
        {"192.168.1.1/32", {192, 168, 1, 1}, 32},
        {"255.255.255.255/32", {255, 255, 255, 255}, 32},
    };
    static const char *const bad[] = {
        "0.0.0.0/32",
        "192.168.1.5/24",
        "1.0.0.0/0",
        "10.0.0.0",
        "10.0.0.0/",
        "10.0.0.0/33",
        "10.0.0.0/-1",
        "10.0.0.0/24x",
        "10.0.0/24",
        "fd00::/64",
        "2001:db8:1111:2222:3333:4444:5555:6666/128",
        "",
    };
    for (size_t i = 0; i < sizeof(ok) / sizeof(ok[0]); i++) {
        mqvpn_lan_prefix_t p = {{9, 9, 9, 9}, 99};
        assert(mqvpn_user_route_parse(ok[i].s, &p) == 0);
        assert(memcmp(p.addr, ok[i].addr, 4) == 0);
        assert(p.prefix == ok[i].prefix);
    }
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        const mqvpn_lan_prefix_t before = {{9, 9, 9, 9}, 99};
        mqvpn_lan_prefix_t p = before;
        assert(mqvpn_user_route_parse(bad[i], &p) == -1);
        assert(memcmp(&p, &before, sizeof(p)) == 0);
    }
}

static int
contains(uint32_t outer, int outer_len, uint32_t inner, int inner_len)
{
    const mqvpn_user_route_t o = row(outer, outer_len, 1), i = row(inner, inner_len, 1);
    return mqvpn_lan_prefix_contains(&o.net, &i.net);
}

static void
prefix_contains(void)
{
    const uint32_t net = IP(10, 1, 0, 0);
    assert(contains(net, 16, net, 16));
    assert(contains(net, 16, IP(10, 1, 255, 0), 24));
    assert(!contains(net, 16, IP(10, 2, 0, 0), 24));
    assert(!contains(net, 24, net, 16)); /* same address, but the inner is wider */
    assert(contains(0, 0, 0, 0));
    assert(contains(0, 0, 0xFFFFFFFFu, 32));
    assert(!contains(0, 1, 0, 0));
    assert(contains(0xFFFFFFFFu, 32, 0xFFFFFFFFu, 32));
    assert(!contains(0xFFFFFFFFu, 32, 0xFFFFFFFEu, 32));
}

static void
edges(void)
{
    mqvpn_user_route_t one[] = {row(IP(192, 168, 100, 0), 24, 5)};
    assert(mqvpn_route_table_build(&g_t, one, 1) == 0);
    assert(owner(IP(192, 168, 99, 255)) == 0);
    assert(owner(IP(192, 168, 100, 0)) == 5);
    assert(owner(IP(192, 168, 100, 255)) == 5);
    assert(owner(IP(192, 168, 101, 0)) == 0);
    assert(owner(0) == 0);
    assert(owner(0xFFFFFFFFu) == 0);

    mqvpn_user_route_t adjacent[] = {row(IP(10, 0, 1, 0), 24, 2),
                                     row(IP(10, 0, 0, 0), 24, 1)};
    assert(mqvpn_route_table_build(&g_t, adjacent, 2) == 0);
    assert(owner(IP(10, 0, 0, 255)) == 1);
    assert(owner(IP(10, 0, 1, 0)) == 2);
    assert(owner(IP(10, 0, 1, 255)) == 2);
    assert(owner(IP(10, 0, 2, 0)) == 0);

    mqvpn_user_route_t ends[] = {row(IP(255, 255, 255, 0), 24, 7), row(0, 8, 6)};
    assert(mqvpn_route_table_build(&g_t, ends, 2) == 0);
    assert(owner(0) == 6);
    assert(owner(IP(0, 255, 255, 255)) == 6);
    assert(owner(IP(1, 0, 0, 0)) == 0);
    assert(owner(IP(255, 255, 254, 255)) == 0);
    assert(owner(IP(255, 255, 255, 0)) == 7);
    assert(owner(0xFFFFFFFFu) == 7);

    mqvpn_user_route_t shared_end[] = {
        row(IP(10, 0, 0, 0), 8, 1),
        row(IP(10, 255, 0, 0), 16, 2),
        row(IP(10, 255, 255, 0), 24, 3),
        row(0, 0, 4),
    };
    assert(mqvpn_route_table_build(&g_t, shared_end, 3) == 0);
    assert(owner(IP(10, 255, 255, 255)) == 3);
    assert(owner(IP(11, 0, 0, 0)) == 0);
    assert(mqvpn_route_table_build(&g_t, shared_end, 4) == 0);
    assert(owner(IP(10, 255, 255, 255)) == 3);
    assert(owner(IP(11, 0, 0, 0)) == 4);
}

static void
nesting(void)
{
    static const int order[6][3] = {{0, 1, 2}, {0, 2, 1}, {1, 0, 2},
                                    {1, 2, 0}, {2, 0, 1}, {2, 1, 0}};
    const mqvpn_user_route_t rows[3] = {row(0, 0, 1), row(IP(10, 0, 0, 0), 8, 2),
                                        row(IP(10, 1, 0, 0), 16, 3)};
    for (int i = 0; i < 6; i++) {
        mqvpn_user_route_t r[3] = {rows[order[i][0]], rows[order[i][1]],
                                   rows[order[i][2]]};
        assert(mqvpn_route_table_build(&g_t, r, 3) == 0);
        assert(owner(0) == 1);
        assert(owner(IP(9, 255, 255, 255)) == 1);
        assert(owner(IP(10, 0, 0, 0)) == 2);
        assert(owner(IP(10, 0, 255, 255)) == 2);
        assert(owner(IP(10, 1, 0, 0)) == 3);
        assert(owner(IP(10, 1, 255, 255)) == 3);
        assert(owner(IP(10, 2, 0, 0)) == 2);
        assert(owner(IP(10, 255, 255, 255)) == 2);
        assert(owner(IP(11, 0, 0, 0)) == 1);
        assert(owner(0xFFFFFFFFu) == 1);
    }

    mqvpn_user_route_t same[] = {row(IP(10, 0, 0, 0), 8, 9), row(IP(10, 1, 0, 0), 16, 9)};
    assert(mqvpn_route_table_build(&g_t, same, 2) == 0);
    assert(owner(IP(9, 255, 255, 255)) == 0);
    assert(owner(IP(10, 0, 0, 0)) == 9);
    assert(owner(IP(10, 0, 255, 255)) == 9);
    assert(owner(IP(10, 1, 0, 0)) == 9);
    assert(owner(IP(10, 1, 255, 255)) == 9);
    assert(owner(IP(10, 2, 0, 0)) == 9);
    assert(owner(IP(10, 255, 255, 255)) == 9);
    assert(owner(IP(11, 0, 0, 0)) == 0);

    /* Every prefix length at once: the deepest nesting there is. */
    mqvpn_user_route_t deep[33];
    for (int len = 0; len <= 32; len++)
        deep[32 - len] = row(IP(10, 0, 0, 1), len, len + 1);
    assert(mqvpn_route_table_build(&g_t, deep, 33) == 0);
    assert(owner(IP(10, 0, 0, 1)) == 33);
    assert(owner(IP(10, 0, 0, 0)) == 32);

    mqvpn_user_route_t host[] = {row(IP(10, 0, 0, 0), 24, 1),
                                 row(IP(10, 0, 0, 77), 32, 2)};
    assert(mqvpn_route_table_build(&g_t, host, 2) == 0);
    assert(owner(IP(10, 0, 0, 76)) == 1);
    assert(owner(IP(10, 0, 0, 77)) == 2);
    assert(owner(IP(10, 0, 0, 78)) == 1);

    mqvpn_user_route_t last[] = {row(0xFFFFFFFFu, 32, 8)};
    assert(mqvpn_route_table_build(&g_t, last, 1) == 0);
    assert(owner(0xFFFFFFFEu) == 0);
    assert(owner(0xFFFFFFFFu) == 8);
    assert(owner(0) == 0);
}

static void
duplicate(void)
{
    /* The equal rows are not neighbours as given. */
    mqvpn_user_route_t same_slot[] = {row(IP(10, 0, 0, 0), 8, 1),
                                      row(IP(20, 0, 0, 0), 8, 2),
                                      row(IP(10, 0, 0, 0), 8, 1)};
    assert(mqvpn_route_table_build(&g_t, same_slot, 3) == -1);
    mqvpn_user_route_t other_slot[] = {row(IP(10, 0, 0, 0), 8, 1),
                                       row(IP(20, 0, 0, 0), 8, 2),
                                       row(IP(10, 0, 0, 0), 8, 3)};
    assert(mqvpn_route_table_build(&g_t, other_slot, 3) == -1);

    static mqvpn_user_route_t many[MQVPN_ROUTE_TABLE_ROWS + 1];
    for (int i = 0; i <= MQVPN_ROUTE_TABLE_ROWS; i++)
        many[i] = row((uint32_t)i << 8, 24, 1);
    assert(mqvpn_route_table_build(&g_t, many, MQVPN_ROUTE_TABLE_ROWS + 1) == -1);
    assert(mqvpn_route_table_build(&g_t, many, -1) == -1);

    assert(mqvpn_route_table_build(&g_t, NULL, 0) == 0);
    assert(g_t.n == 1);
    assert(owner(0) == 0);
    assert(owner(IP(10, 0, 0, 0)) == 0);
    assert(owner(0xFFFFFFFFu) == 0);
}

static void
max_size(void)
{
    static mqvpn_user_route_t r[MQVPN_ROUTE_TABLE_ROWS];
    for (int i = 0; i < MQVPN_ROUTE_TABLE_ROWS; i++)
        r[i] = row(IP(10, 0, 0, 0) + ((uint32_t)i << 9), 24, i % 254 + 1);
    assert(mqvpn_route_table_build(&g_t, r, MQVPN_ROUTE_TABLE_ROWS) == 0);
    assert(g_t.n == MQVPN_ROUTE_TABLE_SEGS);
    for (int i = 0; i < MQVPN_ROUTE_TABLE_ROWS; i++) {
        const uint32_t start = IP(10, 0, 0, 0) + ((uint32_t)i << 9);
        assert(owner(start) == i % 254 + 1);
        assert(owner(start + 255) == i % 254 + 1);
        assert(owner(start + 256) == 0);
    }
}

static uint32_t
rnd(void)
{
    static uint64_t s = 0x9E3779B97F4A7C15u; /* fixed seed: xorshift64* */
    s ^= s >> 12;
    s ^= s << 25;
    s ^= s >> 27;
    return (uint32_t)((s * 0x2545F4914F6CDD1Du) >> 32);
}

/* Longest match by reading every row: what the table must agree with. */
static int
linear(const mqvpn_user_route_t *r, int n, uint32_t addr)
{
    int best = -1, slot = 0;
    for (int i = 0; i < n; i++) {
        if (addr < row_start(&r[i]) || addr > row_end(&r[i])) continue;
        if (r[i].net.prefix > best) {
            best = r[i].net.prefix;
            slot = r[i].slot;
        }
    }
    return slot;
}

static int
has_prefix(const mqvpn_user_route_t *r, int n, const mqvpn_user_route_t *x)
{
    for (int i = 0; i < n; i++)
        if (r[i].net.prefix == x->net.prefix && row_start(&r[i]) == row_start(x))
            return 1;
    return 0;
}

static void
check_random_table(int n, int narrow)
{
    static mqvpn_user_route_t r[MQVPN_ROUTE_TABLE_ROWS], sorted[MQVPN_ROUTE_TABLE_ROWS];
    const uint32_t keep = narrow ? 0xFFFFu : 0xFFFFFFFFu;
    for (int i = 0; i < n;) {
        /* Half of the rows cut an earlier row's range again, so that they nest. */
        uint32_t addr = rnd();
        if (i && rnd() % 2) {
            const mqvpn_user_route_t *o = &r[rnd() % (uint32_t)i];
            addr = row_start(o) | (addr & ~mask_of(o->net.prefix));
        }
        r[i] = row(addr & keep, (int)(rnd() % 33), (int)(rnd() % 254) + 1);
        if (!has_prefix(r, i, &r[i])) i++;
    }
    memcpy(sorted, r, sizeof(r));
    assert(mqvpn_route_table_build(&g_t, sorted, n) == 0);
    assert(g_t.n >= 1 && g_t.n <= 2 * n + 1);
    assert(g_t.seg[0].start == 0);
    for (int i = 1; i < g_t.n; i++)
        assert(g_t.seg[i - 1].start < g_t.seg[i].start);
    for (int i = 0; i < n; i++) {
        const uint32_t s = row_start(&r[i]), e = row_end(&r[i]);
        const uint32_t at[] = {s - 1, s, e, e + 1}; /* wraps at both ends, on purpose */
        for (int k = 0; k < 4; k++)
            assert(owner(at[k]) == linear(r, n, at[k]));
    }
    for (int i = 0; i < 200; i++) {
        const uint32_t addr = rnd() & keep;
        assert(owner(addr) == linear(r, n, addr));
    }
}

static void
random_vs_linear(void)
{
    for (int i = 0; i < 2000; i++)
        check_random_table((int)(rnd() % 21), i % 2);
    for (int i = 0; i < 20; i++)
        check_random_table((int)(rnd() % (MQVPN_ROUTE_TABLE_ROWS + 1)), i % 2);
}

int
main(void)
{
    printf("test_user_routes:\n");
    RUN(parse);
    RUN(prefix_contains);
    RUN(edges);
    RUN(nesting);
    RUN(duplicate);
    RUN(max_size);
    RUN(random_vs_linear);
    printf("%d tests passed\n", g_run);
    return 0;
}
