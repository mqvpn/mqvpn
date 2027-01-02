// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "user_routes.h"

#include <stdlib.h>
#include <string.h>

#include "ip_prefix.h"

static uint32_t
be32(const uint8_t b[4])
{
    return (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3];
}

int
mqvpn_user_route_parse(const char *cidr, mqvpn_lan_prefix_t *out)
{
    mqvpn_cidr_entry_t e;
    if (mqvpn_parse_cidr(cidr, &e) != 0) return -1;

    /* mqvpn_parse_cidr clears host bits and accepts IPv6: read the address as
     * written, as IPv4, and compare. */
    char text[INET_ADDRSTRLEN];
    uint8_t written[4];
    const size_t len = strcspn(cidr, "/");
    if (len >= sizeof(text)) return -1;
    memcpy(text, cidr, len);
    text[len] = '\0';
    if (inet_pton(AF_INET, text, written) != 1 || memcmp(written, e.net, 4) != 0)
        return -1;

    if (e.prefix_len == 32 && be32(e.net) == 0) return -1;
    memcpy(out->addr, e.net, 4);
    out->prefix = e.prefix_len;
    return 0;
}

int
mqvpn_lan_prefix_contains(const mqvpn_lan_prefix_t *outer,
                          const mqvpn_lan_prefix_t *inner)
{
    const uint32_t mask = outer->prefix ? 0xFFFFFFFFu << (32 - outer->prefix) : 0;
    return outer->prefix <= inner->prefix &&
           ((be32(outer->addr) ^ be32(inner->addr)) & mask) == 0;
}

/* By address, then the wider prefix first. */
static int
route_cmp(const void *a, const void *b)
{
    const mqvpn_lan_prefix_t *x = &((const mqvpn_user_route_t *)a)->net;
    const mqvpn_lan_prefix_t *y = &((const mqvpn_user_route_t *)b)->net;
    const int c = memcmp(x->addr, y->addr, 4);
    return c ? c : (int)x->prefix - (int)y->prefix;
}

/* Later writes at the same start win: a finer prefix, or the owner left after
 * several prefixes ended at one address. */
static void
seg_put(mqvpn_route_table_t *t, uint64_t start, uint8_t slot)
{
    if (start > UINT32_MAX) return;
    if (t->n && t->seg[t->n - 1].start == start) {
        t->seg[t->n - 1].slot = slot;
        return;
    }
    if (t->n && t->seg[t->n - 1].slot == slot) return;
    t->seg[t->n].start = (uint32_t)start;
    t->seg[t->n++].slot = slot;
}

int
mqvpn_route_table_build(mqvpn_route_table_t *t, mqvpn_user_route_t *r, int n)
{
    /* The prefixes around the current address, widest first. [0] = nobody;
     * 33 lengths nest. */
    struct {
        uint64_t end;
        uint8_t slot;
    } open[34] = {{0, 0}};
    int depth = 0;

    if (n < 0 || n > MQVPN_ROUTE_TABLE_ROWS) return -1;
    if (n > 1) qsort(r, (size_t)n, sizeof(*r), route_cmp);
    t->n = 0;
    seg_put(t, 0, 0);
    for (int i = 0; i < n; i++) {
        if (i && route_cmp(&r[i - 1], &r[i]) == 0) return -1;
        const uint64_t start = be32(r[i].net.addr);
        for (; depth && open[depth].end <= start; depth--)
            seg_put(t, open[depth].end, open[depth - 1].slot);
        seg_put(t, start, r[i].slot);
        depth++;
        open[depth].end = start + (UINT64_C(1) << (32 - r[i].net.prefix));
        open[depth].slot = r[i].slot;
    }
    for (; depth; depth--)
        seg_put(t, open[depth].end, open[depth - 1].slot);
    return 0;
}

uint8_t
mqvpn_route_table_lookup(const mqvpn_route_table_t *t, const uint8_t addr[4])
{
    const uint32_t a = be32(addr);
    int lo = 0, hi = t->n; /* seg[lo].start <= a, and seg[hi].start > a */
    while (hi - lo > 1) {
        const int mid = lo + (hi - lo) / 2;
        if (t->seg[mid].start <= a)
            lo = mid;
        else
            hi = mid;
    }
    return t->seg[lo].slot;
}
