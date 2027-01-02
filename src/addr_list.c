// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "addr_list.h"

#include <stdlib.h>
#include <string.h>

#include <xquic/xquic.h>
#include <xquic/xqc_http3.h>

#include "ip_prefix.h"

static const uint8_t ZERO_ADDR[16];

static size_t
addr_len(uint8_t ip_ver)
{
    return ip_ver == 4 ? 4 : 16;
}

static uint8_t
max_prefix(uint8_t ip_ver)
{
    return ip_ver == 4 ? 32 : 128;
}

int
mqvpn_addr_list_header_name(const void *name, size_t name_len)
{
    return name_len == sizeof(MQVPN_ADDR_LIST_HDR_NAME) - 1 &&
           memcmp(name, MQVPN_ADDR_LIST_HDR_NAME, name_len) == 0;
}

int
mqvpn_addr_list_header_value_ok(const void *value, size_t value_len)
{
    return value_len == sizeof(MQVPN_ADDR_LIST_HDR_VALUE) - 1 &&
           memcmp(value, MQVPN_ADDR_LIST_HDR_VALUE, value_len) == 0;
}

/* Write one Assigned/Requested Address; returns its length, 0 if no room. */
static size_t
put_entry(uint8_t *p, size_t cap, uint64_t id, uint8_t ip_ver, const uint8_t *addr,
          uint8_t prefix)
{
    const size_t alen = addr_len(ip_ver);
    if (id >> 62) return 0; /* not a varint */
    if (id != 0) {
        size_t n = 0;
        if (xqc_h3_ext_connectip_build_address_request(p, cap, &n, id, ip_ver, addr,
                                                       prefix) != XQC_OK)
            return 0;
        return n;
    }
    /* xquic's builder rejects ID 0, which only ADDRESS_ASSIGN may carry */
    if (cap < alen + 3) return 0;
    p[0] = 0x00;
    p[1] = ip_ver;
    memcpy(p + 2, addr, alen);
    p[2 + alen] = prefix;
    return alen + 3;
}

/* Index of the LAN with this address and prefix length, -1 if none. */
static int
find_lan(const mqvpn_addr_list_t *l, const uint8_t *addr, uint8_t prefix)
{
    for (int i = 0; i < l->n_lan; i++) {
        if (l->lan[i].prefix == prefix && memcmp(l->lan[i].addr, addr, 4) == 0) return i;
    }
    return -1;
}

/* Index of the LAN a request names, -1 if none. */
static int
requested_lan(const mqvpn_addr_list_t *l, const mqvpn_addr_req_t *r)
{
    return r->ip_ver == 4 ? find_lan(l, r->addr, r->prefix) : -1;
}

/* Index of the request that receives host, -1 if none. */
static int
pick_request(const mqvpn_addr_list_t *l, const mqvpn_addr_req_t *reqs, int n_reqs,
             uint8_t ip_ver, const uint8_t *host)
{
    const size_t alen = addr_len(ip_ver);
    int any = -1;
    for (int i = 0; i < n_reqs; i++) {
        if (reqs[i].ip_ver != ip_ver || requested_lan(l, &reqs[i]) >= 0) continue;
        if (memcmp(reqs[i].addr, host, alen) == 0) return i;
        if (any < 0 && memcmp(reqs[i].addr, ZERO_ADDR, alen) == 0) any = i;
    }
    return any;
}

size_t
mqvpn_addr_list_encode(const mqvpn_addr_list_t *l, const mqvpn_addr_req_t *reqs,
                       int n_reqs, uint8_t *buf, size_t cap)
{
    const int w4 = l->has_v4 ? pick_request(l, reqs, n_reqs, 4, l->v4) : -1;
    const int w6 = l->has_v6 ? pick_request(l, reqs, n_reqs, 6, l->v6) : -1;
    /* The decoder takes the first /32 for the host, and a LAN can be a /32. */
    const int host_first = l->has_v4 && l->n_lan > 0;
    uint8_t lan_sent[MQVPN_ADDR_LIST_MAX_LAN] = {0};
    size_t n = 0, w;

    if (host_first) {
        n = put_entry(buf, cap, w4 >= 0 ? reqs[w4].id : 0, 4, l->v4, 32);
        if (n == 0) return 0;
    }
    for (int i = 0; i < n_reqs; i++) {
        if (host_first && i == w4) continue;
        const uint8_t ver = reqs[i].ip_ver;
        const uint8_t *addr = ZERO_ADDR;
        uint8_t prefix = max_prefix(ver);
        const int lan = requested_lan(l, &reqs[i]);
        if (lan >= 0 && !lan_sent[lan]) {
            addr = l->lan[lan].addr;
            prefix = l->lan[lan].prefix;
            lan_sent[lan] = 1;
        }
        if (ver == 4 && i == w4) addr = l->v4;
        if (ver == 6 && i == w6) addr = l->v6;
        w = put_entry(buf + n, cap - n, reqs[i].id, ver, addr, prefix);
        if (w == 0) return 0;
        n += w;
    }
    if (l->has_v4 && w4 < 0 && !host_first) {
        w = put_entry(buf + n, cap - n, 0, 4, l->v4, 32);
        if (w == 0) return 0;
        n += w;
    }
    if (l->has_v6 && w6 < 0) {
        w = put_entry(buf + n, cap - n, 0, 6, l->v6, 128);
        if (w == 0) return 0;
        n += w;
    }
    for (int i = 0; i < l->n_lan; i++) {
        if (lan_sent[i]) continue;
        w = put_entry(buf + n, cap - n, 0, 4, l->lan[i].addr, l->lan[i].prefix);
        if (w == 0) return 0;
        n += w;
    }
    return n;
}

/* Whether an ADDRESS_ASSIGN capsule payload is well formed (RFC 9484
 * §4.7.1): every Assigned Address parses to the end of the payload and has a
 * well-formed prefix (the platforms size the TUN netmask from it). 0 if well
 * formed, -1 if not. */
int
mqvpn_address_assign_validate(const uint8_t *payload, size_t len)
{
    while (len > 0) {
        uint64_t req_id;
        uint8_t ip_ver, ip_addr[16], prefix;
        size_t ip_len = sizeof(ip_addr), consumed;
        if (xqc_h3_ext_connectip_parse_address_assign(payload, len, &req_id, &ip_ver,
                                                      ip_addr, &ip_len, &prefix,
                                                      &consumed) != XQC_OK)
            return -1;
        if (!mqvpn_ip_prefix_wellformed(ip_ver, ip_addr, prefix)) return -1;
        payload += consumed;
        len -= consumed;
    }
    return 0;
}

int
mqvpn_addr_list_decode(const uint8_t *payload, size_t len, mqvpn_addr_list_t *out)
{
    mqvpn_addr_list_t l;
    memset(&l, 0, sizeof(l));

    while (len > 0) {
        uint64_t id;
        uint8_t ver, prefix, addr[16];
        size_t alen, used;
        if (xqc_h3_ext_connectip_parse_address_assign(payload, len, &id, &ver, addr,
                                                      &alen, &prefix, &used) != XQC_OK)
            return -1;
        if (!mqvpn_ip_prefix_wellformed(ver, addr, prefix)) return -1;
        payload += used;
        len -= used;

        const int host = prefix == max_prefix(ver);
        if (host && memcmp(addr, ZERO_ADDR, alen) == 0) continue; /* denial */
        if (ver == 6) {
            if (!host || l.has_v6) return -1;
            l.has_v6 = 1;
            memcpy(l.v6, addr, 16);
        } else if (host && !l.has_v4) {
            l.has_v4 = 1;
            memcpy(l.v4, addr, 4);
        } else {
            if (host && memcmp(addr, l.v4, 4) == 0) return -1;
            if (find_lan(&l, addr, prefix) >= 0) return -1;
            if (l.n_lan == MQVPN_ADDR_LIST_MAX_LAN) return -1;
            memcpy(l.lan[l.n_lan].addr, addr, 4);
            l.lan[l.n_lan].prefix = prefix;
            l.n_lan++;
        }
    }
    *out = l;
    return 0;
}

static int
lans_subset(const mqvpn_addr_list_t *a, const mqvpn_addr_list_t *b)
{
    for (int i = 0; i < a->n_lan; i++) {
        int found = 0;
        for (int j = 0; j < b->n_lan && !found; j++)
            found = a->lan[i].prefix == b->lan[j].prefix &&
                    memcmp(a->lan[i].addr, b->lan[j].addr, 4) == 0;
        if (!found) return 0;
    }
    return 1;
}

int
mqvpn_addr_list_equal(const mqvpn_addr_list_t *a, const mqvpn_addr_list_t *b)
{
    if (!a->has_v4 != !b->has_v4 || !a->has_v6 != !b->has_v6) return 0;
    if (a->has_v4 && memcmp(a->v4, b->v4, 4) != 0) return 0;
    if (a->has_v6 && memcmp(a->v6, b->v6, 16) != 0) return 0;
    return lans_subset(a, b) && lans_subset(b, a);
}

static uint32_t
be32(const uint8_t b[4])
{
    return (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3];
}

int
mqvpn_addr_list_src_allowed_v4(const mqvpn_addr_list_t *l, const uint8_t src[4])
{
    if (l->has_v4 && memcmp(l->v4, src, 4) == 0) return 1;
    for (int i = 0; i < l->n_lan; i++) {
        const uint8_t prefix = l->lan[i].prefix;
        if (prefix > 32) continue; /* a hand-built list: the shift below is undefined */
        const uint32_t mask = prefix ? 0xFFFFFFFFu << (32 - prefix) : 0;
        if (((be32(src) ^ be32(l->lan[i].addr)) & mask) == 0) return 1;
    }
    return 0;
}

int
mqvpn_addr_request_parse(const uint8_t *payload, size_t len, mqvpn_addr_req_t *out,
                         int max, int *n_out)
{
    int n = 0;
    while (len > 0) {
        size_t alen, used;
        if (n == max) return MQVPN_ADDR_REQ_MALFORMED;
        mqvpn_addr_req_t *r = &out[n];
        memset(r, 0, sizeof(*r));
        if (xqc_h3_ext_connectip_parse_address_assign(payload, len, &r->id, &r->ip_ver,
                                                      r->addr, &alen, &r->prefix,
                                                      &used) != XQC_OK)
            return MQVPN_ADDR_REQ_MALFORMED;
        if (r->id == 0 || !mqvpn_ip_prefix_wellformed(r->ip_ver, r->addr, r->prefix))
            return MQVPN_ADDR_REQ_MALFORMED;
        payload += used;
        len -= used;
        n++;
    }
    if (n == 0) return MQVPN_ADDR_REQ_MALFORMED;
    *n_out = n;
    return 0;
}

int
mqvpn_addr_request_answer(const mqvpn_addr_list_t *l, const uint8_t *payload, size_t len,
                          uint8_t **out, size_t *out_len, mqvpn_addr_req_t *first)
{
    const int max = MQVPN_ADDR_REQ_MAX_ENTRIES(len);
    const size_t cap = len + MQVPN_ADDR_LIST_PAYLOAD_MAX;
    /* + 1: a payload shorter than one entry must not ask malloc for 0 bytes */
    mqvpn_addr_req_t *reqs = malloc(((size_t)max + 1) * sizeof(*reqs));
    uint8_t *answer = malloc(cap);
    int n = 0, rc = MQVPN_ADDR_REQ_NOMEM;

    *out = NULL;
    *out_len = 0;
    if (reqs && answer) {
        rc = MQVPN_ADDR_REQ_MALFORMED;
        if (mqvpn_addr_request_parse(payload, len, reqs, max, &n) == 0 &&
            (*out_len = mqvpn_addr_list_encode(l, reqs, n, answer, cap)) > 0) {
            if (first) *first = reqs[0];
            *out = answer;
            answer = NULL;
            rc = 0;
        }
    }
    free(reqs);
    free(answer);
    return rc;
}

size_t
mqvpn_addr_request_encode_v4_any(uint64_t id, uint8_t *buf, size_t cap)
{
    return id ? put_entry(buf, cap, id, 4, ZERO_ADDR, 32) : 0;
}

size_t
mqvpn_route_adv_encode_family(uint8_t ip_ver, uint8_t *buf, size_t cap)
{
    const size_t alen = addr_len(ip_ver);
    if (cap < 2 * alen + 2) return 0;
    buf[0] = ip_ver;
    memset(buf + 1, 0x00, alen);
    memset(buf + 1 + alen, 0xFF, alen);
    buf[1 + 2 * alen] = 0;
    return 2 * alen + 2;
}

size_t
mqvpn_route_adv_encode_all(int has_v6, uint8_t *buf, size_t cap)
{
    size_t n = mqvpn_route_adv_encode_family(4, buf, cap);
    if (n == 0 || !has_v6) return n;
    size_t n6 = mqvpn_route_adv_encode_family(6, buf + n, cap - n);
    return n6 ? n + n6 : 0;
}
