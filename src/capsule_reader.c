// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "capsule_reader.h"

#include <stdlib.h>
#include <string.h>

#define HDR_MAX 16 /* two 8-byte varints */

/* QUIC varint (RFC 9000 Section 16). Returns its size, 0 if incomplete. */
static size_t
read_varint(const uint8_t *p, size_t len, uint64_t *v)
{
    if (len == 0) return 0;
    size_t size = (size_t)1 << (p[0] >> 6);
    if (len < size) return 0;
    *v = p[0] & 0x3f;
    for (size_t i = 1; i < size; i++)
        *v = *v << 8 | p[i];
    return size;
}

static int
reserve(mqvpn_capsule_reader_t *r, size_t n)
{
    if (n <= r->cap) return 0;
    /* Grow with the bytes received, not with the length the header claims. */
    size_t cap = r->cap ? r->cap * 2 : 4096;
    if (cap < n) cap = n;
    if (cap > MQVPN_CAPSULE_MAX) cap = MQVPN_CAPSULE_MAX;
    uint8_t *nb = realloc(r->buf, cap);
    if (!nb) return -1;
    r->buf = nb;
    r->cap = cap;
    return 0;
}

static int
handles(const mqvpn_capsule_handler_t *h, uint64_t type)
{
    for (size_t i = 0; i < h->n_types; i++)
        if (h->types[i] == type) return 1;
    return 0;
}

static mqvpn_capsule_status_t
feed(mqvpn_capsule_reader_t *r, const mqvpn_capsule_handler_t *h, void *ctx,
     const uint8_t *data, size_t len)
{
    while (len > 0) {
        if (r->skip > 0) {
            size_t k = r->skip < len ? (size_t)r->skip : len;
            r->skip -= k;
            data += k;
            len -= k;
            continue;
        }

        if (r->want == 0) {
            /* Header byte by byte, so no byte past it is taken before the
             * type says whether to buffer or skip. */
            if (reserve(r, HDR_MAX) < 0) return MQVPN_CAPSULE_NOMEM;
            r->buf[r->len++] = *data++;
            len--;
            uint64_t type, payload_len;
            size_t type_size = read_varint(r->buf, r->len, &type);
            size_t len_size = type_size ? read_varint(r->buf + type_size,
                                                      r->len - type_size, &payload_len)
                                        : 0;
            if (len_size == 0) continue;
            uint64_t total = type_size + len_size + payload_len;
            if (!handles(h, type)) {
                /* RFC 9297 §3.2: drop an unknown type, whatever its length */
                r->skip = total - r->len;
                r->len = 0;
                continue;
            }
            r->want = total;
            r->type = type;
            r->hdr_len = type_size + len_size;
            /* a capsule with no payload is complete here */
        } else {
            /* Buffer up to the cap; a capsule still incomplete there fails. */
            size_t limit =
                r->want < MQVPN_CAPSULE_MAX ? (size_t)r->want : MQVPN_CAPSULE_MAX;
            size_t k = limit - r->len < len ? limit - r->len : len;
            if (reserve(r, r->len + k) < 0) return MQVPN_CAPSULE_NOMEM;
            memcpy(r->buf + r->len, data, k);
            r->len += k;
            data += k;
            len -= k;
            if (r->len == MQVPN_CAPSULE_MAX && r->want > MQVPN_CAPSULE_MAX)
                return MQVPN_CAPSULE_TOO_LARGE;
        }

        if (r->len == r->want) {
            size_t payload_len = r->len - r->hdr_len;
            r->len = 0;
            r->want = 0;
            if (h->on_capsule(ctx, r->type, r->buf + r->hdr_len, payload_len))
                return MQVPN_CAPSULE_REJECTED;
        }
    }
    return MQVPN_CAPSULE_OK;
}

mqvpn_capsule_status_t
mqvpn_capsule_reader_feed(mqvpn_capsule_reader_t *r, const mqvpn_capsule_handler_t *h,
                          void *ctx, const uint8_t *data, size_t len)
{
    if (r->failed == MQVPN_CAPSULE_OK) r->failed = feed(r, h, ctx, data, len);
    return r->failed;
}

void
mqvpn_capsule_reader_free(mqvpn_capsule_reader_t *r)
{
    free(r->buf);
    memset(r, 0, sizeof(*r));
}
