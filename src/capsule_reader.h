// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * capsule_reader.h — capsule reassembly on an HTTP request body (RFC 9297
 * §3.2). Capsules of a type the caller handles are buffered whole and handed
 * to its callback; any other type is skipped as it arrives, never buffered.
 * Pure logic: no clock, no I/O, no logging.
 */
#ifndef MQVPN_CAPSULE_READER_H
#define MQVPN_CAPSULE_READER_H

#include <stddef.h>
#include <stdint.h>

/* Largest handled capsule, header included. */
#define MQVPN_CAPSULE_MAX 65536

typedef enum {
    MQVPN_CAPSULE_OK = 0,
    MQVPN_CAPSULE_TOO_LARGE, /* a handled capsule over MQVPN_CAPSULE_MAX */
    MQVPN_CAPSULE_NOMEM,
    MQVPN_CAPSULE_REJECTED, /* on_capsule returned nonzero */
} mqvpn_capsule_status_t;

typedef struct {
    const uint64_t *types; /* the capsule types the caller handles */
    size_t n_types;
    /* One complete capsule of a handled type. Nonzero stops the reader. */
    int (*on_capsule)(void *ctx, uint64_t type, const uint8_t *payload, size_t len);
} mqvpn_capsule_handler_t;

/* Zero-initialised is an empty reader. */
typedef struct {
    uint8_t *buf;
    size_t len, cap;
    uint64_t want; /* encoded size of the buffered capsule, 0 until its header is in */
    uint64_t type;
    size_t hdr_len;
    uint64_t skip;                 /* bytes left of a capsule of an unhandled type */
    mqvpn_capsule_status_t failed; /* first status other than OK, kept */
} mqvpn_capsule_reader_t;

/* Consume `len` body bytes. After a status other than OK the stream's capsule
 * framing is lost: the caller fails the stream, and every later feed returns
 * the same status. */
mqvpn_capsule_status_t mqvpn_capsule_reader_feed(mqvpn_capsule_reader_t *r,
                                                 const mqvpn_capsule_handler_t *h,
                                                 void *ctx, const uint8_t *data,
                                                 size_t len);

/* Whether part of a capsule is in and its rest is not: a stream that ends
 * here carries a truncated capsule (RFC 9297 §3.3). */
static inline int
mqvpn_capsule_reader_mid_capsule(const mqvpn_capsule_reader_t *r)
{
    return r->len > 0 || r->skip > 0;
}

void mqvpn_capsule_reader_free(mqvpn_capsule_reader_t *r);

#endif /* MQVPN_CAPSULE_READER_H */
