// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * capsule_writer.h — capsules out on an HTTP request body (RFC 9297 §3.2):
 * encode, hand to the stream, and keep what the stream did not take until its
 * write notification.
 * Pure logic: no clock, no I/O of its own, no logging.
 */
#ifndef MQVPN_CAPSULE_WRITER_H
#define MQVPN_CAPSULE_WRITER_H

#include <stddef.h>
#include <stdint.h>

#include <xquic/xquic.h> /* ssize_t on every platform */

/* Most bytes one stream may have queued: the largest ADDRESS_REQUEST answer
 * (MQVPN_CAPSULE_MAX + MQVPN_ADDR_LIST_PAYLOAD_MAX) with room to spare. Past
 * it the send fails. A reader that takes no request while bytes are queued
 * keeps one read's answers under it. */
#define MQVPN_CAPSULE_TX_MAX (2 * 65536)

/* Hand data[0..len) to the stream. Returns the bytes accepted (1..len),
 * MQVPN_CAPSULE_SEND_AGAIN when nothing can be taken now, any other value
 * <= 0 on a stream error (0 included: the stream took nothing and will not
 * ask again). */
#define MQVPN_CAPSULE_SEND_AGAIN (-1000000)
typedef ssize_t (*mqvpn_capsule_send_fn)(void *ctx, const uint8_t *data, size_t len);

typedef struct {
    uint8_t *buf; /* heap, NULL while nothing is queued */
    size_t cap;
    size_t len;           /* bytes queued */
    size_t off;           /* bytes of buf already accepted */
    int sending;          /* inside the send function */
} mqvpn_capsule_writer_t; /* zero-initialised = empty */

/* The send function may call back into the writer it is sending for (a stream
 * can run its write notification from inside a write): a nested flush does
 * nothing and a nested send only queues, and the outer call sends those bytes
 * before it returns unless the stream stopped taking them. A nested send may
 * move the bytes the send function was given. After -1 from send or flush the only
 * valid call is mqvpn_capsule_writer_free. */

/* Drop what is queued and release the buffer; call when the stream goes away.
 * It may be called from inside the send function: the outer call then returns
 * 0, and the struct itself must outlive that call. */
void mqvpn_capsule_writer_free(mqvpn_capsule_writer_t *w);

/* Encode one capsule behind whatever is still queued and try to send.
 * 0: sent or queued. -1: encode failure, allocation failure, more than
 * MQVPN_CAPSULE_TX_MAX queued, or stream error; the caller gives the stream
 * up. Queued bytes are never dropped or reordered. */
int mqvpn_capsule_writer_send(mqvpn_capsule_writer_t *w, mqvpn_capsule_send_fn send,
                              void *ctx, uint64_t type, const uint8_t *payload,
                              size_t len);

/* Send what is queued; call from the stream's write notification.
 * 0: empty or still waiting. -1: stream error. */
int mqvpn_capsule_writer_flush(mqvpn_capsule_writer_t *w, mqvpn_capsule_send_fn send,
                               void *ctx);

/* 1 while bytes are queued. */
int mqvpn_capsule_writer_pending(const mqvpn_capsule_writer_t *w);

#endif /* MQVPN_CAPSULE_WRITER_H */
