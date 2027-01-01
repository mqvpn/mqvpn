// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "capsule_writer.h"

#include <stdlib.h>
#include <string.h>

#include <xquic/xqc_http3.h>

#define HDR_MAX 16 /* two 8-byte varints */

void
mqvpn_capsule_writer_free(mqvpn_capsule_writer_t *w)
{
    free(w->buf);
    memset(w, 0, sizeof(*w));
}

int
mqvpn_capsule_writer_pending(const mqvpn_capsule_writer_t *w)
{
    return w->len > w->off;
}

int
mqvpn_capsule_writer_flush(mqvpn_capsule_writer_t *w, mqvpn_capsule_send_fn send,
                           void *ctx)
{
    if (w->sending) return 0;

    while (w->len > w->off) {
        size_t left = w->len - w->off;
        w->sending = 1;
        ssize_t n = send(ctx, w->buf + w->off, left);
        /* Freed from inside send (the stream went away): nothing to account. */
        if (!w->sending) return 0;
        w->sending = 0;
        if (n == MQVPN_CAPSULE_SEND_AGAIN) return 0;
        if (n <= 0 || (size_t)n > left) return -1;

        w->off += (size_t)n;
        /* After a short write the stream says when to come back. Past a full
         * one only bytes queued from inside send are left, and nothing would. */
        if ((size_t)n < left) return 0;
    }
    if (w->buf) mqvpn_capsule_writer_free(w);
    return 0;
}

int
mqvpn_capsule_writer_send(mqvpn_capsule_writer_t *w, mqvpn_capsule_send_fn send,
                          void *ctx, uint64_t type, const uint8_t *payload, size_t len)
{
    size_t queued = w->len - w->off;
    size_t written = 0;

    /* Checked before allocating: len comes from the caller's input. */
    if (len > MQVPN_CAPSULE_TX_MAX || queued + len > MQVPN_CAPSULE_TX_MAX) return -1;

    if (w->off > 0) {
        memmove(w->buf, w->buf + w->off, queued);
        w->len = queued;
        w->off = 0;
    }
    if (queued + HDR_MAX + len > w->cap) {
        uint8_t *nb = realloc(w->buf, queued + HDR_MAX + len);
        if (!nb) goto fail;
        w->buf = nb;
        w->cap = queued + HDR_MAX + len;
    }
    if (xqc_h3_ext_capsule_encode(w->buf + queued, w->cap - queued, &written, type,
                                  payload, len) != XQC_OK ||
        queued + written > MQVPN_CAPSULE_TX_MAX)
        goto fail;

    w->len += written;
    return mqvpn_capsule_writer_flush(w, send, ctx);

fail:
    /* Nothing queued: do not hold a buffer for a capsule that was refused. */
    if (queued == 0) mqvpn_capsule_writer_free(w);
    return -1;
}
