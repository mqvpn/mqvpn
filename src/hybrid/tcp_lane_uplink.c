// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * Client-side TCP-lane uplink relay (lwIP recv -> H3 send_body): queue,
 * send, flush and FIN. The rest of the lane is in tcp_lane.c; shared types
 * are in tcp_lane_internal.h.
 */

#include "hybrid/tcp_lane_internal.h"

#include <stdlib.h>

/* tcp_recved takes a u16_t, but a deferred total can reach TCP_WND. */
static void
tcp_lane_recved(struct tcp_pcb *pcb, uint32_t len)
{
    while (len > 0) {
        u16_t chunk = (len > 0xFFFFu) ? (u16_t)0xFFFFu : (u16_t)len;
        MQVPN_TCP_LANE_TEST_RECVED(pcb, chunk);
        len -= chunk;
    }
}

void
tcp_lane_uplink_queue_free(mqvpn_tcp_flow_t *f)
{
    mqvpn_tcp_uplink_node_t *n = f->uplink_q_head;
    while (n) {
        mqvpn_tcp_uplink_node_t *next = n->next;
        pbuf_free(n->p);
        free(n);
        n = next;
    }
    f->uplink_q_head = NULL;
    f->uplink_q_tail = NULL;
    f->uplink_queued_bytes = 0;
}

/* Send p's bytes [offset, tot_len) to H3. Returns the new offset (< tot_len
 * on backpressure) or -1 on a fatal error. A single pbuf is sent in place;
 * a chain (from out-of-order coalescing) is copied out in TCP_MSS slices. */
static int32_t
tcp_lane_uplink_send_from(mqvpn_tcp_flow_t *f, struct pbuf *p, uint16_t offset)
{
    uint8_t slice[TCP_MSS];

    while (offset < p->tot_len) {
        const uint8_t *ptr;
        uint16_t chunk;
        if (p->next == NULL) {
            ptr = (const uint8_t *)p->payload + offset;
            chunk = (uint16_t)(p->tot_len - offset);
        } else {
            uint16_t want = (uint16_t)(p->tot_len - offset);
            if (want > sizeof(slice)) {
                want = (uint16_t)sizeof(slice);
            }
            chunk = pbuf_copy_partial(p, slice, want, offset);
            if (chunk == 0) {
                return -1; /* offset out of range: a bug */
            }
            ptr = slice;
        }
        ssize_t sent = cli_tcp_lane_h3_send(f->h3_request, ptr, chunk, 0);
        if (sent == MQVPN_TCP_LANE_H3_SEND_AGAIN) {
            break;
        }
        if (sent < 0) {
            return -1;
        }
        offset = (uint16_t)(offset + (uint16_t)sent);
        if ((size_t)sent < (size_t)chunk) {
            break; /* partial accept: backpressure */
        }
    }
    return (int32_t)offset;
}

/* Append a (possibly partially sent) delivery to the flow's uplink queue.
 * Takes ownership of p on success; on failure the caller still owns p. */
static int
tcp_lane_uplink_stash(mqvpn_tcp_flow_t *f, struct pbuf *p, uint16_t offset)
{
    mqvpn_tcp_uplink_node_t *n = malloc(sizeof(*n));
    if (!n) {
        return -1;
    }
    n->p = p;
    n->offset = offset;
    n->next = NULL;
    if (f->uplink_q_tail) {
        f->uplink_q_tail->next = n;
    } else {
        f->uplink_q_head = n;
    }
    f->uplink_q_tail = n;
    f->uplink_queued_bytes += (uint32_t)(p->tot_len - offset);
    return 0;
}

/* Inner FIN: once the queue is empty, send an empty H3 body with fin=1.
 * tcp_fin_seen && !fin_sent_to_h3 is the pending state, retried by every
 * flush; the retry is needed because xquic keeps nothing from a 1-RTT send
 * that returned EAGAIN. Returns LIVE, ABORTED on a fatal error, or GONE if
 * this completed a clean two-way close; on non-LIVE do not touch f. */
static tcp_lane_flow_status_t
tcp_lane_uplink_maybe_fin(mqvpn_tcp_flow_t *f)
{
    if (f->state != TCP_FLOW_ACTIVE || !f->h3_request || !f->tcp_fin_seen ||
        f->fin_sent_to_h3 || f->uplink_q_head) {
        return TCP_LANE_FLOW_LIVE;
    }
    ssize_t r = cli_tcp_lane_h3_send(f->h3_request, NULL, 0, 1);
    if (r == MQVPN_TCP_LANE_H3_SEND_ERR) {
        return mqvpn_tcp_lane_on_relay_error(f);
    }
    if (r >= 0) {
        f->fin_sent_to_h3 = 1;
        if (f->fin_received_from_h3) {
            /* Downlink FIN already given to the pcb: both directions closed. */
            tcp_lane_finish_clean_close(f);
            return TCP_LANE_FLOW_GONE;
        }
    }
    /* AGAIN: retried by the next flush. */
    return TCP_LANE_FLOW_LIVE;
}

/* Drain the uplink queue in order, stopping at the first backpressure.
 * Then send a pending FIN, and below low-water re-open the withheld lwIP
 * receive window. Returns LIVE, or a teardown status (do not touch f). */
tcp_lane_flow_status_t
tcp_lane_uplink_flush(mqvpn_tcp_flow_t *f)
{
    if (f->state != TCP_FLOW_ACTIVE || !f->h3_request) {
        return TCP_LANE_FLOW_LIVE;
    }
    while (f->uplink_q_head) {
        mqvpn_tcp_uplink_node_t *n = f->uplink_q_head;
        int32_t off = tcp_lane_uplink_send_from(f, n->p, n->offset);
        if (off < 0) {
            return mqvpn_tcp_lane_on_relay_error(f);
        }
        f->uplink_queued_bytes -= ((uint32_t)off - n->offset);
        n->offset = (uint16_t)off;
        if (n->offset < n->p->tot_len) {
            break; /* backpressure: resume here next time */
        }
        f->uplink_q_head = n->next;
        if (!f->uplink_q_head) {
            f->uplink_q_tail = NULL;
        }
        pbuf_free(n->p);
        free(n);
    }

    tcp_lane_flow_status_t st = tcp_lane_uplink_maybe_fin(f);
    if (st != TCP_LANE_FLOW_LIVE) {
        return st;
    }

    if (f->uplink_withheld && f->uplink_queued_bytes < MQVPN_TCP_LANE_BP_LOW_WATER) {
        f->uplink_withheld = 0;
        if (f->uplink_withheld_recved > 0 && f->pcb) {
            tcp_lane_recved(f->pcb, f->uplink_withheld_recved);
        }
        f->uplink_withheld_recved = 0;
    }
    return TCP_LANE_FLOW_LIVE;
}

/* Relay one data pbuf from lwIP (flow is ACTIVE or PENDING_STREAM); takes
 * ownership of p in all cases. Sends directly only when ACTIVE with an
 * empty queue; otherwise queues behind the backlog (before the 2xx nothing
 * may be sent). Returns LIVE, or ABORTED on a fatal error. */
tcp_lane_flow_status_t
tcp_lane_uplink_deliver(mqvpn_tcp_flow_t *f, struct pbuf *p)
{
    uint16_t tot = p->tot_len;
    uint16_t off = 0;

    if (f->state == TCP_FLOW_ACTIVE && !f->uplink_q_head && f->h3_request) {
        int32_t r = tcp_lane_uplink_send_from(f, p, 0);
        if (r < 0) {
            pbuf_free(p);
            return mqvpn_tcp_lane_on_relay_error(f);
        }
        off = (uint16_t)r;
    }

    if (off == tot) {
        pbuf_free(p);
        tcp_lane_recved(f->pcb, tot);
        return TCP_LANE_FLOW_LIVE;
    }

    /* One queue serves both backpressure and pre-2xx buffering. */
    if (tcp_lane_uplink_stash(f, p, off) < 0) {
        /* The bytes are already ACKed to the inner app: fail the flow. */
        pbuf_free(p);
        return mqvpn_tcp_lane_on_relay_error(f);
    }

    /* Withhold tcp_recved when ACTIVE (xquic pushed back) or, before the
     * 2xx, above high-water. flush() releases it below low-water. */
    if (f->state == TCP_FLOW_ACTIVE ||
        f->uplink_queued_bytes >= MQVPN_TCP_LANE_BP_HIGH_WATER) {
        f->uplink_withheld = 1;
    }
    if (f->uplink_withheld) {
        f->uplink_withheld_recved += tot;
    } else {
        tcp_lane_recved(f->pcb, tot);
    }
    return TCP_LANE_FLOW_LIVE;
}
