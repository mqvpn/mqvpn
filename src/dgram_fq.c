// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors
/*
 * dgram_fq.c — per-flow fair queue for DATAGRAMs xquic cannot take yet.
 * See dgram_fq.h.
 */
#include "dgram_fq.h"

#include <stdlib.h>
#include <string.h>

/* Flows hash into this many FIFOs; flows sharing one share its turn. */
#define DGRAM_FQ_BUCKETS 1024

/* A drain drops, unsent, a packet that waited this many max_waits (and the
 * grace). Packets queued keep the largest flow near max_wait, so in steady
 * state this never fires; it clears what a stall left behind when nothing was
 * queued after it. Not max_wait itself: at the head of a busy flow that would
 * drop packets the paths were about to take. */
#define DGRAM_FQ_STALE_WAITS 2

/* The grace is for a dip of the paths: a stretch past max_wait gets it when
 * the paths took, in its first DGRAM_FQ_JUDGE_US with packets queued, less
 * than 3/4 of what they took before it, over the last DGRAM_FQ_RATE_US to
 * twice that of such time; or when packets have not waited for half of
 * DGRAM_FQ_RATE_US yet, too short a time to tell (the paths' rate still
 * ramps up then). A flow that sends more than the paths carry while they
 * take as much as before gets none. */
#define DGRAM_FQ_JUDGE_US 20000
#define DGRAM_FQ_RATE_US  500000

typedef struct fq_pkt_s {
    struct fq_pkt_s *next;
    uint64_t queued_us;
    uint32_t flow_hash;
    size_t stamp_off;
    size_t len;
    uint8_t data[];
} fq_pkt_t;

typedef struct {
    fq_pkt_t *head, *tail;
    size_t bytes;
    size_t packets;
    long deficit;
    int active; /* on the round-robin list */
    int next;   /* next active bucket, -1 at the end */
} fq_bucket_t;

struct mqvpn_dgram_fq_s {
    fq_bucket_t buckets[DGRAM_FQ_BUCKETS];
    int rr_head, rr_tail; /* round-robin list of active buckets */
    size_t max_bytes;
    uint64_t max_wait_us;
    uint64_t grace_us;
    int over;                  /* the largest flow's head is past max_wait */
    uint64_t over_since_us;    /* since then */
    int over_judged, over_dip; /* that stretch is judged, and a dip of the paths */
    /* What the paths took while packets were queued: bytes and time in all,
     * the counts at the start of the current window of DGRAM_FQ_RATE_US and
     * of the one before, and at the start of the stretch past max_wait. */
    uint64_t taken, busy_us, busy_mark_us;
    uint64_t win_taken[2], win_busy[2];
    uint64_t over_taken, over_busy, over_base_taken, over_base_us;
    size_t quantum;
    size_t bytes;
    size_t packets;
    uint64_t dropped;
    int draining; /* inside mqvpn_dgram_fq_drain */
    int dead;     /* freed by that drain's send: the drain releases it */
};

mqvpn_dgram_fq_t *
mqvpn_dgram_fq_new(size_t max_bytes, uint64_t max_wait_us, size_t quantum)
{
    mqvpn_dgram_fq_t *q = calloc(1, sizeof(*q));
    if (!q) return NULL;
    q->rr_head = q->rr_tail = -1;
    q->max_bytes = max_bytes;
    q->max_wait_us = max_wait_us;
    q->quantum = quantum ? quantum : 1;
    return q;
}

void
mqvpn_dgram_fq_free(mqvpn_dgram_fq_t *q)
{
    if (!q) return;
    if (q->draining) {
        q->dead = 1;
        return;
    }
    for (int i = 0; i < DGRAM_FQ_BUCKETS; i++) {
        fq_pkt_t *p = q->buckets[i].head;
        while (p) {
            fq_pkt_t *n = p->next;
            free(p);
            p = n;
        }
    }
    free(q);
}

void
mqvpn_dgram_fq_set_grace(mqvpn_dgram_fq_t *q, uint64_t grace_us)
{
    if (q) q->grace_us = grace_us;
}

mqvpn_dgram_fq_t *
mqvpn_dgram_fq_new_tunnel(void)
{
    mqvpn_dgram_fq_t *q = mqvpn_dgram_fq_new(
        MQVPN_DGRAM_FQ_MAX_BYTES, MQVPN_DGRAM_FQ_MAX_WAIT_US, MQVPN_DGRAM_FQ_QUANTUM);
    mqvpn_dgram_fq_set_grace(q, MQVPN_DGRAM_FQ_GRACE_US);
    return q;
}

int
mqvpn_dgram_fq_empty(const mqvpn_dgram_fq_t *q)
{
    return !q || q->packets == 0;
}

size_t
mqvpn_dgram_fq_bytes(const mqvpn_dgram_fq_t *q)
{
    return q ? q->bytes : 0;
}

size_t
mqvpn_dgram_fq_packets(const mqvpn_dgram_fq_t *q)
{
    return q ? q->packets : 0;
}

uint64_t
mqvpn_dgram_fq_dropped(const mqvpn_dgram_fq_t *q)
{
    return q ? q->dropped : 0;
}

static void
rr_append(mqvpn_dgram_fq_t *q, int i)
{
    fq_bucket_t *b = &q->buckets[i];
    b->active = 1;
    b->next = -1;
    if (q->rr_tail < 0) {
        q->rr_head = i;
    } else {
        q->buckets[q->rr_tail].next = i;
    }
    q->rr_tail = i;
}

/* Take the head bucket off the round-robin list. */
static int
rr_pop(mqvpn_dgram_fq_t *q)
{
    int i = q->rr_head;
    if (i < 0) return -1;
    q->rr_head = q->buckets[i].next;
    if (q->rr_head < 0) q->rr_tail = -1;
    q->buckets[i].active = 0;
    q->buckets[i].next = -1;
    return i;
}

/* Unlink and return a bucket's head packet (the caller frees it). An emptied
 * bucket stays on the round-robin list; the round robin skips and drops it. */
static fq_pkt_t *
bucket_pop(mqvpn_dgram_fq_t *q, fq_bucket_t *b)
{
    fq_pkt_t *p = b->head;
    if (!p) return NULL;
    b->head = p->next;
    if (!b->head) b->tail = NULL;
    b->bytes -= p->len;
    b->packets--;
    q->bytes -= p->len;
    q->packets--;
    return p;
}

/* The active flow holding the most bytes, -1 when none. */
static int
fattest(const mqvpn_dgram_fq_t *q)
{
    int f = -1;
    for (int i = q->rr_head; i >= 0; i = q->buckets[i].next) {
        if (f < 0 || q->buckets[i].bytes > q->buckets[f].bytes) f = i;
    }
    return f;
}

static void
drop_head(mqvpn_dgram_fq_t *q, int i)
{
    fq_pkt_t *p = bucket_pop(q, &q->buckets[i]);
    if (p) {
        free(p);
        q->dropped++;
    }
}

/* Counts the time since the last call as busy when packets were queued, and
 * moves the rate windows on. Called first by enqueue and drain. */
static void
busy_tick(mqvpn_dgram_fq_t *q, uint64_t now_us)
{
    if (q->packets && now_us > q->busy_mark_us) q->busy_us += now_us - q->busy_mark_us;
    q->busy_mark_us = now_us;
    if (q->busy_us - q->win_busy[1] >= DGRAM_FQ_RATE_US) {
        q->win_taken[0] = q->win_taken[1];
        q->win_busy[0] = q->win_busy[1];
        q->win_taken[1] = q->taken;
        q->win_busy[1] = q->busy_us;
    }
}

/* Is the current stretch past max_wait a dip of the paths? Without enough
 * history to tell, one: no drop for want of it. */
static int
stretch_is_dip(const mqvpn_dgram_fq_t *q)
{
    uint64_t taken = q->taken - q->over_taken, busy = q->busy_us - q->over_busy;
    if (q->over_base_us < DGRAM_FQ_RATE_US / 2 || !q->over_base_taken) return 1;
    /* taken / busy < 3/4 of base_taken / base_us */
    return (double)taken * (double)q->over_base_us * 4.0 <
           (double)q->over_base_taken * (double)busy * 3.0;
}

int
mqvpn_dgram_fq_enqueue(mqvpn_dgram_fq_t *q, uint64_t now_us, uint32_t flow_key,
                       uint32_t flow_hash, size_t stamp_off, const uint8_t *frame,
                       size_t len)
{
    if (!q || !frame || len == 0) return 0;
    busy_tick(q, now_us);
    fq_pkt_t *p = malloc(sizeof(*p) + len);
    if (!p) {
        q->dropped++;
        return 1;
    }
    p->next = NULL;
    p->queued_us = now_us;
    p->flow_hash = flow_hash;
    p->stamp_off = stamp_off;
    p->len = len;
    memcpy(p->data, frame, len);

    int i = (int)(flow_key % DGRAM_FQ_BUCKETS);
    fq_bucket_t *b = &q->buckets[i];
    if (b->tail) {
        b->tail->next = p;
    } else {
        b->head = p;
    }
    b->tail = p;
    b->bytes += len;
    b->packets++;
    q->bytes += len;
    q->packets++;
    if (!b->active) {
        /* a flow that was idle starts with a full quantum */
        b->deficit = (long)q->quantum;
        rr_append(q, i);
    }

    uint64_t before = q->dropped;
    if (q->max_wait_us) {
        /* One packet per packet queued: the largest flow then sends no more
         * than the paths take, and its queue stops growing. */
        int f = fattest(q);
        if (f >= 0 && now_us > q->buckets[f].head->queued_us + q->max_wait_us) {
            if (!q->over) {
                q->over = 1;
                q->over_since_us = now_us;
                q->over_judged = 0;
                q->over_taken = q->taken;
                q->over_busy = q->busy_us;
                q->over_base_taken = q->taken - q->win_taken[0];
                q->over_base_us = q->busy_us - q->win_busy[0];
            }
            if (q->grace_us && !q->over_judged &&
                q->busy_us - q->over_busy >= DGRAM_FQ_JUDGE_US) {
                q->over_judged = 1;
                q->over_dip = stretch_is_dip(q);
            }
            int grace = q->grace_us && (!q->over_judged || q->over_dip);
            if (!grace || now_us - q->over_since_us >= q->grace_us) drop_head(q, f);
        } else {
            q->over = 0;
        }
    }
    while (q->bytes > q->max_bytes && q->packets > 0)
        drop_head(q, fattest(q));
    return (int)(q->dropped - before);
}

size_t
mqvpn_dgram_fq_drain(mqvpn_dgram_fq_t *q, uint64_t now_us, mqvpn_dgram_fq_send_fn send,
                     void *ctx)
{
    size_t sent = 0;
    /* A send can make xquic call dgram_write_notify, which drains again while
     * this call still holds the head packet: the outer loop goes on anyway. */
    if (!q || !send || q->draining) return 0;
    busy_tick(q, now_us);
    q->draining = 1;
    while (q->rr_head >= 0) {
        int i = q->rr_head;
        fq_bucket_t *b = &q->buckets[i];
        if (!b->head) {
            /* emptied by drops or sends: leave the round robin */
            rr_pop(q);
            continue;
        }
        if (b->deficit < (long)b->head->len) {
            /* turn over: next round, one more quantum */
            b->deficit += (long)q->quantum;
            rr_pop(q);
            rr_append(q, i);
            continue;
        }
        fq_pkt_t *h = b->head;
        if (q->max_wait_us &&
            now_us > h->queued_us + DGRAM_FQ_STALE_WAITS * q->max_wait_us + q->grace_us) {
            /* waited through a stall with nothing queued behind it to drop it:
             * too late to be worth sending */
            drop_head(q, i);
            continue;
        }
        int rc = send(ctx, h->flow_hash, h->stamp_off, h->data, h->len);
        if (q->dead) {
            /* the send ended the tunnel and freed the queue */
            q->draining = 0;
            mqvpn_dgram_fq_free(q);
            return sent + (rc == 0);
        }
        if (rc == MQVPN_DGRAM_FQ_AGAIN) break;
        fq_pkt_t *p = bucket_pop(q, b);
        b->deficit -= (long)p->len;
        if (rc == 0) {
            sent++;
            q->taken += p->len;
        } else {
            q->dropped++;
        }
        free(p);
    }
    q->draining = 0;
    return sent;
}
