// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * reorder_rx.c — receiver side of the reorder shim: the
 * seq-indexed ring, the flow table, dispatch, gap timeout and eviction.
 *
 * Shares only reorder.h with the TX side. The ring is file-local; unit tests
 * reach it by #include-ing this .c.
 */

#include "reorder_rx.h"

#include <stdlib.h>
#include <string.h>

/* ───────────────────────────── elastic ring ───────────────────────────────
 *
 * Buffered seqs always lie in [expected, expected + cap), so a seq-indexed ring
 * gives O(1) contains/insert/remove. It grows by span, not count: when
 * (seq - expected) >= size it doubles and rehashes, up to cap. slots is
 * allocated on the first out-of-order insert; until then the ring is empty.
 */

struct slot {
    uint64_t seq;        /* sequence number occupying this slot */
    uint16_t len;        /* inner packet length */
    void *pkt;           /* shared-pool packet reference (caller-owned) */
    uint64_t enqueue_us; /* admit time; residence = deliver_us - enqueue_us */
};

/* Added-latency bucket upper bounds (µs); see MQVPN_REORDER_LAT_BUCKETS. */
static const uint64_t reorder_lat_bound_us[MQVPN_REORDER_LAT_BUCKETS] = {
    0, 1000, 2000, 4000, 8000, 16000, 32000, 64000, 128000, 256000, 512000, UINT64_MAX};
_Static_assert(sizeof(reorder_lat_bound_us) / sizeof(reorder_lat_bound_us[0]) ==
                   MQVPN_REORDER_LAT_BUCKETS,
               "lat bound table size must match bucket count");

struct ring {
    struct slot *slots; /* `size` entries, lazily allocated */
    uint32_t size;      /* power of two; grows to cover span, up to cap */
    uint32_t cap;       /* upper bound (power of two); window = [expected, +cap) */
    uint32_t count;     /* occupied slots */
    uint64_t bytes;     /* sum of buffered packet lengths */
};

#define RING_IDX(r, s) ((uint32_t)((s) & ((uint64_t)((r)->size) - 1)))

/* cap must be a non-zero power of two (mqvpn_reorder_config_validate). */
static void
ring_init(struct ring *r, uint32_t cap)
{
    r->slots = NULL;
    r->size = 0;
    r->cap = cap;
    r->count = 0;
    r->bytes = 0;
}

/* Frees the slots array only; the caller frees the buffered packets. */
static void
ring_free(struct ring *r)
{
    free(r->slots);
    r->slots = NULL;
    r->size = 0;
    r->count = 0;
    r->bytes = 0;
}

static int
ring_empty(const struct ring *r)
{
    return r->count == 0;
}

/* Seq is beyond the window [expected, expected + cap) and needs
 * slide_window_to. Valid before slots are allocated; ahead packets only. */
static int
ring_far_ahead(const struct ring *r, uint64_t seq, uint64_t expected)
{
    return (seq - expected) >= r->cap;
}

static int
ring_contains(const struct ring *r, uint64_t seq)
{
    if (r->slots == NULL) {
        return 0;
    }
    const struct slot *s = &r->slots[RING_IDX(r, seq)];
    return s->pkt != NULL && s->seq == seq;
}

static int
ring_alloc_slots(struct ring *r, uint32_t new_size)
{
    struct slot *ns = (struct slot *)calloc(new_size, sizeof(struct slot));
    if (ns == NULL) {
        return -1;
    }
    r->slots = ns;
    r->size = new_size;
    return 0;
}

/* Grow (doubling and rehashing) until size > span, up to cap. Returns -1 on
 * OOM. The caller ensured span < cap, so a fitting size always exists. */
static int
ring_grow_to_cover(struct ring *r, uint64_t span)
{
    uint32_t want = r->size ? r->size : 1;
    while (want <= span && want < r->cap) {
        want <<= 1;
    }
    if (want < r->size) {
        want = r->size; /* never shrink */
    }
    if (want == r->size && r->slots != NULL) {
        return 0; /* already big enough */
    }

    struct slot *old = r->slots;
    uint32_t old_size = r->size;
    if (ring_alloc_slots(r, want) != 0) {
        r->slots = old;
        r->size = old_size;
        return -1;
    }
    if (old != NULL) {
        for (uint32_t i = 0; i < old_size; i++) {
            if (old[i].pkt != NULL) {
                r->slots[RING_IDX(r, old[i].seq)] = old[i];
            }
        }
        free(old);
    }
    return 0;
}

/* Caller guarantees seq is in the window and not a duplicate. Returns
 * -1 on OOM. */
static int
ring_insert(struct ring *r, uint64_t seq, void *pkt, uint16_t len, uint64_t expected,
            uint64_t enqueue_us)
{
    uint64_t span = seq - expected;
    if (r->slots == NULL || span >= r->size) {
        if (ring_grow_to_cover(r, span) != 0) {
            return -1;
        }
    }
    struct slot *s = &r->slots[RING_IDX(r, seq)];
    s->seq = seq;
    s->len = len;
    s->pkt = pkt;
    s->enqueue_us = enqueue_us;
    r->count++;
    r->bytes += len;
    return 0;
}

/* Remove seq and return its packet, or NULL if absent. */
static void *
ring_remove(struct ring *r, uint64_t seq, uint16_t *out_len, uint64_t *out_enqueue_us)
{
    if (r->slots == NULL) {
        return NULL;
    }
    struct slot *s = &r->slots[RING_IDX(r, seq)];
    if (s->pkt == NULL || s->seq != seq) {
        return NULL;
    }
    void *pkt = s->pkt;
    if (out_len != NULL) {
        *out_len = s->len;
    }
    if (out_enqueue_us != NULL) {
        *out_enqueue_us = s->enqueue_us;
    }
    s->pkt = NULL;
    s->seq = 0;
    r->count--;
    r->bytes -= s->len;
    s->len = 0;
    s->enqueue_us = 0;
    return pkt;
}

/* Lowest buffered seq; the window bounds the scan by size. The ring
 * must be non-empty. */
static uint64_t
ring_lowest_seq(const struct ring *r, uint64_t expected)
{
    if (r->slots == NULL) {
        return expected; /* never grown: empty */
    }
    for (uint32_t i = 0; i < r->size; i++) {
        uint64_t seq = expected + i;
        const struct slot *s = &r->slots[RING_IDX(r, seq)];
        if (s->pkt != NULL && s->seq == seq) {
            return seq;
        }
    }
    return expected; /* empty ring: callers never get here */
}

/* ─────────────────────── reorder_flow + stats ─────────────────────────────
 *
 * Per-flow receiver state. A buffered packet is a heap copy (the caller reuses
 * its datagram buffer) owned by the ring until delivered or discarded, and
 * charged to the shared byte budget (pool_bytes_used).
 */

typedef struct mqvpn_reorder_flow {
    mqvpn_flow_key_t key;
    uint64_t expected;
    int initialized;
    struct ring buffer; /* elastic ring */

    int gap_timer_active;
    uint64_t gap_deadline_us;
    uint64_t gap_armed_us;
    uint32_t wait_ms; /* receiver-local; v1 = max_wait_ms */
    /* Reordering mark (3GPP TS 38.323 RX_NEXT / RX_REORD).
     * rx_next: highest buffered seq + 1 in this epoch, set only on a successful
     * ring_insert so reord-1 is always buffered; cleared by FLOW_RESET.
     * reord: the armed period's mark; the timeout skips every gap below it.
     * Valid only while gap_timer_active. */
    uint64_t rx_next;
    uint64_t reord;

    uint64_t last_seen_us;     /* observation time (stats) */
    uint64_t last_progress_us; /* deliver/buffer/advance time (eviction) */

    /* ACK-direction demotion. pass_through: demoted, delivered without
     * reordering (ring freed); expected is then the highest seq seen + 1.
     * pass_below: seqs below it were sent while demoted and stay unordered.
     * classify_*: counts over the current window of real-traffic packets. */
    int pass_through;
    uint16_t classify_seen;
    uint16_t classify_large;
    uint64_t pass_below;

    mqvpn_reorder_stats_t stats;
    struct mqvpn_reorder_flow *next; /* hash chain */
} mqvpn_reorder_flow_t;

/* Process result. */
typedef enum {
    REORDER_DELIVERED,     /* in-order / cold-start: delivered immediately */
    REORDER_BUFFERED,      /* ahead: buffered */
    REORDER_DROPPED_LATE,  /* seq < expected */
    REORDER_DROPPED_LIMIT, /* per-flow limit / pool exhaustion / duplicate */
} reorder_process_result;

struct mqvpn_reorder_rx {
    mqvpn_reorder_config_t cfg;
    uint64_t hash_seed;
    mqvpn_reorder_deliver_fn deliver;
    void *deliver_ctx;

    mqvpn_reorder_flow_t **buckets;
    uint32_t n_buckets;
    uint32_t n_flows;

    /* Lower bounds that let mqvpn_reorder_rx_tick skip its full sweeps: no gap
     * timer expires before next_gap_us and no flow idles out before
     * next_idle_us. Arming a timer or creating a flow lowers them; each sweep
     * recomputes its own; anything else only moves the real times later. */
    uint64_t next_gap_us;
    uint64_t next_idle_us;

    /* Byte budget shared by all flows' buffered copies, capped at
     * cfg.global_max_buffer_bytes. */
    uint64_t pool_bytes_used;

    /* Stats of destroyed flows, so mqvpn_reorder_rx_get_stats reports
     * lifetime totals. */
    mqvpn_reorder_stats_t evicted_stats;

    int delivering; /* on_packet and tick calls in progress */
    int dead;       /* freed by a deliver: the outermost call releases it */
};

/* The single place that sums stats: add each new field here. */
void
mqvpn_reorder_stats_accumulate(mqvpn_reorder_stats_t *dst,
                               const mqvpn_reorder_stats_t *src)
{
    dst->delivered_count += src->delivered_count;
    dst->too_late_drop_count += src->too_late_drop_count;
    dst->too_far_ahead_drop_count += src->too_far_ahead_drop_count;
    dst->duplicate_drop_count += src->duplicate_drop_count;
    dst->per_flow_limit_drop_count += src->per_flow_limit_drop_count;
    dst->pool_drop_count += src->pool_drop_count;
    dst->reset_discard_count += src->reset_discard_count;
    dst->gap_count += src->gap_count;
    dst->gap_filled_count += src->gap_filled_count;
    dst->gap_timeout_count += src->gap_timeout_count;
    dst->gap_overflow_count += src->gap_overflow_count;
    dst->gap_demote_count += src->gap_demote_count;
    dst->gap_reset_count += src->gap_reset_count;
    dst->ack_demote_count += src->ack_demote_count;
    for (unsigned i = 0; i < MQVPN_REORDER_LAT_BUCKETS; i++)
        dst->residence_bucket[i] += src->residence_bucket[i];
    if (src->residence_max_us > dst->residence_max_us)
        dst->residence_max_us = src->residence_max_us;
    dst->window_slide_count += src->window_slide_count;
}

/* ─────────────────────────── flow table ───────────────────────────────────
 *
 * 5-tuple-keyed hash table with chaining.
 */

#define MQVPN_RX_BUCKETS 1024 /* power of two */

static mqvpn_reorder_flow_t *
flow_lookup(mqvpn_reorder_rx_t *rx, const mqvpn_flow_key_t *key, uint32_t *out_idx)
{
    uint64_t h = mqvpn_flow_key_hash(key, rx->hash_seed);
    uint32_t idx = (uint32_t)(h & (rx->n_buckets - 1));
    if (out_idx) {
        *out_idx = idx;
    }
    for (mqvpn_reorder_flow_t *f = rx->buckets[idx]; f; f = f->next) {
        if (mqvpn_flow_key_eq(&f->key, key)) {
            return f;
        }
    }
    return NULL;
}

static void flow_destroy(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f);

/* Evict the flow with the oldest last_progress_us, so a peer sending
 * many distinct 5-tuples cannot grow the table without bound (flow structs are
 * outside the byte budget). Safe on RX: the flow cold-starts on its next
 * packet. Linear scan, run only when the table is full. */
static void
evict_lru_flow(mqvpn_reorder_rx_t *rx)
{
    mqvpn_reorder_flow_t **victim_pp = NULL;
    uint64_t oldest = UINT64_MAX;
    for (uint32_t i = 0; i < rx->n_buckets; i++) {
        for (mqvpn_reorder_flow_t **pp = &rx->buckets[i]; *pp; pp = &(*pp)->next) {
            if ((*pp)->last_progress_us <= oldest) {
                oldest = (*pp)->last_progress_us;
                victim_pp = pp;
            }
        }
    }
    if (victim_pp != NULL) {
        mqvpn_reorder_flow_t *victim = *victim_pp;
        *victim_pp = victim->next; /* unlink before destroy */
        flow_destroy(rx, victim);
        rx->n_flows--;
    }
}

/* New flows cold-start on their first packet. Returns NULL on OOM. */
static mqvpn_reorder_flow_t *
flow_get_or_create(mqvpn_reorder_rx_t *rx, const mqvpn_flow_key_t *key)
{
    uint32_t idx = 0;
    mqvpn_reorder_flow_t *f = flow_lookup(rx, key, &idx);
    if (f) {
        return f;
    }
    /* Table cap; 0 = no cap. idx stays valid across the eviction. */
    if (rx->cfg.max_flows > 0 && rx->n_flows >= rx->cfg.max_flows) {
        evict_lru_flow(rx);
    }
    f = (mqvpn_reorder_flow_t *)calloc(1, sizeof(*f));
    if (!f) {
        return NULL;
    }
    f->key = *key;
    f->initialized = 0;
    /* Same rule match as the wait == 0 check in rx_on_packet. */
    {
        const mqvpn_reorder_rule_t *r = mqvpn_reorder_match_rule(&rx->cfg, key);
        uint32_t cap = r ? r->resolved_cap : rx->cfg.cap_packets_per_flow;
        uint32_t wait_ms = r ? r->resolved_wait_ms : rx->cfg.max_wait_ms;
        ring_init(&f->buffer, cap);
        f->wait_ms = wait_ms;
    }
    f->next = rx->buckets[idx];
    rx->buckets[idx] = f;
    rx->n_flows++;
    /* last_progress_us is still 0 here: let the next tick sweep. */
    rx->next_idle_us = 0;
    return f;
}

/* ─────────────────────────── timer helpers ────────────────────────────────
 *
 * One armed timer is one period: it waits for the gaps below `reord`,
 * keeps its deadline until expected reaches `reord` (filled / overflow) or the
 * deadline passes (timeout), then restarts with a new mark if anything is still
 * buffered. These hold between operations, not in the middle of a
 * drain:
 *
 *   gap_timer_active  ⟺  !ring_empty
 *   gap_timer_active  ⟹  expected < reord <= rx_next  ∧  ring_contains(reord-1)
 */

static void
arm_gap_timer(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t now_us,
              uint32_t wait_ms)
{
    f->gap_timer_active = 1;
    f->gap_armed_us = now_us;
    f->gap_deadline_us = now_us + (uint64_t)wait_ms * 1000ULL;
    if (f->gap_deadline_us < rx->next_gap_us) rx->next_gap_us = f->gap_deadline_us;
}

static void
stop_gap_timer(mqvpn_reorder_flow_t *f)
{
    f->gap_timer_active = 0;
}

/* After expected advanced, end the period on `end_counter` if expected
 * reached the mark or the buffer drained (the latter implies the former, but
 * keeps the invariant obvious). */
static void
period_end_if_done(mqvpn_reorder_flow_t *f, uint64_t *end_counter)
{
    if (f->gap_timer_active && (ring_empty(&f->buffer) || f->expected >= f->reord)) {
        (*end_counter)++;
        stop_gap_timer(f);
    }
}

/* With the timer stopped and packets still buffered, start a new period
 * whose cohort is everything missing below rx_next. */
static void
period_start_if_needed(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t now_us)
{
    if (!f->gap_timer_active && !ring_empty(&f->buffer)) {
        f->reord = f->rx_next;
        arm_gap_timer(rx, f, now_us, f->wait_ms);
        f->stats.gap_count++;
    }
}

/* ───────────────── deliver helpers + contiguous drain ──────────────────────
 */

/* Record the latency the buffer added to one delivered packet (0 if in order). */
static void
record_residence(mqvpn_reorder_flow_t *f, uint64_t now_us, uint64_t enq_us)
{
    /* A clock that steps back counts as 0, not a huge residence. */
    uint64_t residence_us = (now_us > enq_us) ? (now_us - enq_us) : 0;
    unsigned i = 0;
    while (i < MQVPN_REORDER_LAT_BUCKETS - 1 && residence_us > reorder_lat_bound_us[i])
        i++;
    f->stats.residence_bucket[i]++;
    if (residence_us > f->stats.residence_max_us)
        f->stats.residence_max_us = residence_us;
}

/* qth percentile in ms from `lo_bucket` up (1 skips in-order packets). Reports
 * the bucket's upper bound, or the exact max for the overflow bucket. */
static double
lat_percentile(const mqvpn_reorder_stats_t *st, double q, unsigned lo_bucket)
{
    uint64_t total = 0;
    for (unsigned i = lo_bucket; i < MQVPN_REORDER_LAT_BUCKETS; i++)
        total += st->residence_bucket[i];
    if (total == 0) return 0.0;
    /* approximate ceil */
    uint64_t target = (uint64_t)(q * (double)total + 0.999999);
    if (target == 0) target = 1; /* guards q==0 callers */
    uint64_t cum = 0;
    for (unsigned i = lo_bucket; i < MQVPN_REORDER_LAT_BUCKETS; i++) {
        cum += st->residence_bucket[i];
        if (cum >= target) {
            if (i == MQVPN_REORDER_LAT_BUCKETS - 1)
                return (double)st->residence_max_us / 1000.0;
            return (double)reorder_lat_bound_us[i] / 1000.0;
        }
    }
    return (double)st->residence_max_us / 1000.0;
}

double
mqvpn_reorder_latency_percentile(const mqvpn_reorder_stats_t *st, double q)
{
    return lat_percentile(st, q, 0);
}

double
mqvpn_reorder_latency_buffered_percentile(const mqvpn_reorder_stats_t *st, double q)
{
    return lat_percentile(st, q, 1);
}

uint64_t
mqvpn_reorder_stats_layout_id(void)
{
    return MQVPN_REORDER_STATS_LAYOUT_ID;
}

static void
deliver_pkt(mqvpn_reorder_rx_t *rx, const uint8_t *pkt, size_t len,
            mqvpn_reorder_flow_t *f, uint64_t now_us, uint64_t enq_us)
{
    if (!rx->dead) rx->deliver(pkt, len, rx->deliver_ctx);
    f->stats.delivered_count++;
    record_residence(f, now_us, enq_us);
}

/* Uncharge and free a copy leaving the ring. */
static void
pool_release(mqvpn_reorder_rx_t *rx, void *pkt, uint16_t len)
{
    if (rx->pool_bytes_used >= len) {
        rx->pool_bytes_used -= len;
    } else {
        rx->pool_bytes_used = 0; /* defensive: never underflow */
    }
    free(pkt);
}

/* Free a flow and its buffered copies, keeping its stats (eviction, teardown). */
static void
flow_destroy(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f)
{
    mqvpn_reorder_stats_accumulate(&rx->evicted_stats,
                                   &f->stats); /* preserve lifetime totals */
    if (f->buffer.slots != NULL) {
        for (uint32_t j = 0; j < f->buffer.size; j++) {
            if (f->buffer.slots[j].pkt != NULL) {
                pool_release(rx, f->buffer.slots[j].pkt, f->buffer.slots[j].len);
            }
        }
    }
    ring_free(&f->buffer);
    free(f);
}

/* Deliver the contiguous run that starts at expected. */
static void
drain_contiguous(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t now_us)
{
    uint16_t len = 0;
    uint64_t enq = 0;
    void *pkt;
    while ((pkt = ring_remove(&f->buffer, f->expected, &len, &enq)) != NULL) {
        deliver_pkt(rx, (const uint8_t *)pkt, len, f, now_us, enq);
        pool_release(rx, pkt, len);
        f->expected++;
    }
}

/* ───────────────── timeout handler + overflow flush ────────────────────────
 *
 * Both deliver in ascending order and skip missing seqs. The timeout skips every
 * gap below `reord`; the overflow flush skips only the head gap.
 */

/* Skip the head gap and drain. The buffer must be non-empty. */
static void
skip_to_lowest_and_drain(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t now_us)
{
    uint64_t lowest = ring_lowest_seq(&f->buffer, f->expected);
    if (lowest > f->expected) {
        f->expected = lowest; /* O(1) skip past the missing seq(s) */
    }
    drain_contiguous(rx, f, now_us);
    f->last_progress_us = now_us;
}

/* Deliver everything below the mark, skipping gaps, then the run from
 * the mark on; start a new period if anything is still buffered. Each
 * loop delivers at least one packet, since reord-1 stays buffered while
 * expected < reord. */
static void
on_gap_timeout(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t now_us)
{
    if (ring_empty(&f->buffer)) { /* unreachable by the invariant */
        stop_gap_timer(f);
        return;
    }
    f->stats.gap_timeout_count++; /* this period ends by timeout */

    while (!ring_empty(&f->buffer) && f->expected < f->reord) {
        f->expected =
            ring_lowest_seq(&f->buffer, f->expected); /* < reord: reord-1 is buffered */
        drain_contiguous(rx, f, now_us);              /* may run on past reord */
    }
    f->last_progress_us = now_us;

    stop_gap_timer(f);
    period_start_if_needed(rx, f, now_us);
}

/* Skip the head gap to free space. The buffer must be non-empty (with
 * an empty buffer a limit hit is a drop).
 *
 * The period ends as overflow only if expected reached the mark; otherwise it
 * keeps its deadline. A new mark is taken before the arriving packet is
 * inserted, so a gap that packet opens belongs to the next period (bounded by
 * 2W). */
static void
overflow_flush(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t now_us)
{
    skip_to_lowest_and_drain(rx, f, now_us);
    period_end_if_done(f, &f->stats.gap_overflow_count);
    period_start_if_needed(rx, f, now_us);
}

/* An arrival at or beyond expected + cap means the sender is a whole
 * window ahead, so nothing below `origin` is worth waiting for. Dropping the
 * arrival instead would stall a flow that lost cap packets with nothing
 * buffered until idle eviction.
 *
 * Slide just far enough that the arrival is the last slot (origin = seq - cap
 * + 1): deliver what is buffered below `origin`, giving up the gaps, then the
 * run from `origin`. The scan is bounded by the ring size. Period accounting
 * matches overflow_flush. */
static void
slide_window_to(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t origin,
                uint64_t now_us)
{
    uint64_t delivered = f->stats.delivered_count;
    uint64_t end = origin;
    if (end - f->expected > f->buffer.size) {
        end = f->expected + f->buffer.size;
    }
    for (uint64_t s = f->expected; s < end && !ring_empty(&f->buffer); s++) {
        uint16_t len = 0;
        uint64_t enq = 0;
        void *pkt = ring_remove(&f->buffer, s, &len, &enq);
        if (pkt != NULL) {
            deliver_pkt(rx, (const uint8_t *)pkt, len, f, now_us, enq);
            pool_release(rx, pkt, len);
        }
    }
    f->expected = origin;
    drain_contiguous(rx, f, now_us);
    f->stats.window_slide_count++;
    /* Only a delivery counts as progress, so a flow whose arrivals are then
     * refused still idles out instead of sliding forever. */
    if (f->stats.delivered_count != delivered) {
        f->last_progress_us = now_us;
    }
    period_end_if_done(f, &f->stats.gap_overflow_count);
    period_start_if_needed(rx, f, now_us);
}

/* ─────────────────── FLOW_RESET buffer discard + reset ─────────────────────
 *
 * FLOW_RESET starts a new seq space, so the old epoch's buffered packets are
 * dropped, not delivered (unlike overflow_flush and the demote flush).
 */

/* Drop the old epoch's buffer, free the ring and stop the timer. At a genuine
 * reset the buffer is normally already empty. */
static void
discard_buffer_for_reset(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f)
{
    if (f->gap_timer_active) {
        f->stats.gap_reset_count++; /* armed period ended by reset (usually 0) */
    }
    if (f->buffer.slots != NULL) {
        for (uint32_t i = 0; i < f->buffer.size; i++) {
            struct slot *s = &f->buffer.slots[i];
            if (s->pkt != NULL) {
                pool_release(rx, s->pkt, s->len); /* drop, NOT deliver */
                f->stats.reset_discard_count++;
                s->pkt = NULL;
            }
        }
    }
    stop_gap_timer(f);
    f->rx_next = 0; /* the new epoch's seqs may be far below the old ones */
    f->reord = 0;
    ring_free(&f->buffer); /* cap preserved */
}

/* Discard the old epoch and reclassify the flow from scratch. The
 * caller sets expected / initialized. */
static void
reset_reorder_flow(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f)
{
    discard_buffer_for_reset(rx, f);
    f->pass_through = 0;
    f->classify_seen = 0;
    f->classify_large = 0;
    f->pass_below = 0;
}

/* ───────────────── ACK-direction demotion classifier ──────────────────────
 *
 * Watches the first `classify_window` real-traffic packets of a flow, sized by
 * inner UDP payload so IPv4/IPv6 header sizes do not skew it. If at most
 * ack_demote_max_large_packets were large (a count, tolerating a few client
 * Initials), the flow is the ACK direction and is demoted. One more large
 * packet makes it data at once, without waiting for the window to end.
 *
 * A flow can carry a download first and an upload later (an inner VPN, a reused
 * HTTP/3 connection), so a demoted flow is judged again on each further window.
 * A flow judged as data is not judged again.
 */

typedef enum {
    CLASSIFY_UNCHANGED,
    CLASSIFY_ACK,  /* judged: the ACK direction */
    CLASSIFY_DATA, /* judged: not the ACK direction */
} classify_result;

/* Inner UDP payload length of an already-parsed UDP packet; 0 if
 * there is none. */
static uint32_t
inner_udp_payload_len(const uint8_t *pkt, uint16_t len)
{
    if (len < 1) {
        return 0;
    }
    uint8_t version = (uint8_t)(pkt[0] >> 4);
    size_t hdr = 0;
    if (version == 4) {
        if (len < 20) {
            return 0;
        }
        hdr = (size_t)(pkt[0] & 0x0f) * 4; /* IHL words → bytes */
    } else if (version == 6) {
        /* Fixed header only: extension headers are rare on inner UDP and only
         * make the payload look slightly larger. */
        hdr = 40;
    } else {
        return 0;
    }
    size_t l4 = hdr + 8; /* + UDP header */
    if ((size_t)len <= l4) {
        return 0;
    }
    return (uint32_t)((size_t)len - l4);
}

/* Count one real-traffic packet and return the verdict once there is one.
 * Judges only: the caller acts on it. */
static classify_result
classify_update(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, const uint8_t *pkt,
                uint16_t len)
{
    if (rx->cfg.eval_force_no_demotion) {
        return CLASSIFY_UNCHANGED; /* eval determinism: never demote */
    }
    if (f->classify_seen >= rx->cfg.classify_window) {
        if (!f->pass_through) {
            return CLASSIFY_UNCHANGED; /* already judged */
        }
        f->classify_seen = 0;
        f->classify_large = 0;
    }
    f->classify_seen++;
    if (inner_udp_payload_len(pkt, len) >= rx->cfg.small_packet_threshold_bytes) {
        f->classify_large++;
    }
    if (f->classify_large > rx->cfg.ack_demote_max_large_packets) {
        return CLASSIFY_DATA; /* the rest of the window cannot change it */
    }
    return f->classify_seen == rx->cfg.classify_window ? CLASSIFY_ACK
                                                       : CLASSIFY_UNCHANGED;
}

/* Switch an ACK-direction flow to pass-through in the same seq space:
 * deliver everything buffered in ascending order, skipping gaps, then free the
 * ring. The current packet was already handled by step 3. */
static void
flush_buffer_for_demote(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t now_us)
{
    if (f->gap_timer_active) {
        f->stats.gap_demote_count++; /* armed period ended by demote flush */
    }
    while (!ring_empty(&f->buffer)) {
        uint64_t lowest = ring_lowest_seq(&f->buffer, f->expected);
        f->expected = lowest; /* skip the gap; ascending delivery from here */
        uint16_t plen = 0;
        uint64_t enq = 0;
        void *pkt;
        while ((pkt = ring_remove(&f->buffer, f->expected, &plen, &enq)) != NULL) {
            deliver_pkt(rx, (const uint8_t *)pkt, plen, f, now_us, enq);
            pool_release(rx, pkt, plen);
            f->expected++;
        }
    }
    f->last_progress_us = now_us;
    stop_gap_timer(f);
    ring_free(&f->buffer); /* pass-through: ring no longer needed */
}

/* ─────────────────────── buffer_admit + process ───────────────────────────
 */

/* Would one more packet of `len` exceed the flow's packet or byte limit? */
static int
would_exceed_per_flow_limits(const mqvpn_reorder_rx_t *rx, const mqvpn_reorder_flow_t *f,
                             uint16_t len)
{
    if (f->buffer.count >= f->buffer.cap) {
        return 1;
    }
    if (f->buffer.bytes + len > rx->cfg.max_buffer_bytes_per_flow) {
        return 1;
    }
    return 0;
}

static int
pool_would_exhaust(const mqvpn_reorder_rx_t *rx, uint16_t len)
{
    return rx->pool_bytes_used + len > rx->cfg.global_max_buffer_bytes;
}

/* Buffer an ahead packet that passed every check; REORDER_DROPPED_LIMIT on OOM. */
static reorder_process_result
buffer_insert_committed(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t seq,
                        const uint8_t *pkt, uint16_t len, uint64_t now_us)
{
    void *copy = malloc(len);
    if (!copy) {
        f->stats.pool_drop_count++;
        return REORDER_DROPPED_LIMIT;
    }
    memcpy(copy, pkt, len);

    if (ring_insert(&f->buffer, seq, copy, len, f->expected, now_us) != 0) {
        free(copy);
        f->stats.pool_drop_count++;
        return REORDER_DROPPED_LIMIT;
    }
    rx->pool_bytes_used += len; /* charge after a successful insert */
    f->last_progress_us = now_us;
    /* Only after a successful insert, so reord-1 is always buffered. */
    if (seq + 1 > f->rx_next) {
        f->rx_next = seq + 1;
    }
    period_start_if_needed(rx, f, now_us);
    return REORDER_BUFFERED;
}

/* Deliver the expected packet and the run behind it (ends the period as
 * filled once the mark is reached). */
static reorder_process_result
deliver_in_order(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, const uint8_t *pkt,
                 uint16_t len, uint64_t now_us)
{
    deliver_pkt(rx, pkt, len, f, now_us, now_us);
    f->expected++;
    f->last_progress_us = now_us;
    drain_contiguous(rx, f, now_us);
    period_end_if_done(f, &f->stats.gap_filled_count);
    period_start_if_needed(rx, f, now_us);
    return REORDER_DELIVERED;
}

/* Re-check the packet after an overflow_flush moved expected. It cannot
 * be beyond the window. REORDER_BUFFERED means "still ahead, admit it". */
static reorder_process_result
reclassify_after_flush(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t seq,
                       const uint8_t *pkt, uint16_t len, uint64_t now_us)
{
    if (seq < f->expected) {
        f->stats.too_late_drop_count++;
        return REORDER_DROPPED_LATE;
    }
    if (seq == f->expected) {
        return deliver_in_order(rx, f, pkt, len, now_us);
    }
    if (ring_contains(&f->buffer, seq)) {
        f->stats.duplicate_drop_count++;
        return REORDER_DROPPED_LIMIT;
    }
    return REORDER_BUFFERED; /* caller falls through to a fresh limit/pool admit */
}

/* Admit an in-window ahead packet. Duplicates are dropped. On a limit
 * hit, flush the head gap and re-check; with an empty buffer
 * there is nothing to flush, so drop. */
static reorder_process_result
buffer_admit(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t seq,
             const uint8_t *pkt, uint16_t len, uint64_t now_us)
{
    if (ring_contains(&f->buffer, seq)) { /* duplicate */
        f->stats.duplicate_drop_count++;
        return REORDER_DROPPED_LIMIT; /* believe the first arrival; not classified */
    }

    /* --- per-flow limit (count / bytes) --- */
    if (would_exceed_per_flow_limits(rx, f, len)) {
        if (ring_empty(&f->buffer)) { /* overflow_flush needs a non-empty buffer */
            f->stats.per_flow_limit_drop_count++;
            return REORDER_DROPPED_LIMIT;
        }
        overflow_flush(rx, f, now_us);
        reorder_process_result r = reclassify_after_flush(rx, f, seq, pkt, len, now_us);
        if (r != REORDER_BUFFERED) {
            return r; /* late / in-order+drain / duplicate resolved it */
        }
        /* still an in-window ahead packet → fall through to pool + insert below */
    }

    /* --- global pool --- */
    if (pool_would_exhaust(rx, len)) {
        if (ring_empty(&f->buffer)) { /* no room to free by flushing self */
            f->stats.pool_drop_count++;
            return REORDER_DROPPED_LIMIT;
        }
        overflow_flush(rx, f, now_us);
        reorder_process_result r = reclassify_after_flush(rx, f, seq, pkt, len, now_us);
        if (r != REORDER_BUFFERED) {
            return r;
        }
        if (pool_would_exhaust(rx, len)) { /* still no space → drop */
            f->stats.pool_drop_count++;
            return REORDER_DROPPED_LIMIT;
        }
    }

    return buffer_insert_committed(rx, f, seq, pkt, len, now_us);
}

/* Cold start / in order / late / ahead. */
static reorder_process_result
process_reorder_packet(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t seq,
                       const uint8_t *pkt, uint16_t len, uint64_t now_us)
{
    if (!f->initialized) { /* cold start (FLOW_RESET-all-loss fallback) */
        f->initialized = 1;
        f->expected = seq;
        deliver_pkt(rx, pkt, len, f, now_us, now_us);
        f->expected++;
        f->last_progress_us = now_us;
        return REORDER_DELIVERED;
    }

    if (seq == f->expected) { /* in-order */
        return deliver_in_order(rx, f, pkt, len, now_us);
    }

    if (seq < f->pass_below) { /* passed through before the demotion ended */
        deliver_pkt(rx, pkt, len, f, now_us, now_us);
        f->last_progress_us = now_us;
        return REORDER_DELIVERED;
    }

    if (seq < f->expected) { /* late */
        f->stats.too_late_drop_count++;
        return REORDER_DROPPED_LATE; /* last_progress NOT updated */
    }

    /* Ahead. Beyond the window, slide it so seq is the last slot; with cap 1,
     * or when the drain reached seq, seq becomes the expected one. */
    if (ring_far_ahead(&f->buffer, seq, f->expected)) {
        slide_window_to(rx, f, seq - f->buffer.cap + 1, now_us);
        if (seq == f->expected) {
            return deliver_in_order(rx, f, pkt, len, now_us);
        }
    }
    return buffer_admit(rx, f, seq, pkt, len, now_us);
}

/* Dispatch, in order: 1. FLOW_RESET, 2. pass-through (until the flow carries
 * data), 3. reorder, 4. classify and demote. */
static void
on_reordered(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t seq, uint8_t flags,
             const uint8_t *pkt, uint16_t len, uint64_t now_us)
{
    f->last_seen_us = now_us;

    /* 1. FLOW_RESET: honored only on a new flow or after the
     *    idle grace. A genuine reset follows sender idle eviction; a reset mark
     *    inside a burst is ignored (and late-dropped if seq < expected). */
    if (flags & MQVPN_REORDER_FLAG_RESET) {
        uint64_t grace_us = (uint64_t)rx->cfg.reset_idle_grace_ms * 1000ULL;
        /* A clock that steps back must not look idle. */
        if (!f->initialized ||
            (now_us > f->last_progress_us && (now_us - f->last_progress_us) > grace_us)) {
            reset_reorder_flow(rx, f);
            f->initialized = 1;
            f->expected = seq;
            deliver_pkt(rx, pkt, len, f, now_us, now_us);
            f->expected++;
            f->last_progress_us = now_us;
            return;
        }
    }

    /* 2. Demoted flow (mode B): deliver whatever the seq. After step 1 so a
     *    reset can un-demote it. Data ends the demotion; packets already sent
     *    may still be on a slower path, so ordering starts above the highest
     *    seq seen. */
    if (f->pass_through) {
        deliver_pkt(rx, pkt, len, f, now_us, now_us);
        f->last_progress_us = now_us;
        if (seq >= f->expected) {
            f->expected = seq + 1;
        }
        if (classify_update(rx, f, pkt, len) == CLASSIFY_DATA) {
            f->pass_through = 0;
            f->pass_below = f->expected;
        }
        return;
    }

    reorder_process_result res = process_reorder_packet(rx, f, seq, pkt, len, now_us);

    /* 4. ACK demotion. Limit, pool and duplicate drops are not real
     *    traffic and do not feed the classifier. */
    if (res == REORDER_DELIVERED || res == REORDER_BUFFERED ||
        res == REORDER_DROPPED_LATE) {
        if (classify_update(rx, f, pkt, len) == CLASSIFY_ACK) {
            flush_buffer_for_demote(rx, f, now_us);
            f->pass_through = 1;
            f->stats.ack_demote_count++;
        }
    }
}

/* ───────────────────────────── public API ─────────────────────────────── */

mqvpn_reorder_rx_t *
mqvpn_reorder_rx_new(const mqvpn_reorder_config_t *cfg, uint64_t hash_seed,
                     mqvpn_reorder_deliver_fn deliver, void *deliver_ctx)
{
    if (!cfg || !deliver || mqvpn_reorder_config_validate(cfg) != 0) {
        return NULL;
    }
    mqvpn_reorder_rx_t *rx = (mqvpn_reorder_rx_t *)calloc(1, sizeof(*rx));
    if (!rx) {
        return NULL;
    }
    rx->cfg = *cfg;
    /* The only finalize call: every config surface builds an rx here, so the
     * per-flow lookups can rely on resolved_*. */
    mqvpn_reorder_config_finalize(&rx->cfg);
    rx->hash_seed = hash_seed;
    rx->deliver = deliver;
    rx->deliver_ctx = deliver_ctx;
    rx->n_buckets = MQVPN_RX_BUCKETS;
    rx->buckets = (mqvpn_reorder_flow_t **)calloc(rx->n_buckets, sizeof(*rx->buckets));
    if (!rx->buckets) {
        free(rx);
        return NULL;
    }
    return rx;
}

void
mqvpn_reorder_rx_free(mqvpn_reorder_rx_t *rx)
{
    if (!rx) {
        return;
    }
    if (rx->delivering) {
        rx->dead = 1;
        return;
    }
    for (uint32_t i = 0; i < rx->n_buckets; i++) {
        mqvpn_reorder_flow_t *f = rx->buckets[i];
        while (f) {
            mqvpn_reorder_flow_t *next = f->next;
            flow_destroy(rx, f);
            f = next;
        }
    }
    free(rx->buckets);
    free(rx);
}

static void
rx_on_packet(mqvpn_reorder_rx_t *rx, const uint8_t *payload, size_t len, uint64_t now_us)
{
    uint8_t flags = 0;
    uint64_t seq = 0;
    if (mqvpn_reorder_wire_decode(payload, len, &flags, &seq) != 0) {
        return; /* datagram shorter than header */
    }
    const uint8_t *inner = payload + MQVPN_REORDER_HDR_LEN;
    size_t inner_len = len - MQVPN_REORDER_HDR_LEN;
    if (inner_len == 0 || inner_len > UINT16_MAX) {
        return; /* nothing to deliver / oversized */
    }

    /* Mode A: wait 0 passes through with no flow state. With rules this
     * is decided per flow below, since a rule may set a non-zero wait. */
    if (rx->cfg.max_wait_ms == 0 && rx->cfg.n_rules == 0) {
        rx->deliver(inner, inner_len, rx->deliver_ctx);
        return;
    }

    /* TX stamps only parseable UDP, so anything else is dropped. */
    mqvpn_flow_key_t key;
    if (mqvpn_reorder_parse_5tuple(inner, inner_len, &key) != 0) {
        return;
    }

    /* Mode A, per flow. */
    {
        const mqvpn_reorder_rule_t *r = mqvpn_reorder_match_rule(&rx->cfg, &key);
        uint32_t wait_ms = r ? r->resolved_wait_ms : rx->cfg.max_wait_ms;
        if (wait_ms == 0) {
            rx->deliver(inner, inner_len, rx->deliver_ctx);
            return;
        }
    }

    mqvpn_reorder_flow_t *f = flow_get_or_create(rx, &key);
    if (!f) {
        return; /* OOM: drop */
    }
    on_reordered(rx, f, seq, flags, inner, (uint16_t)inner_len, now_us);
}

static void
rx_tick(mqvpn_reorder_rx_t *rx, uint64_t now_us)
{
    /* Called on every event-loop iteration; skip the 1024-bucket sweeps when
     * there are no flows. */
    if (rx->n_flows == 0) {
        return;
    }

    /* (a) gap timeouts, once next_gap_us has passed. */
    if (now_us >= rx->next_gap_us) {
        rx->next_gap_us = UINT64_MAX;
        for (uint32_t i = 0; i < rx->n_buckets; i++) {
            for (mqvpn_reorder_flow_t *f = rx->buckets[i]; f; f = f->next) {
                if (!f->gap_timer_active) continue;
                if (f->gap_deadline_us <= now_us) {
                    on_gap_timeout(rx, f, now_us); /* a re-arm lowers the bound */
                } else if (f->gap_deadline_us < rx->next_gap_us) {
                    rx->next_gap_us = f->gap_deadline_us;
                }
            }
        }
    }

    /* (b) idle eviction, once next_idle_us has passed. This is the
     * reset backstop: a stuck flow (e.g. all K reset marks lost) is evicted and
     * cold-starts on its next packet. */
    uint64_t idle_us = (uint64_t)rx->cfg.ingress_idle_timeout_sec * 1000000ULL;
    if (now_us < rx->next_idle_us) return;
    rx->next_idle_us = UINT64_MAX;
    for (uint32_t i = 0; i < rx->n_buckets; i++) {
        mqvpn_reorder_flow_t **pp = &rx->buckets[i];
        while (*pp != NULL) {
            mqvpn_reorder_flow_t *f = *pp;
            /* A clock that steps back must not evict a live flow. */
            if (now_us > f->last_progress_us &&
                (now_us - f->last_progress_us) > idle_us) {
                *pp = f->next; /* unlink from the chain */
                flow_destroy(rx, f);
                rx->n_flows--;
            } else {
                /* Evicted on the first tick strictly after this. */
                uint64_t idle_at = f->last_progress_us + idle_us + 1;
                if (idle_at < rx->next_idle_us) rx->next_idle_us = idle_at;
                pp = &f->next;
            }
        }
    }
}

void
mqvpn_reorder_rx_on_packet(mqvpn_reorder_rx_t *rx, const uint8_t *payload, size_t len,
                           uint64_t now_us)
{
    rx->delivering++;
    rx_on_packet(rx, payload, len, now_us);
    if (--rx->delivering == 0 && rx->dead) mqvpn_reorder_rx_free(rx);
}

void
mqvpn_reorder_rx_tick(mqvpn_reorder_rx_t *rx, uint64_t now_us)
{
    rx->delivering++;
    rx_tick(rx, now_us);
    if (--rx->delivering == 0 && rx->dead) mqvpn_reorder_rx_free(rx);
}

uint64_t
mqvpn_reorder_rx_next_deadline_us(const mqvpn_reorder_rx_t *rx)
{
    if (!rx || rx->n_flows == 0) return UINT64_MAX;
    return rx->next_gap_us;
}

void
mqvpn_reorder_rx_get_stats(const mqvpn_reorder_rx_t *rx, mqvpn_reorder_stats_t *out)
{
    if (!rx || !out) {
        return;
    }
    /* Lifetime totals: evicted flows plus live ones. */
    *out = rx->evicted_stats;
    for (uint32_t i = 0; i < rx->n_buckets; i++) {
        for (const mqvpn_reorder_flow_t *f = rx->buckets[i]; f; f = f->next) {
            mqvpn_reorder_stats_accumulate(out, &f->stats);
        }
    }
}

void
mqvpn_reorder_rx_set_force_no_demotion(mqvpn_reorder_rx_t *rx, int force)
{
    if (rx) {
        rx->cfg.eval_force_no_demotion = force ? 1 : 0; /* eval determinism */
    }
}
