// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * server_mt_ring.h — Lock-free SPSC packet ring, bounded jumbo-packet pool,
 * and lost-wakeup-free eventfd signaling for multi-worker Linux servers.
 */
#ifndef MQVPN_SERVER_MT_RING_H
#define MQVPN_SERVER_MT_RING_H

#include <errno.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define MT_RING_INLINE_CAP 2048
#define MT_RING_BIG_BUF_SZ 65536
#define MT_RING_BIG_COUNT  64 /* tracked by a 64-bit atomic bitmask */

typedef struct {
    uint32_t len;
    socklen_t peer_len;
    uint64_t recv_time_us;
    int32_t big_idx; /* -1 = inline_buf; 0..MT_RING_BIG_COUNT-1 = big_pool slot */
    struct sockaddr_storage peer;
    uint8_t inline_buf[MT_RING_INLINE_CAP];
} mt_pkt_slot_t;

typedef struct {
    _Alignas(64) _Atomic uint32_t head; /* producer writes */
    _Alignas(64) _Atomic uint32_t tail; /* consumer writes */
    uint32_t cap;                       /* power of 2 */
    uint32_t mask;                      /* cap - 1 */
    mt_pkt_slot_t *slots;

    /* Bounded jumbo-packet pool (>2048B up to 65536B, e.g. MTU up to 9000).
     * Bit i == 1 means slot i is free. Producer clears a bit (acquire),
     * consumer sets the bit back (release) after processing. */
    _Alignas(64) _Atomic uint64_t big_free_mask;
    uint8_t *big_mem; /* MT_RING_BIG_COUNT * MT_RING_BIG_BUF_SZ */

    _Atomic uint64_t drops;
    _Atomic uint64_t big_drops;
} mt_spsc_ring_t;

static inline int
mt_spsc_ring_init(mt_spsc_ring_t *r, uint32_t cap)
{
    if (!r || cap < 2 || (cap & (cap - 1)) != 0) return -1;
    memset(r, 0, sizeof(*r));
    r->slots = (mt_pkt_slot_t *)calloc(cap, sizeof(mt_pkt_slot_t));
    if (!r->slots) return -1;
    r->big_mem = (uint8_t *)malloc((size_t)MT_RING_BIG_COUNT * MT_RING_BIG_BUF_SZ);
    if (!r->big_mem) {
        free(r->slots);
        r->slots = NULL;
        return -1;
    }
    r->cap = cap;
    r->mask = cap - 1;
    atomic_init(&r->head, 0);
    atomic_init(&r->tail, 0);
    atomic_init(&r->big_free_mask, ~0ULL);
    atomic_init(&r->drops, 0);
    atomic_init(&r->big_drops, 0);
    return 0;
}

static inline void
mt_spsc_ring_free(mt_spsc_ring_t *r)
{
    if (!r) return;
    free(r->slots);
    free(r->big_mem);
    r->slots = NULL;
    r->big_mem = NULL;
    r->cap = 0;
    r->mask = 0;
}

static inline int32_t
mt_ring_alloc_big(mt_spsc_ring_t *r)
{
    uint64_t mask = atomic_load_explicit(&r->big_free_mask, memory_order_acquire);
    while (mask != 0) {
        int idx = __builtin_ctzll(mask);
        uint64_t desired = mask & ~(1ULL << idx);
        if (atomic_compare_exchange_weak_explicit(&r->big_free_mask, &mask, desired,
                                                  memory_order_acquire,
                                                  memory_order_acquire)) {
            return (int32_t)idx;
        }
    }
    return -1;
}

static inline void
mt_ring_free_big(mt_spsc_ring_t *r, int32_t idx)
{
    if (idx < 0 || idx >= MT_RING_BIG_COUNT) return;
    atomic_fetch_or_explicit(&r->big_free_mask, 1ULL << idx, memory_order_release);
}

/* Producer: push one packet. Returns 0 on success, -1 if ring or jumbo pool is
 * full (never blocks). */
static inline int
mt_spsc_ring_push(mt_spsc_ring_t *r, const uint8_t *data, size_t len,
                  const struct sockaddr *peer, socklen_t peer_len, uint64_t recv_time_us)
{
    if (!r || !data || len == 0 || len > MT_RING_BIG_BUF_SZ) return -1;

    uint32_t head = atomic_load_explicit(&r->head, memory_order_relaxed);
    uint32_t tail = atomic_load_explicit(&r->tail, memory_order_acquire);
    if ((uint32_t)(head - tail) >= r->cap) {
        atomic_fetch_add_explicit(&r->drops, 1, memory_order_relaxed);
        return -1;
    }

    mt_pkt_slot_t *s = &r->slots[head & r->mask];
    if (len <= MT_RING_INLINE_CAP) {
        s->big_idx = -1;
        memcpy(s->inline_buf, data, len);
    } else {
        int32_t bidx = mt_ring_alloc_big(r);
        if (bidx < 0) {
            atomic_fetch_add_explicit(&r->big_drops, 1, memory_order_relaxed);
            return -1;
        }
        s->big_idx = bidx;
        memcpy(r->big_mem + (size_t)bidx * MT_RING_BIG_BUF_SZ, data, len);
    }

    s->len = (uint32_t)len;
    s->recv_time_us = recv_time_us;
    if (peer && peer_len > 0 && (size_t)peer_len <= sizeof(s->peer)) {
        memcpy(&s->peer, peer, (size_t)peer_len);
        s->peer_len = peer_len;
    } else {
        s->peer_len = 0;
    }

    atomic_store_explicit(&r->head, head + 1, memory_order_release);
    return 0;
}

/* Consumer: peek next slot without advancing tail. Returns NULL if empty. */
static inline const mt_pkt_slot_t *
mt_spsc_ring_peek(const mt_spsc_ring_t *r, const uint8_t **out_data)
{
    uint32_t tail = atomic_load_explicit(&r->tail, memory_order_relaxed);
    uint32_t head = atomic_load_explicit(&r->head, memory_order_acquire);
    if (head == tail) return NULL;

    const mt_pkt_slot_t *s = &r->slots[tail & r->mask];
    if (out_data) {
        *out_data = s->big_idx >= 0
                        ? (r->big_mem + (size_t)s->big_idx * MT_RING_BIG_BUF_SZ)
                        : s->inline_buf;
    }
    return s;
}

/* Consumer: release the peeked slot (and its jumbo buffer if any) and advance tail. */
static inline void
mt_spsc_ring_pop_commit(mt_spsc_ring_t *r)
{
    uint32_t tail = atomic_load_explicit(&r->tail, memory_order_relaxed);
    mt_pkt_slot_t *s = &r->slots[tail & r->mask];
    if (s->big_idx >= 0) {
        mt_ring_free_big(r, s->big_idx);
        s->big_idx = -1;
    }
    atomic_store_explicit(&r->tail, tail + 1, memory_order_release);
}

static inline int
mt_spsc_ring_empty(const mt_spsc_ring_t *r)
{
    uint32_t tail = atomic_load_explicit(&r->tail, memory_order_relaxed);
    uint32_t head = atomic_load_explicit(&r->head, memory_order_acquire);
    return head == tail;
}

/* ── Lost-wakeup-free eventfd signaling ──
 *
 * Producer must publish ring head (release) BEFORE calling mt_wake_worker().
 * Consumer must call mt_worker_ack_wakeup() (acq_rel exchange to 0) BEFORE
 * draining the rings. Because both sides use memory_order_acq_rel on
 * `notified`, there is a total order between the producer's exchange(1) and
 * the consumer's exchange(0):
 *   - If producer goes first, consumer acquires the producer's ring release.
 *   - If consumer goes first, producer observes 0 and writes to eventfd.
 */
static inline int
mt_wake_worker(int evfd, _Atomic int *notified)
{
    if (atomic_exchange_explicit(notified, 1, memory_order_acq_rel) != 0) return 0;
    uint64_t one = 1;
    for (;;) {
        ssize_t n = write(evfd, &one, sizeof(one));
        if (n == (ssize_t)sizeof(one)) return 0;
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            /* Counter saturated; eventfd is already readable. */
            return 0;
        }
        /* Unexpected error: do not leave notified stuck at 1. */
        atomic_store_explicit(notified, 0, memory_order_release);
        return -1;
    }
}

static inline void
mt_worker_ack_wakeup(int evfd, _Atomic int *notified)
{
    uint64_t val = 0;
    for (;;) {
        ssize_t n = read(evfd, &val, sizeof(val));
        if (n >= 0) break;
        if (errno == EINTR) continue;
        break; /* EAGAIN: already drained */
    }
    (void)atomic_exchange_explicit(notified, 0, memory_order_acq_rel);
}

#endif /* MQVPN_SERVER_MT_RING_H */
