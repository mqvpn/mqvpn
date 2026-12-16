// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#undef NDEBUG

#include "addr_pool.h"
#include "server_cid.h"
#include "platform/linux/mt/server_mt_ring.h"
#include "platform/linux/mt/server_mt_route.h"
#include "platform/linux/mt/server_mt_ctrl.h"

#include <arpa/inet.h>
#include <assert.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/eventfd.h>
#include <unistd.h>

static void
test_cid_encode_decode(void)
{
    uint8_t key[MQVPN_MT_CID_KEY_LEN] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
                                         0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01};
    uint8_t wrong_key[MQVPN_MT_CID_KEY_LEN] = {0};
    uint8_t rnd[5] = {0xde, 0xad, 0xbe, 0xef, 0x42};

    for (int wid = 0; wid < 16; wid++) {
        uint8_t cid[MQVPN_MT_CID_LEN];
        mqvpn_server_cid_encode(cid, wid, key, rnd);
        assert(mqvpn_server_cid_decode(cid, sizeof(cid), 16, key) == wid);
        assert(mqvpn_server_cid_decode(cid, sizeof(cid) - 1, 16, key) == -1);
        assert(mqvpn_server_cid_decode(cid, sizeof(cid), 16, wrong_key) == -1);

        /* Flip 1 bit in tag -> must reject */
        uint8_t bad[MQVPN_MT_CID_LEN];
        memcpy(bad, cid, sizeof(bad));
        bad[7] ^= 0x01;
        assert(mqvpn_server_cid_decode(bad, sizeof(bad), 16, key) == -1);

        /* Out-of-range worker count -> must reject */
        if (wid >= 4) {
            assert(mqvpn_server_cid_decode(cid, sizeof(cid), 4, key) == -1);
        }
    }
    printf("  [PASS] test_cid_encode_decode\n");
}

static void
test_route_quic(void)
{
    uint8_t key[MQVPN_MT_CID_KEY_LEN] = {0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18,
                                         0x29, 0x3a, 0x4b, 0x5c, 0x6d, 0x7e, 0x8f, 0x90};
    uint8_t rnd[5] = {1, 2, 3, 4, 5};
    int n_workers = 4;

    /* 1. Short Header with valid server CID */
    for (int wid = 0; wid < n_workers; wid++) {
        uint8_t pkt[32] = {0};
        pkt[0] = 0x40; /* Short header */
        mqvpn_server_cid_encode(pkt + 1, wid, key, rnd);
        assert(mt_route_quic_packet(pkt, sizeof(pkt), n_workers, key) == wid);
    }

    /* 2. Short Header truncated -> drop. A full-length Short Header whose CID
     * fails validation (issued by a previous server process, so under another
     * cid_key) goes to one worker chosen by a keyed hash of the CID, so that
     * worker answers with a Stateless Reset as the single-thread server does. */
    uint8_t short_trunc[8] = {0x40, 1, 2, 3, 4, 5, 6, 7};
    assert(mt_route_quic_packet(short_trunc, sizeof(short_trunc), n_workers, key) == -1);
    uint8_t stale[24];
    memset(stale, 0x5a, sizeof(stale));
    stale[0] = 0x40;
    int w_stale = mt_route_quic_packet(stale, sizeof(stale), n_workers, key);
    assert(w_stale >= 0 && w_stale < n_workers);
    assert(w_stale ==
           mqvpn_server_cid_hash_client(stale + 1, MQVPN_MT_CID_LEN, key, n_workers));
    const uint8_t *stale_cid = NULL;
    size_t stale_cid_len = 0;
    assert(mt_route_quic_classify(stale, sizeof(stale), n_workers, key, &stale_cid,
                                  &stale_cid_len) == -3);
    assert(stale_cid == stale + 1 && stale_cid_len == MQVPN_MT_CID_LEN);
    uint8_t old_key[MQVPN_MT_CID_KEY_LEN];
    memset(old_key, 0x77, sizeof(old_key));
    uint8_t restarted[32] = {0x40};
    mqvpn_server_cid_encode(restarted + 1, 1, old_key, rnd);
    int w_restarted = mt_route_quic_packet(restarted, sizeof(restarted), n_workers, key);
    assert(w_restarted >= 0 && w_restarted < n_workers);

    /* 3. Long Header Version Negotiation (version == 0) -> drop */
    uint8_t vn[20] = {0x80, 0, 0, 0, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8};
    assert(mt_route_quic_packet(vn, sizeof(vn), n_workers, key) == -1);

    /* 4. Long Header Initial + early 0-RTT sharing client-selected DCID -> same worker */
    uint8_t init_pkt[32] = {
        0xc0, 0x00, 0x00, 0x00, 0x01, 12, /* Initial, v1, dcid_len=12 */
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06};
    uint8_t zrtt_pkt[32] = {0xd0, 0x00, 0x00, 0x00, 0x01, 12, /* 0-RTT, v1, same DCID */
                            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
                            0x01, 0x02, 0x03, 0x04, 0x05, 0x06};
    int w_init = mt_route_quic_packet(init_pkt, sizeof(init_pkt), n_workers, key);
    int w_zrtt = mt_route_quic_packet(zrtt_pkt, sizeof(zrtt_pkt), n_workers, key);
    assert(w_init >= 0 && w_init < n_workers);
    assert(w_init == w_zrtt);

    /* 5. Long Header Handshake & post-Retry Initial with server-issued SCID */
    for (int wid = 0; wid < n_workers; wid++) {
        uint8_t hs[32] = {0xe0, 0x00, 0x00, 0x00, 0x01, MQVPN_MT_CID_LEN};
        mqvpn_server_cid_encode(hs + 6, wid, key, rnd);
        assert(mt_route_quic_packet(hs, sizeof(hs), n_workers, key) == wid);

        uint8_t post_retry_init[32] = {0xc0, 0x00, 0x00, 0x00, 0x01, MQVPN_MT_CID_LEN};
        mqvpn_server_cid_encode(post_retry_init + 6, wid, key, rnd);
        assert(mt_route_quic_packet(post_retry_init, sizeof(post_retry_init), n_workers,
                                    key) == wid);
    }

    /* 6. Long Header malformed lengths */
    uint8_t bad_len[10] = {0xc0, 0, 0, 0, 1, 21}; /* dcid_len > 20 */
    assert(mt_route_quic_packet(bad_len, sizeof(bad_len), n_workers, key) == -1);
    uint8_t trunc_lh[10] = {0xc0, 0, 0, 0, 1, 8, 1, 2, 3, 4}; /* needs 14 bytes */
    assert(mt_route_quic_packet(trunc_lh, sizeof(trunc_lh), n_workers, key) == -1);

    printf("  [PASS] test_route_quic\n");
}

static void
test_addr_pool_sharding_and_tun_route(void)
{
    /* Non-aligned IPv4 base + IPv6 shared offsets across 4 workers */
    mqvpn_addr_pool_t view;
    assert(mqvpn_addr_pool_init(&view, "10.0.0.10/24") == 0);
    assert(mqvpn_addr_pool_init6(&view, "fd00:abcd::/112") == 0);

    mqvpn_addr_pool_t shards[4];
    for (int w = 0; w < 4; w++) {
        shards[w] = view;
        assert(mqvpn_addr_pool_set_shard(&shards[w], w, 4) == 0);
    }

    for (int w = 0; w < 4; w++) {
        for (int k = 0; k < 10; k++) {
            struct in_addr ip4;
            assert(mqvpn_addr_pool_alloc(&shards[w], &ip4) == 0);

            /* IPv4 TUN packet -> must route back to worker w */
            uint8_t pkt4[20] = {0};
            pkt4[0] = 0x45;
            memcpy(pkt4 + 16, &ip4.s_addr, 4);
            assert(mt_route_tun_packet(&view, pkt4, sizeof(pkt4), 4) == w);

            /* IPv6 TUN packet with same offset -> must route back to worker w */
            uint32_t off = mqvpn_addr_pool_offset4(&view, &ip4);
            assert(off >= 2);
            struct in6_addr ip6;
            mqvpn_addr_pool_get6(&view, off, &ip6);
            uint8_t pkt6[40] = {0};
            pkt6[0] = 0x60;
            memcpy(pkt6 + 24, &ip6, 16);
            assert(mt_route_tun_packet(&view, pkt6, sizeof(pkt6), 4) == w);
        }
    }

    /* /30 only has 1 usable client IP (offset 2): N=2 must fail for shard 1 */
    mqvpn_addr_pool_t p30;
    assert(mqvpn_addr_pool_init(&p30, "10.9.0.0/30") == 0);
    assert(mqvpn_addr_pool_set_shard(&p30, 0, 2) == 0);
    assert(mqvpn_addr_pool_set_shard(&p30, 1, 2) == -1);

    /* Out-of-pool IPv4 -> -1 */
    uint8_t out_pkt[20] = {0};
    out_pkt[0] = 0x45;
    out_pkt[16] = 192;
    out_pkt[17] = 168;
    out_pkt[18] = 1;
    out_pkt[19] = 1;
    assert(mt_route_tun_packet(&view, out_pkt, sizeof(out_pkt), 4) == -1);

    printf("  [PASS] test_addr_pool_sharding_and_tun_route\n");
}

static void
test_spsc_ring_basic_and_jumbo(void)
{
    mt_spsc_ring_t r;
    assert(mt_spsc_ring_init(&r, 128) == 0);

    /* Fill 128 items, 129th must drop */
    uint8_t buf[64] = {0};
    for (uint32_t i = 0; i < 128; i++) {
        memcpy(buf, &i, sizeof(i));
        assert(mt_spsc_ring_push(&r, buf, sizeof(buf), NULL, 0, 1000 + i) == 0);
    }
    assert(mt_spsc_ring_push(&r, buf, sizeof(buf), NULL, 0, 9999) == -1);
    assert(atomic_load(&r.drops) == 1);

    for (uint32_t i = 0; i < 128; i++) {
        const uint8_t *data = NULL;
        const mt_pkt_slot_t *s = mt_spsc_ring_peek(&r, &data);
        assert(s != NULL && data != NULL);
        assert(s->len == sizeof(buf));
        assert(s->recv_time_us == 1000 + i);
        uint32_t got = 0;
        memcpy(&got, data, sizeof(got));
        assert(got == i);
        mt_spsc_ring_pop_commit(&r);
    }
    assert(mt_spsc_ring_empty(&r));

    /* Jumbo packets: 2049B, 9000B, 65536B */
    static uint8_t jumbo[65536];
    const size_t sizes[3] = {2049, 9000, 65536};
    for (int k = 0; k < 3; k++) {
        memset(jumbo, (uint8_t)(0x30 + k), sizes[k]);
        assert(mt_spsc_ring_push(&r, jumbo, sizes[k], NULL, 0, 5000 + (uint64_t)k) == 0);
    }
    for (int k = 0; k < 3; k++) {
        const uint8_t *data = NULL;
        const mt_pkt_slot_t *s = mt_spsc_ring_peek(&r, &data);
        assert(s != NULL && s->len == sizes[k] && s->big_idx >= 0);
        assert(data[0] == (uint8_t)(0x30 + k));
        assert(data[sizes[k] - 1] == (uint8_t)(0x30 + k));
        mt_spsc_ring_pop_commit(&r);
    }
    assert(atomic_load(&r.big_free_mask) == ~0ULL);

    mt_spsc_ring_free(&r);
    printf("  [PASS] test_spsc_ring_basic_and_jumbo\n");
}

typedef struct {
    mt_spsc_ring_t ring;
    int evfd;
    _Atomic int notified;
    _Atomic int done;
    uint32_t total;
    uint32_t received;
} stress_ctx_t;

static void *
stress_consumer(void *arg)
{
    stress_ctx_t *c = (stress_ctx_t *)arg;
    struct pollfd pfd = {.fd = c->evfd, .events = POLLIN};

    while (c->received < c->total) {
        int pr = poll(&pfd, 1, 2000);
        assert(pr > 0 && "lost wakeup detected in stress_consumer!");

        mt_worker_ack_wakeup(c->evfd, &c->notified);

        for (;;) {
            const uint8_t *data = NULL;
            const mt_pkt_slot_t *s = mt_spsc_ring_peek(&c->ring, &data);
            if (!s) break;
            uint32_t seq = 0;
            memcpy(&seq, data, sizeof(seq));
            assert(seq == c->received);
            mt_spsc_ring_pop_commit(&c->ring);
            c->received++;
        }
    }
    atomic_store_explicit(&c->done, 1, memory_order_release);
    return NULL;
}

static void
test_spsc_ring_and_eventfd_mt_stress(void)
{
    stress_ctx_t c;
    memset(&c, 0, sizeof(c));
    assert(mt_spsc_ring_init(&c.ring, 512) == 0);
    c.evfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    assert(c.evfd >= 0);
    atomic_init(&c.notified, 0);
    atomic_init(&c.done, 0);
    c.total = 40000;

    pthread_t th;
    assert(pthread_create(&th, NULL, stress_consumer, &c) == 0);

    uint8_t pkt[4096];
    for (uint32_t i = 0; i < c.total; i++) {
        size_t sz = (i % 97 == 0) ? 4096 : 64; /* mix inline & jumbo */
        memcpy(pkt, &i, sizeof(i));
        while (mt_spsc_ring_push(&c.ring, pkt, sz, NULL, 0, i) < 0) {
            (void)mt_wake_worker(c.evfd, &c.notified);
            sched_yield();
        }
        /* Wake every 1..7 packets to stress race between producer & consumer */
        if ((i & 7U) == 0 || i == c.total - 1) {
            assert(mt_wake_worker(c.evfd, &c.notified) == 0);
        }
    }

    assert(pthread_join(th, NULL) == 0);
    assert(c.received == c.total);
    assert(atomic_load(&c.ring.big_free_mask) == ~0ULL);
    close(c.evfd);
    mt_spsc_ring_free(&c.ring);
    printf("  [PASS] test_spsc_ring_and_eventfd_mt_stress (%u pkts)\n", c.total);
}

static void
test_pick_cpu_respects_allowed_set(void)
{
    /* cgroup cpuset 6-9: dispatcher on 6, workers on 7, 8, 9, then wrap. */
    const int iso[] = {6, 7, 8, 9};
    assert(mt_pick_cpu(iso, 4, 0) == 6);
    assert(mt_pick_cpu(iso, 4, 1) == 7);
    assert(mt_pick_cpu(iso, 4, 3) == 9);
    assert(mt_pick_cpu(iso, 4, 4) == 7); /* more workers than cores: skip 6 */
    assert(mt_pick_cpu(iso, 4, 6) == 9);

    /* Unrestricted 10-core host: dispatcher 0, worker i on core i+1. */
    const int all[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9};
    assert(mt_pick_cpu(all, 10, 0) == 0);
    assert(mt_pick_cpu(all, 10, 2) == 2);
    assert(mt_pick_cpu(all, 10, 10) == 1);

    /* One allowed core, or bad input: do not pin. */
    const int one[] = {9};
    assert(mt_pick_cpu(one, 1, 0) == -1);
    assert(mt_pick_cpu(one, 1, 1) == -1);
    assert(mt_pick_cpu(NULL, 4, 0) == -1);
    assert(mt_pick_cpu(iso, 4, -1) == -1);
    printf("  [PASS] test_pick_cpu_respects_allowed_set\n");
}

static void
test_pin_only_when_restricted(void)
{
    assert(mt_should_pin(4, 10) == 1);  /* cgroup cpuset 6-9 */
    assert(mt_should_pin(10, 10) == 0); /* whole machine: leave it to the kernel */
    assert(mt_should_pin(18, 18) == 0);
    assert(mt_should_pin(1, 10) == 0); /* one core: nothing to spread */
    assert(mt_should_pin(0, 10) == 0); /* sched_getaffinity failed */
    assert(mt_should_pin(4, 0) == 1);  /* online count unknown, set is small */
    printf("  [PASS] test_pin_only_when_restricted\n");
}

static void
test_ctrl_stats_accumulate(void)
{
    mqvpn_stats_t a = {.struct_size = sizeof(a),
                       .bytes_tx = 10,
                       .bytes_rx = 20,
                       .dgram_lost = 1,
                       .srtt_ms = 30,
                       .tcp_flows_active = 2,
                       .udp_tx_sends = 5,
                       .udp_tx_datagrams = 50};
    mqvpn_stats_t b = {.struct_size = sizeof(b),
                       .bytes_tx = 1,
                       .bytes_rx = 2,
                       .dgram_lost = 3,
                       .srtt_ms = 40,
                       .tcp_flows_active = 4,
                       .udp_tx_sends = 6,
                       .udp_tx_datagrams = 60};
    mt_ctrl_stats_accumulate(&a, &b);
    assert(a.struct_size == sizeof(a));
    assert(a.bytes_tx == 11 && a.bytes_rx == 22 && a.dgram_lost == 4);
    assert(a.tcp_flows_active == 6); /* a gauge per worker still sums */
    assert(a.udp_tx_sends == 11 && a.udp_tx_datagrams == 110);
    assert(a.srtt_ms == 40); /* not a counter: the larger one */
    printf("  [PASS] test_ctrl_stats_accumulate\n");
}

static void
test_ctrl_status_pad(void)
{
    /* One worker's segment: 3 clients, reinject getter returned 1 entry, sched 2. */
    mqvpn_internal_client_reinject_t reinj[3];
    mqvpn_internal_client_sched_t sched[3];
    memset(reinj, 0xab, sizeof(reinj));
    memset(sched, 0, sizeof(sched));
    reinj[0].n_paths = 1;
    snprintf(sched[0].scheduler, sizeof(sched[0].scheduler), "wlb");
    snprintf(sched[1].scheduler, sizeof(sched[1].scheduler), "minrtt");
    snprintf(sched[2].scheduler, sizeof(sched[2].scheduler), "stale");

    mt_ctrl_status_pad(reinj, 1, sched, 2, 3);
    assert(reinj[0].n_paths == 1);
    assert(reinj[1].n_paths == 0 && reinj[2].n_paths == 0);
    assert(strcmp(sched[0].scheduler, "wlb") == 0);
    assert(strcmp(sched[1].scheduler, "minrtt") == 0);
    assert(strcmp(sched[2].scheduler, "unknown") == 0);

    /* Getter errors (negative counts) pad the whole segment. */
    mt_ctrl_status_pad(reinj, -1, sched, -1, 2);
    assert(reinj[0].n_paths == 0 && strcmp(sched[0].scheduler, "unknown") == 0);
    printf("  [PASS] test_ctrl_status_pad\n");
}

static void
test_ctrl_dedup_pad(void)
{
    mqvpn_internal_client_dedup_t dedup[3];
    memset(dedup, 0xab, sizeof(dedup));
    dedup[0].dedup_dropped = 7;
    dedup[0].dedup_too_old = 1;
    mt_ctrl_dedup_pad(dedup, 1, 3);
    assert(dedup[0].dedup_dropped == 7 && dedup[0].dedup_too_old == 1);
    assert(dedup[1].dedup_dropped == 0 && dedup[2].dedup_too_old == 0);
    mt_ctrl_dedup_pad(dedup, -1, 1);
    assert(dedup[0].dedup_dropped == 0);
    printf("  [PASS] test_ctrl_dedup_pad\n");
}

static void
test_ctrl_user_rc_merge(void)
{
    int diverged = -1;
    const int all_ok[] = {MQVPN_OK, MQVPN_OK, MQVPN_OK};
    assert(mt_ctrl_merge_add_rc(all_ok, 3, &diverged) == MQVPN_OK && diverged == 0);
    const int all_full[] = {MQVPN_ERR_MAX_CLIENTS, MQVPN_ERR_MAX_CLIENTS};
    assert(mt_ctrl_merge_add_rc(all_full, 2, &diverged) == MQVPN_ERR_MAX_CLIENTS);
    assert(diverged == 0);
    const int mixed[] = {MQVPN_OK, MQVPN_ERR_MAX_CLIENTS, MQVPN_OK};
    assert(mt_ctrl_merge_add_rc(mixed, 3, &diverged) == MQVPN_ERR_MAX_CLIENTS);
    assert(diverged == 1);

    /* remove_user: found on any worker counts as removed. */
    const int gone[] = {MQVPN_ERR_INVALID_ARG, MQVPN_OK};
    assert(mt_ctrl_merge_remove_rc(gone, 2) == MQVPN_OK);
    const int none[] = {MQVPN_ERR_INVALID_ARG, MQVPN_ERR_INVALID_ARG};
    assert(mt_ctrl_merge_remove_rc(none, 2) == MQVPN_ERR_INVALID_ARG);
    assert(mt_ctrl_merge_remove_rc(NULL, 0) == MQVPN_ERR_INVALID_ARG);
    printf("  [PASS] test_ctrl_user_rc_merge\n");
}

int
main(void)
{
    printf("Running test_server_mt...\n");
    test_cid_encode_decode();
    test_route_quic();
    test_addr_pool_sharding_and_tun_route();
    test_spsc_ring_basic_and_jumbo();
    test_spsc_ring_and_eventfd_mt_stress();
    test_pick_cpu_respects_allowed_set();
    test_pin_only_when_restricted();
    test_ctrl_stats_accumulate();
    test_ctrl_status_pad();
    test_ctrl_dedup_pad();
    test_ctrl_user_rc_merge();
    printf("All test_server_mt tests passed!\n");
    return 0;
}
