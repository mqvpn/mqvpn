// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * mqvpn_conn_settings.h — single source of truth for mqvpn's xquic
 * connection settings construction. To add a knob, extend the input
 * struct, the helper body, and tests/test_conn_settings.c in lock-step.
 */

#ifndef MQVPN_CONN_SETTINGS_H
#define MQVPN_CONN_SETTINGS_H

#include "mqvpn_internal.h"
#include <stdbool.h>
#include <stdint.h>
#include <xquic/xquic.h>

/* TLS key exchange groups of client and server, most preferred first. P-256
 * has to stay the first classical group: releases up to v0.25.0 prefer it and
 * send a key share for no other. With X25519 first, an old and a new version
 * would need a HelloRetryRequest, which xquic's server never sends
 * (alibaba/xquic#144), and could not connect. */
#define MQVPN_TLS_GROUPS "X25519MLKEM768:P-256:X25519:P-384:P-521"

/* Packets a connection may hold framed but unsent before a stream write
 * gets -XQC_EAGAIN (xqc_conn_settings_t.max_stream_unsent_packets);
 * mqvpn_conn_settings.c explains the number. */
#define MQVPN_STREAM_UNSENT_PACKETS 1024

/* Per-request HTTP/3 receive buffer limit (max_body_buf_per_stream), both
 * sides. Well above one transport read (4 KiB) and one server relay chunk
 * (16 KiB); the stream window, not this value, absorbs bandwidth times
 * delay. */
#define MQVPN_STREAM_BODY_BUF_BYTES (64 * 1024)

/* Initial receive window of a rate-limited stream (client with a receive
 * rate only): at most a quarter of xquic's smallest connection window
 * (63000 bytes, xquic-internal). */
#define MQVPN_STREAM_INIT_RECV_WINDOW (15 * 1024)

/* DATAGRAM packets a connection may hold unsent before a datagram send
 * gets -XQC_EAGAIN (xqc_conn_settings_t.max_dgram_unsent_packets, xquic
 * #117). Under a 100 Mbit/s UDP flood over a 50+20 Mbit/s pair, 256 kept
 * the tunnel ping at 42-47 ms median (p95 under 160 ms, from ~2.5 s) at
 * full goodput; a fast pair lost ~8% of its throughput against 512 (#447). */
#ifndef MQVPN_DGRAM_UNSENT_PACKETS
#  define MQVPN_DGRAM_UNSENT_PACKETS 256
#endif

/* The same backlog in time: at most what the paths send in this many
 * microseconds at their bandwidth estimates, and at least 16 packets
 * (xqc_conn_settings_t.max_dgram_unsent_time_us). Every datagram waits behind
 * the whole backlog: during a download on a 10 ms, 100 Mbit/s path, the 256
 * packets held ~30 ms, and a ping through the tunnel took 42 ms at an srtt of
 * 12 ms; with 5 ms, 17 ms. What the backlog no longer holds waits in the
 * per-flow queue instead (dgram_fq.h), where the other flows take their
 * turns. 0 leaves the packet cap alone. */
#ifndef MQVPN_DGRAM_UNSENT_TIME_US
#  define MQVPN_DGRAM_UNSENT_TIME_US 5000
#endif

/* The backlog of the per-flow queue (mqvpn_dgram_fq_set_backlog): the packets
 * xquic's backlog held before the time cap, less 8, half the cap's floor of
 * 16 packets, where xquic asks for more datagrams. A flow that sends more
 * than the paths carry keeps that room ahead of the queue's wait limit, as it
 * had in xquic. xquic's BBRv2 holds its window to 0.75 BDP for 200 ms and a
 * round (PROBE_RTT) whenever 2.5 s bring no RTT under the minimum of the last
 * such window, every few seconds on a path whose delay varies; without that
 * room a TCP download lost packets at each of them. */
#define MQVPN_DGRAM_FQ_BACKLOG_PACKETS (MQVPN_DGRAM_UNSENT_PACKETS - 8)

/* Highest path ID either end grants (xqc_conn_settings_t.
 * max_path_id_grant_max_value), its lifetime cap for the connection: every
 * remove/add of a path takes a new ID, and a closed path keeps its own.
 * xquic refuses a connection's 257th path (XQC_PATH_HARD_CAP counts every
 * path it created, the first one included), so IDs 0-255 are all a
 * connection can use. A grant of 256 would let the client take ID 256 and
 * have xquic refuse the path (-XQC_EMP_CREATE_PATH), which the path ID
 * watchdog does not take for the end of the grant; at 255 the next path
 * finds no ID (-XQC_EMP_NO_AVAIL_PATH_ID) and the client reconnects. */
#define MQVPN_MAX_PATH_ID_GRANT (XQC_PATH_HARD_CAP - 1)

/* STREAM frames a connection may buffer unread, with the hybrid TCP lane on
 * (xqc_conn_settings_t.max_buffered_stream_frames). xquic sizes the
 * connection receive window from it, 512 bytes a frame (mqvpn/xquic#190):
 * 128 MiB here, 32 MiB at xquic's default of 65536; mqvpn_conn_settings.c
 * explains the number. */
#define MQVPN_HYBRID_STREAM_FRAMES 262144

/* Caller-driven inputs. */
typedef struct {
    bool is_server;
    bool enable_multipath; /* server callers pass true */
    mqvpn_scheduler_t scheduler;
    mqvpn_cc_t cc;             /* congestion control algorithm */
    uint64_t init_max_path_id; /* 0 = leave xquic default */
    int path_mtu;              /* 0 = MQVPN_MAX_PKT_OUT_SIZE, see mqvpn_pkt_out_size() */
    bool pmtud;                /* discover the path MTU, path_mtu sizes the cap */
    /* local reorder on: the PMTUD start size leaves room for its header
     * (MQVPN_REORDER_HDR_LEN), so IPv6 still gets 1280 */
    bool reorder;
    /* local dedup on (client: redundant copies carry a sequence number): the
     * PMTUD start size leaves room for its header (MQVPN_DEDUP_HDR_LEN) */
    bool dedup;
    uint64_t recv_rate_bytes_per_sec; /* 0 = no cap. Client only: ignored
        for servers (a server cap would throttle client uplink). */
    mqvpn_reinjection_t reinjection;  /* MQVPN_REINJ_OFF = feature disabled */
    /* reinj_srtt_factor_pct / reinj_hard_deadline_ms /
     * reinj_deadline_lower_bound_ms: deadline mode only; 0 = default
     * (110 / 500 / 20). The config layer validates them to [100,1000] /
     * [1,60000] / [1,60000]; the builder only maps 0 to the default and
     * clamps the lower bound to the hard deadline. */
    int reinj_srtt_factor_pct;
    int reinj_hard_deadline_ms;
    int reinj_deadline_lower_bound_ms;
    /* defer_send_flush: hold the engine flush until the caller drives the
     * engine, so a run of sends (DATAGRAM and hybrid STREAM writes) forms one
     * sendmmsg/GSO batch. Pass the tx_batch result of mqvpn_tx_batch_register,
     * never a re-derived condition: without the batch callback deferring
     * gains nothing. */
    bool defer_send_flush;

    /* disable_bbr2_fast_convergence / disable_bbr2_rttvar_compensation: clear
     * that xquic BBRv2 flag, otherwise set under BBR2. Opt-outs, so a zeroed
     * input keeps both flags on. No effect on other congestion controllers. */
    bool disable_bbr2_fast_convergence;
    bool disable_bbr2_rttvar_compensation;

    /* hybrid TCP lane enabled in this side's config: raises the STREAM
     * frame cap, and with it the connection receive window, to
     * MQVPN_HYBRID_STREAM_FRAMES */
    bool hybrid;
} mqvpn_conn_settings_input_t;

/* Populates *out with mqvpn-canonical xquic conn settings. Always begins
 * with memset(0), so the caller is not required to zero `out` first. */
MQVPN_INTERNAL void mqvpn_build_conn_settings(const mqvpn_conn_settings_input_t *in,
                                              xqc_conn_settings_t *out);

/* Receive rate for one connect-tcp stream: a quarter of the connection rate,
 * so one stalled flow holds at most a quarter of the connection window
 * (three stalled flows are tolerated; memory is preferred over per-flow speed
 * on such clients). 0 for 0: a rate of 0 means "no rate". */
MQVPN_INTERNAL uint64_t mqvpn_tcp_stream_recv_rate(uint64_t conn_recv_rate);

/* xquic engine log level for an mqvpn level, for client and server. */
MQVPN_INTERNAL xqc_log_level_t mqvpn_xqc_log_level(mqvpn_log_level_t level);

#if defined(__linux__)
/* Batched-send registration for both endpoints. When
 * mqvpn_tx_batch_enabled(udp_gso) holds, registers `cb` as
 * tcbs->write_mmsg_ex, sets xconfig->sendmmsg_on and returns 1; otherwise
 * touches nothing and returns 0. Callers store the result (tx_batch) and pass
 * it as defer_send_flush. The kernel probe and the `udp-gso: ` log marker
 * belong to the POSIX bind. */
MQVPN_INTERNAL int mqvpn_tx_batch_register(int udp_gso, xqc_send_mmsg_ex_pt cb,
                                           xqc_transport_callbacks_t *tcbs,
                                           xqc_config_t *xconfig);
#endif

#endif /* MQVPN_CONN_SETTINGS_H */
