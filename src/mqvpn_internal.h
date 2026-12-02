// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * mqvpn_internal.h — Internal type definitions for libmqvpn
 *
 * NOT part of the public API. Do not install this header.
 */

#ifndef MQVPN_INTERNAL_H
#define MQVPN_INTERNAL_H

#include "libmqvpn.h"
#include "reorder.h"           /* mqvpn_reorder_config_t embedded in the builder config */
#include "hybrid/classifier.h" /* mqvpn_hybrid_config_t embedded in the builder config */
#include "mqvpn_negotiated.h" /* mqvpn_negotiated_t, shared with the iOS bridging header */
#include "mqvpn_path_fail.h"  /* mqvpn_path_fail_t, shared with path_entry_internal.h */
#include <stdbool.h>

/* ─── Constants ─── */
/* MQVPN_MAX_PATHS and MQVPN_MAX_USERS are defined in libmqvpn.h */

/* Mirror of xquic's private xqc_path_state_t (src/transport/xqc_multipath.h):
 * the public header types xqc_path_metrics_t.path_state as a bare uint8_t.
 * The raw value is also surfaced as mqvpn_path_stat_t.state.
 * tests/test_xquic_abi_pin.c pins every value to the real enum. */
#define MQVPN_XQC_PATH_STATE_INIT       0
#define MQVPN_XQC_PATH_STATE_VALIDATING 1
#define MQVPN_XQC_PATH_STATE_ACTIVE     2
#define MQVPN_XQC_PATH_STATE_CLOSING    3
#define MQVPN_XQC_PATH_STATE_CLOSED     4

/* Outer QUIC/UDP payload bound handed to xquic. */
#define MQVPN_MAX_PKT_OUT_SIZE 1400

/* xquic clamps max_pkt_out_size to this (XQC_MAX_PACKET_OUT_SIZE). */
#define MQVPN_XQC_MAX_PKT_OUT_SIZE 1436

/* A sent packet can exceed max_pkt_out_size by the AEAD tag (16) plus the
 * room xquic keeps for a piggybacked ACK frame (XQC_ACK_SPACE, 16). xquic
 * never lets that ACK take a packet past MQVPN_XQC_MAX_PKT_OUT_SIZE. */
#define MQVPN_AEAD_TAG_LEN     16
#define MQVPN_PKT_OUT_OVERHEAD 32

/* QUIC short header (8-byte CID, 4-byte packet number), DATAGRAM frame
 * header and MASQUE ids: max_pkt_out_size minus this is the TUN MTU. */
#define MQVPN_DGRAM_HEADROOM 18

/* With PMTUD, packets start at this size: the smallest that still gives
 * IPv6's minimum inner MTU of 1280. */
#define MQVPN_PMTUD_BASE_PKT_OUT_SIZE (1280 + MQVPN_DGRAM_HEADROOM)

/* max_pkt_out_size for a PathMTU. Assumes an IPv6 + UDP header so the
 * result fits either family; 0 keeps MQVPN_MAX_PKT_OUT_SIZE. */
static inline size_t
mqvpn_pkt_out_size(int path_mtu)
{
    if (path_mtu <= 0) return MQVPN_MAX_PKT_OUT_SIZE;
    /* at the cap a full packet carries no ACK, so only the tag is added */
    if (path_mtu - 40 - 8 - MQVPN_AEAD_TAG_LEN >= MQVPN_XQC_MAX_PKT_OUT_SIZE)
        return MQVPN_XQC_MAX_PKT_OUT_SIZE;
    int v = path_mtu - 40 - 8 - MQVPN_PKT_OUT_OVERHEAD;
    if (v > MQVPN_XQC_MAX_PKT_OUT_SIZE) v = MQVPN_XQC_MAX_PKT_OUT_SIZE;
    if (v < 1200) v = 1200;
    return (size_t)v;
}

/* Whether the Linux batched send is used. The one rule behind registering
 * write_mmsg_ex and the bind's GSO; callers keep the registration result in
 * tx_batch and set defer_send_flush from that, so the two cannot disagree.
 * The size term is the bind's GSO run bound (see mqvpn_tx_batch_register). */
static inline int
mqvpn_tx_batch_enabled(int udp_gso)
{
    return udp_gso && MQVPN_XQC_MAX_PKT_OUT_SIZE <= 1500;
}

/* Teardown TX-offload line of both endpoints' destroy. Scripts parse it
 * (benchmarks/bench_stream_gso.sh, scripts/ci_e2e/run_udp_gso_*.sh,
 * scripts/ci_transport_smoke.py). Args: sends, datagrams (PRIu64), gso_config
 * (int); needs <inttypes.h>. */
#define MQVPN_UDP_TX_LINE_FMT \
    "udp-tx: sends=%" PRIu64 " datagrams=%" PRIu64 " gso_config=%d"

/* Server "auto" TUN MTU: the typical datagram MSS with default settings
 * (1382). The real MSS is per connection; clients that negotiated less get
 * ICMP PTB in mqvpn_server_on_tun_packet(). */
#define MQVPN_TUN_MTU_AUTO (MQVPN_MAX_PKT_OUT_SIZE - MQVPN_DGRAM_HEADROOM)

/* ─── Config (opaque to callers) ─── */

struct mqvpn_config_s {
    char server_host[256];
    char tls_server_name[256];
    int server_port;
    char auth_key[256];
    struct {
        char name[64];
        char key[256];
        uint32_t ip4; /* fixed tunnel IPv4, network order; 0 = from the pool */
    } users[MQVPN_MAX_USERS];
    int n_users;
    int insecure;

    mqvpn_scheduler_t scheduler;
    int allow_client_scheduler;   /* server: honour a client scheduler request */
    int request_server_scheduler; /* client: ask the server to use our scheduler */
    mqvpn_cc_t cc;

    /* Reinjection; 0 = OFF. The numeric fields apply in DEADLINE mode only,
     * 0 = engine default (see mqvpn_conn_settings.c). */
    mqvpn_reinjection_t reinjection;
    int reinj_srtt_factor_pct;
    int reinj_hard_deadline_ms;
    int reinj_deadline_lower_bound_ms;

    /* Redundant mode (client only); empty port list = all UDP. */
    int redundant;
    int redundant_dedup; /* both roles; default 1 */
    uint16_t redundant_ports[MQVPN_REDUNDANT_MAX_PORTS];
    int n_redundant_ports;

    mqvpn_log_level_t log_level;
    int multipath;
    int reconnect_enable;
    int reconnect_interval_sec;
    int killswitch_hint;

    /* Clock injection (Android: CLOCK_BOOTTIME) */
    mqvpn_clock_fn clock_fn;
    void *clock_ctx;

    /* Platform certificate verifier (NULL = library root store) */
    mqvpn_cert_verify_fn cert_verify_fn;
    void *cert_verify_ctx;

    /* Pinned server public key (SHA-256 of the leaf SPKI); valid only when
     * has_server_pin is set. */
    uint8_t server_pin[32];
    int has_server_pin;

    /* Server-only fields */
    char listen_addr[256];
    int listen_port;
    char subnet[64];
    char subnet6[64];
    char tls_cert[256];
    char tls_key[256];
    int max_clients;

    /* draft-21 §4.6: initial Maximum Path Identifier we advertise in TP.
     * 0 = use xquic default (XQC_DEFAULT_INIT_MAX_PATH_ID = 8). */
    uint64_t init_max_path_id;

    /* [Multipath] Bbr2FastConvergence / Bbr2RttvarCompensation: xquic BBRv2
     * optimisation flags. 1 (default) = set, unchanged; 0 = cleared. */
    int bbr2_fast_convergence;
    int bbr2_rttvar_compensation;

    int tun_mtu;  /* 0 = auto (client: negotiated; server: 1382), >0 = client cap / server
                     TUN MTU */
    int path_mtu; /* 0 = default packet size, >0 = underlay MTU to size packets for */
    int pmtud;    /* 1 = discover the path MTU, path_mtu is the upper bound */

    /* Seeded with mqvpn_reorder_config_default() in mqvpn_config_new(). */
    mqvpn_reorder_config_t reorder;

    /* Seeded with mqvpn_hybrid_config_default() in mqvpn_config_new(). */
    mqvpn_hybrid_config_t hybrid;

    uint64_t recv_rate_limit; /* 0 = off; client-only, see libmqvpn.h */

    int udp_gso; /* TX GSO/batch enable; default 1 */

    /* Multi-worker server sharding (internal; worker_count <= 1 = single worker) */
    int worker_id;
    int worker_count;
    uint8_t cid_key[16];
    int has_cid_key;
    const void *shared_token_keys; /* const mqvpn_server_token_keys_t * */
    void *global_active_clients;   /* _Atomic int * shared across workers */
};

/* ─── State transition validation ─── */

int mqvpn_state_transition_valid(mqvpn_client_state_t from, mqvpn_client_state_t to);

/* ─── Reorder config bridge ─── */

/* Copy a parsed reorder config into `cfg` via the public setters, for every
 * platform layer. eval_force_no_demotion (internal only) is not copied. */
void mqvpn_config_apply_reorder(mqvpn_config_t *cfg, const mqvpn_reorder_config_t *src);

/* ─── Hybrid config bridge ─── */

/* Copy a parsed hybrid config into `cfg`, for every platform layer. */
void mqvpn_config_apply_hybrid(mqvpn_config_t *cfg, const mqvpn_hybrid_config_t *src);

/* ─── Client certificate decision (src/mqvpn_client.c) ─── */

/* XQC_TLS_CERT_FLAG_* bits for this config: insecure > pin > verifier > library. */
int mqvpn_client_cert_verify_flags(const mqvpn_config_t *cfg);

/* The APP_VERIFY decision. 0 = trusted, -1 = reject. With a pin, only the pin is
 * consulted (the verifier is not called); without one, the verifier. hostname is
 * the effective SNI. */
int mqvpn_client_cert_check(const mqvpn_config_t *cfg, const unsigned char *const certs[],
                            const size_t cert_len[], size_t n_certs,
                            const char *hostname);

/* ─── Scheduler precondition predicate ─── */

/* True if the scheduler+path combination warrants a warning; the caller logs
 * it with LOG_W(). */
bool mqvpn_check_scheduler_preconditions(mqvpn_scheduler_t scheduler, int n_paths);

/* ── Internal accessors (NOT in public libmqvpn.h) ────────────────── */

/* Shared across libmqvpn's translation units but hidden from libmqvpn.so's
 * export table, so dpkg-gensymbols does not count them as ABI. */
#if defined(__GNUC__) || defined(__clang__)
#  define MQVPN_INTERNAL __attribute__((visibility("hidden")))
#else
#  define MQVPN_INTERNAL
#endif

/* ── Clock (mqvpn_clock.c) ──
 * mqvpn_clock_us: the clock of the library's timers and of its xquic
 * engines, CLOCK_BOOTTIME (Windows: the interrupt time) offset to read Unix
 * time at its first reading.
 * mqvpn_xqc_clock_*: the one clock all engines of a process share (xquic's
 * clock is process-wide). acquire returns -1 while engines on another clock
 * run; mqvpn_xqc_clock_now is the monotonic_ts callback of every engine.
 * mqvpn_clock_test_sources (tests only) replaces the boot clock and wall
 * clock readings, NULL for the real ones, and takes the offset again as a
 * new process would.
 * mqvpn_clock_mono_ms: the refill clock of the ICMP rate limiter
 * (reorder_gate.h), CLOCK_MONOTONIC (Windows: QueryPerformanceCounter) in
 * milliseconds; not mqvpn_clock_us, and the test sources do not replace it. */
MQVPN_INTERNAL uint64_t mqvpn_clock_us(void);
MQVPN_INTERNAL int64_t mqvpn_clock_mono_ms(void);
MQVPN_INTERNAL int mqvpn_xqc_clock_acquire(mqvpn_clock_fn fn, void *ctx);
MQVPN_INTERNAL void mqvpn_xqc_clock_release(void);
MQVPN_INTERNAL uint64_t mqvpn_xqc_clock_now(void);
MQVPN_INTERNAL void mqvpn_clock_test_sources(uint64_t (*boot_us)(void),
                                             uint64_t (*wall_us)(void));

/* ── Multi-worker server sharding (internal) ── */
MQVPN_INTERNAL int mqvpn_config_set_worker_shard(mqvpn_config_t *cfg, int worker_id,
                                                 int worker_count,
                                                 const uint8_t cid_key[16],
                                                 const void *shared_token_keys,
                                                 void *global_active_clients);

/* Feed an incoming UDP datagram with a pre-captured receive timestamp (us on
 * mqvpn_clock_us()). Preserves wire arrival time across worker queues. */
MQVPN_INTERNAL int mqvpn_server_on_socket_recv_ts(mqvpn_server_t *s, const uint8_t *pkt,
                                                  size_t len, const struct sockaddr *peer,
                                                  socklen_t peer_len,
                                                  uint64_t recv_time_us);

/* "minrtt" / "wlb" / "wlb_udp_pin" / "failover" / "backup_fec" / "unknown";
 * static string. */
MQVPN_INTERNAL const char *mqvpn_server_scheduler_label(const mqvpn_server_t *s);

/* Lowercase label for an MQVPN_XQC_PATH_STATE_* value, usable as a Prometheus
 * label; "unknown" otherwise. Static string. */
MQVPN_INTERNAL const char *mqvpn_path_state_label(int state);

/* ── Redundant-mode client test hooks (tests/test_api.c) ──
 * The fixture gives the connection masque_stream_id 4.
 * The send stub stands in for every xquic datagram send of the ingress →
 * lane decision → mqvpn_dgram_tx_send sequence: a pinned copy gets the slot's
 * xquic path id, the ordinary (non-pinned) send gets UINT64_MAX. Returns the
 * xquic send result (0 or -XQC_*). */
typedef int (*mqvpn_test_send_fn)(void *ud, uint64_t xqc_path_id, const uint8_t *frame,
                                  size_t frame_len, uint64_t *dgram_id);
MQVPN_INTERNAL int mqvpn_client_test_redundant_fixture(mqvpn_client_t *c, int n_paths,
                                                       size_t dgram_mss,
                                                       int reorder_peer);
/* Dedup on the test connection: set whether the peer echoed mqvpn-dedup and
 * decide as the tunnel would at the current datagram MSS (needs the fixture);
 * an address of that family assigned (4 or 6); the decision (0/1, -1 without a
 * connection); the next sequence number. */
MQVPN_INTERNAL int mqvpn_client_test_set_dedup(mqvpn_client_t *c, int peer);
MQVPN_INTERNAL int mqvpn_client_test_set_addr(mqvpn_client_t *c, int family);
/* Runs the datagram queue's drain with the send stub (see _redundant_send). */
MQVPN_INTERNAL int mqvpn_client_test_drain(mqvpn_client_t *c, mqvpn_test_send_fn send,
                                           void *ud);
MQVPN_INTERNAL int mqvpn_client_test_dedup_active(const mqvpn_client_t *c);
MQVPN_INTERNAL uint32_t mqvpn_client_test_dedup_next_seq(const mqvpn_client_t *c);
/* Drives the datagram MSS update callback on a test connection (masque
 * stream 4, TUN active) and returns the client's TUN MTU after it, or -1. */
MQVPN_INTERNAL int mqvpn_client_test_mss_updated(mqvpn_client_t *c, size_t dgram_mss,
                                                 int reorder_peer);
/* Delivers one HTTP Datagram frame to the client's receive callback on a test
 * connection (masque stream 4, TUN active as given). Returns 0, or -1. */
MQVPN_INTERNAL int mqvpn_client_test_dgram_read(mqvpn_client_t *c, const uint8_t *data,
                                                size_t len, int tun_active);
MQVPN_INTERNAL int
mqvpn_client_test_reorder_peek_hdr(mqvpn_client_t *c, const uint8_t *pkt, size_t len,
                                   uint8_t hdr_out[MQVPN_REORDER_HDR_LEN]);
MQVPN_INTERNAL int mqvpn_client_test_redundant_send(mqvpn_client_t *c, const uint8_t *pkt,
                                                    size_t len, mqvpn_test_send_fn send,
                                                    void *ud);
MQVPN_INTERNAL int mqvpn_client_test_decide_lane(mqvpn_client_t *c, const uint8_t *pkt,
                                                 size_t len, int *do_stamp,
                                                 int *redundant);
MQVPN_INTERNAL void mqvpn_client_test_dgram_notify(mqvpn_client_t *c, uint64_t dgram_id,
                                                   int acked);
MQVPN_INTERNAL int mqvpn_client_test_redundant_outstanding(mqvpn_client_t *c, int idx);
MQVPN_INTERNAL struct mqvpn_redundant_tx_s *
mqvpn_client_test_redundant_tx(mqvpn_client_t *c);
MQVPN_INTERNAL void mqvpn_client_test_set_slot(mqvpn_client_t *c, int idx, int live,
                                               uint64_t xqc_path_id);
/* Reports an overload-mode change as the 100 ms refresh does (mode as
 * mqvpn_redundant_tx_update_mode returns it: >0 paused, <0 resumed, 0 none). */
MQVPN_INTERNAL void mqvpn_client_test_report_redundant_mode(mqvpn_client_t *c, int mode);

/* ── Other client internals the tests call (defined in mqvpn_client.c) ── */
/* The policy the client classifies TUN packets with, runtime-learned fields
 * (client_tunnel_subnet, client_server_addr) included. Read-only. */
MQVPN_INTERNAL const mqvpn_hybrid_config_t *
mqvpn_client_test_hybrid_policy(const mqvpn_client_t *c);
MQVPN_INTERNAL mqvpn_path_handle_t
mqvpn_client_first_active_handle(const mqvpn_client_t *c);
MQVPN_INTERNAL int mqvpn_client_apply_path_activation_failure(mqvpn_client_t *c,
                                                              mqvpn_path_handle_t handle,
                                                              uint64_t now_us);
MQVPN_INTERNAL const char *
mqvpn_client_test_get_path_state_name(mqvpn_client_t *c, mqvpn_path_handle_t handle,
                                      int *out_retries);
MQVPN_INTERNAL int mqvpn_client_test_force_validating_then_remove(
    mqvpn_client_t *c, mqvpn_path_handle_t handle, uint64_t xqc_path_id);
MQVPN_INTERNAL int mqvpn_client_test_force_validating(mqvpn_client_t *c,
                                                      mqvpn_path_handle_t handle,
                                                      uint64_t xqc_path_id);
/* Dispatches VALIDATION_OK (target ACTIVE) on the slot, as the validation
 * poll does; pairs with mqvpn_client_test_force_validating. */
MQVPN_INTERNAL void mqvpn_client_test_validation_ok(mqvpn_client_t *c,
                                                    mqvpn_path_handle_t h);
MQVPN_INTERNAL int mqvpn_client_test_abandon_due(mqvpn_client_t *c,
                                                 mqvpn_path_handle_t handle);
MQVPN_INTERNAL int
mqvpn_client_test_apply_path_create_permanent_failure(mqvpn_client_t *c,
                                                      mqvpn_path_handle_t handle);
MQVPN_INTERNAL int mqvpn_client_test_set_primary_path_idx(mqvpn_client_t *c, int idx);
MQVPN_INTERNAL mqvpn_path_handle_t
mqvpn_client_test_get_send_handle_for_path(mqvpn_client_t *c, uint64_t xqc_path_id);
MQVPN_INTERNAL int mqvpn_client_test_next_primary_idx(const mqvpn_client_t *c,
                                                      int from_idx);
/* Whether an ADDRESS_ASSIGN capsule payload is well formed (RFC 9484
 * §4.7.1). 0 if it is, -1 if not. */
MQVPN_INTERNAL int mqvpn_address_assign_validate(const uint8_t *payload, size_t len);
MQVPN_INTERNAL uint64_t
mqvpn_client_test_get_handshake_started_us(const mqvpn_client_t *c);
MQVPN_INTERNAL int mqvpn_client_test_set_handshake_started_us(mqvpn_client_t *c,
                                                              uint64_t us);
MQVPN_INTERNAL int mqvpn_client_test_handshake_stalled(const mqvpn_client_t *c,
                                                       uint64_t now_us);
MQVPN_INTERNAL int mqvpn_client_test_force_state(mqvpn_client_t *c,
                                                 mqvpn_client_state_t s);
MQVPN_INTERNAL int mqvpn_client_test_classify_status(int status);
MQVPN_INTERNAL int mqvpn_client_test_conn_alloc(mqvpn_client_t *c);
MQVPN_INTERNAL int mqvpn_client_test_conn_free(mqvpn_client_t *c);
MQVPN_INTERNAL int mqvpn_client_test_conn_tunnel_notified(const mqvpn_client_t *c);
MQVPN_INTERNAL int mqvpn_client_test_signal_connect_fail(mqvpn_client_t *c, int reason,
                                                         int status);
MQVPN_INTERNAL int mqvpn_client_test_notify_conn_closed(mqvpn_client_t *c);
MQVPN_INTERNAL int mqvpn_client_test_conn_tunnel_ok(const mqvpn_client_t *c);
MQVPN_INTERNAL int mqvpn_client_test_set_shutting_down(mqvpn_client_t *c, int v);
MQVPN_INTERNAL int mqvpn_client_test_scan_headers(mqvpn_client_t *c, const char **names,
                                                  const char **values, int n);
#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
/* The :status of one mqvpn-tcp response, as the TCP lane's header handler
 * notes it, on the test connection; whether a 501 was seen on it (-1 without
 * a connection). */
MQVPN_INTERNAL void mqvpn_client_test_tcp_note_status(mqvpn_client_t *c, int status);
MQVPN_INTERNAL int mqvpn_client_test_conn_tcp_refused(const mqvpn_client_t *c);
#endif
MQVPN_INTERNAL int mqvpn_client_test_conn_peer_reorder(const mqvpn_client_t *c);
MQVPN_INTERNAL int mqvpn_client_test_conn_peer_dedup(const mqvpn_client_t *c);
MQVPN_INTERNAL int mqvpn_client_test_set_dedup_advertised(mqvpn_client_t *c, int v);
MQVPN_INTERNAL int mqvpn_client_test_request_close_connect_ip(mqvpn_client_t *c);
MQVPN_INTERNAL int mqvpn_client_test_conn_peer_sched(mqvpn_client_t *c, int *out_sched);
MQVPN_INTERNAL void mqvpn_client_test_set_hold_extra_paths(mqvpn_client_t *c, int v);
MQVPN_INTERNAL int mqvpn_client_test_hold_extra_paths(mqvpn_client_t *c);
MQVPN_INTERNAL void mqvpn_client_test_reset_paths_for_reconnect(mqvpn_client_t *c);
MQVPN_INTERNAL void mqvpn_client_test_ready_to_create_path(mqvpn_client_t *c);
MQVPN_INTERNAL void mqvpn_client_test_release_path_hold(mqvpn_client_t *c);
MQVPN_INTERNAL int mqvpn_client_test_force_established(mqvpn_client_t *c);
MQVPN_INTERNAL int mqvpn_client_test_set_next_wake_us(mqvpn_client_t *c, uint64_t us);
MQVPN_INTERNAL int mqvpn_client_test_set_path_stable_us(mqvpn_client_t *c,
                                                        mqvpn_path_handle_t handle,
                                                        uint64_t stable_since_us,
                                                        int xquic_live);
MQVPN_INTERNAL int mqvpn_client_test_reactivate_slot_eligible(mqvpn_client_t *c,
                                                              mqvpn_path_handle_t handle);
MQVPN_INTERNAL int mqvpn_client_test_transport_send(mqvpn_client_t *c,
                                                    mqvpn_path_handle_t h,
                                                    const mqvpn_datagram_t *bufs,
                                                    unsigned n);
MQVPN_INTERNAL int mqvpn_client_test_kill_conn(mqvpn_client_t *c);
MQVPN_INTERNAL int mqvpn_client_test_set_dgram_fq(mqvpn_client_t *c, int on);
MQVPN_INTERNAL int mqvpn_client_test_close_tunnel_stream(mqvpn_client_t *c);
MQVPN_INTERNAL int64_t mqvpn_client_test_dgram_fq_dropped(const mqvpn_client_t *c);
MQVPN_INTERNAL uint64_t
mqvpn_client_test_get_reconnect_scheduled_us(const mqvpn_client_t *c);

/* FEC / multipath counters of one client. Counters are 64-bit so xquic may
 * widen its own.
 *
 * mp_state is xqc_conn_stats_t.mp_state: 0 no multipath attempted,
 * 1 multipath validated (>1 validated paths), 2 attempted but not validated.
 *
 * mp_state_label is derived from paths_info[] (static string): "single_path",
 * "active_with_standby", "standby_only", "active_only" or "unknown"; treat
 * NULL or "" as "unknown". */
typedef struct {
    uint8_t enable_fec;
    uint8_t mp_state;
    const char *mp_state_label;
    uint64_t fec_send_cnt;    /* widened from xquic uint32_t */
    uint64_t fec_recover_cnt; /* widened from xquic uint32_t */
    uint64_t lost_dgram_cnt;  /* widened from xquic uint32_t */
    uint64_t total_app_bytes;
    uint64_t standby_app_bytes;
} mqvpn_internal_fec_stats_t;

/* Seconds since the server was booted (mqvpn_server_create). */
MQVPN_INTERNAL uint64_t mqvpn_server_uptime_seconds(const mqvpn_server_t *s);

/* 1: out filled. 0: the user has no tunnel-established session. -1: built
 * without XQC_ENABLE_FEC, or a NULL argument (so 0 always means not found). */
MQVPN_INTERNAL int mqvpn_server_get_client_fec_stats(const mqvpn_server_t *s,
                                                     const char *user,
                                                     mqvpn_internal_fec_stats_t *out);

/* FEC stats of every tunnel-established session, with its username
 * (NUL-terminated). Returns the count written (at most max), or -1 when built
 * without XQC_ENABLE_FEC or on a NULL argument. */
typedef struct {
    char user[64];
    mqvpn_internal_fec_stats_t stats;
} mqvpn_internal_fec_entry_t;

MQVPN_INTERNAL int mqvpn_server_get_all_fec_stats(const mqvpn_server_t *s,
                                                  mqvpn_internal_fec_entry_t *out,
                                                  int max);

/* Reorder RX counters summed over every connection that has a reorder engine;
 * all zero when none has. 0: *out filled. -1: NULL argument. */
MQVPN_INTERNAL int mqvpn_server_get_reorder_stats(const mqvpn_server_t *s,
                                                  mqvpn_reorder_stats_t *out);
MQVPN_INTERNAL int mqvpn_client_get_reorder_stats(const mqvpn_client_t *c,
                                                  mqvpn_reorder_stats_t *out);

/* Whether reorder and the TCP lane (hybrid) are in effect on the current
 * connection; the types and their meaning are in mqvpn_negotiated.h. Read by
 * status.get. 0: *out filled (valid may be 0). -1: NULL argument. */
MQVPN_INTERNAL int mqvpn_client_get_negotiated(const mqvpn_client_t *c,
                                               mqvpn_negotiated_t *out);

/* 1 from the handshake watchdog firing until the next connection attempt
 * starts or the tunnel is established, unless a failure was already reported
 * for that connection (it stays 0 then); *stalled (may be NULL) is then the
 * handle of the path the handshake ran on. Reads fields only and drives
 * nothing, so it is safe to call from a callback. The watchdog's close still
 * fires tunnel_closed(MQVPN_ERR_CLOSED), not MQVPN_ERR_TIMEOUT: Android takes
 * any other reason as terminal and stops reconnecting (SessionStateMachine.kt
 * tunnelClosed), so the timeout travels through this getter instead. */
MQVPN_INTERNAL int mqvpn_client_handshake_timed_out(const mqvpn_client_t *c,
                                                    mqvpn_path_handle_t *stalled);

/* Why a path did not come up or was closed (mqvpn_path_fail.h). 0: filled.
 * -1: unknown handle or NULL (nothing written). reason is
 * meaningful for DROPPED only; status is the path's current public status
 * (the platform keeps no mirror of it, and mqvpn_client_get_paths() calls
 * into xquic). Reads fields only and drives nothing, so it is safe to call
 * from a callback. */
MQVPN_INTERNAL int mqvpn_client_get_path_fail(const mqvpn_client_t *c,
                                              mqvpn_path_handle_t h,
                                              mqvpn_path_fail_t *fail,
                                              mqvpn_platform_reason_t *reason,
                                              mqvpn_path_status_t *status);

/* Per-path reinjection TX bytes of one client. A side channel because the
 * public mqvpn_path_stats_t cannot grow (fixed array stride). */
typedef struct {
    int n_paths;
    struct {
        uint64_t path_id;
        uint64_t reinject_tx_bytes;
    } paths[MQVPN_MAX_PATHS];
} mqvpn_internal_client_reinject_t;

/* Same session order and tunnel_established guard as
 * mqvpn_server_get_client_info(), so out[i] matches its i-th client within one
 * control-command handler. Returns the count filled (at most max); match paths
 * by path_id, not by index. */
MQVPN_INTERNAL int mqvpn_server_get_client_reinject(const mqvpn_server_t *s,
                                                    mqvpn_internal_client_reinject_t *out,
                                                    int max);

/* Per-client values that are not in the public mqvpn_client_info_t, for
 * get_status. Side channel like the reinject snapshot. vpn_ip / vpn_ip6 are
 * "" when absent. */
typedef struct {
    char scheduler[16];
    char vpn_ip[16];
    char vpn_ip6[46];
} mqvpn_internal_client_sched_t;

/* Same session-iteration order and tunnel_established guard as
 * mqvpn_server_get_client_info() (index-aligned within one control-command
 * handler). Returns the number of entries filled, or -1 on bad arguments. */
MQVPN_INTERNAL int mqvpn_server_get_client_sched(const mqvpn_server_t *s,
                                                 mqvpn_internal_client_sched_t *out,
                                                 int max);

/* Per-client duplicate-copy counters of the receive-side dedup (the server
 * drops redundant copies on Context ID 4). Side channel: the public
 * mqvpn_client_info_t cannot grow (fixed array stride). */
typedef struct {
    uint64_t dedup_dropped; /* duplicate copies dropped */
    uint64_t dedup_too_old; /* packets behind the window, dropped unchecked */
} mqvpn_internal_client_dedup_t;

/* Same session-iteration order and tunnel_established guard as
 * mqvpn_server_get_client_info() (index-aligned within one control-command
 * handler). Fills out[0..*n); returns 0, or -1 on bad arguments. */
MQVPN_INTERNAL int mqvpn_server_get_client_dedup(const mqvpn_server_t *s,
                                                 mqvpn_internal_client_dedup_t *out,
                                                 int max, int *n);

#endif /* MQVPN_INTERNAL_H */
