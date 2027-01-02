// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * mqvpn_client.c — Client lifecycle, xquic engine, MASQUE CONNECT-IP
 *
 * Part of libmqvpn. No platform I/O — all I/O via callbacks.
 */

#include "libmqvpn.h"
#include "mqvpn_internal.h"
#include "mqvpn_path_stats.h"
#include "mqvpn_scheduler.h"
#include "mqvpn_sched_names.h" /* mqvpn_reinj_to_name for the startup log */
#include "mqvpn_config_rules.h"
#include "mqvpn_conn_settings.h"

#include <inttypes.h> /* PRIu64 in the udp-tx teardown line */
#include <stddef.h>   /* offsetof for the struct_size-guarded field copies */
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdio.h>
#ifdef _WIN32
#  include <winsock2.h>
#  include <ws2tcpip.h>
#  include <windows.h>
#  include <process.h>
#else
#  include <unistd.h>
#  include <sys/time.h>
#  include <arpa/inet.h>
#  include <pthread.h>
#endif
#ifndef _WIN32
#  include <errno.h>
#endif
#include <inttypes.h>
#include <time.h>
#include <assert.h>

#include <xquic/xquic.h>
#include <xquic/xqc_http3.h>

#include "addr_list.h"
#include "capsule_reader.h"
#include "capsule_writer.h"
#include "dgram_ctx.h"
#include "dgram_frame.h"
#include "flow_sched.h"
#include "hybrid/classifier.h"
#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
#  include "hybrid/lwip_glue.h"
#  include "hybrid/tcp_lane.h"
#endif
#include "icmp.h"
#include "auth.h"
#include "mqvpn_pin.h"
#include "path_state_machine.h"
#include "reorder.h"
#include "reorder_gate.h"
#include "reorder_rx.h"
#include "reorder_tx.h"
#include "redundant_tx.h"
#include "server_addrs.h"
#include "dgram_fq.h"
#include "dgram_tx.h"

/* ─── Constants ─── */

#define RECONNECT_BACKOFF_MAX_SEC 60
/* Force-close the QUIC handshake if it doesn't progress past CONNECTING within
 * this window, so a dead first-listed path triggers reconnect (and primary_path_idx
 * rotation, issue #46) rather than waiting for xquic's idle_time_out (120s). */
#define HANDSHAKE_STALL_TIMEOUT_MS 5000
/* next_timer_ms while the platform prepares a retry (it has no "none") */
#define PREPARE_WAIT_WAKE_MS 60000
/* How long path creation may keep failing for want of a path ID before the
 * client takes it that the server grants no more on this connection (see
 * tick_path_id_watchdog): as long as the second retry of a path on its retry
 * timer (5 s, then 10 s later), well within its retry budget. */
#define PATH_ID_GRANT_TIMEOUT_US (15ULL * 1000000)
/* PATH_RECREATE_* and PATH_STABLE_THRESHOLD_US are in path_state_machine.h. */

/* ─── Forward declarations ─── */

typedef struct cli_conn_s cli_conn_t;
typedef struct cli_stream_s cli_stream_t;

static int cli_start_connection(mqvpn_client_t *c);
static void cli_conn_destroy(mqvpn_client_t *c);

/* Map a non-200 CONNECT-IP :status to a pre-establishment failure reason. */
static mqvpn_error_t cli_classify_status(int status);
/* Forward-declared for the mqvpn_client_test_* wrappers. */
static void cli_signal_connect_fail(cli_conn_t *conn, mqvpn_error_t reason,
                                    int status_for_log);
static void cli_notify_conn_closed(mqvpn_client_t *c, cli_conn_t *conn);
static void cli_connect_ip_scan_headers(cli_conn_t *conn,
                                        const xqc_http_headers_t *headers);
static void cli_connect_ip_on_request_close(cli_conn_t *conn);
static void cli_fail_conn(cli_conn_t *conn, mqvpn_error_t reason);
#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
static void cli_connect_tcp_note_status(mqvpn_client_t *c, cli_conn_t *conn, int status);
#endif
static void client_release_path_hold(mqvpn_client_t *c);

/* ─── Internal types ─── */

/* Per-path entry (Level 1 — survives reconnect).
 * Definition lives in path_entry_internal.h so that path_state_machine.c
 * and test_path_state_machine can construct slots directly. */
#include "path_entry_internal.h"

/* Per-connection state (Level 2 — destroyed on reconnect) */
struct cli_conn_s {
    mqvpn_client_t *client;
    xqc_cid_t cid;
    xqc_h3_request_t *masque_request;
    int tunnel_ok;
    int closing; /* cb_conn_closing fired: xquic now refuses every send */
    /* xquic refused a datagram: stop reading the TUN until this connection's
     * write notify (a later connection never gets one for it) */
    int backpressure;
    int tunnel_notified; /* one-shot: a tunnel_closed already fired for this conn */
    mqvpn_error_t notified_reason; /* the reason it fired with */
    int close_requested; /* we closed it to move on: a failed send now ends it */
    int addr_assigned;
    uint8_t assigned_ip[4];
    uint8_t assigned_prefix;
    int addr6_assigned;
    uint8_t assigned_ip6[16];
    uint8_t assigned_prefix6;
    /* the deciding 200 echoed mqvpn-addr-list (addr_list.h) */
    int addr_list_agreed;
    mqvpn_addr_list_t addr_list; /* valid once addr_list_agreed and addr_assigned */
    uint64_t dgram_lost_cnt;
    uint64_t dgram_acked_cnt;

    /* The DATAGRAM send half (dgram_tx.h). Its reorder_tx (cfg.reorder.mode !=
     * OFF), redundant_tx (cfg.redundant) and dgram_fq are created on connect
     * and freed on conn teardown. tx.peer_reorder_supported gates stamping:
     * set once the peer has advertised mqvpn-reorder. */
    mqvpn_dgram_tx_t tx;
    /* Reorder shim, receive side; created with reorder_tx. */
    mqvpn_reorder_rx_t *reorder_rx;
    /* mqvpn-dedup: this request advertised it; the deciding 200 echoed it. */
    int dedup_advertised;
    int peer_dedup_supported;
    /* Redundant copies carry a sequence number (tx.dedup_on) once the first
     * known capacity has room for the header; when it has none, dedup_off
     * keeps it off for the rest of the connection. */
    int dedup_off;
    /* Server's mqvpn-scheduler echo from the deciding 200 (0 = none reported). */
    int has_peer_sched;
    int peer_sched;


    /* Path IDs (draft-21 §3.2.1), for tick_path_id_watchdog (path_id_*):
     * - blocked_since_us: first -XQC_EMP_NO_AVAIL_PATH_ID from
     *   xqc_conn_create_path since the last path it created (xquic then sends
     *   PATHS_BLOCKED); 0 once no path waits.
     * - refused_mask: slots whose last attempt was refused that way.
     * - retried: the watchdog has retried the waiting paths since.
     * - exhausted: PATH_ID_GRANT_TIMEOUT_US passed with no grant; 0 no, 1 yes,
     *   2 reported with auto-reconnect off. */
    uint64_t path_id_blocked_since_us;
    uint32_t path_id_refused_mask;
    int path_id_retried;
    int path_ids_exhausted;

#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
    /* lwIP TCP-lane stack: created at tunnel-ready (needs the inner MTU) when
     * hybrid is on and tcp mode != raw; freed on conn teardown. */
    mqvpn_lwip_ctx_t *lwip_ctx;
    /* Sticky per-flow lane table. Exists only with lwip_ctx (ingress checks
     * tcp_lane alone, then feeds lwip_ctx); freed before lwip_ctx. */
    mqvpn_tcp_lane_t *tcp_lane;
    /* A TCP-lane request on this connection was answered 501: the server does
     * not serve the lane (status.get reports hybrid "refused"). */
    int tcp_lane_refused;
#endif
};

/* Role of an H3 request stream; cb_request_read dispatches on it. */
typedef enum {
    CLI_STREAM_ROLE_CONNECT_IP = 0,
#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
    CLI_STREAM_ROLE_CONNECT_TCP,
#endif
} cli_stream_role_t;

/* Per-stream state (Level 2) */
struct cli_stream_s {
    cli_conn_t *conn;
    xqc_h3_request_t *h3_request;
    cli_stream_role_t role;
    mqvpn_capsule_reader_t capsules;
    mqvpn_capsule_writer_t cap_tx; /* CONNECT-IP: capsules the stream has not taken */
};

/* ─── Client handle (opaque mqvpn_client_t) ─── */

struct mqvpn_client_s {
    /* Config (deep copy, Level 1) */
    mqvpn_config_t config;
    mqvpn_client_callbacks_t cbs;
    void *user_ctx;

    /* State machine */
    mqvpn_client_state_t state;

    /* xquic engine (Level 1) */
    xqc_engine_t *engine;
    /* holds a share of the process's xquic clock (mqvpn_xqc_clock_acquire) */
    int xqc_clock_held;

    /* Connection (Level 2, NULL when disconnected) */
    cli_conn_t *conn;

    /* Every address the server may be dialed on, and the one in use: what
     * the live connection sends to, or what the next attempt will. */
    mqvpn_server_addrs_t server_addrs;
    struct sockaddr_storage server_addr;
    socklen_t server_addrlen;

    /* Tunnel info (after TUNNEL_READY) */
    uint8_t assigned_ip[4];
    uint8_t assigned_prefix;
    uint8_t server_ip[4];
    uint8_t server_prefix;
    int mtu;
    uint8_t assigned_ip6[16];
    /* wire value; unread (the TUN width comes from mqvpn_tunnel_prefix6_effective) */
    uint8_t assigned_prefix6;
    int has_v6;
    int tun_active;
    int last_notified_mtu;

    /* Stats */
    uint64_t bytes_tx;
    uint64_t bytes_rx;
    uint64_t dgram_sent;
    uint64_t dgram_recv;
    uint64_t dgram_lost;
    uint64_t dgram_acked;
    /* Hybrid per-lane TX counters (0 unless hybrid). tcp_flows_rejected: SYNs
     * refused the TCP lane before lwIP (cap or alloc failure); the public stat
     * reads it alone, as the lane's own reject counters overlap it.
     * pkts_lane_tcp_dropped: packets lwIP refused. */
    uint64_t pkts_lane_tcp;
    uint64_t pkts_lane_dgram;
    uint64_t pkts_lane_raw;
    uint64_t tcp_flows_rejected;
    uint64_t pkts_lane_tcp_dropped;
    /* Outer-UDP TX counters of transports already released, read from
     * ops.get_stats() once at release; client_tx_totals adds the live ones.
     * tx_datagrams / tx_sends is the achieved batching factor (1.0 = no batch
     * ever formed), reported in the "udp-tx: " teardown line. */
    uint64_t retired_tx_sends;
    uint64_t retired_tx_datagrams;
    int tx_zero_return_logged; /* once-per-client guard for the 0-return log */
    int srtt_ms;
    /* 1 = the batched send callback (cb_write_mmsg_ex) was registered. Also
     * drives conn_settings.defer_send_flush, so the two can never disagree — see
     * mqvpn_conn_settings.h. Independent of the transport's own GSO capability:
     * a bind without GSO still batches its writes. */
    int tx_batch;
    /* 1 once the BBR2 flag set has been logged; reconnects rebuild the same
     * settings and need not repeat it. */
    int bbr2_flags_logged;

    /* Multipath (Level 1) */
    path_entry_t paths[MQVPN_MAX_PATHS];
    int n_paths;
    int64_t next_path_handle;
    int multipath_ready; /* 1 after cb_ready_to_create_path */
    /* Bit i: mqvpn_client_reactivate_path() asked for paths[i] and xquic had
     * no path ID for it; cb_ready_to_create_path creates the path once xquic
     * has one. */
    uint32_t wait_path_id_mask;
    /* 1 from a scheduler request until TUNNEL_READY: secondary paths stay PENDING so
     * the server sees only path 0 when it swaps its scheduler. */
    int hold_extra_paths;
    /* A path was added with MQVPN_PATH_FLAG_BACKUP: from then on only flagged
     * paths are backups under backup_fec (client_path_is_backup). */
    int backup_flag_seen;
    /* Path index used for the QUIC handshake. Rotated on each reconnect so a
     * dead first path doesn't trap the client forever. */
    int primary_path_idx;

    /* Reconnect */
    int reconnect_attempts;
    int reconnect_pass_attempts; /* failed since the delay last doubled */
    int reconnect_delay_steps;   /* times the delay has doubled */
    uint64_t reconnect_scheduled_us;
    /* prepare_connect was called and mqvpn_client_connect_ready() has not
     * answered: the retry waits, even past reconnect_scheduled_us. */
    int prepare_pending;
    int shutting_down;
    /* Set while a connect resets the slots and runs cli_start_connection,
     * which fire path_event with slots and conn mid-change; connect() and
     * disconnect() return MQVPN_ERR_INVALID_ARG then. Cleared before the
     * outcome callbacks (reconnect_scheduled, state_changed(CONNECTING)), so
     * those may still call disconnect(). Tick thread only. */
    int in_connect;

    /* Log correlation + filtering */
    uint32_t conn_id; /* monotonic, bumped on each connect */
    mqvpn_log_level_t
        log_level; /* cached for early filtering in client_log/cb_xqc_log_write */

    /* Timer: next wake (from xquic set_event_timer) */
    uint64_t next_wake_us;

    /* Handshake stall watchdog. Set when entering CONNECTING, cleared on every
     * exit transition. Used to abort a CONNECTING that is making no progress
     * (typically a dead primary path) before xquic's 120s idle_time_out. */
    uint64_t handshake_started_us;
    /* Set when the watchdog gives up on a handshake, with the path it ran on;
     * cleared when the next attempt starts or the tunnel is established. */
    int handshake_timed_out;
    mqvpn_path_handle_t handshake_stalled_path;

    /* ICMP rate limit of Packet Too Big */
    mqvpn_ptb_bucket_t ptb_bucket;

    /* Debug: tick thread assertion */
#ifndef NDEBUG
#  ifdef _WIN32
    DWORD owner_thread;
#  else
    pthread_t owner_thread;
#  endif
    int owner_thread_set;
#endif
};
_Static_assert(MQVPN_MAX_PATHS <= 32,
               "wait_path_id_mask and path_id_refused_mask have one bit per path slot");

/* ─── State transition table ─── */

static const uint8_t state_transitions[MQVPN_STATE__COUNT][MQVPN_STATE__COUNT] = {
    /*                    IDLE CONN AUTH TREADY EST  RECON CLOSE */
    /* IDLE           */ {0, 1, 0, 0, 0, 0, 0},
    /* CONNECTING     */ {0, 0, 1, 0, 0, 1, 1},
    /* AUTHENTICATING */ {0, 0, 0, 1, 0, 1, 1},
    /* TUNNEL_READY   */ {0, 0, 0, 0, 1, 1, 1},
    /* ESTABLISHED    */ {0, 0, 0, 0, 0, 1, 1},
    /* RECONNECTING   */ {0, 1, 0, 0, 0, 0, 1},
    /* CLOSED         */ {0, 0, 0, 0, 0, 0, 0},
};

int
mqvpn_state_transition_valid(mqvpn_client_state_t from, mqvpn_client_state_t to)
{
    if (from < 0 || from >= MQVPN_STATE__COUNT || to < 0 || to >= MQVPN_STATE__COUNT)
        return 0;
    return state_transitions[from][to];
}

/* ─── Helpers ─── */

/* config clock_fn if set, else mqvpn_clock_us() (the xquic engine's clock).
 * MQVPN_INTERNAL: path_state_machine.c calls it. */
MQVPN_INTERNAL
uint64_t
client_now_us(const mqvpn_client_t *c)
{
    if (c->config.clock_fn) return c->config.clock_fn(c->config.clock_ctx);
    return mqvpn_clock_us();
}

#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
/* lwIP glue shims. */
static uint64_t
cli_lwip_clock_wrapper(void *clock_ctx)
{
    return client_now_us((const mqvpn_client_t *)clock_ctx);
}

/* lwIP's own packets (SYN-ACK, ACKs, downlink data) originate here, not in the
 * tunnel, so they skip forward_inner_ip's dgram stats. */
static void
cli_lwip_output_wrapper(const uint8_t *pkt, size_t len, void *output_ctx)
{
    mqvpn_client_t *c = (mqvpn_client_t *)output_ctx;
    if (!c->tun_active) return;
    c->cbs.tun_output(pkt, len, c->user_ctx);
}
#endif /* MQVPN_HYBRID_TCP_LANE_ENABLED */

#if defined(__GNUC__) || defined(__clang__)
MQVPN_INTERNAL void client_log(mqvpn_client_t *c, mqvpn_log_level_t level,
                               const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));
#endif

/* MQVPN_INTERNAL: path_state_machine.c calls it. */
MQVPN_INTERNAL
void
client_log(mqvpn_client_t *c, mqvpn_log_level_t level, const char *fmt, ...)
{
    if (!c->cbs.log || level < c->log_level) return;
    char buf[512];
    int off = snprintf(buf, sizeof(buf), "[conn:%u] ", c->conn_id);
    if (off < 0 || off >= (int)sizeof(buf)) off = 0;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf + off, sizeof(buf) - off, fmt, ap);
    va_end(ap);
    c->cbs.log(level, buf, c->user_ctx);
}

/* Fires the public path_event callback; called from the FSM. */
MQVPN_INTERNAL
void
path_fsm_fire_path_event(mqvpn_client_t *c, const path_entry_t *p)
{
    if (c->cbs.path_event) c->cbs.path_event(p->handle, p->status, c->user_ctx);
}

#define LOG_D(c, ...) client_log(c, MQVPN_LOG_DEBUG, __VA_ARGS__)
#define LOG_I(c, ...) client_log(c, MQVPN_LOG_INFO, __VA_ARGS__)
#define LOG_W(c, ...) client_log(c, MQVPN_LOG_WARN, __VA_ARGS__)
#define LOG_E(c, ...) client_log(c, MQVPN_LOG_ERROR, __VA_ARGS__)

/* ─── Path observability helpers ─── */

/* Warn when p has stayed in its state too long, at most once per debounce. */
static void
client_path_residence_check(mqvpn_client_t *c, path_entry_t *p, uint64_t now_us)
{
    if (!path_should_warn_residence(p, now_us)) return;

    switch (p->status) {
    /* scripts/ci_e2e/sanitizer_check.sh greps these two wordings. */
    case MQVPN_PATH_PENDING:
        LOG_W(c, "path[%lld %s] stuck in PENDING for %llu ms", (long long)p->handle,
              p->name, (unsigned long long)((now_us - p->state_entered_at_us) / 1000));
        break;
    case MQVPN_PATH_DEGRADED:
        LOG_W(c, "path[%lld %s] DEGRADED retry overdue by %llu ms", (long long)p->handle,
              p->name, (unsigned long long)((now_us - p->recreate_after_us) / 1000));
        break;
    default: break;
    }
    p->last_residence_warn_at_us = now_us;
}

static void
client_set_state(mqvpn_client_t *c, mqvpn_client_state_t new_state)
{
    mqvpn_client_state_t old = c->state;
    if (old == new_state) return;
    assert(mqvpn_state_transition_valid(old, new_state) &&
           "mqvpn_client: invalid state transition");
    if (new_state == MQVPN_STATE_CONNECTING) {
        c->handshake_started_us = client_now_us(c);
    } else if (old == MQVPN_STATE_CONNECTING) {
        c->handshake_started_us = 0;
    }
    if (new_state == MQVPN_STATE_ESTABLISHED) c->handshake_timed_out = 0;
    c->state = new_state;
    if (c->cbs.state_changed) c->cbs.state_changed(old, new_state, c->user_ctx);
}

static int
client_handshake_stalled(const mqvpn_client_t *c, uint64_t now_us)
{
    if (c->state != MQVPN_STATE_CONNECTING) return 0;
    if (c->handshake_started_us == 0) return 0;
    if (now_us <= c->handshake_started_us) return 0;
    uint64_t elapsed = now_us - c->handshake_started_us;
    return elapsed >= (uint64_t)HANDSHAKE_STALL_TIMEOUT_MS * 1000;
}

#ifndef NDEBUG
#  ifdef _WIN32
#    define ASSERT_TICK_THREAD(c)                                   \
        do {                                                        \
            if (!(c)->owner_thread_set) {                           \
                (c)->owner_thread = GetCurrentThreadId();           \
                (c)->owner_thread_set = 1;                          \
            } else {                                                \
                assert((c)->owner_thread == GetCurrentThreadId() && \
                       "mqvpn_client: called from wrong thread");   \
            }                                                       \
        } while (0)
#  else
#    define ASSERT_TICK_THREAD(c)                                          \
        do {                                                               \
            if (!(c)->owner_thread_set) {                                  \
                (c)->owner_thread = pthread_self();                        \
                (c)->owner_thread_set = 1;                                 \
            } else {                                                       \
                assert(pthread_equal((c)->owner_thread, pthread_self()) && \
                       "mqvpn_client: called from wrong thread");          \
            }                                                              \
        } while (0)
#  endif
#else
#  define ASSERT_TICK_THREAD(c) ((void)0)
#endif

/* Find path by xquic path_id */
static path_entry_t *
find_path_by_xqc_id(mqvpn_client_t *c, uint64_t xqc_path_id)
{
    for (int i = 0; i < c->n_paths; i++) {
        if (c->paths[i].xquic_path_live && c->paths[i].xqc_path_id == xqc_path_id)
            return &c->paths[i];
    }
    return NULL;
}

/* Find path by handle */
static path_entry_t *
find_path_by_handle(mqvpn_client_t *c, mqvpn_path_handle_t h)
{
    for (int i = 0; i < c->n_paths; i++) {
        if (c->paths[i].handle == h) return &c->paths[i];
    }
    return NULL;
}

/* Returns the index of the first active path slot, or -1 if none. */
static int
first_active_idx(const mqvpn_client_t *c)
{
    if (!c) return -1;
    for (int i = 0; i < c->n_paths; i++)
        if (c->paths[i].transport_attached) return i;
    return -1;
}

/* Handle of the first attached slot, or -1. Exported (hidden visibility) for
 * tests that verify send-slot selection without driving xquic. */
MQVPN_INTERNAL
mqvpn_path_handle_t
mqvpn_client_first_active_handle(const mqvpn_client_t *c)
{
    int idx = first_active_idx(c);
    return idx >= 0 ? c->paths[idx].handle : -1;
}

/* Slot for sending on an xquic path_id (both write callbacks): the slot bound
 * to it, else the rotated primary if attached (so a dead first path does not
 * trap reconnect, #46), else the first attached slot. A path_id bound to a
 * dropped slot still gets that slot, and the caller fails the send via
 * path_send_dead_retcode: a sibling would carry this path's CIDs on another
 * 4-tuple. */
static path_entry_t *
get_path_entry_for_send(mqvpn_client_t *c, uint64_t xqc_path_id)
{
    path_entry_t *p = find_path_by_xqc_id(c, xqc_path_id);
    if (p) return p; /* even if dropped: caller checks transport_attached */
    int pidx = c->primary_path_idx;
    if (pidx < c->n_paths && c->paths[pidx].transport_attached) return &c->paths[pidx];
    int idx = first_active_idx(c);
    return (idx >= 0) ? &c->paths[idx] : NULL;
}

/* Pick the next active path index for the next handshake attempt.
 * Skips paths that the platform has marked inactive or the library has
 * already closed. Returns the input index if no other candidate exists. */
static int
client_next_primary_idx(const mqvpn_client_t *c, int from_idx)
{
    if (c->n_paths <= 0) return 0;
    int start = (from_idx + 1) % c->n_paths;
    int i = start;
    do {
        const path_entry_t *p = &c->paths[i];
        if (p->transport_attached && p->status != MQVPN_PATH_CLOSED) return i;
        i = (i + 1) % c->n_paths;
    } while (i != start);
    return from_idx;
}

/* Test hooks for the primary-path rotation, without driving xquic. */
MQVPN_INTERNAL
int
mqvpn_client_test_set_primary_path_idx(mqvpn_client_t *c, int idx)
{
    if (!c) return -1;
    c->primary_path_idx = idx;
    return 0;
}

/* Test hook: handle of the slot get_path_entry_for_send() resolves for an
 * xquic path_id (-1 if none). */
MQVPN_INTERNAL
mqvpn_path_handle_t
mqvpn_client_test_get_send_handle_for_path(mqvpn_client_t *c, uint64_t xqc_path_id)
{
    if (!c) return -1;
    path_entry_t *p = get_path_entry_for_send(c, xqc_path_id);
    return p ? p->handle : -1;
}

/* Defined with the multipath helpers, below. */
static int client_path_is_backup(const mqvpn_client_t *c, const path_entry_t *p,
                                 int bootstrap);

/* Test hook: client_path_is_backup() for the slot `h`, -1 if there is none. */
MQVPN_INTERNAL
int
mqvpn_client_test_path_is_backup(mqvpn_client_t *c, mqvpn_path_handle_t h, int bootstrap)
{
    if (!c) return -1;
    path_entry_t *p = find_path_by_handle(c, h);
    return p ? client_path_is_backup(c, p, bootstrap) : -1;
}

/* Defined with the send callbacks, below. */
static int path_transport_send(mqvpn_client_t *c, path_entry_t *p,
                               const mqvpn_datagram_t *bufs, unsigned n,
                               const struct sockaddr *peer, socklen_t peerlen);

/* Test hook: path_transport_send() on the slot `h` toward the server address.
 * Returns k, MQVPN_TX_WOULD_BLOCK or MQVPN_TX_FAILED. */
MQVPN_INTERNAL
int
mqvpn_client_test_transport_send(mqvpn_client_t *c, mqvpn_path_handle_t h,
                                 const mqvpn_datagram_t *bufs, unsigned n)
{
    if (!c) return MQVPN_TX_FAILED;
    path_entry_t *p = find_path_by_handle(c, h);
    if (!p || !p->transport_attached) return MQVPN_TX_FAILED;
    return path_transport_send(c, p, bufs, n, (const struct sockaddr *)&c->server_addr,
                               c->server_addrlen);
}

MQVPN_INTERNAL
int
mqvpn_client_test_next_primary_idx(const mqvpn_client_t *c, int from_idx)
{
    if (!c) return -1;
    return client_next_primary_idx(c, from_idx);
}

MQVPN_INTERNAL
int
mqvpn_client_test_classify_status(int status)
{
    return (int)cli_classify_status(status);
}

static void cli_conn_init_tx(cli_conn_t *conn);

/* Test-only: attach a bare conn (zeroed, no xquic) so per-connection flags can
 * be tested without a live connection. Free with mqvpn_client_test_conn_free. */
MQVPN_INTERNAL
int
mqvpn_client_test_conn_alloc(mqvpn_client_t *c)
{
    if (!c || c->conn) return -1;
    cli_conn_t *conn = calloc(1, sizeof(*conn));
    if (!conn) return -1;
    conn->client = c;
    cli_conn_init_tx(conn);
    c->conn = conn;
    return 0;
}

MQVPN_INTERNAL
int
mqvpn_client_test_conn_free(mqvpn_client_t *c)
{
    if (!c || !c->conn) return -1;
    cli_conn_destroy(c);
    return 0;
}

MQVPN_INTERNAL
int
mqvpn_client_test_conn_tunnel_notified(const mqvpn_client_t *c)
{
    if (!c || !c->conn) return -1;
    return c->conn->tunnel_notified;
}

/* Test-only: drive the real pre-establishment failure-signal path
 * (cli_signal_connect_fail) on the attached test conn. */
MQVPN_INTERNAL
int
mqvpn_client_test_signal_connect_fail(mqvpn_client_t *c, int reason, int status)
{
    if (!c || !c->conn) return -1;
    cli_signal_connect_fail(c->conn, (mqvpn_error_t)reason, status);
    return 0;
}

/* Test-only: drive the real cb_h3_conn_close platform-notify gate
 * (cli_notify_conn_closed) on the attached test conn. */
MQVPN_INTERNAL
int
mqvpn_client_test_notify_conn_closed(mqvpn_client_t *c)
{
    if (!c || !c->conn) return -1;
    cli_notify_conn_closed(c, c->conn);
    return 0;
}

MQVPN_INTERNAL
int
mqvpn_client_test_conn_tunnel_ok(const mqvpn_client_t *c)
{
    if (!c || !c->conn) return -1;
    return c->conn->tunnel_ok;
}

MQVPN_INTERNAL
int
mqvpn_client_test_set_shutting_down(mqvpn_client_t *c, int v)
{
    if (!c) return -1;
    c->shutting_down = v;
    return 0;
}

/* Test-only: drive the real CONNECT-IP response-header scan
 * (cli_connect_ip_scan_headers) on the attached test conn with a fabricated
 * header section of n (name, value) pairs. The xqc_http_headers_t is built
 * here so tests don't need xquic types. */
MQVPN_INTERNAL
int
mqvpn_client_test_scan_headers(mqvpn_client_t *c, const char **names, const char **values,
                               int n)
{
    enum { SCAN_MAX = 8 };
    xqc_http_header_t hs[SCAN_MAX];

    if (!c || !c->conn || !names || !values || n < 0 || n > SCAN_MAX) return -1;
    memset(hs, 0, sizeof(hs));
    for (int i = 0; i < n; i++) {
        hs[i].name.iov_base = (void *)names[i];
        hs[i].name.iov_len = strlen(names[i]);
        hs[i].value.iov_base = (void *)values[i];
        hs[i].value.iov_len = strlen(values[i]);
    }
    xqc_http_headers_t hdrs = {0};
    hdrs.headers = hs;
    hdrs.count = (size_t)n;
    hdrs.capacity = SCAN_MAX;
    cli_connect_ip_scan_headers(c->conn, &hdrs);
    return 0;
}

#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
MQVPN_INTERNAL
void
mqvpn_client_test_tcp_note_status(mqvpn_client_t *c, int status)
{
    if (c && c->conn) cli_connect_tcp_note_status(c, c->conn, status);
}

MQVPN_INTERNAL
int
mqvpn_client_test_conn_tcp_refused(const mqvpn_client_t *c)
{
    if (!c || !c->conn) return -1;
    return c->conn->tcp_lane_refused;
}
#endif

MQVPN_INTERNAL
int
mqvpn_client_test_conn_peer_reorder(const mqvpn_client_t *c)
{
    if (!c || !c->conn) return -1;
    return c->conn->tx.peer_reorder_supported;
}

MQVPN_INTERNAL
int
mqvpn_client_test_set_dedup_advertised(mqvpn_client_t *c, int v)
{
    if (!c || !c->conn) return -1;
    c->conn->dedup_advertised = v;
    return 0;
}

MQVPN_INTERNAL
int
mqvpn_client_test_conn_peer_dedup(const mqvpn_client_t *c)
{
    if (!c || !c->conn) return -1;
    return c->conn->peer_dedup_supported;
}

MQVPN_INTERNAL
int
mqvpn_client_test_conn_peer_sched(mqvpn_client_t *c, int *out_sched)
{
    if (!c || !c->conn) return -1;
    if (out_sched) *out_sched = c->conn->peer_sched;
    return c->conn->has_peer_sched;
}

MQVPN_INTERNAL
int
mqvpn_client_test_conn_addr_list_agreed(const mqvpn_client_t *c)
{
    return c && c->conn ? c->conn->addr_list_agreed : 0;
}

MQVPN_INTERNAL
int
mqvpn_client_test_conn_addr_list(const mqvpn_client_t *c, mqvpn_addr_list_t *out)
{
    if (!c || !c->conn || !c->conn->addr_list_agreed || !c->conn->addr_assigned)
        return -1;
    *out = c->conn->addr_list;
    return 0;
}

MQVPN_INTERNAL
int
mqvpn_client_test_conn_has_lane(const mqvpn_client_t *c)
{
#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
    return c && c->conn && c->conn->tcp_lane ? 1 : 0;
#else
    (void)c;
    return 0;
#endif
}

MQVPN_INTERNAL
void
mqvpn_client_test_set_hold_extra_paths(mqvpn_client_t *c, int v)
{
    c->hold_extra_paths = v;
}

MQVPN_INTERNAL
int
mqvpn_client_test_hold_extra_paths(mqvpn_client_t *c)
{
    return c->hold_extra_paths;
}

/* Test-only: drive the real CONNECT-IP final-close handling
 * (cli_connect_ip_on_request_close) on the attached test conn. */
MQVPN_INTERNAL
int
mqvpn_client_test_request_close_connect_ip(mqvpn_client_t *c)
{
    if (!c || !c->conn) return -1;
    cli_connect_ip_on_request_close(c->conn);
    return 0;
}

MQVPN_INTERNAL
uint64_t
mqvpn_client_test_get_handshake_started_us(const mqvpn_client_t *c)
{
    if (!c) return 0;
    return c->handshake_started_us;
}

MQVPN_INTERNAL
int
mqvpn_client_test_set_handshake_started_us(mqvpn_client_t *c, uint64_t us)
{
    if (!c) return -1;
    c->handshake_started_us = us;
    return 0;
}

MQVPN_INTERNAL
int
mqvpn_client_test_handshake_stalled(const mqvpn_client_t *c, uint64_t now_us)
{
    if (!c) return -1;
    return client_handshake_stalled(c, now_us) ? 1 : 0;
}

MQVPN_INTERNAL
int
mqvpn_client_test_force_state(mqvpn_client_t *c, mqvpn_client_state_t s)
{
    if (!c) return -1;
    client_set_state(c, s);
    return 0;
}

/* Test-only: set ESTABLISHED and multipath_ready directly (bypassing the
 * transition table), which enables the path timers in
 * mqvpn_client_get_interest, without a handshake. */
MQVPN_INTERNAL
int
mqvpn_client_test_force_established(mqvpn_client_t *c)
{
    if (!c) return -1;
    c->state = MQVPN_STATE_ESTABLISHED;
    c->multipath_ready = 1;
    return 0;
}

/* Test-only: close the connection in xquic without disconnect()'s bookkeeping,
 * so it ends as a transport death does (cli_conn_destroy, reconnect if
 * enabled). Tests cannot wait for the 120 s idle timeout. */
MQVPN_INTERNAL
int
mqvpn_client_test_kill_conn(mqvpn_client_t *c)
{
    if (!c || !c->conn || !c->engine) return -1;
    xqc_conn_close(c->engine, &c->conn->cid);
    xqc_engine_main_logic(c->engine);
    return 0;
}

/* Test-only: the current connection's datagram queue. _set_dgram_fq(c, 0)
 * frees it, so a test can reach the backpressure stop a full xquic send queue
 * takes without one; _set_dgram_fq(c, 1) gives a test connection one.
 * _dgram_fq_dropped: packets the queue dropped, -1 without a queue. */
MQVPN_INTERNAL
int
mqvpn_client_test_set_dgram_fq(mqvpn_client_t *c, int on)
{
    if (!c || !c->conn) return -1;
    mqvpn_dgram_fq_free(c->conn->tx.dgram_fq);
    c->conn->tx.dgram_fq =
        on ? mqvpn_dgram_fq_new(MQVPN_DGRAM_FQ_MAX_BYTES, MQVPN_DGRAM_FQ_MAX_WAIT_US,
                                MQVPN_DGRAM_FQ_QUANTUM)
           : NULL;
    return on && !c->conn->tx.dgram_fq ? -1 : 0;
}

/* Test-only: closes the CONNECT-IP stream, the H3 connection stays open. */
MQVPN_INTERNAL
int
mqvpn_client_test_close_tunnel_stream(mqvpn_client_t *c)
{
    if (!c || !c->conn || !c->conn->masque_request) return -1;
    return xqc_h3_request_close(c->conn->masque_request);
}

MQVPN_INTERNAL
int64_t
mqvpn_client_test_dgram_fq_dropped(const mqvpn_client_t *c)
{
    if (!c || !c->conn || !c->conn->tx.dgram_fq) return -1;
    return (int64_t)mqvpn_dgram_fq_dropped(c->conn->tx.dgram_fq);
}

/* Test-only: the armed reconnect deadline (0 = disarmed). */
MQVPN_INTERNAL
uint64_t
mqvpn_client_test_get_reconnect_scheduled_us(const mqvpn_client_t *c)
{
    return c ? c->reconnect_scheduled_us : 0;
}

/* Test-only: seed next_wake_us (normally set by cb_set_event_timer), the wake
 * mqvpn_client_get_interest starts from. */
MQVPN_INTERNAL
int
mqvpn_client_test_set_next_wake_us(mqvpn_client_t *c, uint64_t us)
{
    if (!c) return -1;
    c->next_wake_us = us;
    return 0;
}

static int
client_validate_new_args(const mqvpn_config_t *cfg, const mqvpn_client_callbacks_t *cbs)
{
    if (!cfg || !cbs) return 0;
    if (cbs->abi_version != MQVPN_CALLBACKS_ABI_VERSION) return 0;
    if (!cbs->tun_output || !cbs->tunnel_config_ready) return 0;
    return 1;
}

static void
client_init_handle(mqvpn_client_t *c, const mqvpn_config_t *cfg,
                   const mqvpn_client_callbacks_t *cbs, void *user_ctx)
{
    memcpy(&c->config, cfg, sizeof(*cfg));
    /* Copy only the caller's struct_size: fields an older platform lacks stay
     * NULL (c is calloc'd), i.e. unset. */
    size_t cbs_size = (cbs->struct_size && cbs->struct_size < sizeof(*cbs))
                          ? cbs->struct_size
                          : sizeof(*cbs);
    memcpy(&c->cbs, cbs, cbs_size);
    c->user_ctx = user_ctx; // lgtm[cpp/stack-address-escape]
    c->log_level = cfg->log_level;
    c->state = MQVPN_STATE_IDLE;
    c->next_path_handle = 1;
    mqvpn_ptb_bucket_init(&c->ptb_bucket);
}

static void
client_destroy_engine(mqvpn_client_t *c)
{
    if (!c) return;
    if (c->engine) {
        xqc_engine_destroy(c->engine);
        c->engine = NULL;
    }
    if (c->xqc_clock_held) {
        mqvpn_xqc_clock_release();
        c->xqc_clock_held = 0;
    }
}

/* Finalise a slot's transport once: add ops.get_stats to the retired totals,
 * then ops.release. Closes nothing; the platform owns the socket. The FSM sets
 * transport_released (destroy leaves it). */
static void
client_finalize_transport(mqvpn_client_t *c, path_entry_t *p)
{
    /* Clear the slot before calling out, so a (buggy) re-entrant transport
     * callback cannot release it twice. */
    mqvpn_path_ops_t ops = p->ops;
    void *ctx = p->transport_ctx;
    memset(&p->ops, 0, sizeof(p->ops)); /* send == NULL: nothing installed */
    p->transport_ctx = NULL;

    mqvpn_transport_stats_t st = {0};
    if (ops.get_stats && ops.get_stats(ctx, &st) == MQVPN_OK) {
        c->retired_tx_sends += st.tx_sends;
        c->retired_tx_datagrams += st.tx_datagrams;
    }
    if (ops.release) ops.release(ctx);
}

/* Copy a caller's ops table, taking each optional pointer only when its
 * struct_size covers the whole field (a prefix memcpy could yield half a
 * pointer). The caller validates `send`. */
static void
client_copy_path_ops(mqvpn_path_ops_t *dst, const mqvpn_path_ops_t *src)
{
    memset(dst, 0, sizeof(*dst));
    dst->struct_size = sizeof(*dst);
    dst->send = src->send;
    if (src->struct_size >=
        offsetof(mqvpn_path_ops_t, get_stats) + sizeof(src->get_stats))
        dst->get_stats = src->get_stats;
    if (src->struct_size >= offsetof(mqvpn_path_ops_t, release) + sizeof(src->release))
        dst->release = src->release;
}

/* Public udp_tx_* view: retired totals + every live ctx's cumulative snapshot. */
static void
client_tx_totals(const mqvpn_client_t *c, uint64_t *sends, uint64_t *datagrams)
{
    uint64_t s = c->retired_tx_sends, d = c->retired_tx_datagrams;
    for (int i = 0; i < c->n_paths; i++) {
        const path_entry_t *p = &c->paths[i];
        if (p->transport_released || !p->ops.get_stats) continue;
        mqvpn_transport_stats_t st = {0};
        if (p->ops.get_stats(p->transport_ctx, &st) == MQVPN_OK) {
            s += st.tx_sends;
            d += st.tx_datagrams;
        }
    }
    *sends = s;
    *datagrams = d;
}

static void
client_reset_path_runtime(mqvpn_client_t *c, path_entry_t *p)
{
    /* Before reconnect: drop xquic-side state and fall back to PENDING
     * (path_on_conn_reset). */

    /* not a lifecycle field: cleared here so the next stuck-PENDING can warn */
    p->last_residence_warn_at_us = 0;

    path_event_ctx_t ctx = {.now_us = client_now_us(c)};
    path_on_event(c, p, PATH_EVENT_CONN_RESET, &ctx);
}

/* After a drop or remove between connections: xquic holds no path then, and
 * no removal will come to let the released slot be reused before the retry. */
static void
client_forget_dead_conn_path(mqvpn_client_t *c, path_entry_t *p)
{
    if (!c->conn) client_reset_path_runtime(c, p);
}

static void
client_reset_paths_for_reconnect(mqvpn_client_t *c)
{
    c->multipath_ready = 0;
    c->wait_path_id_mask = 0;
    c->hold_extra_paths = 0;
    for (int i = 0; i < c->n_paths; i++) {
        client_reset_path_runtime(c, &c->paths[i]);
    }
    /* Try the next configured path next time so a dead first path
     * (e.g. interface up but no upstream connectivity) doesn't trap us. */
    c->primary_path_idx = client_next_primary_idx(c, c->primary_path_idx);
}

static int
client_reconnect_delay_sec(const mqvpn_client_t *c)
{
    int base = c->config.reconnect_interval_sec;
    if (!mqvpn_reconnect_interval_ok(base)) base = MQVPN_RECONNECT_INTERVAL_SEC_DEFAULT;

    int delay = base;
    for (int i = 0; i < c->reconnect_delay_steps && delay < RECONNECT_BACKOFF_MAX_SEC;
         i++)
        delay *= 2;
    if (delay > RECONNECT_BACKOFF_MAX_SEC) delay = RECONNECT_BACKOFF_MAX_SEC;
    return delay;
}

/* Make the list's current address the one the client dials. The hybrid
 * classifier keeps TCP to it RAW (client_server_addr in classifier.h). */
static void
client_apply_server_addr(mqvpn_client_t *c)
{
    const struct sockaddr_storage *cur = mqvpn_server_addrs_current(&c->server_addrs);
    if (!cur) return;
    c->server_addr = *cur;
    c->server_addrlen = mqvpn_server_addr_len(cur);

    if (cur->ss_family == AF_INET) {
        mqvpn_dialed_server_learn(
            4, (const uint8_t *)&((const struct sockaddr_in *)cur)->sin_addr,
            c->config.hybrid.client_server_addr);
    } else {
        mqvpn_dialed_server_learn(
            6, (const uint8_t *)&((const struct sockaddr_in6 *)cur)->sin6_addr,
            c->config.hybrid.client_server_addr);
    }
}

/* The path the next retry starts its handshake on. A closed one counts: the
 * reset before a retry returns each attached path to PENDING. */
static int
client_next_dial_path(const mqvpn_client_t *c)
{
    for (int k = 1; k <= c->n_paths; k++) {
        int i = (c->primary_path_idx + k) % c->n_paths;
        if (c->paths[i].transport_attached) return i;
    }
    return -1;
}

/* The connection attempt (or the tunnel) ended: the next one goes to the
 * next server address, after the delay returned. */
static int
client_arm_reconnect_timer(mqvpn_client_t *c)
{
    int delay = client_reconnect_delay_sec(c);
    c->reconnect_attempts++;
    /* One step per pass over the server's addresses: with one address that
     * is every attempt. A list of another size changes the pass under way
     * only. */
    if (++c->reconnect_pass_attempts >= c->server_addrs.n) {
        c->reconnect_pass_attempts = 0;
        c->reconnect_delay_steps++;
    }
    c->reconnect_scheduled_us = client_now_us(c) + (uint64_t)delay * 1000000;
    mqvpn_server_addrs_next(&c->server_addrs, client_next_dial_path(c));
    client_apply_server_addr(c);
    if (c->server_addrs.n > 1) {
        char ip[INET6_ADDRSTRLEN] = "?";
        if (c->server_addr.ss_family == AF_INET)
            inet_ntop(AF_INET, &((struct sockaddr_in *)&c->server_addr)->sin_addr, ip,
                      sizeof(ip));
        else
            inet_ntop(AF_INET6, &((struct sockaddr_in6 *)&c->server_addr)->sin6_addr, ip,
                      sizeof(ip));
        LOG_I(c, "next attempt goes to server address %s (of %d)", ip, c->server_addrs.n);
    }
    return delay;
}

/* Ask the platform to get ready for the armed retry, which then waits for
 * mqvpn_client_connect_ready(). Call it last: the callback may answer, or
 * disconnect, before it returns. */
static void
client_request_prepare(mqvpn_client_t *c)
{
    if (!c->cbs.prepare_connect) return;
    /* a reconnect_scheduled callback may have disconnected */
    if (c->state != MQVPN_STATE_RECONNECTING || c->reconnect_scheduled_us == 0) return;
    c->prepare_pending = 1;
    c->cbs.prepare_connect(c->user_ctx);
}

/* ================================================================
 *  xquic engine callbacks
 * ================================================================ */

static void
cb_set_event_timer(xqc_usec_t wake_after, void *user_data)
{
    mqvpn_client_t *c = (mqvpn_client_t *)user_data;
    c->next_wake_us = wake_after;
}

static void
cb_xqc_log_write(xqc_log_level_t lvl, const void *buf, size_t size, void *user_data)
{
    mqvpn_client_t *c = (mqvpn_client_t *)user_data;
    if (!c->cbs.log) return;

    /* xquic → mqvpn severity. Not the inverse of mqvpn_xqc_log_level, which
     * maps INFO to xquic WARN to cut per-packet noise [DD §5]: an xquic
     * warning is shown as a warning. */
    mqvpn_log_level_t ml;
    switch (lvl) {
    case XQC_LOG_REPORT:
    case XQC_LOG_FATAL:
    case XQC_LOG_ERROR: ml = MQVPN_LOG_ERROR; break;
    case XQC_LOG_WARN: ml = MQVPN_LOG_WARN; break;
    case XQC_LOG_STATS:
    case XQC_LOG_INFO: ml = MQVPN_LOG_INFO; break;
    case XQC_LOG_DEBUG:
    default: ml = MQVPN_LOG_DEBUG; break;
    }

    /* Early filter: skip snprintf for messages below configured level */
    if (ml < c->log_level) return;

    char msg[512];
    snprintf(msg, sizeof(msg), "[xquic] %.*s", (int)size, (const char *)buf);
    /* xquic logs these at ERROR for every failed send, EAGAIN included;
     * path_transport_send reports send failures itself, rate-limited. */
    if (strstr(msg, "|error send mmsg|") || strstr(msg, "|write_socket error|")) return;
    c->cbs.log(ml, msg, c->user_ctx);
}

/* ─── UDP write callback (xquic → network) ─── */

/* Return code for a send the slot's transport reported as failed.
 * XQC_SOCKET_ERROR makes xquic close the whole connection once it is down to
 * its last active path, and a send error is not proof of path death: the
 * platform monitors decide that by detaching the path. So while any path is
 * attached, the failure becomes EAGAIN, even for that path alone. On macOS,
 * IP_BOUND_IF checks the shared routing tree, so while routes are rebuilt
 * after a failover elsewhere, sends on a healthy path fail for a moment; an
 * error would force a full reconnect with a new tunnel IP.
 *
 * A connection we closed to move on (close_requested: a watchdog, an unusable
 * CONNECT-IP response) ends on a failed send instead: as EAGAIN its
 * CONNECTION_CLOSE would wait, and from alibaba/xquic#1307 xquic keeps such a
 * connection until its 120 s idle timeout (RFC 9000 §10.2: closing starts once
 * CONNECTION_CLOSE is sent). disconnect() does not set it: it reaches CLOSED at
 * once. */
static ssize_t
path_send_dead_retcode(const cli_conn_t *conn)
{
    if (conn->close_requested) return XQC_SOCKET_ERROR;
    return (first_active_idx(conn->client) >= 0) ? XQC_SOCKET_EAGAIN : XQC_SOCKET_ERROR;
}

/* A failing path is offered every burst xquic sends (it gets EAGAIN from
 * path_send_dead_retcode and retries), so its failures are reported at most
 * once per interval, with the count of those not reported. */
#define PATH_SEND_FAIL_LOG_INTERVAL_US (10 * 1000000ULL)

static int
path_send_failed(path_entry_t *p)
{
    /* on a path still coming up, the reason it does not; once up, not one */
    if (p->status == MQVPN_PATH_PENDING) p->fail = MQVPN_PATH_FAIL_SEND;
    return MQVPN_TX_FAILED;
}

/* Offer n datagrams to an attached slot's transport. A 0 return (contract
 * violation) counts as MQVPN_TX_FAILED; failures are logged at a bounded rate;
 * bytes_tx counts the accepted prefix. Callers must map the result for xquic:
 * MQVPN_TX_WOULD_BLOCK / MQVPN_TX_FAILED (-1 / -2) equal XQC_SOCKET_ERROR /
 * XQC_SOCKET_EAGAIN with the meanings swapped. */
static int
path_transport_send(mqvpn_client_t *c, path_entry_t *p, const mqvpn_datagram_t *bufs,
                    unsigned n, const struct sockaddr *peer, socklen_t peerlen)
{
    int k = p->ops.send(p->transport_ctx, bufs, n, peer, peerlen);
    if (k == 0) {
        if (!c->tx_zero_return_logged) {
            c->tx_zero_return_logged = 1;
            LOG_W(c,
                  "transport: send returned 0 (contract violation), treating as FAILED");
        }
        k = MQVPN_TX_FAILED;
    }
    if (k == MQVPN_TX_WOULD_BLOCK) return k;
    if (k < 0) {
        uint64_t now = client_now_us(c);
        if (p->send_fail_log_at_us == 0 ||
            now - p->send_fail_log_at_us >= PATH_SEND_FAIL_LOG_INTERVAL_US) {
            int idx = (int)(p - c->paths);
            if (p->send_fail_unlogged)
                LOG_E(c, "path[%d] (%s): send failed (%u more since the last report)",
                      idx, p->name, p->send_fail_unlogged);
            else
                LOG_E(c, "path[%d] (%s): send failed", idx, p->name);
            p->send_fail_log_at_us = now;
            p->send_fail_unlogged = 0;
        } else {
            p->send_fail_unlogged++;
        }
        return path_send_failed(p);
    }
    if ((unsigned)k > n) k = (int)n; /* defensive: never trust more than offered */
    uint64_t bytes = 0;
    for (int i = 0; i < k; i++)
        bytes += bufs[i].len;
    c->bytes_tx += bytes;
    p->bytes_tx += bytes;
    return k;
}

/* Non-path-aware send, unreachable on the client: xquic calls it only without
 * write_socket_ex, which init_xquic_engine always registers (xquic needs it for
 * NAT-rebinding path challenges). Its slot choice matches the fallback of
 * get_path_entry_for_send. */
static ssize_t
cb_write_socket(const unsigned char *buf, size_t size, const struct sockaddr *peer,
                socklen_t peerlen, void *conn_user_data)
{
    cli_conn_t *conn = (cli_conn_t *)conn_user_data;
    mqvpn_client_t *c = conn->client;
    int idx;
    int pidx = c->primary_path_idx;
    if (pidx < c->n_paths && c->paths[pidx].transport_attached)
        idx = pidx;
    else
        idx = first_active_idx(c);
    if (idx < 0) return XQC_SOCKET_ERROR; /* no transport at all */

    mqvpn_datagram_t d = {buf, size};
    int k = path_transport_send(c, &c->paths[idx], &d, 1, peer, peerlen);
    if (k >= 1) return (ssize_t)size;
    if (k == MQVPN_TX_WOULD_BLOCK) return XQC_SOCKET_EAGAIN;
    return path_send_dead_retcode(conn);
}

static ssize_t
cb_write_socket_ex(uint64_t path_id, const unsigned char *buf, size_t size,
                   const struct sockaddr *peer, socklen_t peerlen, void *conn_user_data)
{
    cli_conn_t *conn = (cli_conn_t *)conn_user_data;
    mqvpn_client_t *c = conn->client;
    path_entry_t *p = get_path_entry_for_send(c, path_id);
    /* a dropped slot is refused, not replaced (see get_path_entry_for_send) */
    if (!p || !p->transport_attached) return path_send_dead_retcode(conn);

    mqvpn_datagram_t d = {buf, size};
    int k = path_transport_send(c, p, &d, 1, peer, peerlen);
    if (k >= 1) return (ssize_t)size;
    if (k == MQVPN_TX_WOULD_BLOCK) return XQC_SOCKET_EAGAIN;
    return path_send_dead_retcode(conn);
}

#if defined(__linux__)
/* Batched send: xquic hands one path's burst (<= XQC_MAX_SEND_MSG_ONCE); the
 * transport picks GSO, sendmmsg or single sends and reports the accepted
 * prefix. Returns a datagram count, not bytes: xquic's header doc says bytes,
 * but xqc_send_burst dequeues that many packets. The single-datagram
 * callbacks return bytes. */
static ssize_t
cb_write_mmsg_ex(uint64_t path_id, const struct iovec *msg_iov, unsigned int vlen,
                 const struct sockaddr *peer, socklen_t peerlen, void *conn_user_data)
{
    cli_conn_t *conn = (cli_conn_t *)conn_user_data;
    mqvpn_client_t *c = conn->client;
    path_entry_t *p = get_path_entry_for_send(c, path_id);
    if (!p || !p->transport_attached) return path_send_dead_retcode(conn);
    if (vlen == 0) return 0;
    if (vlen > XQC_MAX_SEND_MSG_ONCE) vlen = XQC_MAX_SEND_MSG_ONCE;

    mqvpn_datagram_t bufs[XQC_MAX_SEND_MSG_ONCE];
    for (unsigned int i = 0; i < vlen; i++) {
        bufs[i].data = (const uint8_t *)msg_iov[i].iov_base;
        bufs[i].len = msg_iov[i].iov_len;
    }
    int k = path_transport_send(c, p, bufs, vlen, peer, peerlen);
    if (k >= 1) return (ssize_t)k;
    if (k == MQVPN_TX_WOULD_BLOCK) return XQC_SOCKET_EAGAIN;
    return path_send_dead_retcode(conn);
}
#endif

/* ─── TLS callbacks ─── */

/* The name the server certificate must match (SNI and the verifier): the TLS
 * server name, or the server host when unset. */
static const char *
cli_effective_sni(const mqvpn_config_t *cfg)
{
    return cfg->tls_server_name[0] ? cfg->tls_server_name : cfg->server_host;
}

/* A rejected server certificate (platform verifier or library): log it and
 * fire tunnel_closed(MQVPN_ERR_TLS) now, not a plain close after the 3-PTO
 * drain; tunnel_notified suppresses the later close notify. Runs inside
 * xqc_engine_main_logic, so the handler must not re-enter libmqvpn. */
static void
cli_report_cert_rejected(cli_conn_t *conn)
{
    LOG_E(conn->client, "TLS certificate verification failed");
    cli_signal_connect_fail(conn, MQVPN_ERR_TLS, 0);
}

int
mqvpn_client_cert_verify_flags(const mqvpn_config_t *cfg)
{
    if (cfg->insecure) return XQC_TLS_CERT_FLAG_ALLOW_SELF_SIGNED;
    if (cfg->has_server_pin || cfg->cert_verify_fn)
        return XQC_TLS_CERT_FLAG_NEED_VERIFY | XQC_TLS_CERT_FLAG_APP_VERIFY;
    return XQC_TLS_CERT_FLAG_NEED_VERIFY;
}

int
mqvpn_client_cert_check(const mqvpn_config_t *cfg, const unsigned char *const certs[],
                        const size_t cert_len[], size_t n_certs, const char *hostname)
{
    if (cfg->has_server_pin) {
        /* The pin is the only judge: every failure below rejects, never
         * falls through to the verifier. */
        uint8_t got[MQVPN_PIN_LEN];
        if (n_certs == 0 || !certs || !cert_len || !certs[0]) return -1;
        if (mqvpn_pin_from_cert_der(certs[0], cert_len[0], got) != 0) return -1;
        return mqvpn_auth_ct_compare((const char *)got, MQVPN_PIN_LEN,
                                     (const char *)cfg->server_pin, MQVPN_PIN_LEN) == 0
                   ? 0
                   : -1;
    }
    if (!cfg->cert_verify_fn) return -1;
    return cfg->cert_verify_fn(certs, cert_len, n_certs, hostname,
                               cfg->cert_verify_ctx) == 0
               ? 0
               : -1;
}

/* The chain the server presented (leaf first, DER). With a pin or a verifier
 * (APP_VERIFY) this runs on every handshake and is the only judge. Without
 * either, xquic sends only an unknown issuer (X509 error 20) here, and
 * cb_cert_verify_failed reports the rejection. Never reached under insecure. */
static int
cb_cert_verify(const unsigned char *certs[], const size_t cert_len[], size_t certs_len,
               void *conn_user_data)
{
    cli_conn_t *conn = (cli_conn_t *)conn_user_data;
    const mqvpn_config_t *cfg = &conn->client->config;

    if (mqvpn_client_cert_check(cfg, certs, cert_len, certs_len,
                                cli_effective_sni(cfg)) == 0)
        return 0;
    /* no pin and no verifier: cb_cert_verify_failed reports it */
    if (cfg->has_server_pin || cfg->cert_verify_fn) cli_report_cert_rejected(conn);
    return -1;
}

/* xquic's library-side verification (no verifier) rejected the server
 * certificate: self-signed, unknown issuer, expired, hostname mismatch. Notify
 * only, once per handshake; never under APP_VERIFY (cb_cert_verify reported
 * that) nor under insecure. */
static void
cb_cert_verify_failed(int x509_err, void *conn_user_data)
{
    (void)x509_err; /* the public reason is TLS whichever X509 error it was */
    cli_report_cert_rejected((cli_conn_t *)conn_user_data);
}

static void
cb_save_token(const unsigned char *t, unsigned tl, void *u)
{
    (void)t;
    (void)tl;
    (void)u;
}
static void
cb_save_session(const char *d, size_t dl, void *u)
{
    (void)d;
    (void)dl;
    (void)u;
}
static void
cb_save_tp(const char *d, size_t dl, void *u)
{
    (void)d;
    (void)dl;
    (void)u;
}

/* ─── H3 connection callbacks ─── */

static int cli_masque_start_tunnel(cli_conn_t *conn);

static int
cb_h3_conn_create(xqc_h3_conn_t *h3_conn, const xqc_cid_t *cid, void *user_data)
{
    (void)cid;
    cli_conn_t *conn = (cli_conn_t *)user_data;
    conn->tx.h3_conn = h3_conn;
    conn->tx.dgram_mss = xqc_h3_ext_datagram_get_mss(h3_conn);
    return 0;
}

static void
cb_h3_conn_handshake_finished(xqc_h3_conn_t *h3_conn, void *user_data)
{
    cli_conn_t *conn = (cli_conn_t *)user_data;
    conn->tx.dgram_mss = xqc_h3_ext_datagram_get_mss(h3_conn);
    LOG_I(conn->client, "handshake finished (dgram_mss=%zu)", conn->tx.dgram_mss);
    client_set_state(conn->client, MQVPN_STATE_AUTHENTICATING);
    cli_masque_start_tunnel(conn);
}

/* 401 and 403 are auth failures (RFC 9110 §15.5.2, §15.5.4). The server also
 * sends 403 when it is full, so that shows as AUTH too. */
static mqvpn_error_t
cli_classify_status(int status)
{
    switch (status) {
    case 401:
    case 403: return MQVPN_ERR_AUTH;
    default: return MQVPN_ERR_PROTOCOL; /* incl. status 0 = no headers seen */
    }
}

/* Fire tunnel_closed(reason) once per conn for a pre-establishment failure: a
 * non-200 CONNECT-IP status, the tunnel stream closing before 200, or a
 * rejected server certificate. Notifies only, does not abort the request (iOS
 * turns it into a startTunnel throw). A TLS reason also stops
 * cb_h3_conn_close from reconnecting. */
static void
cli_signal_connect_fail(cli_conn_t *conn, mqvpn_error_t reason, int status_for_log)
{
    mqvpn_client_t *c = conn->client;
    if (conn->tunnel_notified) return; /* once (calloc-zeroed at conn start) */
    assert(!conn->tunnel_ok);          /* every caller gates on !tunnel_ok / non-200 */
    conn->tunnel_notified = 1;
    conn->notified_reason = reason;
    /* e2e marker (scripts/ci_e2e/test_multiclient.sh). A TLS rejection sent no
     * request and cli_report_cert_rejected has logged it. */
    if (reason != MQVPN_ERR_TLS)
        LOG_W(c, "CONNECT-IP request failed (status=%d) → tunnel_closed(%d)",
              status_for_log, (int)reason);
    if (c->cbs.tunnel_closed) c->cbs.tunnel_closed(reason, c->user_ctx);
}

/* cb_h3_conn_close's platform notification, split out so tests need no live
 * xqc_h3_conn_t. Do not test tunnel_ok: xquic closes the streams first, so
 * cb_request_close has already cleared it. */
static void
cli_notify_conn_closed(mqvpn_client_t *c, cli_conn_t *conn)
{
    if (c->cbs.tunnel_closed && !conn->tunnel_notified)
        c->cbs.tunnel_closed(MQVPN_ERR_CLOSED, c->user_ctx);
}

/* xquic refuses sends on a closing connection but keeps it for 3×PTO: stop
 * feeding it the TUN now, not at teardown. */
static xqc_int_t
cb_conn_closing(xqc_connection_t *xconn, const xqc_cid_t *cid, xqc_int_t err_code,
                void *conn_user_data)
{
    (void)xconn;
    (void)cid;
    (void)err_code;
    ((cli_conn_t *)conn_user_data)->closing = 1;
    return XQC_OK;
}

static int
cb_h3_conn_close(xqc_h3_conn_t *h3_conn, const xqc_cid_t *cid, void *user_data)
{
    (void)h3_conn;
    (void)cid;
    cli_conn_t *conn = (cli_conn_t *)user_data;
    mqvpn_client_t *c = conn->client;

    int err = xqc_h3_conn_get_errno(h3_conn);
    /* Grepped by scripts/ci_transport_smoke.py (VN_REACTION): reword it there too. */
    LOG_I(c, "connection closed (errno=%d)", err);

    /* Notify platform (skip if a pre-establishment failure already fired). */
    cli_notify_conn_closed(c, conn);

    /* the same server would present the same certificate on every retry */
    int cert_rejected = conn->tunnel_notified && conn->notified_reason == MQVPN_ERR_TLS;
    cli_conn_destroy(c);

    if (!c->shutting_down && c->config.reconnect_enable && !cert_rejected) {
        int delay = client_arm_reconnect_timer(c);
        LOG_I(c, "reconnecting in %d seconds (attempt %d)...", delay,
              c->reconnect_attempts);
        client_set_state(c, MQVPN_STATE_RECONNECTING);
        if (c->cbs.reconnect_scheduled) c->cbs.reconnect_scheduled(delay, c->user_ctx);
        client_request_prepare(c);
        return 0;
    }

    client_set_state(c, MQVPN_STATE_CLOSED);
    return 0;
}

/* ─── MASQUE tunnel start ─── */

/* Append `authorization: Bearer <auth_key>` when configured. auth_buf is
 * caller-owned and must stay live until xqc_h3_request_send_headers (the
 * header only holds an iovec into it). Returns the new header count. Shared
 * by cli_masque_start_tunnel and cli_tcp_lane_open_stream. */
static int
cli_append_auth_header(const mqvpn_client_t *c, xqc_http_header_t *hdrs, int hdr_count,
                       char *auth_buf, size_t auth_buf_len)
{
    if (c->config.auth_key[0] == '\0') return hdr_count;
    snprintf(auth_buf, auth_buf_len, "Bearer %s", c->config.auth_key);
    hdrs[hdr_count].name = (struct iovec){.iov_base = "authorization", .iov_len = 13};
    hdrs[hdr_count].value =
        (struct iovec){.iov_base = auth_buf, .iov_len = strlen(auth_buf)};
    hdrs[hdr_count].flags = 0;
    return hdr_count + 1;
}

static int
cli_masque_start_tunnel(cli_conn_t *conn)
{
    mqvpn_client_t *c = conn->client;
    cli_stream_t *stream = calloc(1, sizeof(*stream));
    if (!stream) return -1;
    stream->conn = conn;
    stream->role = CLI_STREAM_ROLE_CONNECT_IP;

    xqc_h3_request_t *req = xqc_h3_request_create(c->engine, &conn->cid, NULL, stream);
    if (!req) {
        LOG_E(c, "xqc_h3_request_create failed");
        free(stream);
        return -1;
    }
    stream->h3_request = req;
    conn->masque_request = req;

    char authority[280];
    snprintf(authority, sizeof(authority), "%s:%d", c->config.server_host,
             c->config.server_port);

    char auth_value[300];

    xqc_http_header_t hdrs[11] = {
        {.name = {.iov_base = ":method", .iov_len = 7},
         .value = {.iov_base = "CONNECT", .iov_len = 7},
         .flags = 0},
        {.name = {.iov_base = ":protocol", .iov_len = 9},
         .value = {.iov_base = "connect-ip", .iov_len = 10},
         .flags = 0},
        {.name = {.iov_base = ":scheme", .iov_len = 7},
         .value = {.iov_base = "https", .iov_len = 5},
         .flags = 0},
        {.name = {.iov_base = ":authority", .iov_len = 10},
         .value = {.iov_base = authority, .iov_len = strlen(authority)},
         .flags = 0},
        {.name = {.iov_base = ":path", .iov_len = 5},
         .value = {.iov_base = "/.well-known/masque/ip/*/*/", .iov_len = 27},
         .flags = 0},
        {.name = {.iov_base = "capsule-protocol", .iov_len = 16},
         .value = {.iov_base = "?1", .iov_len = 2},
         .flags = 0},
    };
    const int hdr_cap = sizeof(hdrs) / sizeof(hdrs[0]);
    int hdr_count = 6;
    hdr_count =
        cli_append_auth_header(c, hdrs, hdr_count, auth_value, sizeof(auth_value));
    /* Advertise reorder only with a live RX engine: otherwise the server would
     * stamp packets we then drop. */
    if (mqvpn_reorder_should_advertise(c->config.reorder.mode, conn->reorder_rx)) {
        hdrs[hdr_count].name =
            (struct iovec){.iov_base = MQVPN_REORDER_HDR_NAME,
                           .iov_len = sizeof(MQVPN_REORDER_HDR_NAME) - 1};
        hdrs[hdr_count].value =
            (struct iovec){.iov_base = MQVPN_REORDER_HDR_VALUE,
                           .iov_len = sizeof(MQVPN_REORDER_HDR_VALUE) - 1};
        hdrs[hdr_count].flags = 0;
        hdr_count++;
    }
    /* Advertise dedup only when this client sends redundant copies. */
    conn->dedup_advertised =
        c->config.redundant && c->config.redundant_dedup && conn->tx.redundant_tx != NULL;
    if (conn->dedup_advertised) {
        hdrs[hdr_count].name =
            (struct iovec){.iov_base = MQVPN_DEDUP_HDR_NAME,
                           .iov_len = sizeof(MQVPN_DEDUP_HDR_NAME) - 1};
        hdrs[hdr_count].value =
            (struct iovec){.iov_base = MQVPN_DEDUP_HDR_VALUE,
                           .iov_len = sizeof(MQVPN_DEDUP_HDR_VALUE) - 1};
        hdrs[hdr_count].flags = 0;
        hdr_count++;
    }
    if (c->config.request_server_scheduler) {
        const char *sn = mqvpn_sched_to_name(c->config.scheduler);
        hdrs[hdr_count].name =
            (struct iovec){.iov_base = MQVPN_SCHED_HDR_NAME,
                           .iov_len = sizeof(MQVPN_SCHED_HDR_NAME) - 1};
        hdrs[hdr_count].value =
            (struct iovec){.iov_base = (void *)sn, .iov_len = strlen(sn)};
        hdrs[hdr_count].flags = 0;
        hdr_count++;
        c->hold_extra_paths = 1;
    }
    if (hdr_count >= hdr_cap) {
        LOG_E(c, "Extended CONNECT: more than %d headers", hdr_cap);
        conn->masque_request = NULL;
        xqc_h3_request_close(req);
        return -1;
    }
    /* Ask for the full address list (addr_list.h); the 200 echoes it. */
    hdrs[hdr_count].name =
        (struct iovec){.iov_base = MQVPN_ADDR_LIST_HDR_NAME,
                       .iov_len = sizeof(MQVPN_ADDR_LIST_HDR_NAME) - 1};
    hdrs[hdr_count].value =
        (struct iovec){.iov_base = MQVPN_ADDR_LIST_HDR_VALUE,
                       .iov_len = sizeof(MQVPN_ADDR_LIST_HDR_VALUE) - 1};
    hdrs[hdr_count].flags = 0;
    hdr_count++;
    xqc_http_headers_t headers = {
        .headers = hdrs, .count = hdr_count, .capacity = hdr_cap};

    ssize_t ret = xqc_h3_request_send_headers(req, &headers, 0);
    if (ret < 0) {
        LOG_E(c, "send Extended CONNECT: %zd", ret);
        conn->masque_request = NULL;
        xqc_h3_request_close(req);
        return -1;
    }

    conn->tx.masque_stream_id = xqc_h3_stream_id(req);
    LOG_I(c, "Extended CONNECT sent (stream_id=%" PRIu64 ")", conn->tx.masque_stream_id);
    return 0;
}

#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
/* Open the CONNECT `:protocol=mqvpn-tcp` request for a TCP-lane flow lwIP has
 * just accepted; called from tcp_lane.c's accept callback (prototype in
 * tcp_lane.h). Failures come after the SYN-ACK, so they reject with
 * mqvpn_tcp_lane_abort_pending, never fall back to RAW.
 * Returns 0 when the flow proceeds, else abort_pending's nonzero return: the
 * pcb was aborted and the accept callback must return ERR_ABRT. */
int
cli_tcp_lane_open_stream(void *client_ctx, void *flow_handle, const mqvpn_flow_key_t *key)
{
    mqvpn_client_t *c = (mqvpn_client_t *)client_ctx;
    cli_conn_t *conn = c->conn;
    if (!conn || !conn->tx.h3_conn) {
        /* accept during teardown: no live H3 connection */
        return mqvpn_tcp_lane_abort_pending(flow_handle);
    }

    cli_stream_t *stream = calloc(1, sizeof(*stream));
    if (!stream) {
        return mqvpn_tcp_lane_abort_pending(flow_handle);
    }
    stream->conn = conn;
    stream->role = CLI_STREAM_ROLE_CONNECT_TCP;

    xqc_stream_settings_t ss = {
        .recv_rate_bytes_per_sec = mqvpn_tcp_stream_recv_rate(c->config.recv_rate_limit),
    };
    xqc_h3_request_t *req = xqc_h3_request_create(
        c->engine, &conn->cid, ss.recv_rate_bytes_per_sec ? &ss : NULL, stream);
    if (!req) {
        /* Out of stream credit: a burst opened more streams than the
         * allowance within one RTT, before the peer's MAX_STREAMS arrived.
         * Rejected, not queued: that flow gets a reset, never a hang. */
        LOG_E(c, "connect-tcp: xqc_h3_request_create failed (stream credit?)");
        free(stream);
        return mqvpn_tcp_lane_abort_pending(flow_handle);
    }
    stream->h3_request = req;

    char authority[280];
    snprintf(authority, sizeof(authority), "%s:%d", c->config.server_host,
             c->config.server_port);

    /* The original inner destination (format: mqvpn_tcp_lane_format_connect_path).
     * On failure path is unwritten, so reject. */
    char path[MQVPN_TCP_CONNECT_PATH_CAP];
    if (mqvpn_tcp_lane_format_connect_path(path, sizeof(path), key) < 0) {
        LOG_E(c, "connect-tcp: could not format request path");
        xqc_h3_request_close(req); /* close notify frees stream */
        return mqvpn_tcp_lane_abort_pending(flow_handle);
    }

    char auth_value[300];

    /* No capsule-protocol or mqvpn-reorder header: the lane relays raw bytes,
     * and reorder applies to DATAGRAMs only. */
    xqc_http_header_t hdrs[6] = {
        {.name = {.iov_base = ":method", .iov_len = 7},
         .value = {.iov_base = "CONNECT", .iov_len = 7},
         .flags = 0},
        {.name = {.iov_base = ":protocol", .iov_len = 9},
         .value = {.iov_base = "mqvpn-tcp", .iov_len = 9},
         .flags = 0},
        {.name = {.iov_base = ":scheme", .iov_len = 7},
         .value = {.iov_base = "https", .iov_len = 5},
         .flags = 0},
        {.name = {.iov_base = ":authority", .iov_len = 10},
         .value = {.iov_base = authority, .iov_len = strlen(authority)},
         .flags = 0},
        {.name = {.iov_base = ":path", .iov_len = 5},
         .value = {.iov_base = path, .iov_len = strlen(path)},
         .flags = 0},
    };
    int hdr_count = 5;
    hdr_count =
        cli_append_auth_header(c, hdrs, hdr_count, auth_value, sizeof(auth_value));
    xqc_http_headers_t headers = {.headers = hdrs, .count = hdr_count, .capacity = 6};

    mqvpn_tcp_lane_bind_h3_request(flow_handle, req, stream);

    ssize_t ret = xqc_h3_request_send_headers(req, &headers, 0);
    if (ret < 0 && ret != -XQC_EAGAIN) {
        LOG_E(c, "connect-tcp: send headers failed (%zd)", ret);
        /* Remove the flow before closing: the close notify (it frees
         * `stream`) may run inside the close call and must not find it.
         * abort_pending never closes H3 itself. */
        int aborted = mqvpn_tcp_lane_abort_pending(flow_handle);
        xqc_h3_request_close(req);
        return aborted;
    }

    LOG_D(c, "connect-tcp: stream %" PRIu64 " opened for %s", xqc_h3_stream_id(req),
          path);
    return 0;
}

/* TCP-lane uplink body send. tcp_lane.c does not include xquic, so xquic's
 * results map to MQVPN_TCP_LANE_H3_SEND_* here. len 0 with fin 1 is the
 * uplink half-close (buf may be NULL then). */
ssize_t
cli_tcp_lane_h3_send(void *h3_request, const uint8_t *buf, size_t len, int fin)
{
    /* xquic's send_body takes a non-const buffer but only reads from it. */
    ssize_t ret =
        xqc_h3_request_send_body((xqc_h3_request_t *)h3_request,
                                 (unsigned char *)(uintptr_t)buf, len, fin ? 1 : 0);
    if (ret == -XQC_EAGAIN) return MQVPN_TCP_LANE_H3_SEND_AGAIN;
    if (ret < 0) return MQVPN_TCP_LANE_H3_SEND_ERR;
    return ret;
}

/* TCP-lane downlink body recv, mapped to MQVPN_TCP_LANE_H3_RECV_*. *fin can
 * come with n > 0 (the last bytes and FIN in one call), not only alone. */
ssize_t
cli_tcp_lane_h3_recv(void *h3_request, uint8_t *buf, size_t len, int *fin)
{
    unsigned char xfin = 0;
    ssize_t n = xqc_h3_request_recv_body((xqc_h3_request_t *)h3_request, buf, len, &xfin);
    if (n == -XQC_EAGAIN) return MQVPN_TCP_LANE_H3_RECV_AGAIN;
    if (n < 0) return MQVPN_TCP_LANE_H3_RECV_ERR;
    *fin = xfin ? 1 : 0;
    return n;
}

/* Reset a TCP-lane request; cb_request_close follows when xquic destroys it.
 * void: every caller has already given the flow up. */
void
cli_tcp_lane_h3_close(void *h3_request)
{
    xqc_h3_request_close((xqc_h3_request_t *)h3_request);
}
#endif /* MQVPN_HYBRID_TCP_LANE_ENABLED */

/* ─── Capsule parsing ─── */

/* Whether an ADDRESS_ASSIGN capsule payload is well formed (RFC 9484
 * §4.7.1): every Assigned Address parses to the end of the payload and has a
 * well-formed prefix (the platforms size the TUN netmask from it). 0 if well
 * formed, -1 if not. */
int
mqvpn_address_assign_validate(const uint8_t *payload, size_t len)
{
    while (len > 0) {
        uint64_t req_id;
        uint8_t ip_ver, ip_addr[16], prefix;
        size_t ip_len = sizeof(ip_addr), consumed;
        if (xqc_h3_ext_connectip_parse_address_assign(payload, len, &req_id, &ip_ver,
                                                      ip_addr, &ip_len, &prefix,
                                                      &consumed) != XQC_OK)
            return -1;
        if (!mqvpn_ip_prefix_wellformed(ip_ver, ip_addr, prefix)) return -1;
        payload += consumed;
        len -= consumed;
    }
    return 0;
}

/* One capsule of a handled type. Returns -1 on a malformed one (RFC 9484
 * §4.7.1 and §4.7.3); the caller fails the connection. */
static int
cli_on_capsule(void *ctx, uint64_t cap_type, const uint8_t *payload, size_t cap_len)
{
    cli_conn_t *conn = ((cli_stream_t *)ctx)->conn;
    mqvpn_client_t *c = conn->client;
    xqc_int_t xret;

    if (cap_type == XQC_H3_CAPSULE_ADDRESS_ASSIGN) {
        if (mqvpn_address_assign_validate(payload, cap_len) != 0) {
            LOG_E(c, "ADDRESS_ASSIGN validation failed");
            return -1;
        }
        const uint8_t *ap = payload;
        size_t aremain = cap_len;
        while (aremain > 0) {
            uint64_t req_id;
            uint8_t ip_ver, ip_addr[16], prefix;
            size_t ip_len = 16, aa_consumed;
            xret = xqc_h3_ext_connectip_parse_address_assign(
                ap, aremain, &req_id, &ip_ver, ip_addr, &ip_len, &prefix, &aa_consumed);
            if (xret != XQC_OK) break;

            if (ip_ver == 4 && !conn->addr_assigned) {
                memcpy(conn->assigned_ip, ip_addr, 4);
                conn->assigned_prefix = prefix;
                conn->addr_assigned = 1;
                memcpy(c->assigned_ip, ip_addr, 4);
                c->assigned_prefix = prefix;
                LOG_I(c, "ADDRESS_ASSIGN: IPv4 %d.%d.%d.%d/%d", ip_addr[0], ip_addr[1],
                      ip_addr[2], ip_addr[3], prefix);
            } else if (ip_ver == 6 && !conn->addr6_assigned) {
                memcpy(conn->assigned_ip6, ip_addr, 16);
                conn->assigned_prefix6 = prefix;
                conn->addr6_assigned = 1;
                memcpy(c->assigned_ip6, ip_addr, 16);
                c->assigned_prefix6 = prefix;
                c->has_v6 = 1;
                char v6s[INET6_ADDRSTRLEN];
                inet_ntop(AF_INET6, ip_addr, v6s, sizeof(v6s));
                LOG_I(c, "ADDRESS_ASSIGN: IPv6 %s/%d", v6s, prefix);
            }
            ap += aa_consumed;
            aremain -= aa_consumed;
        }
    } else if (cap_type == XQC_H3_CAPSULE_ROUTE_ADVERTISEMENT) {
        xret = xqc_h3_ext_connectip_validate_route_advertisement(payload, cap_len);
        if (xret != XQC_OK) {
            LOG_E(c, "ROUTE_ADVERTISEMENT validation failed");
            return -1;
        }
        /* routes are validated, not used */
    }
    return 0;
}

static const uint64_t cli_capsule_types[] = {XQC_H3_CAPSULE_ADDRESS_ASSIGN,
                                             XQC_H3_CAPSULE_ROUTE_ADVERTISEMENT};
static const mqvpn_capsule_handler_t cli_capsule_handler = {
    .types = cli_capsule_types,
    .n_types = sizeof(cli_capsule_types) / sizeof(cli_capsule_types[0]),
    .on_capsule = cli_on_capsule,
};

/* mqvpn_capsule_send_fn over the tunnel stream's request body. */
static ssize_t
cli_cap_send(void *ctx, const uint8_t *data, size_t len)
{
    ssize_t n = xqc_h3_request_send_body(ctx, (unsigned char *)data, len, 0);
    return n == -XQC_EAGAIN ? MQVPN_CAPSULE_SEND_AGAIN : n;
}

/* Send one capsule behind what the tunnel stream has not taken yet. After -1
 * the writer is released and the caller fails the connection. */
static int
cli_send_capsule(cli_stream_t *stream, uint64_t type, const uint8_t *payload, size_t len,
                 const char *what)
{
    if (len > 0 && mqvpn_capsule_writer_send(&stream->cap_tx, cli_cap_send,
                                             stream->h3_request, type, payload, len) == 0)
        return 0;
    LOG_E(stream->conn->client, "send %s failed", what);
    mqvpn_capsule_writer_free(&stream->cap_tx);
    return -1;
}

/* The first full list of an agreed stream (RFC 9484 §4.7.1). */
static int
cli_apply_first_addr_list(cli_conn_t *conn, const mqvpn_addr_list_t *l)
{
    mqvpn_client_t *c = conn->client;
    if (!l->has_v4) {
        LOG_E(c, "ADDRESS_ASSIGN carries no IPv4 host address");
        return -1;
    }
    conn->addr_list = *l;
    memcpy(conn->assigned_ip, l->v4, 4);
    conn->assigned_prefix = 32;
    conn->addr_assigned = 1;
    memcpy(c->assigned_ip, l->v4, 4);
    c->assigned_prefix = 32;
    LOG_I(c, "ADDRESS_ASSIGN: IPv4 %d.%d.%d.%d/%d", l->v4[0], l->v4[1], l->v4[2],
          l->v4[3], 32);
    if (l->has_v6) {
        memcpy(conn->assigned_ip6, l->v6, 16);
        conn->assigned_prefix6 = 128;
        conn->addr6_assigned = 1;
        memcpy(c->assigned_ip6, l->v6, 16);
        c->assigned_prefix6 = 128;
        c->has_v6 = 1;
        char v6s[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, l->v6, v6s, sizeof(v6s));
        LOG_I(c, "ADDRESS_ASSIGN: IPv6 %s/%d", v6s, 128);
    }
    return 0;
}

/* Answer the server's ADDRESS_REQUEST (RFC 9484 §4.7.2): the client assigns
 * the server nothing, so every request is denied. */
static int
cli_answer_address_request(cli_stream_t *stream, const uint8_t *payload, size_t len)
{
    mqvpn_client_t *c = stream->conn->client;
    static const mqvpn_addr_list_t none;
    uint8_t *answer;
    size_t alen;
    int rc = mqvpn_addr_request_answer(&none, payload, len, &answer, &alen, NULL);
    if (rc == MQVPN_ADDR_REQ_NOMEM)
        LOG_E(c, "no memory to answer ADDRESS_REQUEST");
    else if (rc != 0)
        LOG_E(c, "ADDRESS_REQUEST validation failed");
    else
        rc = cli_send_capsule(stream, XQC_H3_CAPSULE_ADDRESS_ASSIGN, answer, alen,
                              "ADDRESS_ASSIGN (answer)");
    free(answer);
    return rc ? -1 : 0;
}

/* One capsule on a stream that agreed the address list. -1: malformed, an
 * answer not sent, or a list that is no longer the one in use. */
static int
cli_on_agreed_capsule(void *ctx, uint64_t cap_type, const uint8_t *payload,
                      size_t cap_len)
{
    cli_stream_t *stream = ctx;
    cli_conn_t *conn = stream->conn;
    mqvpn_client_t *c = conn->client;

    if (cap_type == XQC_H3_CAPSULE_ADDRESS_REQUEST)
        return cli_answer_address_request(stream, payload, cap_len);
    if (cap_type != XQC_H3_CAPSULE_ADDRESS_ASSIGN)
        return cli_on_capsule(ctx, cap_type, payload, cap_len);

    mqvpn_addr_list_t l;
    if (mqvpn_addr_list_decode(payload, cap_len, &l) != 0) {
        LOG_E(c, "ADDRESS_ASSIGN validation failed");
        return -1;
    }
    if (!conn->addr_assigned) return cli_apply_first_addr_list(conn, &l);
    if (mqvpn_addr_list_equal(&l, &conn->addr_list)) return 0;
    /* a list is applied whole or not at all: the new one needs a new connection */
    LOG_W(c, "address list changed; reconnecting");
    return -1;
}

static const uint64_t cli_agreed_capsule_types[] = {XQC_H3_CAPSULE_ADDRESS_ASSIGN,
                                                    XQC_H3_CAPSULE_ROUTE_ADVERTISEMENT,
                                                    XQC_H3_CAPSULE_ADDRESS_REQUEST};
static const mqvpn_capsule_handler_t cli_agreed_capsule_handler = {
    .types = cli_agreed_capsule_types,
    .n_types = sizeof(cli_agreed_capsule_types) / sizeof(cli_agreed_capsule_types[0]),
    .on_capsule = cli_on_agreed_capsule,
};

/* ─── H3 request callbacks ─── */

/* The peer sent RESET_STREAM (only that, not a clean FIN or STOP_SENDING; see
 * mqvpn_tcp_lane_on_h3_closing). Only TCP-lane flows act on it; the CONNECT-IP
 * stream's close goes through cb_request_close. */
static void
cb_request_closing_notify(xqc_h3_request_t *h3_request, xqc_int_t err, void *user_data)
{
    (void)h3_request;
    (void)err;
    cli_stream_t *stream = (cli_stream_t *)user_data;
    if (!stream) return;
#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
    if (stream->role == CLI_STREAM_ROLE_CONNECT_TCP && stream->conn) {
        mqvpn_tcp_lane_on_h3_closing(stream->conn->tcp_lane, stream);
    }
#endif
}

/* The CONNECT-IP stream's final close. Closed before a 200, it is a
 * pre-establishment failure (PROTOCOL unless a non-200 already fired); this
 * unblocks iOS when the server resets the stream after 403. Not during our own
 * disconnect (shutting_down): xquic closes the streams before the conn, and
 * that close must stay MQVPN_ERR_CLOSED. */
static void
cli_connect_ip_on_request_close(cli_conn_t *conn)
{
    if (!conn->tunnel_ok && !conn->client->shutting_down)
        cli_signal_connect_fail(conn, MQVPN_ERR_PROTOCOL, 0);
    conn->tunnel_ok = 0;
}

static int
cb_request_close(xqc_h3_request_t *h3_request, void *user_data)
{
    (void)h3_request;
    cli_stream_t *stream = (cli_stream_t *)user_data;
    if (stream) {
        /* only the CONNECT-IP stream owns tunnel_ok */
        if (stream->conn && stream->role == CLI_STREAM_ROLE_CONNECT_IP) {
            cli_connect_ip_on_request_close(stream->conn);
        }
#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
        /* The final close notify, whatever the reason (xquic calls it just
         * before freeing the request). Tell the lane before freeing the
         * stream so no flow keeps a dangling pointer; a flow already torn
         * down another way no longer matches, so this is a no-op for it. */
        if (stream->conn && stream->role == CLI_STREAM_ROLE_CONNECT_TCP) {
            mqvpn_tcp_lane_on_h3_closing(stream->conn->tcp_lane, stream);
        }
#endif
        mqvpn_capsule_reader_free(&stream->capsules);
        mqvpn_capsule_writer_free(&stream->cap_tx);
        free(stream);
    }
    return 0;
}

static int
apply_mtu_cap(int cfg_mtu, int negotiated, mqvpn_client_t *c)
{
    if (cfg_mtu > 0) {
        if (cfg_mtu < negotiated) {
            LOG_D(c, "capping MTU %d to config MTU %d", negotiated, cfg_mtu);
            return cfg_mtu;
        }
        if (cfg_mtu > negotiated) {
            LOG_W(c, "config MTU %d exceeds negotiated MTU %d, using %d", cfg_mtu,
                  negotiated, negotiated);
        }
    }
    return negotiated;
}

/* Scan one CONNECT-IP response header section: :status and the mqvpn-reorder,
 * mqvpn-dedup, mqvpn-scheduler and mqvpn-addr-list echoes. Split out so tests
 * can pass a fabricated xqc_http_headers_t. */
static void
cli_connect_ip_scan_headers(cli_conn_t *conn, const xqc_http_headers_t *headers)
{
    mqvpn_client_t *c = conn->client;
    /* One final (>= 200) :status decides the conn. Seeded from the conn so a
     * later section (a duplicate, trailers) cannot change a decided conn. */
    int final_seen = conn->tunnel_ok || conn->tunnel_notified;
    int decided_200 = 0;  /* THIS section carried the deciding 200 */
    int reorder_echo = 0; /* THIS section carried the mqvpn-reorder echo */
    int dedup_echo = 0;   /* THIS section carried the mqvpn-dedup echo */
    int sched_echo = -1;  /* THIS section's mqvpn-scheduler value, -1 = none/invalid */
    /* THIS section's mqvpn-addr-list headers; whether the last value is "1" */
    int addr_list_hdrs = 0, addr_list_ok = 0;

    for (int i = 0; i < (int)headers->count; i++) {
        xqc_http_header_t *h = &headers->headers[i];
        if (h->name.iov_len == 7 && memcmp(h->name.iov_base, ":status", 7) == 0) {
            const unsigned char *v = h->value.iov_base;
            /* A value that is not exactly 3 digits is malformed (st = -1). */
            int st = -1;
            if (h->value.iov_len == 3 && v[0] >= '0' && v[0] <= '9' && v[1] >= '0' &&
                v[1] <= '9' && v[2] >= '0' && v[2] <= '9') {
                st = (v[0] - '0') * 100 + (v[1] - '0') * 10 + (v[2] - '0');
            }
            if (st >= 100 && st < 200) {
                /* Interim response — not a final status; a client MUST be
                 * able to parse 1xx before the final response and MAY
                 * ignore it (RFC 9110 §15.2.1). */
                LOG_I(c, "tunnel interim status=%d, awaiting final response", st);
            } else if (final_seen) {
                LOG_W(c, "tunnel duplicate :status %d ignored", st);
            } else if (st == 200) {
                final_seen = 1;
                decided_200 = 1;
                conn->tunnel_ok = 1;
                LOG_I(c, "tunnel 200 OK");
            } else if (st < 0) {
                final_seen = 1;
                LOG_W(c, "tunnel malformed :status");
                cli_signal_connect_fail(conn, MQVPN_ERR_PROTOCOL, 0);
            } else {
                final_seen = 1;
                LOG_W(c, "tunnel non-200 status=%d", st);
                cli_signal_connect_fail(conn, cli_classify_status(st), st);
            }
        }
        if (mqvpn_reorder_header_match(h->name.iov_base, h->name.iov_len,
                                       h->value.iov_base, h->value.iov_len)) {
            reorder_echo = 1;
        }
        if (mqvpn_dedup_header_match(h->name.iov_base, h->name.iov_len, h->value.iov_base,
                                     h->value.iov_len)) {
            dedup_echo = 1;
        }
        if (h->name.iov_len == sizeof(MQVPN_SCHED_HDR_NAME) - 1 &&
            memcmp(h->name.iov_base, MQVPN_SCHED_HDR_NAME, h->name.iov_len) == 0) {
            sched_echo = mqvpn_sched_from_name_n(h->value.iov_base, h->value.iov_len);
        }
        if (mqvpn_addr_list_header_name(h->name.iov_base, h->name.iov_len)) {
            addr_list_hdrs++;
            addr_list_ok =
                mqvpn_addr_list_header_value_ok(h->value.iov_base, h->value.iov_len);
        }
    }

    /* Echoes count only from the section that carried the deciding 200, so
     * one in an interim response or trailers cannot enable TX stamping. */
    if (decided_200 && reorder_echo) {
        conn->tx.peer_reorder_supported = 1;
        LOG_I(c, "peer advertised mqvpn-reorder; TX stamping enabled");
    } else if (decided_200 &&
               mqvpn_reorder_should_advertise(c->config.reorder.mode, conn->reorder_rx)) {
        /* Reorder off on the server, or a server that speaks another format. */
        LOG_I(c, "server did not accept mqvpn-reorder; reorder is off for this "
                 "connection");
    }
    /* Same rule for the dedup echo; the log is once per establishment. */
    if (decided_200) {
        /* An echo nobody asked for is ignored: a server must not switch a client
         * that did not advertise (RedundantDedup off) to Context ID 4. */
        if (dedup_echo && conn->dedup_advertised) {
            conn->peer_dedup_supported = 1;
            LOG_I(c, "peer advertised mqvpn-dedup; redundant copies carry a sequence "
                     "number");
        } else if (!dedup_echo && conn->dedup_advertised) {
            LOG_I(c, "server did not accept mqvpn-dedup; copies reach the application");
        }
    }
    /* Same rule for the scheduler echo: deciding 200 section only. */
    if (decided_200 && sched_echo >= 0) {
        conn->has_peer_sched = 1;
        conn->peer_sched = sched_echo;
    }
    /* same rule for the address list echo, which counts only when sent once */
    if (decided_200 && addr_list_hdrs == 1 && addr_list_ok) {
        conn->addr_list_agreed = 1;
        LOG_I(c, "server sends the full address list");
    }
}

/* CONNECT-IP tunnel stream: response headers arrived. */
static void
cli_connect_ip_on_headers(cli_stream_t *stream, xqc_h3_request_t *h3_request)
{
    unsigned char fin = 0;

    cli_conn_t *conn = stream->conn;
    const int was_agreed = conn->addr_list_agreed;

    xqc_http_headers_t *headers = xqc_h3_request_recv_headers(h3_request, &fin);
    if (headers) cli_connect_ip_scan_headers(conn, headers);

    /* An endpoint that expects an address assignment asks for it (RFC 9484
     * §4.7.1); the agreement is made once per connection, so this is too. */
    if (conn->addr_list_agreed && !was_agreed) {
        uint8_t req[16];
        size_t n = mqvpn_addr_request_encode_v4_any(1, req, sizeof(req));
        if (cli_send_capsule(stream, XQC_H3_CAPSULE_ADDRESS_REQUEST, req, n,
                             "ADDRESS_REQUEST") < 0)
            cli_fail_conn(conn, MQVPN_ERR_PROTOCOL);
    }
}

/* Decide whether redundant copies carry a sequence number, from the datagram
 * capacity udp_mss (before any configured MTU cap; 0 = not known yet, which
 * decides nothing). Called wherever the TUN MTU is computed, and again when an
 * IPv6 address arrives. With room (no IPv6 address, or at least 1280 left for
 * the inner packet) dedup is on; with none it is off for the rest of the
 * connection and never turns on again, so a frame made plain at the queue exit
 * (mqvpn_dgram_strip_ext) never needs its header back. */
static void
cli_dedup_update(cli_conn_t *conn, size_t udp_mss)
{
    if (!conn->peer_dedup_supported || conn->dedup_off || !udp_mss) return;
    if (!conn->addr6_assigned || udp_mss >= IPV6_MIN_MTU + MQVPN_DEDUP_HDR_LEN) {
        conn->tx.dedup_on = 1;
        return;
    }
    conn->tx.dedup_on = 0;
    conn->dedup_off = 1;
    LOG_I(conn->client, "dedup off for this connection: no room for its header above the "
                        "IPv6 minimum MTU");
}

/* The datagram capacity for an inner packet once xquic has reported a usable
 * one, 0 while it has not (no datagram MSS yet, or under 68). */
static size_t
cli_known_udp_mss(const cli_conn_t *conn)
{
    if (conn->tx.dgram_mss == 0) return 0;
    size_t udp_mss = xqc_h3_ext_masque_udp_mss(conn->tx.dgram_mss,
                                               conn->tx.masque_stream_id, MQVPN_CTX_IP);
    return udp_mss >= 68 ? udp_mss : 0;
}

static inline int
cli_dedup_on(const cli_conn_t *conn)
{
    return conn->tx.dedup_on;
}

/* The TUN MTU for @mtu, the largest inner packet a DATAGRAM carries: capped
 * by the configured MTU, less the reorder or dedup header when in use. Call after
 * cli_check_ipv6_mtu(), whose capacity check makes the IPv6 floor safe even
 * when the configured cap is 1280. */
static int
cli_tun_mtu(cli_conn_t *conn, int mtu)
{
    mqvpn_client_t *c = conn->client;
    mtu = apply_mtu_cap(c->config.tun_mtu, mtu, c);
    int reorder_on =
        c->config.reorder.mode != MQVPN_REORDER_OFF && conn->tx.peer_reorder_supported;
    size_t ext = mqvpn_dgram_ext_overhead(reorder_on, cli_dedup_on(conn));
    mtu -= (int)ext;
    if (ext && conn->addr6_assigned && mtu < IPV6_MIN_MTU) mtu = IPV6_MIN_MTU;
    return mtu;
}

/* Close a connection whose CONNECT-IP response cannot be used, and report
 * @reason once. */
static void
cli_fail_conn(cli_conn_t *conn, mqvpn_error_t reason)
{
    conn->tunnel_ok = 0;
    conn->close_requested = 1;
    xqc_conn_close(conn->client->engine, &conn->cid);
    cli_signal_connect_fail(conn, reason, 0);
}

static int
cli_check_ipv6_mtu(cli_conn_t *conn, int mtu)
{
    mqvpn_client_t *c = conn->client;
    mtu -= (int)mqvpn_dgram_ext_overhead(c->config.reorder.mode != MQVPN_REORDER_OFF &&
                                             conn->tx.peer_reorder_supported,
                                         0);
    if (!conn->addr6_assigned || mtu >= IPV6_MIN_MTU) return 0;
    LOG_E(c, "IPv6 requires an inner MTU of at least 1280 (available=%d)", mtu);
    cli_fail_conn(conn, MQVPN_ERR_INVALID_ARG);
    return -1;
}

/* The same for IPv4 and @mtu, the TUN MTU cli_tun_mtu() made: 68 bytes is
 * its minimum (RFC 791), and a TUN refuses less. A capacity of 68 or more
 * can still leave less once the reorder and dedup headers are off it. */
static int
cli_check_ipv4_mtu(cli_conn_t *conn, int mtu)
{
    if (mtu >= 68) return 0;
    LOG_E(conn->client, "IPv4 requires an inner MTU of at least 68 (available=%d)", mtu);
    cli_fail_conn(conn, MQVPN_ERR_INVALID_ARG);
    return -1;
}

/* CONNECT-IP tunnel stream: capsule body + ADDRESS_ASSIGN → tunnel_config_ready.
 * Returns -1 on capsule buffer failure. */
static int
cli_connect_ip_on_body(cli_stream_t *stream, xqc_h3_request_t *h3_request)
{
    cli_conn_t *conn = stream->conn;
    mqvpn_client_t *c = conn->client;
    unsigned char fin = 0;

    /* a connection we failed must not apply a list from the rest of the response */
    if (conn->close_requested) return 0;

    const mqvpn_capsule_handler_t *handler =
        conn->addr_list_agreed ? &cli_agreed_capsule_handler : &cli_capsule_handler;
    unsigned char buf[4096];
    ssize_t n;
    do {
        /* Read no request while an answer waits for the stream: flow control
         * then holds the peer back, and cb_request_write comes back here. */
        if (mqvpn_capsule_writer_pending(&stream->cap_tx)) break;
        n = xqc_h3_request_recv_body(h3_request, buf, sizeof(buf), &fin);
        if (n <= 0) break;
        mqvpn_capsule_status_t st =
            mqvpn_capsule_reader_feed(&stream->capsules, handler, stream, buf, (size_t)n);
        if (st == MQVPN_CAPSULE_TOO_LARGE || st == MQVPN_CAPSULE_NOMEM) return -1;
        if (st == MQVPN_CAPSULE_REJECTED) {
            /* A malformed message is a stream error (RFC 9297 §3.3), and the
             * tunnel is this stream: fail the connection, which reconnects
             * or stops like any other close. */
            cli_fail_conn(conn, MQVPN_ERR_PROTOCOL);
            return 0;
        }
    } while (!fin);

    /* a capsule cut short by the stream's end is malformed too (RFC 9297 §3.3) */
    if (fin && conn->addr_list_agreed &&
        mqvpn_capsule_reader_mid_capsule(&stream->capsules)) {
        LOG_E(c, "capsule cut short by the end of the tunnel stream");
        cli_fail_conn(conn, MQVPN_ERR_PROTOCOL);
        return 0;
    }

    if (conn->tunnel_notified) return 0;

    /* Validate even if IPv6 arrives in a later ADDRESS_ASSIGN capsule. */
    int tun_mtu = IPV6_MIN_MTU;
    const size_t known_mss = cli_known_udp_mss(conn);
    if (known_mss) tun_mtu = (int)known_mss;
    if (cli_check_ipv6_mtu(conn, tun_mtu) < 0) return 0;
    cli_dedup_update(conn, known_mss);
    tun_mtu = cli_tun_mtu(conn, tun_mtu);
    if (cli_check_ipv4_mtu(conn, tun_mtu) < 0) return 0;

    /* Notify platform on ADDRESS_ASSIGN */
    if (conn->addr_assigned && c->state != MQVPN_STATE_ESTABLISHED &&
        c->state != MQVPN_STATE_TUNNEL_READY) {
        c->mtu = tun_mtu;

        /* Learn the tunnel subnets ([0] v4, [1] v6 once assigned): the
         * classifier keeps TCP to them RAW, as the server would reset a laned
         * flow (see client_tunnel_subnet in classifier.h). Outside the lane
         * #ifdef: lane-less builds still classify for the counters. */
        mqvpn_tunnel_subnet_learn(conn->assigned_ip, (int)conn->assigned_prefix,
                                  &c->config.hybrid.client_tunnel_subnet[0]);
        if (conn->addr6_assigned) {
            mqvpn_tunnel_subnet_learn_v6(conn->assigned_ip6, (int)conn->assigned_prefix6,
                                         &c->config.hybrid.client_tunnel_subnet[1]);
        }

#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
        /* Sanitize [Hybrid] at its consumer: the loaders store raw scalars,
         * and e.g. TcpMaxFlows = 0 would size the flow table. Field by field,
         * so one typo does not disable the lane. The reset makes the config
         * valid, so each warning fires once per client. */
        {
            const char *bad_fields[8];
            int n_bad = mqvpn_hybrid_config_sanitize(&c->config.hybrid, bad_fields, 8);
            for (int i = 0; i < n_bad && i < 8; i++)
                LOG_W(c, "invalid [Hybrid] %s; using default", bad_fields[i]);
        }
        /* Bring up lwIP now that the inner MTU is known (it sets each pcb's
         * MSS). Without it there is no lane: the classifier still answers TCP
         * and the packet goes RAW. */
        if (!conn->lwip_ctx && c->config.hybrid.enabled &&
            c->config.hybrid.tcp_mode != MQVPN_HYBRID_TCP_RAW) {
            /* A connection with LANs forwards other hosts' TCP: no lane. */
            if (conn->addr_list_agreed && conn->addr_list.n_lan > 0) {
                LOG_I(c,
                      "this connection carries LAN prefixes; TCP is sent unterminated");
            } else {
                conn->lwip_ctx = mqvpn_lwip_ctx_new(cli_lwip_clock_wrapper, c,
                                                    cli_lwip_output_wrapper, c, tun_mtu);
                if (!conn->lwip_ctx)
                    LOG_W(c, "lwIP ctx create failed; TCP lane disabled (RAW fallback)");
            }
        }
        /* tcp_lane exists only with lwip_ctx (see the field); seeded like the
         * reorder engines, clock ^ conn_id. */
        if (conn->lwip_ctx && !conn->tcp_lane) {
            uint64_t lane_seed = client_now_us(c) ^ ((uint64_t)c->conn_id << 32);
            conn->tcp_lane = mqvpn_tcp_lane_new(&c->config.hybrid, lane_seed, c,
                                                cli_lwip_clock_wrapper, c);
            if (!conn->tcp_lane) {
                LOG_W(c, "tcp_lane alloc failed; TCP lane disabled (RAW fallback)");
                mqvpn_lwip_ctx_free(conn->lwip_ctx);
                conn->lwip_ctx = NULL;
            } else {
                /* accepted flows open their stream via cli_tcp_lane_open_stream */
                mqvpn_lwip_ctx_set_accept_cb(conn->lwip_ctx, mqvpn_tcp_lane_lwip_accept,
                                             conn->tcp_lane);
                /* lane_new lowers a cap above the lwIP pcb pool bound; say so */
                uint32_t eff = mqvpn_tcp_lane_effective_max_flows(conn->tcp_lane);
                if (eff < c->config.hybrid.tcp_max_flows) {
                    LOG_W(c,
                          "hybrid: tcp_max_flows %u clamped to %u (lwIP pcb pool bound)",
                          c->config.hybrid.tcp_max_flows, eff);
                }
            }
        }
#endif

        /* Build tunnel info for callback */
        mqvpn_tunnel_info_t info = {0};
        info.struct_size = sizeof(info);
        memcpy(info.assigned_ip, conn->assigned_ip, 4);
        info.assigned_prefix = conn->assigned_prefix;
        /* Server IP is .1 in same subnet */
        memcpy(info.server_ip, conn->assigned_ip, 3);
        info.server_ip[3] = 1;
        info.server_prefix = conn->assigned_prefix;
        info.mtu = tun_mtu;
        if (conn->addr6_assigned) {
            memcpy(info.assigned_ip6, conn->assigned_ip6, 16);
            info.assigned_prefix6 =
                (uint8_t)mqvpn_tunnel_prefix6_effective(conn->assigned_prefix6);
            info.has_v6 = 1;
        }
        info.has_server_scheduler = conn->has_peer_sched;
        info.server_scheduler = conn->has_peer_sched ? conn->peer_sched : 0;

        /* The handshake validates only the bootstrap path (xquic path id 0):
         * drive it VALIDATING -> ACTIVE via the standard event. A replacement
         * path in the primary slot is still being validated by xquic and
         * waits for the validation poll after ESTABLISHED. */
        int pidx = c->primary_path_idx;
        if (c->n_paths > 0 && pidx < c->n_paths && c->paths[pidx].transport_attached &&
            c->paths[pidx].state == PATH_LC_VALIDATING &&
            c->paths[pidx].xqc_path_id == 0) {
            path_entry_t *pp = &c->paths[pidx];
            /* The connection started on a backup path (the primary was not
             * up, or a reconnect rotated onto the backup): tell the peer it
             * is STANDBY, so traffic moves to the primary once it is added. */
            int backup = client_path_is_backup(c, pp, 1);
            if (backup &&
                xqc_conn_mark_path_standby(c->engine, &conn->cid, 0) != XQC_OK) {
                LOG_W(c, "path %s: cannot mark the backup path standby", pp->name);
                backup = 0;
            }
            path_event_ctx_t v_ctx = {
                .validated_target = backup ? PATH_LC_STANDBY : PATH_LC_ACTIVE,
                .now_us = client_now_us(c),
            };
            path_on_event(c, pp, PATH_EVENT_VALIDATION_OK, &v_ctx);
        }

        client_set_state(c, MQVPN_STATE_TUNNEL_READY);
        LOG_D(c, "firing tunnel_config_ready callback");
        c->cbs.tunnel_config_ready(&info, c->user_ctx);
        c->reconnect_attempts = 0;
        c->reconnect_pass_attempts = 0;
        c->reconnect_delay_steps = 0;
        mqvpn_server_addrs_connected(&c->server_addrs, &c->server_addr);
        if (c->config.request_server_scheduler) {
            const char *req = mqvpn_sched_to_name(c->config.scheduler);
            if (info.has_server_scheduler)
                LOG_I(c, "server scheduler: %s (requested %s)",
                      mqvpn_sched_to_name((mqvpn_scheduler_t)info.server_scheduler), req);
            else
                LOG_I(c, "server did not report its scheduler (requested %s)", req);
        }
        client_release_path_hold(c);
    }
    return 0;
}

#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
/* The response's :status (100..599), or -1 if absent or malformed. */
static int
cli_connect_tcp_parse_status(xqc_http_headers_t *hdrs)
{
    for (int i = 0; i < (int)hdrs->count; i++) {
        xqc_http_header_t *h = &hdrs->headers[i];
        if (h->name.iov_len == 7 && memcmp(h->name.iov_base, ":status", 7) == 0) {
            size_t n = h->value.iov_len;
            char buf[8];
            if (n == 0 || n >= sizeof(buf)) return -1;
            memcpy(buf, h->value.iov_base, n);
            buf[n] = '\0';
            /* Reject strtol's leading-whitespace/sign lenience (" 200",
             * "+200") — a :status value must start with a digit. */
            if (buf[0] < '0' || buf[0] > '9') return -1;
            char *end = NULL;
            long v = strtol(buf, &end, 10);
            if (end == buf || *end != '\0' || v < 100 || v > 599) return -1;
            return (int)v;
        }
    }
    return -1;
}

/* The status half of cli_connect_tcp_on_headers. A 501 is the server's answer
 * to a protocol it does not serve, so a server without the lane refuses every
 * flow with it: latched for status.get, logged once per connection. */
static void
cli_connect_tcp_note_status(mqvpn_client_t *c, cli_conn_t *conn, int status)
{
    if (status != 501) return;
    if (!conn->tcp_lane_refused)
        LOG_W(c, "server does not serve TCP boost (mqvpn-tcp answered 501); TCP "
                 "connections through the tunnel are reset");
    conn->tcp_lane_refused = 1;
}

/* mqvpn-tcp response headers: a 2xx makes the flow ACTIVE (uplink may flow),
 * anything else rejects it. */
static void
cli_connect_tcp_on_headers(cli_stream_t *stream, xqc_h3_request_t *h3_request)
{
    uint8_t fin = 0;
    xqc_http_headers_t *hdrs = xqc_h3_request_recv_headers(h3_request, &fin);
    if (!hdrs) return;

    int status = cli_connect_tcp_parse_status(hdrs);
    cli_connect_tcp_note_status(stream->conn->client, stream->conn, status);
    if (status >= 200 && status < 300) {
        mqvpn_tcp_lane_on_stream_established(stream->conn->tcp_lane, stream);
    } else {
        mqvpn_tcp_lane_on_stream_rejected(stream->conn->tcp_lane, stream);
    }
}

/* mqvpn-tcp response body: the lane's downlink pump drains it into lwIP.
 * Always returns 0: a negative return from a read notify closes the whole
 * connection in xquic, so the pump closes just the failing flow itself. */
static int
cli_connect_tcp_on_body(cli_stream_t *stream, xqc_h3_request_t *h3_request)
{
    (void)h3_request; /* the pump re-derives it from the flow via `stream` */
    mqvpn_tcp_lane_downlink_pump(stream->conn->tcp_lane, stream);
    return 0;
}
#endif /* MQVPN_HYBRID_TCP_LANE_ENABLED */

static int
cb_request_read(xqc_h3_request_t *h3_request, xqc_request_notify_flag_t flag,
                void *user_data)
{
    cli_stream_t *stream = (cli_stream_t *)user_data;

    switch (stream->role) {
    case CLI_STREAM_ROLE_CONNECT_IP:
        if (flag & XQC_REQ_NOTIFY_READ_HEADER)
            cli_connect_ip_on_headers(stream, h3_request);
        /* READ_EMPTY_FIN: the tunnel's end can cut a capsule short */
        if (flag & (XQC_REQ_NOTIFY_READ_BODY | XQC_REQ_NOTIFY_READ_EMPTY_FIN))
            return cli_connect_ip_on_body(stream, h3_request);
        return 0;
#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
    case CLI_STREAM_ROLE_CONNECT_TCP:
        if (flag & XQC_REQ_NOTIFY_READ_HEADER)
            cli_connect_tcp_on_headers(stream, h3_request);
        /* A FIN with no body after everything was read comes as READ_EMPTY_FIN
         * alone; without it the downlink half-close would never be seen.
         * recv_body reports it as n == 0 with fin set. */
        if (flag & (XQC_REQ_NOTIFY_READ_BODY | XQC_REQ_NOTIFY_READ_EMPTY_FIN))
            return cli_connect_tcp_on_body(stream, h3_request);
        return 0;
#endif
    }
    /* no default, so -Wswitch flags a new role */
    return 0;
}

static int
cb_request_write(xqc_h3_request_t *h3_request, void *user_data)
{
    cli_stream_t *stream = (cli_stream_t *)user_data;
    switch (stream->role) {
    case CLI_STREAM_ROLE_CONNECT_IP:
        /* the rest of a capsule the stream did not take at once */
        if (mqvpn_capsule_writer_flush(&stream->cap_tx, cli_cap_send, h3_request) < 0) {
            LOG_E(stream->conn->client, "send queued capsules failed");
            mqvpn_capsule_writer_free(&stream->cap_tx);
            cli_fail_conn(stream->conn, MQVPN_ERR_PROTOCOL);
            return 0;
        }
        /* the capsules left unread while the answers waited */
        return cli_connect_ip_on_body(stream, h3_request);
#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
    case CLI_STREAM_ROLE_CONNECT_TCP:
        /* flush the flow's retry queue and reopen its lwIP receive window */
        return mqvpn_tcp_lane_on_h3_writable(stream->conn->tcp_lane, stream);
#endif
    }
    return 0;
}

/* ─── Datagram callbacks ─── */

/* Hand one inner IP packet (no reorder header) to the TUN. Both cb_dgram_read
 * and the reorder RX deliver through here, so the two treat packets the same.
 * The TTL / hop limit is the TUN's IP stack's to check and decrement
 * (libmqvpn.h, "Inner TTL"). */
static void
forward_inner_ip(cli_conn_t *conn, const uint8_t *pkt, size_t len)
{
    mqvpn_client_t *c = conn->client;
    if (len < 1) return;

    uint8_t ip_ver = pkt[0] >> 4;
    if (len > PACKET_BUF_SIZE) return;

    if (ip_ver == 4) {
        if (len < IPV4_MIN_HDR) {
            LOG_D(c, "dgram: IPv4 too short (%zu bytes)", len);
            return;
        }
    } else if (ip_ver == 6) {
        if (len < IPV6_MIN_HDR || !conn->addr6_assigned) {
            LOG_D(c, "dgram: IPv6 too short or no addr6 (%zu bytes)", len);
            return;
        }
    } else {
        LOG_D(c, "dgram: unknown IP version %d", ip_ver);
        return;
    }

    c->dgram_recv++;
    c->cbs.tun_output(pkt, len, c->user_ctx);
}

/* Reorder RX deliver(): in-order packets go through forward_inner_ip. */
static void
cli_reorder_deliver(const uint8_t *pkt, size_t len, void *ctx)
{
    forward_inner_ip((cli_conn_t *)ctx, pkt, len);
}

static void
cb_dgram_read(xqc_h3_conn_t *h3_conn, const void *data, size_t data_len, void *user_data,
              uint64_t ts)
{
    (void)h3_conn;
    (void)ts;
    cli_conn_t *conn = (cli_conn_t *)user_data;
    if (!conn) return;
    mqvpn_client_t *c = conn->client;
    if (!c->tun_active) return;

    uint64_t qsid = 0, ctx_id = 0;
    const uint8_t *payload = NULL;
    size_t payload_len = 0;

    xqc_int_t xret = xqc_h3_ext_masque_unframe_udp((const uint8_t *)data, data_len, &qsid,
                                                   &ctx_id, &payload, &payload_len);
    if (xret != XQC_OK) {
        LOG_D(c, "dgram: unframe failed (xret=%d, data_len=%zu)", xret, data_len);
        return;
    }
    /* RFC 9297 §2.1: only datagrams of the tunnel request; RFC 9484 §6: a
     * Context ID this endpoint does not know is dropped silently. */
    if (qsid != conn->tx.masque_stream_id / 4) {
        LOG_D(c, "dgram: qsid %" PRIu64 " is not the tunnel stream; dropping", qsid);
        return;
    }
    switch (ctx_id) {
    case MQVPN_CTX_IP: {
        uint8_t ver = payload_len ? (uint8_t)(payload[0] >> 4) : 0;
        if (ver != 4 && ver != 6) {
            LOG_D(c, "dgram: context 0 payload is not an IP packet; dropping");
            return;
        }
        forward_inner_ip(conn, payload, payload_len);
        return;
    }
    case MQVPN_CTX_REORDER:
        /* reorder_rx exists exactly when this client advertised mqvpn-reorder */
        if (!conn->reorder_rx) {
            LOG_D(c, "dgram: reorder context but rx engine off; dropping");
            return;
        }
        mqvpn_reorder_rx_on_packet(conn->reorder_rx, payload, payload_len,
                                   client_now_us(c));
        return;
    default: LOG_D(c, "dgram: unknown context ID %" PRIu64 "; dropping", ctx_id); return;
    }
}

static void
cb_dgram_write(xqc_h3_conn_t *h3_conn, void *user_data)
{
    (void)h3_conn;
    cli_conn_t *conn = (cli_conn_t *)user_data;
    if (!conn) return;
    mqvpn_client_t *c = conn->client;

    mqvpn_dgram_tx_drain(&conn->tx, client_now_us(c));
    if (conn->backpressure) {
        conn->backpressure = 0;
        if (c->cbs.ready_for_tun) c->cbs.ready_for_tun(c->user_ctx);
    }
}

/* Shared by the xquic callbacks and the test hook. With redundant mode the
 * counters stay "one per original": the tracker returns 1 on the first ack /
 * the last loss of an original, -1 for an ordinary (untracked) datagram. */
static void
cli_dgram_notify(cli_conn_t *conn, uint64_t id, int acked)
{
    if (!conn || !mqvpn_dgram_tx_on_ack(&conn->tx, id, acked)) return;
    if (acked) {
        conn->dgram_acked_cnt++;
        conn->client->dgram_acked++;
    } else {
        conn->dgram_lost_cnt++;
        conn->client->dgram_lost++;
    }
}

static void
cb_dgram_acked(xqc_h3_conn_t *h, uint64_t id, void *ud)
{
    (void)h;
    cli_dgram_notify((cli_conn_t *)ud, id, 1);
}

static int
cb_dgram_lost(xqc_h3_conn_t *h, uint64_t id, void *ud)
{
    (void)h;
    cli_dgram_notify((cli_conn_t *)ud, id, 0);
    return 0;
}

static void
cb_dgram_mss_updated(xqc_h3_conn_t *h, size_t mss, void *ud)
{
    (void)h;
    cli_conn_t *conn = (cli_conn_t *)ud;
    if (!conn) return;
    conn->tx.dgram_mss = mss;
    mqvpn_client_t *c = conn->client;
    LOG_I(c, "datagram MSS updated: %zu", mss);

    if (c->tun_active) {
        size_t udp_mss =
            xqc_h3_ext_masque_udp_mss(mss, conn->tx.masque_stream_id, MQVPN_CTX_IP);
        if (udp_mss >= 68) {
            int new_mtu = (int)udp_mss;
            if (cli_check_ipv6_mtu(conn, new_mtu) < 0) return;
            cli_dedup_update(conn, udp_mss);
            new_mtu = cli_tun_mtu(conn, new_mtu);
            if (cli_check_ipv4_mtu(conn, new_mtu) < 0) return;
            if (new_mtu != c->last_notified_mtu) {
                c->mtu = new_mtu;
                c->last_notified_mtu = new_mtu;
                if (c->cbs.mtu_updated) c->cbs.mtu_updated(new_mtu, c->user_ctx);
            }
        }
    }
}

/* ─── Multipath helpers ─── */

/* Whether a path runs STANDBY. Under failover, exactly the paths with
 * MQVPN_PATH_FLAG_BACKUP are, so a path's role never depends on the order
 * paths are added. Under backup_fec the flag decides once any path was added
 * with it; until then every path but the bootstrap one (xquic path id 0) is. */
static int
client_path_is_backup(const mqvpn_client_t *c, const path_entry_t *p, int bootstrap)
{
    if (!mqvpn_sched_secondary_standby(c->config.scheduler)) return 0;
    if (c->config.scheduler == MQVPN_SCHED_FAILOVER || c->backup_flag_seen)
        return (p->flags & MQVPN_PATH_FLAG_BACKUP) != 0;
    return !bootstrap;
}

/* Whether a path that xquic refused for want of a path ID still waits for
 * one: neither open since nor removed. */
static int
client_waits_for_path_id(const mqvpn_client_t *c, const cli_conn_t *conn)
{
    for (int i = 0; i < c->n_paths; i++) {
        const path_entry_t *p = &c->paths[i];
        if (!(conn->path_id_refused_mask & (1u << i))) continue;
        if (p->xquic_path_live || !p->transport_attached) continue;
        if (p->state == PATH_LC_PENDING || p->state == PATH_LC_CREATE_WAIT ||
            p->state == PATH_LC_DEGRADED || p->state == PATH_LC_CLOSED_RECOVERABLE)
            return 1;
    }
    return 0;
}

/* Call xqc_conn_create_path() for p. On OK, *out_path_id receives the new
 * xqc-side path_id; on fail it is 0. Every attempt goes through here, so it
 * also keeps the connection's path ID record for tick_path_id_watchdog. */
static xqc_int_t
create_xquic_path(mqvpn_client_t *c, const path_entry_t *p, uint64_t *out_path_id)
{
    int path_status = client_path_is_backup(c, p, 0) ? 1 : 0;
    *out_path_id = 0;
    xqc_int_t ret =
        xqc_conn_create_path(c->engine, &c->conn->cid, out_path_id, path_status);
    uint32_t bit = 1u << (p - c->paths);
    if (ret != -XQC_EMP_NO_AVAIL_PATH_ID) c->conn->path_id_refused_mask &= ~bit;
    if (ret == 0) {
        c->conn->path_id_blocked_since_us = 0;
        c->conn->path_id_retried = 0;
        c->conn->path_ids_exhausted = 0;
    } else if (ret == -XQC_EMP_NO_AVAIL_PATH_ID) {
        /* The refused paths of an earlier wait have all gone (a path removed
         * and added back before the next tick): this refusal starts anew. */
        if (!client_waits_for_path_id(c, c->conn)) {
            c->conn->path_id_blocked_since_us = 0;
            c->conn->path_id_retried = 0;
            c->conn->path_ids_exhausted = 0;
        }
        c->conn->path_id_refused_mask |= bit;
        /* Usually a grant is on its way: it takes two round trips
         * (MAX_PATH_ID, then the new IDs' connection IDs), longer on a lossy
         * link. No frame says a server grants no more (an mqvpn server stops
         * at max_path_id_grant_max_value), so PATH_ID_GRANT_TIMEOUT_US of
         * refusals is taken to mean that: tick_path_id_watchdog reconnects. */
        uint64_t now = client_now_us(c);
        if (c->conn->path_id_blocked_since_us == 0) {
            c->conn->path_id_blocked_since_us = now;
        } else if (now - c->conn->path_id_blocked_since_us >= PATH_ID_GRANT_TIMEOUT_US &&
                   c->conn->path_ids_exhausted == 0) {
            c->conn->path_ids_exhausted = 1;
        }
    }
    return ret;
}

/* Classify an xqc_conn_create_path() result. */
static activate_result_t
activate_classify(xqc_int_t ret)
{
    if (ret == 0) return ACTIVATE_OK;
    if (ret == -XQC_EMP_CREATE_PATH) return ACTIVATE_PERMANENT_FAIL;
    return ACTIVATE_TRANSIENT_FAIL;
}

/* create_xquic_path() and classify the result, for path_on_event()'s ctx
 * (RETRY_TIMER / MANUAL_REACTIVATE).
 *
 * requested: the platform asked for the path (mqvpn_client_reactivate_path).
 * A refusal for want of a path ID then marks the slot in wait_path_id_mask,
 * and reactivate_waiting_paths carries the request out when xquic has one.
 * The retry timer (requested = 0) marks nothing: its refused attempt is a
 * failed retry like any other. Any attempt xquic does not refuse that way
 * ends the wait. */
static activate_result_t
activate_via_xquic_classify(mqvpn_client_t *c, const path_entry_t *p, int requested,
                            uint64_t *out_path_id)
{
    xqc_int_t ret = create_xquic_path(c, p, out_path_id);
    uint32_t bit = 1u << (p - c->paths);
    if (ret != -XQC_EMP_NO_AVAIL_PATH_ID)
        c->wait_path_id_mask &= ~bit;
    else if (requested)
        c->wait_path_id_mask |= bit;
    return activate_classify(ret);
}

/* Create an xquic path for a secondary slot; path_on_event(ACTIVATE_REQUESTED)
 * does the state change.
 *
 * xquic opens a path only on a path ID for which the server has acknowledged
 * one of our connection IDs (xqc_conn_get_available_path_id); past the limit,
 * a MAX_PATH_ID grant adds more. Until then it fails with
 * -XQC_EMP_NO_AVAIL_PATH_ID and calls ready_to_create_path_notify once an ID is
 * usable. That is no path failure: the slot stays PENDING for
 * cb_ready_to_create_path and spends no retry. Returns -1 then, 0 otherwise.
 *
 * A backup path (client_path_is_backup) is created STANDBY: backup_fec sends
 * it only FEC repair symbols, failover no data while an AVAILABLE path works. */
static int
client_activate_path(mqvpn_client_t *c, path_entry_t *p, int idx)
{
    if (p->xquic_path_live) return 0;

    uint64_t new_id = 0;
    xqc_int_t ret = create_xquic_path(c, p, &new_id);
    if (ret == -XQC_EMP_NO_AVAIL_PATH_ID) {
        LOG_I(c, "path[%d] activate: no path ID available yet, waiting for one", idx);
        return -1;
    }
    activate_result_t r = activate_classify(ret);
    LOG_I(c, "path[%d] activate: result=%s id=%llu", idx,
          r == ACTIVATE_OK               ? "OK"
          : r == ACTIVATE_PERMANENT_FAIL ? "PERMANENT"
                                         : "TRANSIENT",
          (unsigned long long)new_id);

    path_event_ctx_t ctx = {
        .result = r,
        .new_xqc_path_id = new_id,
        .now_us = client_now_us(c),
    };
    path_on_event(c, p, PATH_EVENT_ACTIVATE_REQUESTED, &ctx);
    return 0;
}

/* Activate every PATH_LC_PENDING slot in order, until xquic has no path ID for
 * one (see client_activate_path): the rest would be refused alike and wait for
 * the next ready_to_create_path. Returns -1 then, 0 otherwise. CREATE_WAIT
 * slots wait for their retry timer instead. */
static int
activate_pending_paths(mqvpn_client_t *c)
{
    for (int i = 0; i < c->n_paths; i++) {
        path_entry_t *p = &c->paths[i];
        if (p->state != PATH_LC_PENDING) continue;
        if (client_activate_path(c, p, i) < 0) return -1;
    }
    return 0;
}

static int reactivate_slot_eligible(const path_entry_t *p);

/* Carry out each reactivation in wait_path_id_mask, in slot order, until
 * xquic has no path ID for one again: the same attempt and event as in
 * mqvpn_client_reactivate_path(). The bit of a slot that call would refuse
 * by now is dropped. */
static void
reactivate_waiting_paths(mqvpn_client_t *c)
{
    for (int i = 0; i < c->n_paths; i++) {
        path_entry_t *p = &c->paths[i];
        uint32_t bit = 1u << i;
        if (!(c->wait_path_id_mask & bit)) continue;
        if (reactivate_slot_eligible(p) != MQVPN_OK) {
            c->wait_path_id_mask &= ~bit;
            continue;
        }
        uint64_t new_id = 0;
        activate_result_t r = activate_via_xquic_classify(c, p, 1, &new_id);
        if (c->wait_path_id_mask & bit) return; /* no path ID again */
        LOG_I(c, "path[%d] path ID available, reactivating: result=%s id=%llu", i,
              r == ACTIVATE_OK               ? "OK"
              : r == ACTIVATE_PERMANENT_FAIL ? "PERMANENT"
                                             : "TRANSIENT",
              (unsigned long long)new_id);
        path_event_ctx_t ctx = {
            .result = r,
            .new_xqc_path_id = new_id,
            .now_us = client_now_us(c),
        };
        path_on_event(c, p, PATH_EVENT_MANUAL_REACTIVATE, &ctx);
    }
}

/* End the post-request hold (TUNNEL_READY): secondary paths may now activate.
 * If multipath_ready is still 0, cb_ready_to_create_path activates later. */
static void
client_release_path_hold(mqvpn_client_t *c)
{
    if (!c->hold_extra_paths) return;
    c->hold_extra_paths = 0;
    if (c->multipath_ready && c->config.multipath) activate_pending_paths(c);
}

/* ─── Multipath callbacks ─── */

static void
cb_ready_to_create_path(const xqc_cid_t *cid, void *conn_user_data)
{
    (void)cid;
    cli_conn_t *conn = (cli_conn_t *)conn_user_data;
    mqvpn_client_t *c = conn->client;

    c->multipath_ready = 1;
    /* A path ID is usable: whatever xquic refused before, the server has
     * granted since (tick_path_id_watchdog). */
    conn->path_id_blocked_since_us = 0;
    conn->path_id_retried = 0;
    conn->path_ids_exhausted = 0;
    if (!c->config.multipath || c->hold_extra_paths) return;

    if (activate_pending_paths(c) < 0) return; /* none left for the waiting paths */
    reactivate_waiting_paths(c);
}

MQVPN_INTERNAL
void
mqvpn_client_test_reset_paths_for_reconnect(mqvpn_client_t *c)
{
    client_reset_paths_for_reconnect(c);
}

MQVPN_INTERNAL
void
mqvpn_client_test_ready_to_create_path(mqvpn_client_t *c)
{
    cb_ready_to_create_path(NULL, c->conn);
}

MQVPN_INTERNAL
void
mqvpn_client_test_release_path_hold(mqvpn_client_t *c)
{
    client_release_path_hold(c);
}

/* Test-only: a transient activation failure via path_on_event():
 * ACTIVATE_REQUESTED on a PENDING slot, RETRY_TIMER otherwise. */
MQVPN_INTERNAL
int
mqvpn_client_apply_path_activation_failure(mqvpn_client_t *c, mqvpn_path_handle_t handle,
                                           uint64_t now_us)
{
    if (!c) return -1;
    path_entry_t *p = find_path_by_handle(c, handle);
    if (!p) return -1;
    path_event_ctx_t ctx = {.result = ACTIVATE_TRANSIENT_FAIL, .now_us = now_us};
    path_event_t ev = (p->state == PATH_LC_PENDING) ? PATH_EVENT_ACTIVATE_REQUESTED
                                                    : PATH_EVENT_RETRY_TIMER;
    path_on_event(c, p, ev, &ctx);
    return 0;
}

/* Test-only: the same with a permanent failure. */
MQVPN_INTERNAL
int
mqvpn_client_test_apply_path_create_permanent_failure(mqvpn_client_t *c,
                                                      mqvpn_path_handle_t handle)
{
    if (!c) return -1;
    path_entry_t *p = find_path_by_handle(c, handle);
    if (!p) return -1;
    path_event_ctx_t ctx = {.result = ACTIVATE_PERMANENT_FAIL,
                            .now_us = client_now_us(c)};
    path_event_t ev = (p->state == PATH_LC_PENDING) ? PATH_EVENT_ACTIVATE_REQUESTED
                                                    : PATH_EVENT_RETRY_TIMER;
    path_on_event(c, p, ev, &ctx);
    return 0;
}

/* Test-only: force a slot into VALIDATING on xqc_path_id without xquic. The
 * direct writes carry LINT-ALLOW for check_lifecycle_field_writes.sh. */
MQVPN_INTERNAL
int
mqvpn_client_test_force_validating(mqvpn_client_t *c, mqvpn_path_handle_t handle,
                                   uint64_t xqc_path_id)
{
    if (!c) return -1;
    path_entry_t *p = find_path_by_handle(c, handle);
    if (!p) return -1;
    /* Seed VALIDATING's invariants (path_invariant_check). transport_released
     * is not seeded: it comes from mqvpn_client_add_path, and a released slot
     * fails the check below. */
    p->transport_attached = 1;    /* LINT-ALLOW: test wrapper seed */
    p->xquic_path_live = 1;       /* LINT-ALLOW: test wrapper seed */
    p->xqc_path_id = xqc_path_id; /* LINT-ALLOW: test wrapper seed */
    p->recreate_after_us = 0;     /* LINT-ALLOW: test wrapper seed */
    p->path_stable_since_us = 0;  /* LINT-ALLOW: test wrapper seed */
    p->recreate_retries = 0;      /* LINT-ALLOW: test wrapper seed */
    set_path_state_with_log(c, p, PATH_LC_VALIDATING, PATH_REASON_ACTIVATE_OK);
    path_invariant_check(p);
    return 0;
}

MQVPN_INTERNAL
void
mqvpn_client_test_validation_ok(mqvpn_client_t *c, mqvpn_path_handle_t h)
{
    path_entry_t *p = c ? find_path_by_handle(c, h) : NULL;
    if (!p) return;
    path_event_ctx_t ctx = {.validated_target = PATH_LC_ACTIVE,
                            .now_us = client_now_us(c)};
    path_on_event(c, p, PATH_EVENT_VALIDATION_OK, &ctx);
    path_invariant_check(p);
}

/* Test-only: seed the stability timer inputs of mqvpn_client_get_interest
 * without xquic. xquic_live=0 models a stale anchor the timer must ignore. No
 * path_invariant_check: the shape is deliberately inconsistent. */
MQVPN_INTERNAL
int
mqvpn_client_test_set_path_stable_us(mqvpn_client_t *c, mqvpn_path_handle_t handle,
                                     uint64_t stable_since_us, int xquic_live)
{
    if (!c) return -1;
    path_entry_t *p = find_path_by_handle(c, handle);
    if (!p) return -1;
    p->path_stable_since_us = stable_since_us; /* LINT-ALLOW: test wrapper seed */
    p->xquic_path_live = xquic_live ? 1 : 0;   /* LINT-ALLOW: test wrapper seed */
    return 0;
}

/* Test-only: force VALIDATING, then XQUIC_REMOVED (VALIDATING -> CREATE_WAIT). */
MQVPN_INTERNAL
int
mqvpn_client_test_force_validating_then_remove(mqvpn_client_t *c,
                                               mqvpn_path_handle_t handle,
                                               uint64_t xqc_path_id)
{
    if (mqvpn_client_test_force_validating(c, handle, xqc_path_id) < 0) return -1;
    path_entry_t *p = find_path_by_handle(c, handle);
    if (!p) return -1;
    path_event_ctx_t ctx = {.now_us = client_now_us(c)};
    path_on_event(c, p, PATH_EVENT_XQUIC_REMOVED, &ctx);
    return 0;
}

static int path_xquic_abandon_due(const path_entry_t *p);

/* Test-only: path_xquic_abandon_due() by handle. */
MQVPN_INTERNAL
int
mqvpn_client_test_abandon_due(mqvpn_client_t *c, mqvpn_path_handle_t handle)
{
    if (!c) return -1;
    path_entry_t *p = find_path_by_handle(c, handle);
    if (!p) return -1;
    return path_xquic_abandon_due(p);
}

/* Test-only: the internal lifecycle state name (static string; NULL on bad
 * input) and recreate_retries, for transitions the public status hides
 * (CREATE_WAIT and PENDING both show PENDING). */
MQVPN_INTERNAL
const char *
mqvpn_client_test_get_path_state_name(mqvpn_client_t *c, mqvpn_path_handle_t handle,
                                      int *out_retries)
{
    if (!c) return NULL;
    path_entry_t *p = find_path_by_handle(c, handle);
    if (!p) return NULL;
    if (out_retries) *out_retries = p->recreate_retries;
    return path_lifecycle_name(p->state);
}

/* xquic removed a path; path_on_xquic_removed picks the next state. */
static void
cb_path_removed(const xqc_cid_t *cid, uint64_t path_id, void *conn_user_data)
{
    (void)cid;
    cli_conn_t *conn = (cli_conn_t *)conn_user_data;
    mqvpn_client_t *c = conn->client;

    path_entry_t *p = find_path_by_xqc_id(c, path_id);
    if (!p) {
        LOG_D(c, "cb_path_removed: no slot for path_id=%" PRIu64, path_id);
        return;
    }

    LOG_I(c, "xquic removed path: path_id=%" PRIu64 " iface=%s state=%s", path_id,
          p->name, path_lifecycle_name(p->state));

    path_event_ctx_t ctx = {.now_us = client_now_us(c)};
    path_on_event(c, p, PATH_EVENT_XQUIC_REMOVED, &ctx);
}

/* ─── Connection destroy (Level 2) ─── */

static void
cli_conn_destroy(mqvpn_client_t *c)
{
    if (!c->conn) return;

    cli_conn_t *conn = c->conn;

    /* h3_conn and masque_request belong to xquic, which frees them through
     * the close notifies (already run on reconnect); only conn is ours. */
    conn->tx.h3_conn = NULL;
    conn->masque_request = NULL;
    conn->tunnel_ok = 0;
    conn->addr_assigned = 0;
    conn->addr6_assigned = 0;

    if (conn->tx.reorder_tx) {
        mqvpn_reorder_tx_free(conn->tx.reorder_tx);
        conn->tx.reorder_tx = NULL;
    }
    if (conn->reorder_rx) {
        mqvpn_reorder_rx_free(conn->reorder_rx);
        conn->reorder_rx = NULL;
    }
    mqvpn_redundant_tx_free(conn->tx.redundant_tx);
    conn->tx.redundant_tx = NULL;
    mqvpn_dgram_fq_free(conn->tx.dgram_fq);
    conn->tx.dgram_fq = NULL;

#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
    /* tcp_lane before lwip_ctx: freeing it aborts every flow's pcb */
    if (conn->tcp_lane) {
        mqvpn_tcp_lane_free(conn->tcp_lane);
        conn->tcp_lane = NULL;
    }
    if (conn->lwip_ctx) {
        mqvpn_lwip_ctx_free(conn->lwip_ctx);
        conn->lwip_ctx = NULL;
    }
#endif

    free(conn);
    c->conn = NULL;
}

/* ─── Scheduler precondition predicate (used by client + server) ─── */

bool
mqvpn_check_scheduler_preconditions(mqvpn_scheduler_t scheduler, int n_paths)
{
    return scheduler == MQVPN_SCHED_BACKUP_FEC && n_paths < 2;
}

#include "mqvpn_engine_keys.h"

/* ─── Start a QUIC/H3 connection ─── */

static int
cli_start_connection(mqvpn_client_t *c)
{
    /* Only a re-entrant connect() (from a path_event of the pre-start slot
     * reset) can get here with a connection; a second one would overwrite
     * c->conn, and a later close notify would free the wrong one. */
    if (c->conn) {
        LOG_W(c, "connection start refused: a connection already exists");
        return -1;
    }

    c->handshake_timed_out = 0;          /* a new attempt */
    for (int i = 0; i < c->n_paths; i++) /* a failed send names only its attempt */
        if (c->paths[i].fail == MQVPN_PATH_FAIL_SEND)
            c->paths[i].fail = MQVPN_PATH_FAIL_NONE;
    c->conn_id++;
    cli_conn_t *conn = calloc(1, sizeof(*conn));
    if (!conn) return -1;
    conn->client = c;
    cli_conn_init_tx(conn);

    int multipath = c->config.multipath ? 1 : 0;

    /* Guard: primary path must be platform-attached before we create the
     * xquic connection (avoids leaking an xquic conn on early bail-out). */
    if (c->n_paths > 0 && c->primary_path_idx < c->n_paths) {
        path_entry_t *pp = &c->paths[c->primary_path_idx];
        if (!pp->transport_attached) {
            LOG_W(c, "primary path[%s] not ready (attached=%d state=%s)", pp->name,
                  pp->transport_attached, path_lifecycle_name(pp->state));
            goto cleanup;
        }
    }

    /* Connection settings — see src/mqvpn_conn_settings.c for the full body. */
    xqc_conn_settings_t cs;
    mqvpn_conn_settings_input_t cs_input = {
        .is_server = false,
        .enable_multipath = (multipath != 0),
        .scheduler = c->config.scheduler,
        .cc = c->config.cc,
        .init_max_path_id = c->config.init_max_path_id,
        .path_mtu = c->config.path_mtu,
        .pmtud = c->config.pmtud != 0,
        .reorder = c->config.reorder.mode != MQVPN_REORDER_OFF,
        .dedup = c->config.redundant && c->config.redundant_dedup,
        .recv_rate_bytes_per_sec = c->config.recv_rate_limit,
        .reinjection = c->config.reinjection,
        .reinj_srtt_factor_pct = c->config.reinj_srtt_factor_pct,
        .reinj_hard_deadline_ms = c->config.reinj_hard_deadline_ms,
        .reinj_deadline_lower_bound_ms = c->config.reinj_deadline_lower_bound_ms,
        /* set by init_xquic_engine, which runs in mqvpn_client_new() before
         * any cli_start_connection() — connect and reconnect alike */
        .defer_send_flush = (c->tx_batch != 0),
        .disable_bbr2_fast_convergence = (c->config.bbr2_fast_convergence == 0),
        .disable_bbr2_rttvar_compensation = (c->config.bbr2_rttvar_compensation == 0),
        .hybrid = c->config.hybrid.enabled != 0,
    };
    mqvpn_build_conn_settings(&cs_input, &cs);
    /* Read back from the built settings, so this is the flag set xquic is
     * handed. The "bbr2 flags: " line is byte-identical on both endpoints. */
    if (!c->bbr2_flags_logged &&
        cs.cong_ctrl_callback.xqc_cong_ctl_init == xqc_bbr2_cb.xqc_cong_ctl_init) {
        uint32_t f = cs.cc_params.cc_optimization_flags;
        LOG_I(c, "bbr2 flags: fast_convergence=%s rttvar_compensation=%s",
              (f & XQC_BBR2_FLAG_FAST_CONVERGENCE) ? "on" : "off",
              (f & XQC_BBR2_FLAG_RTTVAR_COMPENSATION) ? "on" : "off");
        c->bbr2_flags_logged = 1;
    }

    if (c->config.reinjection == MQVPN_REINJ_DEADLINE) {
        /* Read back from the just-built cs, not the raw config: this
         * reflects the 0->default fallback AND the lower<=hard clamp
         * applied in mqvpn_apply_reinjection(). */
        LOG_I(c,
              "reinjection enabled: mode=deadline factor_pct=%d hard_ms=%d lower_ms=%d",
              (int)(cs.reinj_flexible_deadline_srtt_factor * 100 + 0.5),
              (int)(cs.reinj_hard_deadline / 1000),
              (int)(cs.reinj_deadline_lower_bound / 1000));
        if (!c->config.hybrid.enabled) {
            LOG_W(c, "reinjection mode=deadline protects only stream traffic; hybrid "
                     "lane is disabled, effect limited to control streams");
        }
    } else if (c->config.reinjection == MQVPN_REINJ_IDLE) {
        LOG_I(c, "reinjection enabled: mode=%s",
              mqvpn_reinj_to_name(c->config.reinjection));
    }

    if (c->config.redundant) {
        char ports[MQVPN_REDUNDANT_MAX_PORTS * 6 + 4] = "all";
        for (int i = 0, o = 0; i < c->config.n_redundant_ports; i++) {
            int n = snprintf(ports + o, sizeof(ports) - (size_t)o, "%s%u", i ? "," : "",
                             (unsigned)c->config.redundant_ports[i]);
            if (n < 0 || (size_t)n >= sizeof(ports) - (size_t)o) break;
            o += n;
        }
        LOG_I(c, "redundant mode enabled: ports=%s", ports);
        if (c->config.scheduler == MQVPN_SCHED_BACKUP_FEC)
            LOG_W(c, "redundant mode has no effect with scheduler backup_fec (the "
                     "second path stays on standby)");
    }

    /* insecure, else pin or verifier (APP_VERIFY), else the library's root
     * store and hostname check (mqvpn_client_cert_verify_flags). */
    xqc_conn_ssl_config_t ssl_cfg;
    memset(&ssl_cfg, 0, sizeof(ssl_cfg));
    ssl_cfg.cert_verify_flag = mqvpn_client_cert_verify_flags(&c->config);

    const char *sni = cli_effective_sni(&c->config);

    mqvpn_server_addrs_started(&c->server_addrs, c->primary_path_idx);
    const xqc_cid_t *cid =
        xqc_h3_connect(c->engine, &cs, NULL, 0, sni, 0, &ssl_cfg,
                       (struct sockaddr *)&c->server_addr, c->server_addrlen, conn);
    if (!cid) {
        LOG_E(c, "xqc_h3_connect failed");
        goto cleanup;
    }

    /* cid may be misaligned inside xquic's internal structures */
    memcpy(&conn->cid, (const void *)cid, sizeof(conn->cid));
    if (conn->tx.h3_conn) xqc_h3_ext_datagram_set_user_data(conn->tx.h3_conn, conn);

    /* xquic creates path_id 0 with the connection, without
     * xqc_conn_create_path(), so the primary goes to VALIDATING directly
     * rather than through ACTIVATE_REQUESTED. */
    if (c->n_paths > 0 && c->primary_path_idx < c->n_paths) {
        path_entry_t *pp = &c->paths[c->primary_path_idx];
        pp->xqc_path_id = 0;     /* LINT-ALLOW: primary bootstrap */
        pp->xquic_path_live = 1; /* LINT-ALLOW: primary bootstrap */
        set_path_state_with_log(c, pp, PATH_LC_VALIDATING, PATH_REASON_ACTIVATE_OK);
        path_invariant_check(pp);
    }

    c->conn = conn; /* ownership transfer — cleanup won't free */

    conn->tx.dgram_fq = mqvpn_dgram_fq_new(
        MQVPN_DGRAM_FQ_MAX_BYTES, MQVPN_DGRAM_FQ_MAX_WAIT_US, MQVPN_DGRAM_FQ_QUANTUM);
    if (!conn->tx.dgram_fq)
        LOG_W(c, "datagram queue alloc failed; dropping datagrams xquic cannot take");

    if (c->config.redundant) {
        conn->tx.redundant_tx = mqvpn_redundant_tx_new();
        if (!conn->tx.redundant_tx)
            LOG_W(c, "redundant mode alloc failed; sending without redundancy");
    }
    /* Reorder engines when enabled locally. TX sends RAW until
     * peer_reorder_supported; RX accepts stamped datagrams from the start. The
     * hash seeds need not match the peer's. */
    if (c->config.reorder.mode != MQVPN_REORDER_OFF) {
        uint64_t seed_base = client_now_us(c) ^ ((uint64_t)c->conn_id << 32);
        conn->tx.reorder_tx = mqvpn_reorder_tx_new(&c->config.reorder, seed_base);
        conn->reorder_rx = mqvpn_reorder_rx_new(
            &c->config.reorder, seed_base ^ 0x9e3779b9, cli_reorder_deliver, conn);
        if (!conn->tx.reorder_tx || !conn->reorder_rx) {
            LOG_W(c, "reorder engine alloc failed; falling back to RAW");
            if (conn->tx.reorder_tx) {
                mqvpn_reorder_tx_free(conn->tx.reorder_tx);
                conn->tx.reorder_tx = NULL;
            }
            if (conn->reorder_rx) {
                mqvpn_reorder_rx_free(conn->reorder_rx);
                conn->reorder_rx = NULL;
            }
        }
    }

    conn = NULL;

    LOG_I(c, "connecting to %s:%d (multipath=%d, paths=%d)", c->config.server_host,
          c->config.server_port, multipath, c->n_paths);
    return 0;

cleanup:
    free(conn);
    return -1;
}

/* ================================================================
 *  Public API — Lifecycle
 * ================================================================ */


/* Create xquic engine with transport + H3 + datagram callbacks. Returns 0 on success. */
static int
init_xquic_engine(mqvpn_client_t *c)
{
    const mqvpn_config_t *cfg = &c->config;
    xqc_engine_ssl_config_t engine_ssl;
    memset(&engine_ssl, 0, sizeof(engine_ssl));
    engine_ssl.ciphers = XQC_TLS_CIPHERS;
    engine_ssl.groups = MQVPN_TLS_GROUPS;

    xqc_engine_callback_t engine_cbs = {
        .set_event_timer = cb_set_event_timer,
        .log_callbacks =
            {
                .xqc_log_write_err = cb_xqc_log_write,
                .xqc_log_write_stat = cb_xqc_log_write,
            },
    };

    /* The receive times handed to xqc_engine_packet_process() come from
     * client_now_us(), so xquic's timers must run on the same clock: the
     * injected one (Android: CLOCK_BOOTTIME) or the library's. xquic's clock
     * is process-wide (see mqvpn_clock.c), so take a share of it; it is
     * refused while another client or a server runs on a different clock. */
    if (mqvpn_xqc_clock_acquire(cfg->clock_fn, cfg->clock_ctx) != 0) {
        LOG_E(c, "another client or server of this process runs on a different "
                 "clock (xquic's clock is process-wide)");
        return -1;
    }
    c->xqc_clock_held = 1;
    if (cfg->clock_fn) engine_cbs.realtime_ts = mqvpn_xqc_clock_now;
    engine_cbs.monotonic_ts = mqvpn_xqc_clock_now;

    xqc_transport_callbacks_t tcbs = {
        .write_socket = cb_write_socket,
        .write_socket_ex = cb_write_socket_ex,
        .save_token = cb_save_token,
        .save_session_cb = cb_save_session,
        .save_tp_cb = cb_save_tp,
        .cert_verify_cb = cb_cert_verify,
        .cert_verify_failed_notify = cb_cert_verify_failed,
        .ready_to_create_path_notify = cb_ready_to_create_path,
        .path_removed_notify = cb_path_removed,
        .conn_closing = cb_conn_closing,
    };

    xqc_config_t xconfig;
    if (xqc_engine_get_default_config(&xconfig, XQC_ENGINE_CLIENT) < 0) goto fail;
    xconfig.cfg_log_level = mqvpn_xqc_log_level(cfg->log_level);
    if (mqvpn_engine_keys_set_client(&xconfig) != 0) goto fail;

#if defined(__linux__)
    /* cli_start_connection() sets defer_send_flush from tx_batch. The GSO probe
     * and its "udp-gso: " marker belong to the POSIX bind (src/bind/posix.c). */
    if (mqvpn_tx_batch_register(cfg->udp_gso, cb_write_mmsg_ex, &tcbs, &xconfig))
        c->tx_batch = 1;
#endif

    c->engine = xqc_engine_create(XQC_ENGINE_CLIENT, &xconfig, &engine_ssl, &engine_cbs,
                                  &tcbs, c);
    if (!c->engine) goto fail;

    /* H3 callbacks */
    xqc_h3_callbacks_t h3_cbs = {
        .h3c_cbs =
            {
                .h3_conn_create_notify = cb_h3_conn_create,
                .h3_conn_close_notify = cb_h3_conn_close,
                .h3_conn_handshake_finished = cb_h3_conn_handshake_finished,
            },
        .h3r_cbs =
            {
                .h3_request_close_notify = cb_request_close,
                .h3_request_read_notify = cb_request_read,
                .h3_request_write_notify = cb_request_write,
                .h3_request_closing_notify = cb_request_closing_notify,
            },
        .h3_ext_dgram_cbs =
            {
                .dgram_read_notify = cb_dgram_read,
                .dgram_write_notify = cb_dgram_write,
                .dgram_acked_notify = cb_dgram_acked,
                .dgram_lost_notify = cb_dgram_lost,
                .dgram_mss_updated_notify = cb_dgram_mss_updated,
            },
    };
    if (xqc_h3_ctx_init(c->engine, &h3_cbs) != XQC_OK) goto fail;

    xqc_h3_conn_settings_t h3s = {
        .max_field_section_size = 32 * 1024,
        .qpack_blocked_streams = 64,
        .qpack_enc_max_table_capacity = 16 * 1024,
        .qpack_dec_max_table_capacity = 16 * 1024,
        .enable_connect_protocol = 1,
        .h3_datagram = 1,
    };
    xqc_h3_engine_set_local_settings(c->engine, &h3s);
    return 0;

fail:
    client_destroy_engine(c);
    return -1;
}

mqvpn_client_t *
mqvpn_client_new(const mqvpn_config_t *cfg, const mqvpn_client_callbacks_t *cbs,
                 void *user_ctx)
{
    if (!client_validate_new_args(cfg, cbs)) return NULL;

    mqvpn_client_t *c = calloc(1, sizeof(*c));
    if (!c) return NULL;

    client_init_handle(c, cfg, cbs, user_ctx);

    /* insecure=1: xquic never calls cert_verify_cb, so a verifier or pin is
     * ignored. Warned once here, not on every connect. */
    if (c->config.insecure && c->config.cert_verify_fn)
        LOG_W(c, "insecure=1 overrides the configured certificate verifier: "
                 "the server certificate will not be checked");
    if (c->config.insecure && c->config.has_server_pin)
        LOG_W(c, "insecure=1 overrides the configured server pin: "
                 "the server certificate will not be checked");

#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
    /* Warn at startup, too, that the lane will clamp tcp_max_flows to the lwIP
     * pcb pool. Judge the sanitized value: 0 becomes the default, which on
     * the iOS profile already exceeds the bound. */
    {
        mqvpn_hybrid_config_t hcfg = c->config.hybrid;
        (void)mqvpn_hybrid_config_sanitize(&hcfg, NULL, 0);
        if (hcfg.enabled && hcfg.tcp_mode != MQVPN_HYBRID_TCP_RAW &&
            hcfg.tcp_max_flows > mqvpn_tcp_lane_pool_flow_bound()) {
            LOG_W(c,
                  "hybrid: configured tcp_max_flows %u exceeds lwIP pcb pool bound "
                  "%u and will be clamped at tunnel setup",
                  hcfg.tcp_max_flows, mqvpn_tcp_lane_pool_flow_bound());
        }
    }
#endif

    if (init_xquic_engine(c) < 0) {
        client_destroy_engine(c);
        free(c);
        return NULL;
    }

    return c;
}

/* Drive the engine once to send deferred datagrams (server twin:
 * svr_flush_deferred_sends). Only with tunnel_ok: on_tun_packet queues
 * nothing before it, and running the engine mid-handshake can tear the
 * connection down. */
static void
cli_flush_deferred_sends(mqvpn_client_t *c)
{
    if (c->tx_batch && c->engine && c->conn && c->conn->tunnel_ok)
        xqc_engine_main_logic(c->engine);
}

void
mqvpn_client_destroy(mqvpn_client_t *client)
{
    if (!client) return;

    /* The flush below can close the connection. shutting_down stops
     * cb_h3_conn_close from reconnecting; state_changed and tunnel_closed may
     * still fire during destroy (see mqvpn_client_destroy in libmqvpn.h). */
    client->shutting_down = 1;

    /* Best-effort send of accepted datagrams, as in mqvpn_client_disconnect. */
    cli_flush_deferred_sends(client);

    /* TX offload summary (twin of platform_linux.c's "udp-rx: " line). After
     * the flush, and the engine teardown sends nothing, so the totals are
     * final. Logged always, so scripts parse one line per run. Not prefixed
     * "udp-gso: ", whose absence is asserted with UdpGso=false. */
    uint64_t tx_sends, tx_datagrams;
    client_tx_totals(client, &tx_sends, &tx_datagrams);
    LOG_I(client, MQVPN_UDP_TX_LINE_FMT, tx_sends, tx_datagrams, client->config.udp_gso);

    client_destroy_engine(client);
    cli_conn_destroy(client);

    /* Finalise every transport still attached: no released notification
     * comes after destroy. The platform closes the sockets next. */
    for (int i = 0; i < client->n_paths; i++) {
        path_entry_t *p = &client->paths[i];
        if (!p->transport_released) client_finalize_transport(client, p);
    }
    free(client);
}

int
mqvpn_client_connect(mqvpn_client_t *c)
{
    if (!c) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(c);

    /* re-entrancy fence (see in_connect) */
    if (c->in_connect) {
        LOG_W(c, "connect() re-entered from a client callback; rejected");
        return MQVPN_ERR_INVALID_ARG;
    }

    if (!mqvpn_state_transition_valid(c->state, MQVPN_STATE_CONNECTING))
        return MQVPN_ERR_INVALID_ARG;

    c->in_connect = 1;

    /* From RECONNECTING, run tick_reconnect's pre-start reset: the dead
     * connection's slots keep their xquic bindings (xquic fires no
     * path_removed_notify on conn destroy), stale states and multipath_ready,
     * and secondaries left ACTIVE would never activate again. Disarm the
     * retry so tick_reconnect cannot start a second connection; a failed
     * start re-arms it below. */
    int from_reconnecting = (c->state == MQVPN_STATE_RECONNECTING);
    if (from_reconnecting) {
        c->reconnect_scheduled_us = 0;
        c->prepare_pending = 0; /* the caller says it is ready */
        client_reset_paths_for_reconnect(c);
    }

    /* A snapshot at connect: a path added later does not retract it. */
    if (mqvpn_check_scheduler_preconditions(c->config.scheduler, c->n_paths)) {
        LOG_W(c,
              "backup_fec scheduler is most effective with >=2 paths; "
              "currently %d path(s) configured",
              c->n_paths);
    }

    /* Without FEC, mqvpn_apply_scheduler() falls back to minrtt. The CLI
     * parser rejects backup_fec then, but API users skip the parser. */
#if !defined(XQC_ENABLE_FEC) || !defined(XQC_ENABLE_XOR)
    if (c->config.scheduler == MQVPN_SCHED_BACKUP_FEC) {
        LOG_W(c, "backup_fec scheduler requested but library built without FEC "
                 "support (XQC_ENABLE_FEC/XQC_ENABLE_XOR); downgrading to minrtt");
    }
#endif

    int start_rc = cli_start_connection(c);
    /* The callbacks below see committed state, so they may call disconnect(). */
    c->in_connect = 0;

    if (start_rc < 0) {
        /* Re-arm the retry disarmed above, as tick_reconnect does on failure;
         * otherwise a RECONNECTING client never retries. */
        if (from_reconnecting && c->state == MQVPN_STATE_RECONNECTING) {
            int delay = client_arm_reconnect_timer(c);
            LOG_I(c, "manual reconnect failed, retrying in %ds (attempt %d)", delay,
                  c->reconnect_attempts);
            if (c->cbs.reconnect_scheduled)
                c->cbs.reconnect_scheduled(delay, c->user_ctx);
            client_request_prepare(c);
        }
        return MQVPN_ERR_ENGINE;
    }

    client_set_state(c, MQVPN_STATE_CONNECTING);
    /* Platform drives the engine via tick() — no main_logic here */
    return MQVPN_OK;
}

int
mqvpn_client_disconnect(mqvpn_client_t *c)
{
    if (!c) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(c);

    /* re-entrancy fence (see in_connect) */
    if (c->in_connect) {
        LOG_W(c, "disconnect() re-entered from a client callback; rejected");
        return MQVPN_ERR_INVALID_ARG;
    }

    if (c->state == MQVPN_STATE_CLOSED || c->state == MQVPN_STATE_IDLE) return MQVPN_OK;

    c->shutting_down = 1;
    if (c->conn && c->engine) {
        /* Flush first: with tx_batch, on_tun_packet returns MQVPN_OK once a
         * datagram is queued, and xqc_conn_close drops the send queue at once
         * (xquic linger is off). Best-effort: what the socket refuses (EAGAIN)
         * is still dropped; the synchronous API promises no drain. The flush
         * itself may close the conn, hence the re-check. */
        cli_flush_deferred_sends(c);
        if (c->conn && c->engine) {
            xqc_conn_close(c->engine, &c->conn->cid);
            xqc_engine_main_logic(c->engine);
        }
    }
    client_set_state(c, MQVPN_STATE_CLOSED);
    return MQVPN_OK;
}

/* ─── Path management ─── */

/* The public add-path outcome for the slot's state after activation (called
 * only when activation ran). Activation leaves the slot VALIDATING, ACTIVE or
 * STANDBY (live), PENDING (no path ID yet), CREATE_WAIT (transient failure)
 * or CLOSED_RECOVERABLE (permanent failure). Any other state is an FSM bug:
 * assert in debug, OK in release. */
static mqvpn_add_path_outcome_t
add_path_outcome_from_state(path_lifecycle_t s)
{
    switch (s) {
    case PATH_LC_PENDING:
    case PATH_LC_VALIDATING:
    case PATH_LC_ACTIVE:
    case PATH_LC_STANDBY: return MQVPN_ADD_PATH_OK;
    case PATH_LC_CREATE_WAIT: return MQVPN_ADD_PATH_TRANSIENT_FAIL;
    case PATH_LC_CLOSED_RECOVERABLE: return MQVPN_ADD_PATH_PERMANENT_FAIL;
    case PATH_LC_DEGRADED:
    case PATH_LC_CLOSED_DROPPED:
    case PATH_LC_CLOSED_FREE:
        /* unreachable (see above) */
        assert(0 && "add_path_outcome_from_state: lifecycle invariant violated");
        return MQVPN_ADD_PATH_OK;
    }
    /* unreachable: the switch has no default, so -Wswitch flags a new value */
    assert(0 && "add_path_outcome_from_state: unknown lifecycle value");
    return MQVPN_ADD_PATH_OK;
}

mqvpn_path_handle_t
mqvpn_client_add_path(mqvpn_client_t *c, const mqvpn_path_desc_t *desc,
                      const mqvpn_path_ops_t *ops, void *transport_ctx,
                      mqvpn_add_path_outcome_t *outcome)
{
    if (!c || !ops) return -1;
    ASSERT_TICK_THREAD(c);
    if (ops->struct_size < offsetof(mqvpn_path_ops_t, send) + sizeof(ops->send))
        return -1;
    if (!ops->send) return -1;
    /* Validate before touching a slot: mqvpn_client_on_socket_recv() copies
     * local_addr_len bytes out of the slot into a stack sockaddr_storage, so
     * bound it by both ends of the copy. */
    if (desc &&
        desc->struct_size >=
            offsetof(mqvpn_path_desc_t, local_addr_len) + sizeof(desc->local_addr_len) &&
        (desc->local_addr_len > sizeof(desc->local_addr) ||
         desc->local_addr_len > sizeof(((path_entry_t *)0)->local_addr)))
        return -1;

    /* Reuse only a CLOSED_FREE slot: a CLOSED_DROPPED one still waits for its
     * release notification, which would then hit the recycled handle.
     * Otherwise append; -1 when the table is full. */
    int idx = -1;
    for (int i = 0; i < c->n_paths; i++) {
        if (c->paths[i].state == PATH_LC_CLOSED_FREE) {
            idx = i;
            break;
        }
    }
    if (idx < 0) {
        if (c->n_paths >= MQVPN_MAX_PATHS) return -1;
        idx = c->n_paths++;
    }

    path_entry_t *p = &c->paths[idx];
    /* path_entry_init leaves the slot CLOSED_FREE, so EVENT_ADD moves it to
     * PENDING; path_on_add sets the attached/released flags. */
    path_entry_init(p);
    c->wait_path_id_mask &= ~(1u << idx);
    if (c->conn) c->conn->path_id_refused_mask &= ~(1u << idx);
    p->handle = c->next_path_handle++;
    client_copy_path_ops(&p->ops, ops);
    p->transport_ctx = transport_ctx;

    if (desc) {
        /* Field-guarded reads (same rule as the ops table): a field is taken
         * only when the caller's struct_size covers it whole. */
#define DESC_HAS(f) \
    (desc->struct_size >= offsetof(mqvpn_path_desc_t, f) + sizeof(desc->f))
        if (DESC_HAS(iface)) {
            memcpy(p->name, desc->iface, sizeof(p->name));
            p->name[sizeof(p->name) - 1] = '\0';
        }
        if (DESC_HAS(local_addr) && DESC_HAS(local_addr_len) &&
            desc->local_addr_len > 0) {
            memcpy(&p->local_addr, desc->local_addr, desc->local_addr_len);
            p->local_addr_len = desc->local_addr_len;
        }
        if (DESC_HAS(platform_net_id)) p->platform_net_id = desc->platform_net_id;
        if (DESC_HAS(flags)) p->flags = desc->flags;
        if (p->flags & MQVPN_PATH_FLAG_BACKUP) c->backup_flag_seen = 1;
#undef DESC_HAS
    }

    path_event_ctx_t add_ctx = {.now_us = client_now_us(c)};
    path_on_event(c, p, PATH_EVENT_ADD, &add_ctx);

    if (outcome) *outcome = MQVPN_ADD_PATH_OK;
    if (c->multipath_ready && c->config.multipath && c->conn && !c->hold_extra_paths) {
        activate_pending_paths(c);
        if (outcome) *outcome = add_path_outcome_from_state(p->state);
    }
    return p->handle;
}

/* Whether removing the path (remove or drop) must abandon it toward the peer:
 * any live xquic path. xqc_path_id 0 is the live initial path, not unset;
 * skipping it would leave the server sending downlink to a dead primary. */
static int
path_xquic_abandon_due(const path_entry_t *p)
{
    return p->xquic_path_live != 0;
}

int
mqvpn_client_remove_path(mqvpn_client_t *c, mqvpn_path_handle_t path)
{
    if (!c) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(c);

    path_entry_t *p = find_path_by_handle(c, path);
    if (!p) return MQVPN_ERR_INVALID_ARG;
    if (p->state == PATH_LC_CLOSED_FREE) return MQVPN_OK;

    /* PATH_ABANDON before the dispatch: the FSM never calls xquic [DD §3]. */
    if (path_xquic_abandon_due(p) && c->engine && c->conn)
        xqc_conn_close_path(c->engine, &c->conn->cid, p->xqc_path_id);

    path_event_ctx_t ctx = {.now_us = client_now_us(c)};
    path_on_event(c, p, PATH_EVENT_REMOVE_API, &ctx);
    client_forget_dead_conn_path(c, p);
    return MQVPN_OK;
}

int
mqvpn_client_drop_path(mqvpn_client_t *c, mqvpn_path_handle_t handle)
{
    /* without a reason; kept for ABI */
    return mqvpn_client_on_platform_path_dropped(c, handle, NULL);
}

int
mqvpn_client_on_platform_path_dropped(mqvpn_client_t *c, mqvpn_path_handle_t handle,
                                      const mqvpn_platform_path_event_info_t *info)
{
    if (!c) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(c);
    path_entry_t *p = find_path_by_handle(c, handle);
    if (!p) return MQVPN_ERR_INVALID_ARG;

    /* logged only when the caller passes info (drop_path passes none) */
    if (info && info->iface[0]) {
        LOG_I(c, "platform path dropped: handle=%lld iface=%s reason=%d",
              (long long)handle, info->iface, (int)info->reason);
    }

    /* PATH_ABANDON (draft-21) so xquic frees the dead path's CIDs and path ID.
     * Queued on another path; fails harmlessly on the last path or a closing
     * connection. */
    if (path_xquic_abandon_due(p) && c->engine && c->conn)
        xqc_conn_close_path(c->engine, &c->conn->cid, p->xqc_path_id);

    /* before the dispatch: its path_event reports why */
    p->fail = MQVPN_PATH_FAIL_DROPPED;
    p->drop_reason = info ? info->reason : MQVPN_PLATFORM_REASON_UNKNOWN;
    path_event_ctx_t ctx = {.now_us = client_now_us(c)};
    path_on_event(c, p, PATH_EVENT_PLATFORM_DROP, &ctx);
    client_forget_dead_conn_path(c, p);
    return MQVPN_OK;
}

int
mqvpn_client_on_platform_path_released(mqvpn_client_t *c, mqvpn_path_handle_t handle)
{
    if (!c) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(c);
    path_entry_t *p = find_path_by_handle(c, handle);
    if (!p) return MQVPN_ERR_INVALID_ARG;                 /* unknown or recycled handle */
    if (p->state == PATH_LC_CLOSED_FREE) return MQVPN_OK; /* late duplicate */
    if (p->state != PATH_LC_CLOSED_DROPPED) {
        LOG_W(c,
              "path[%s] TRANSPORT_RELEASED in state %s: drop/remove must precede release",
              p->name, path_lifecycle_name(p->state));
        return MQVPN_ERR_INVALID_STATE;
    }
    if (p->transport_released || !p->ops.send)
        return MQVPN_OK; /* duplicate (or re-entered mid-finalise) */

    /* Finalise here, as the FSM makes no transport calls, then let the FSM set
     * transport_released. */
    client_finalize_transport(c, p);
    path_event_ctx_t ctx = {.now_us = client_now_us(c)};
    path_on_event(c, p, PATH_EVENT_TRANSPORT_RELEASED, &ctx);
    return MQVPN_OK;
}

/* ─── Path re-activation (platform-triggered) ─── */

/* MQVPN_OK if the platform may reactivate the slot: attached, no live xquic
 * path, and waiting for a retry (DEGRADED, CREATE_WAIT) or closed but
 * restorable (CLOSED_RECOVERABLE). PENDING is left to cb_ready_to_create_path. */
static int
reactivate_slot_eligible(const path_entry_t *p)
{
    if (p->xquic_path_live) return MQVPN_ERR_INVALID_STATE;
    if (!p->transport_attached) return MQVPN_ERR_INVALID_STATE;
    if (p->state != PATH_LC_DEGRADED && p->state != PATH_LC_CREATE_WAIT &&
        p->state != PATH_LC_CLOSED_RECOVERABLE)
        return MQVPN_ERR_INVALID_STATE;
    return MQVPN_OK;
}

int
mqvpn_client_reactivate_path(mqvpn_client_t *c, mqvpn_path_handle_t handle)
{
    if (!c) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(c);

    if (c->state != MQVPN_STATE_ESTABLISHED || !c->multipath_ready)
        return MQVPN_ERR_INVALID_STATE;

    path_entry_t *p = find_path_by_handle(c, handle);
    if (!p) return MQVPN_ERR_INVALID_ARG;

    /* path_on_manual_reactivate checks the state again */
    int gate = reactivate_slot_eligible(p);
    if (gate != MQVPN_OK) return gate;

    LOG_I(c, "platform reactivating path: %s (state=%s)", p->name,
          path_lifecycle_name(p->state));

    uint64_t new_id = 0;
    activate_result_t r = activate_via_xquic_classify(c, p, 1, &new_id);
    path_event_ctx_t ctx = {
        .result = r,
        .new_xqc_path_id = new_id,
        .now_us = client_now_us(c),
    };
    path_on_event(c, p, PATH_EVENT_MANUAL_REACTIVATE, &ctx);

    /* VALIDATING on OK; a failure leaves the state unchanged */
    if (p->state != PATH_LC_VALIDATING) return MQVPN_ERR_ENGINE;
    return MQVPN_OK;
}

/* Test-only: reactivate_slot_eligible() alone, without the connection
 * guards of mqvpn_client_reactivate_path. */
MQVPN_INTERNAL
int
mqvpn_client_test_reactivate_slot_eligible(mqvpn_client_t *c, mqvpn_path_handle_t handle)
{
    if (!c) return MQVPN_ERR_INVALID_ARG;
    path_entry_t *p = find_path_by_handle(c, handle);
    if (!p) return MQVPN_ERR_INVALID_ARG;
    return reactivate_slot_eligible(p);
}

int
mqvpn_client_set_tun_active(mqvpn_client_t *c, int active, int tun_fd)
{
    if (!c) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(c);
    c->tun_active = active;
    (void)tun_fd;

    if (active && c->state == MQVPN_STATE_TUNNEL_READY)
        client_set_state(c, MQVPN_STATE_ESTABLISHED);

    return MQVPN_OK;
}

/* ─── I/O feed ─── */

/* Outcome of ingress validation / lane decision — internal to the TUN path. */
typedef enum {
    TUN_INGRESS_PROCEED = 0,
    TUN_INGRESS_DROP, /* consumed (silent drop or ICMP emitted): return MQVPN_OK */
} tun_ingress_verdict_t;

/* Source-address check; failures are silent drops. For IPv4 the caller has
 * already checked len >= IPV4_MIN_HDR (its return value differs). */
static tun_ingress_verdict_t
tun_validate_src(mqvpn_client_t *c, cli_conn_t *conn, const uint8_t *pkt, size_t len,
                 uint8_t ip_ver)
{
    if (ip_ver == 4) {
        if (conn->addr_assigned && memcmp(pkt + 12, conn->assigned_ip, 4) != 0 &&
            !(conn->addr_list_agreed &&
              mqvpn_addr_list_src_allowed_v4(&conn->addr_list, pkt + 12))) {
            LOG_D(c, "tun drop: IPv4 src mismatch (len=%zu)", len);
            return TUN_INGRESS_DROP; /* silently drop: src mismatch */
        }
    } else if (ip_ver == 6) {
        if (len < IPV6_MIN_HDR || !conn->addr6_assigned) {
            LOG_D(c, "tun drop: IPv6 too short or no addr6 (len=%zu)", len);
            return TUN_INGRESS_DROP;
        }
        if (memcmp(pkt + 8, conn->assigned_ip6, 16) != 0) {
            LOG_D(c, "tun drop: IPv6 src mismatch (len=%zu)", len);
            return TUN_INGRESS_DROP;
        }
    } else {
        LOG_D(c, "tun drop: unknown IP version %d (len=%zu)", ip_ver, len);
        return TUN_INGRESS_DROP;
    }
    return TUN_INGRESS_PROCEED;
}

MQVPN_INTERNAL
int
mqvpn_client_test_validate_src(mqvpn_client_t *c, const uint8_t *pkt, size_t len)
{
    if (!c || !c->conn || len < IPV4_MIN_HDR) return 0;
    return tun_validate_src(c, c->conn, pkt, len, pkt[0] >> 4) == TUN_INGRESS_PROCEED;
}

#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
/* Paths a new TCP-lane flow could be spread over now: ACTIVE only, as the
 * others carry no scheduled traffic. */
static int
active_paths_count(const mqvpn_client_t *c)
{
    int n = 0;
    for (int i = 0; i < c->n_paths; i++)
        if (c->paths[i].state == PATH_LC_ACTIVE) n++;
    return n;
}

/* Lane verdict for a new flow, taken once at its SYN and kept for the flow:
 * 1 = TCP lane, 0 = sticky RAW. */
static int
hybrid_tcp_syn_policy(const mqvpn_client_t *c)
{
    switch (c->config.hybrid.tcp_mode) {
    case MQVPN_HYBRID_TCP_STREAM: return 1;
    case MQVPN_HYBRID_TCP_RAW:
        return 0; /* unreachable: classifier never
                   * yields LANE_TCP under tcp=raw */
    case MQVPN_HYBRID_TCP_AUTO: break;
    }
    return active_paths_count(c) >= 2;
}
#endif /* MQVPN_HYBRID_TCP_LANE_ENABLED */

/* ICMP Packet Too Big for a packet that did not fit, from the client's own
 * tunnel address (rate limited in c->ptb_bucket). */
static void
cli_send_ptb(mqvpn_client_t *c, cli_conn_t *conn, uint8_t ip_ver, size_t mtu,
             const uint8_t *pkt, size_t len)
{
    int addr_ok = ip_ver == 4 ? conn->addr_assigned : conn->addr6_assigned;
    const uint8_t *src_ip = ip_ver == 4 ? conn->assigned_ip : conn->assigned_ip6;
    mqvpn_rgate_send_ptb(&c->ptb_bucket, mqvpn_clock_mono_ms(), ip_ver, addr_ok, src_ip,
                         mtu, c->cbs.tun_output, c->user_ctx, pkt, len);
}

/* ─── dgram_tx ops ─── */

static int
cli_tx_paths(void *owner, uint64_t *xqc_path_id, int *live)
{
    mqvpn_client_t *c = ((cli_conn_t *)owner)->client;
    for (int i = 0; i < c->n_paths; i++) {
        const path_entry_t *p = &c->paths[i];
        live[i] = p->xquic_path_live && p->state == PATH_LC_ACTIVE;
        xqc_path_id[i] = p->xqc_path_id;
    }
    return c->n_paths;
}

static void
cli_tx_send_ptb(void *owner, uint8_t ip_ver, size_t mtu, const uint8_t *pkt, size_t len)
{
    cli_conn_t *conn = owner;
    cli_send_ptb(conn->client, conn, ip_ver, mtu, pkt, len);
}

static void
cli_tx_log(void *owner, mqvpn_log_level_t level, const char *msg)
{
    client_log(((cli_conn_t *)owner)->client, level, "%s", msg);
}

static const mqvpn_dgram_tx_ops_t cli_tx_ops = {
    .paths = cli_tx_paths,
    .send_ptb = cli_tx_send_ptb,
    .log = cli_tx_log,
};

static void
cli_conn_init_tx(cli_conn_t *conn)
{
    mqvpn_client_t *c = conn->client;
    mqvpn_dgram_tx_init(&conn->tx, &cli_tx_ops, conn, &c->dgram_sent, c->config.scheduler,
                        c->config.reorder.mode);
}

/* Lane decision: hybrid classification, then the reorder STAMP/RAW/DROP_MTU
 * gate (ICMP PTB for a packet that does not fit). The caller zeroes
 * *do_stamp, *redundant and *peek: early drops leave them, the gate sets
 * *do_stamp and fills peek->hdr only on STAMP. */
static tun_ingress_verdict_t
tun_decide_lane(mqvpn_client_t *c, cli_conn_t *conn, const uint8_t *pkt, size_t len,
                uint8_t ip_ver, int *do_stamp, mqvpn_reorder_tx_peek_t *peek,
                int *redundant)
{
    /* Hybrid: TCP-lane candidates go through the sticky per-flow table, to
     * lwIP or RAW. `break` out of the switch is the RAW fallback, on to the
     * reorder gate like DGRAM. */
    if (c->config.hybrid.enabled) {
        mqvpn_flow_key_t flow_key;
        /* Every exit from LANE_TCP but the lwIP hand-off falls back to RAW;
         * this counts those in pkts_lane_raw, so each packet is in one lane. */
        int tcp_candidate_to_raw = 0;
        switch (mqvpn_hybrid_classify(pkt, len, &c->config.hybrid, &flow_key)) {
        case MQVPN_LANE_TCP:
            /* Counted as TCP only at the lwIP hand-off: a TCP packet may still
             * go RAW (sticky-RAW flow, rejected SYN, non-SYN on an unknown
             * flow). */
            tcp_candidate_to_raw = 1;
#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
            if (conn->tcp_lane) { /* implies lwip_ctx */
                int is_raw = 0, is_closing = 0;
                int found = mqvpn_tcp_lane_lookup(conn->tcp_lane, &flow_key, &is_raw,
                                                  &is_closing);

                /* SYN check only for an unknown flow or a CLOSING or sticky-RAW
                 * marker, where a SYN may be a new connection on a reused
                 * tuple; established flows skip it. */
                int is_syn = 0;
                uint32_t pkt_isn = 0;
                if (!found || is_closing || is_raw) {
                    /* family-aware; the classifier already excluded IPv6
                     * extension headers and fragments */
                    is_syn = mqvpn_tcp_syn_flag(pkt, len);
                    if (is_syn) pkt_isn = mqvpn_tcp_syn_isn(pkt, len);
                }
                if (found && is_syn) {
                    if (is_closing) {
                        /* The tuple's last connection has closed: this is a
                         * new one. mqvpn_tcp_lane_on_syn replaces the CLOSING
                         * marker. */
                        found = 0;
                    } else if (is_raw && pkt_isn != mqvpn_tcp_lane_marker_isn(
                                                        conn->tcp_lane, &flow_key)) {
                        /* A new ISN on a sticky-RAW marker is a new connection
                         * on a recycled port; a retransmitted SYN (same ISN)
                         * stays sticky RAW. */
                        found = 0;
                    }
                }

                if (!found) {
                    if (!is_syn) {
                        /* Non-SYN on an unknown flow (evicted, mid-stream, or
                         * an inbound connection: SYN|ACK starts no flow): RAW.
                         * Only a SYN commits a flow. */
                        break;
                    }
                    int want_tcp = hybrid_tcp_syn_policy(c);
                    if (mqvpn_tcp_lane_on_syn(conn->tcp_lane, &flow_key, want_tcp,
                                              pkt_isn) < 0) {
                        /* Cap hit before lwIP saw the SYN, so RAW is safe
                         * (after accept a rejection must abort). With
                         * want_tcp=0 it is the marker cap: the flow is just
                         * not sticky. */
                        if (want_tcp) c->tcp_flows_rejected++;
                        break;
                    }
                    if (!want_tcp) break; /* sticky-RAW just recorded */
                    /* want_tcp: fall through to feed lwIP */
                } else if (is_raw) {
                    break; /* sticky RAW: same-ISN retransmit (or non-SYN) */
                }
                /* A CLOSING flow's non-SYN packets (the final ACK, TIME_WAIT
                 * strays) reach here too: lwIP matches them to its own pcbs. */
                c->pkts_lane_tcp++;
                if (mqvpn_lwip_input(conn->lwip_ctx, pkt, len) < 0)
                    c->pkts_lane_tcp_dropped++;
                /* consumed by lwIP; proceeding would also send it RAW */
                return TUN_INGRESS_DROP;
            }
#endif
            /* no tcp_lane (build flag off, alloc failed, LAN connection): RAW */
            break;
        case MQVPN_LANE_DGRAM: c->pkts_lane_dgram++; break;
        case MQVPN_LANE_RAW: c->pkts_lane_raw++; break;
        }
        if (tcp_candidate_to_raw) c->pkts_lane_raw++;
    }

    /* Reorder gate: STAMP, RAW or DROP_MTU. Stamping also needs the peer's
     * support; until then all goes RAW. udp_mss is the largest inner packet a
     * DATAGRAM fits without the reorder header. */
    size_t udp_mss = 0;
    if (conn->tx.dgram_mss > 0)
        udp_mss = xqc_h3_ext_masque_udp_mss(conn->tx.dgram_mss, conn->tx.masque_stream_id,
                                            MQVPN_CTX_IP);

    size_t ptb_mtu = 0;
    mqvpn_rgate_verdict_t rv;
    if (conn->tx.redundant_tx &&
        mqvpn_redundant_match(c->config.redundant_ports, c->config.n_redundant_ports, pkt,
                              len)) {
        /* Redundant packets go out RAW on every path: no reorder stamp, so no
         * reorder sequence is consumed or committed. With dedup they carry its
         * header, which takes its bytes out of the packet budget. */
        *redundant = 1;
        uint32_t budget = (uint32_t)udp_mss;
        if (cli_dedup_on(conn) && budget > 0)
            budget = budget > MQVPN_DEDUP_HDR_LEN ? budget - MQVPN_DEDUP_HDR_LEN : 1;
        rv = mqvpn_rgate_decide(NULL, 0, MQVPN_REORDER_OFF, pkt, len, client_now_us(c),
                                budget, peek, &ptb_mtu);
    } else {
        rv = mqvpn_rgate_decide(conn->tx.reorder_tx, conn->tx.peer_reorder_supported,
                                c->config.reorder.mode, pkt, len, client_now_us(c),
                                (uint32_t)udp_mss, peek, &ptb_mtu);
    }
    *do_stamp = (rv == MQVPN_RGATE_STAMP);
    if (rv == MQVPN_RGATE_DROP_REORDER_MTU || rv == MQVPN_RGATE_DROP_RAW_MTU) {
        cli_send_ptb(c, conn, ip_ver, ptb_mtu, pkt, len);
        return TUN_INGRESS_DROP;
    }

    return TUN_INGRESS_PROCEED;
}

int
mqvpn_client_pmtud_enabled(const mqvpn_client_t *client)
{
    return client && client->config.pmtud ? 1 : 0;
}

int
mqvpn_client_on_tun_packet(mqvpn_client_t *c, const uint8_t *pkt, size_t len)
{
    if (!c || !pkt || len == 0) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(c);

    cli_conn_t *conn = c->conn;
    if (!conn || !conn->tunnel_ok || conn->closing) return MQVPN_ERR_INVALID_ARG;
    if (conn->backpressure) return MQVPN_ERR_AGAIN;

    uint8_t ip_ver = pkt[0] >> 4;
    /* Kept inline, NOT in tun_validate_src: this is the one validation
     * failure that returns MQVPN_ERR_INVALID_ARG instead of a silent drop,
     * and it guards the pkt[12..15] read inside the helper. */
    if (ip_ver == 4 && len < IPV4_MIN_HDR) return MQVPN_ERR_INVALID_ARG;

    if (tun_validate_src(c, conn, pkt, len, ip_ver) != TUN_INGRESS_PROCEED)
        return MQVPN_OK;

    int do_stamp = 0, redundant = 0;
    mqvpn_reorder_tx_peek_t peek = {0};
    if (tun_decide_lane(c, conn, pkt, len, ip_ver, &do_stamp, &peek, &redundant) !=
        TUN_INGRESS_PROCEED) {
        return MQVPN_OK;
    }

    int r = mqvpn_dgram_tx_send(&conn->tx, pkt, len, do_stamp ? &peek : NULL, redundant,
                                client_now_us(c));
    /* Backpressure: the packet is dropped, not retried (IP-layer loss; inner
     * transports retransmit), and the platform stops reading the TUN until
     * ready_for_tun. */
    if (r == MQVPN_ERR_AGAIN) conn->backpressure = 1;
    return r;
}

int
mqvpn_client_on_socket_recv(mqvpn_client_t *c, mqvpn_path_handle_t path,
                            const uint8_t *pkt, size_t len, const struct sockaddr *peer,
                            socklen_t peer_len)
{
    if (!c || !pkt || len == 0 || len > 65536) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(c);
    if (!c->engine) return MQVPN_ERR_ENGINE;

    /* The path's local address if the platform gave one. Length 0 tells xquic
     * it is unknown (it retries on the next packet); a zeroed full-size one
     * would be recorded as an all-zero address. */
    struct sockaddr_storage local_addr;
    socklen_t local_len = 0;
    memset(&local_addr, 0, sizeof(local_addr));

    path_entry_t *pe = find_path_by_handle(c, path);
    if (pe) {
        pe->bytes_rx += len;
        c->bytes_rx += len;
        if (pe->local_addr_len > 0) {
            memcpy(&local_addr, &pe->local_addr, pe->local_addr_len);
            local_len = pe->local_addr_len;
        }
    }

    uint64_t recv_time = client_now_us(c);
    xqc_engine_packet_process(c->engine, pkt, len, (struct sockaddr *)&local_addr,
                              local_len, peer, peer_len, (xqc_usec_t)recv_time, NULL);

    return MQVPN_OK;
}

/* ─── Tick: path recovery ─── */

/* Retry timer of CREATE_WAIT (never validated) and DEGRADED (was validated):
 * one retry counter, backoff and entry point; path_on_retry_timer does the
 * rest. */
static void
tick_drive_retry_timer(mqvpn_client_t *c, path_entry_t *p, int idx, uint64_t now)
{
    if (p->state != PATH_LC_DEGRADED && p->state != PATH_LC_CREATE_WAIT) return;
    if (p->recreate_after_us == 0 || now < p->recreate_after_us) return;

    uint64_t new_id = 0;
    activate_result_t r = activate_via_xquic_classify(c, p, 0, &new_id);
    LOG_I(c, "path[%d] retry: result=%s retries=%d/%d", idx,
          r == ACTIVATE_OK               ? "OK"
          : r == ACTIVATE_PERMANENT_FAIL ? "PERMANENT"
                                         : "TRANSIENT",
          p->recreate_retries, PATH_RECREATE_MAX_RETRIES);

    path_event_ctx_t ctx = {
        .result = r,
        .new_xqc_path_id = new_id,
        .now_us = now,
    };
    path_on_event(c, p, PATH_EVENT_RETRY_TIMER, &ctx);
}

/* xquic has no "path validated" callback, so poll paths_info[].path_state
 * (as derive_mp_state_label() does on the server), once per tick for every
 * VALIDATING slot. */
static void
tick_check_all_validations(mqvpn_client_t *c, uint64_t now)
{
    /* Nothing to poll before cb_ready_to_create_path sets multipath_ready;
     * the primary (path id 0) stays VALIDATING until then. */
    if (!c->multipath_ready || !c->conn) return;

    /* Quick scan: any VALIDATING slot at all? Avoid the get_stats call when
     * nothing to do (the common steady-state). */
    int any_validating = 0;
    for (int i = 0; i < c->n_paths; i++) {
        if (c->paths[i].state == PATH_LC_VALIDATING) {
            any_validating = 1;
            break;
        }
    }
    if (!any_validating) return;

    xqc_conn_stats_t st = xqc_conn_get_stats(c->engine, &c->conn->cid);

    for (int i = 0; i < c->n_paths; i++) {
        path_entry_t *p = &c->paths[i];
        if (p->state != PATH_LC_VALIDATING) continue;

        const xqc_path_metrics_t *pm = xqc_find_path_metrics(&st, p->xqc_path_id);
        if (!pm) continue;
        /* xquic is still validating it */
        if (pm->path_state != MQVPN_XQC_PATH_STATE_ACTIVE) continue;

        /* A backup path validates to STANDBY. VALIDATION_OK also sets
         * path_stable_since_us. */
        path_lifecycle_t target = client_path_is_backup(c, p, p->xqc_path_id == 0)
                                      ? PATH_LC_STANDBY
                                      : PATH_LC_ACTIVE;
        path_event_ctx_t v_ctx = {.validated_target = target, .now_us = now};
        path_on_event(c, p, PATH_EVENT_VALIDATION_OK, &v_ctx);
        LOG_I(c, "path[%d] activated: path_id=%" PRIu64 " iface=%s state=%s", i,
              p->xqc_path_id, p->name, path_lifecycle_name(target));
    }
    free(st.paths_info);
}

static void
tick_path_recovery(mqvpn_client_t *c)
{
    if (!c->multipath_ready || c->state != MQVPN_STATE_ESTABLISHED) return;

    uint64_t now = client_now_us(c);
    tick_check_all_validations(c, now);
    for (int i = 0; i < c->n_paths; i++) {
        path_entry_t *p = &c->paths[i];
        client_path_residence_check(c, p, now);
        tick_drive_retry_timer(c, p, i, now);
        path_fsm_tick_confirm_stable(c, p, now);
    }
}

/* ─── Tick: reconnect ─── */

static void
tick_reconnect(mqvpn_client_t *c)
{
    if (c->state != MQVPN_STATE_RECONNECTING || c->reconnect_scheduled_us == 0) return;
    if (c->prepare_pending) return;

    uint64_t t = client_now_us(c);
    if (t < c->reconnect_scheduled_us) return;

    c->reconnect_scheduled_us = 0;
    LOG_I(c, "attempting reconnection (attempt %d)...", c->reconnect_attempts);

    /* re-entrancy fence (see in_connect) */
    c->in_connect = 1;

    /* Reset path state for a fresh connection attempt. */
    client_reset_paths_for_reconnect(c);

    int start_rc = cli_start_connection(c);
    c->in_connect = 0;

    if (start_rc < 0) {
        int delay = client_arm_reconnect_timer(c);
        LOG_I(c, "reconnect failed, retrying in %ds (attempt %d)", delay,
              c->reconnect_attempts);
        if (c->cbs.reconnect_scheduled) c->cbs.reconnect_scheduled(delay, c->user_ctx);
        client_request_prepare(c);
    } else {
        client_set_state(c, MQVPN_STATE_CONNECTING);
        xqc_engine_main_logic(c->engine);
    }
}

/* ─── Tick: handshake stall watchdog ─── */

static void
tick_handshake_watchdog(mqvpn_client_t *c)
{
    if (c->shutting_down) return;
    if (!client_handshake_stalled(c, client_now_us(c))) return;

    const char *iface = "?";
    path_entry_t *pp = NULL;
    if (c->primary_path_idx >= 0 && c->primary_path_idx < c->n_paths) {
        pp = &c->paths[c->primary_path_idx];
        iface = pp->name;
    }
    /* A failure already reported for this connection (a rejected certificate
     * whose close still drains) is its cause: the stall is no timeout, and no
     * "no answer" on the path. */
    if (!(c->conn && c->conn->tunnel_notified)) {
        c->handshake_timed_out = 1;
        c->handshake_stalled_path = pp ? pp->handle : -1;
        /* a more specific cause (a failed send, a drop) says more */
        if (pp && pp->fail == MQVPN_PATH_FAIL_NONE) pp->fail = MQVPN_PATH_FAIL_NO_ANSWER;
    }
    LOG_W(c, "handshake stalled %dms on path[%d] (%s); aborting to rotate",
          HANDSHAKE_STALL_TIMEOUT_MS, c->primary_path_idx, iface);

    /* Clear immediately so xqc_engine_main_logic running below can fire
     * cb_h3_conn_close synchronously without the watchdog re-firing. */
    c->handshake_started_us = 0;

    if (c->engine && c->conn) {
        /* Closed by the main_logic that mqvpn_client_tick runs next:
         * cb_h3_conn_close arms the reconnect, whose path reset rotates
         * primary_path_idx past the dead path. */
        c->conn->close_requested = 1;
        xqc_h3_conn_close(c->engine, &c->conn->cid);
    } else {
        /* no connection (cli_start_connection failed): reconnect directly */
        client_arm_reconnect_timer(c);
        client_set_state(c, MQVPN_STATE_RECONNECTING);
        client_request_prepare(c);
    }
}

MQVPN_INTERNAL
int
mqvpn_client_handshake_timed_out(const mqvpn_client_t *c, mqvpn_path_handle_t *stalled)
{
    if (!c || !c->handshake_timed_out) return 0;
    if (stalled) *stalled = c->handshake_stalled_path;
    return 1;
}

MQVPN_INTERNAL
int
mqvpn_client_get_path_fail(const mqvpn_client_t *c, mqvpn_path_handle_t h,
                           mqvpn_path_fail_t *fail, mqvpn_platform_reason_t *reason,
                           mqvpn_path_status_t *status)
{
    if (!c || !fail || !reason || !status) return -1;
    for (int i = 0; i < c->n_paths; i++) {
        const path_entry_t *p = &c->paths[i];
        if (p->handle != h) continue;
        *fail = p->fail;
        *reason = p->drop_reason;
        *status = p->status;
        return 0;
    }
    return -1;
}

/* ─── Tick: path ID watchdog ─── */

/* A server grants path IDs only up to a lifetime cap per connection (an mqvpn
 * server: MQVPN_MAX_PATH_ID_GRANT, 255), and a closed path keeps its ID until
 * the connection ends, so every remove/add of a path uses one up. Past the cap
 * reconnect, so the paths can join a new connection.
 *
 * A PENDING path and a refused reactivation wait for the ready_to_create_path
 * a grant brings (a path on its retry timer retries by itself), so
 * PATH_ID_GRANT_TIMEOUT_US after the first refusal they are tried once more
 * here. A refusal that late (create_xquic_path marks it) means no grant is
 * coming. The wait ends when a path ID is usable or no refused path waits. */
static void
tick_path_id_watchdog(mqvpn_client_t *c)
{
    if (c->shutting_down || !c->engine || !c->conn) return;
    cli_conn_t *conn = c->conn;
    if (conn->path_id_blocked_since_us == 0) return;

    if (!client_waits_for_path_id(c, conn)) {
        conn->path_id_blocked_since_us = 0;
        conn->path_id_retried = 0;
        conn->path_ids_exhausted = 0;
        return;
    }
    if (conn->path_ids_exhausted == 0 && !conn->path_id_retried &&
        client_now_us(c) - conn->path_id_blocked_since_us >= PATH_ID_GRANT_TIMEOUT_US) {
        conn->path_id_retried = 1;
        if (c->multipath_ready && c->config.multipath && !c->hold_extra_paths &&
            activate_pending_paths(c) == 0)
            reactivate_waiting_paths(c);
    }
    if (conn->path_ids_exhausted != 1) return;

    /* xquic handles a grant's packets as they come in, but calls
     * ready_to_create_path only from its main logic: let a grant that came
     * after the refusal through before deciding. */
    xqc_engine_main_logic(c->engine);
    if (c->conn != conn || conn->path_ids_exhausted != 1) return;

    if (!c->config.reconnect_enable) {
        conn->path_ids_exhausted = 2;
        LOG_W(c, "no path ID left on this connection (PATHS_BLOCKED unanswered); "
                 "new paths cannot join until it is rebuilt");
        return;
    }

    conn->path_ids_exhausted = 0;
    LOG_W(c, "no path ID left on this connection (PATHS_BLOCKED unanswered); "
             "reconnecting so new paths can join");
    /* As in tick_handshake_watchdog: the main_logic call below drains the
     * close and fires cb_h3_conn_close, which arms the reconnect timer. */
    conn->close_requested = 1;
    xqc_h3_conn_close(c->engine, &conn->cid);
}

/* ─── Tick ─── */

/* mode as mqvpn_redundant_tx_update_mode returns it: >0 copies stop, <0 resume */
static void
client_report_redundant_mode(mqvpn_client_t *c, int mode)
{
    if (mode > 0)
        LOG_I(c, "redundant mode: no path can carry the stream alone; "
                 "sending without copies");
    else if (mode < 0)
        LOG_I(c, "redundant mode: sending copies on every path again");
    else
        return;
    if (c->cbs.redundant_copies) c->cbs.redundant_copies(mode > 0, c->user_ctx);
}

/* Test-only entry to the report above. */
MQVPN_INTERNAL
void
mqvpn_client_test_report_redundant_mode(mqvpn_client_t *c, int mode)
{
    client_report_redundant_mode(c, mode);
}

static void
tick_redundant_refresh(mqvpn_client_t *c)
{
    cli_conn_t *conn = c->conn;
    if (!conn) return;
    client_report_redundant_mode(
        c, mqvpn_dgram_tx_refresh(&conn->tx, c->multipath_ready ? c->engine : NULL,
                                  &conn->cid, client_now_us(c)));
}

int
mqvpn_client_tick(mqvpn_client_t *c)
{
    if (!c) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(c);

    tick_handshake_watchdog(c);
    tick_path_id_watchdog(c);
    /* normally drained from dgram_write_notify; this only keeps a queue that
     * missed one from waiting forever */
    if (c->conn) mqvpn_dgram_tx_drain(&c->conn->tx, client_now_us(c));
    if (c->engine) xqc_engine_main_logic(c->engine);
    tick_path_recovery(c);
    tick_reconnect(c);

    tick_redundant_refresh(c);

    /* reorder RX gap timeouts and idle eviction */
    if (c->conn && c->conn->reorder_rx)
        mqvpn_reorder_rx_tick(c->conn->reorder_rx, client_now_us(c));

#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
    /* lwIP's timers (the glue keeps the tcp_tmr cadence) */
    if (c->conn && c->conn->lwip_ctx) mqvpn_lwip_tick(c->conn->lwip_ctx);
    /* TCP-lane idle eviction; independent of mqvpn_lwip_tick */
    if (c->conn && c->conn->tcp_lane)
        mqvpn_tcp_lane_tick(c->conn->tcp_lane, client_now_us(c));
#endif

    return MQVPN_OK;
}

/* ─── Query functions ─── */

mqvpn_client_state_t
mqvpn_client_get_state(const mqvpn_client_t *c)
{
    if (!c) return MQVPN_STATE_CLOSED;
    return c->state;
}

int
mqvpn_client_get_stats(const mqvpn_client_t *c, mqvpn_stats_t *out)
{
    if (!c || !out) return MQVPN_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
    out->struct_size = sizeof(*out);
    out->bytes_tx = c->bytes_tx;
    out->bytes_rx = c->bytes_rx;
    out->dgram_sent = c->dgram_sent;
    out->dgram_recv = c->dgram_recv;
    out->dgram_lost = c->dgram_lost;
    out->dgram_acked = c->dgram_acked;
    out->pkts_lane_tcp = c->pkts_lane_tcp;
    out->pkts_lane_dgram = c->pkts_lane_dgram;
    out->pkts_lane_raw = c->pkts_lane_raw;
    out->pkts_lane_tcp_dropped = c->pkts_lane_tcp_dropped;
    /* the client's own count only (see the field) */
    out->tcp_flows_rejected = c->tcp_flows_rejected;
    client_tx_totals(c, &out->udp_tx_sends, &out->udp_tx_datagrams);
#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
    /* the flow table's own counters; 0 without a lane */
    if (c->conn && c->conn->tcp_lane) {
        mqvpn_tcp_lane_stats_t lane_stats;
        mqvpn_tcp_lane_get_stats(c->conn->tcp_lane, &lane_stats);
        out->tcp_flows_active = lane_stats.flows_active;
        out->tcp_flows_total = lane_stats.flows_total;
        out->raw_markers_active = lane_stats.raw_markers_active;
    }
#endif

    /* Get connection-level SRTT from xquic (μs → ms) */
    if (c->engine && c->conn) {
        xqc_conn_stats_t xs = xqc_conn_get_stats(c->engine, &c->conn->cid);
        out->srtt_ms = (int)(xs.srtt / 1000);
        free(xs.paths_info);
    }
    return MQVPN_OK;
}

int
mqvpn_client_get_reorder_stats(const mqvpn_client_t *c, mqvpn_reorder_stats_t *out)
{
    if (!c || !out) return -1;
    if (c->conn && c->conn->reorder_rx) {
        mqvpn_reorder_rx_get_stats(c->conn->reorder_rx, out);
    } else {
        memset(out, 0, sizeof(*out));
    }
    return 0;
}

int
mqvpn_client_get_negotiated(const mqvpn_client_t *c, mqvpn_negotiated_t *out)
{
    if (!c || !out) return -1;
    memset(out, 0, sizeof(*out));
    /* both states come after the deciding 200 and after the lane is created */
    const cli_conn_t *conn = c->conn;
    if (!conn ||
        (c->state != MQVPN_STATE_TUNNEL_READY && c->state != MQVPN_STATE_ESTABLISHED))
        return 0;
    out->valid = 1;
    if (mqvpn_reorder_should_advertise(c->config.reorder.mode, conn->reorder_rx))
        out->reorder = conn->tx.peer_reorder_supported ? MQVPN_NEG_ON : MQVPN_NEG_REFUSED;
#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
    if (conn->tcp_lane)
        out->hybrid = conn->tcp_lane_refused ? MQVPN_NEG_REFUSED : MQVPN_NEG_ON;
#endif
    return 0;
}

int
mqvpn_client_get_paths(const mqvpn_client_t *c, mqvpn_path_info_t *out, int max_paths,
                       int *n_paths)
{
    if (!c || !out || !n_paths) return MQVPN_ERR_INVALID_ARG;

    /* Query xquic per-path metrics for SRTT */
    xqc_conn_stats_t xstats;
    memset(&xstats, 0, sizeof(xstats));
    if (c->engine && c->conn) xstats = xqc_conn_get_stats(c->engine, &c->conn->cid);

    int count = c->n_paths < max_paths ? c->n_paths : max_paths;
    for (int i = 0; i < count; i++) {
        const path_entry_t *p = &c->paths[i];
        out[i].struct_size = sizeof(out[i]);
        out[i].handle = p->handle;
        out[i].status = p->status;
        memcpy(out[i].name, p->name, sizeof(out[i].name));
        out[i].bytes_tx = p->bytes_tx;
        out[i].bytes_rx = p->bytes_rx;

        /* Map SRTT from xquic path metrics (us -> ms) */
        out[i].srtt_ms = 0;
        if (p->xquic_path_live) {
            const xqc_path_metrics_t *pm = xqc_find_path_metrics(&xstats, p->xqc_path_id);
            if (pm) out[i].srtt_ms = (int)(pm->path_srtt / 1000);
        }
    }
    *n_paths = count;
    free(xstats.paths_info);
    return MQVPN_OK;
}

int
mqvpn_client_get_path_stats(const mqvpn_client_t *c, mqvpn_client_path_stats_t *out,
                            size_t stride, int max_paths, int *n_paths)
{
    if (!c || !out || !n_paths || max_paths < 0) return MQVPN_ERR_INVALID_ARG;
    if (stride < offsetof(mqvpn_client_path_stats_t, stats)) return MQVPN_ERR_INVALID_ARG;

    xqc_conn_stats_t xstats;
    memset(&xstats, 0, sizeof(xstats));
    if (c->engine && c->conn) xstats = xqc_conn_get_stats(c->engine, &c->conn->cid);

    int count = c->n_paths < max_paths ? c->n_paths : max_paths;
    size_t copy = stride < sizeof(*out) ? stride : sizeof(*out);
    for (int i = 0; i < count; i++) {
        const path_entry_t *p = &c->paths[i];
        mqvpn_client_path_stats_t e;
        memset(&e, 0, sizeof(e));
        e.struct_size = sizeof(e);
        e.handle = p->handle;
        e.stats.struct_size = sizeof(e.stats);
        if (p->xquic_path_live) {
            const xqc_path_metrics_t *pm = xqc_find_path_metrics(&xstats, p->xqc_path_id);
            if (pm) mqvpn_path_stats_from_metrics(&e.stats, pm);
        }
        memcpy((uint8_t *)out + (size_t)i * stride, &e, copy);
    }
    *n_paths = count;
    free(xstats.paths_info);
    return MQVPN_OK;
}

int
mqvpn_client_get_interest(const mqvpn_client_t *c, mqvpn_interest_t *out)
{
    if (!c || !out) return MQVPN_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
    out->struct_size = sizeof(*out);

    int ms = (int)(c->next_wake_us / 1000);

    /* Waiting for connect_ready(): no connection, so nothing is due and
     * next_wake_us is what the closed one left behind. */
    if (c->state == MQVPN_STATE_RECONNECTING && c->prepare_pending && !c->conn)
        ms = PREPARE_WAIT_WAKE_MS;

    /* The RECONNECTING / CONNECTING blocks may extend `ms`: no tunnel, no
     * pacing, and the FSM needs its deadline. The later blocks only shorten
     * it: the tunnel is live and a longer sleep starves BBR pacing. ms <= 0
     * becomes a 1 ms wake at the end. */

    /* During reconnect, wake up for the reconnect timer */
    /* (not while the platform prepares: its connect_ready() call is the wake) */
    if (c->state == MQVPN_STATE_RECONNECTING && c->reconnect_scheduled_us > 0 &&
        !c->prepare_pending) {
        uint64_t t = client_now_us(c);
        if (c->reconnect_scheduled_us > t) {
            int rms = (int)((c->reconnect_scheduled_us - t) / 1000);
            if (ms <= 0 || rms < ms) ms = rms;
        } else {
            ms = 1; /* reconnect is due */
        }
    }

    /* During CONNECTING, wake by the handshake stall deadline so
     * tick_handshake_watchdog fires even with no packets arriving. ms == 0
     * with next_wake_us set is a sub-millisecond xquic wake: keep it, or the
     * loss timer that resends a lost Initial is slept through. */
    if (c->state == MQVPN_STATE_CONNECTING && c->handshake_started_us > 0) {
        uint64_t deadline =
            c->handshake_started_us + (uint64_t)HANDSHAKE_STALL_TIMEOUT_MS * 1000;
        uint64_t now_val = client_now_us(c);
        int hms = (deadline > now_val) ? (int)((deadline - now_val) / 1000) : 1;
        if (c->next_wake_us == 0 || hms < ms) ms = hms;
    }

    /* Account for path recovery and stability timers */
    if (c->multipath_ready && c->state == MQVPN_STATE_ESTABLISHED) {
        uint64_t now_val = client_now_us(c);
        for (int i = 0; i < c->n_paths; i++) {
            const path_entry_t *p = &c->paths[i];
            /* Recovery timer: recreate_after_us is set in CREATE_WAIT and
             * DEGRADED, the retry deadline. */
            if (p->recreate_after_us > 0) {
                if (p->recreate_after_us > now_val) {
                    int pms = (int)((p->recreate_after_us - now_val) / 1000);
                    if (ms > 0 && pms < ms) ms = pms;
                } else {
                    ms = 1;
                }
            }
            /* Stability timer (PATH_STABLE_THRESHOLD_US after ACTIVE). */
            if (p->path_stable_since_us > 0 && p->xquic_path_live) {
                uint64_t stable_at = p->path_stable_since_us + PATH_STABLE_THRESHOLD_US;
                if (stable_at > now_val) {
                    int sms = (int)((stable_at - now_val) / 1000);
                    if (ms > 0 && sms < ms) ms = sms;
                } else {
                    ms = 1;
                }
            }
        }
    }

#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
    /* lwIP TCP-lane timer (retransmits, TIME-WAIT); -1 = none pending. */
    if (c->conn && c->conn->lwip_ctx) {
        int lwip_ms = mqvpn_lwip_next_timeout_ms(c->conn->lwip_ctx);
        if (lwip_ms >= 0 && ms > 0 && lwip_ms < ms) ms = lwip_ms;
    }
#endif

    /* Reorder gap deadline: a flow stalled behind a lost datagram sends
     * nothing, so without it the timeout waits for an unrelated wake. */
    if (c->conn && c->conn->reorder_rx) {
        uint64_t deadline = mqvpn_reorder_rx_next_deadline_us(c->conn->reorder_rx);
        if (deadline != UINT64_MAX) {
            uint64_t t = client_now_us(c);
            /* Compared as uint64: MaxWaitMs has no upper bound, so the
             * remaining time may not fit an int. */
            uint64_t gms = deadline > t ? (deadline - t) / 1000 + 1 : 1;
            if (ms > 0 && gms < (uint64_t)ms) ms = (int)gms;
        }
    }

    out->next_timer_ms = ms > 0 ? ms : 1;
    out->tun_readable = (c->tun_active && !(c->conn && c->conn->backpressure)) ? 1 : 0;
    out->is_idle = (c->state != MQVPN_STATE_ESTABLISHED) ? 1 : 0;
    return MQVPN_OK;
}

/* ─── Server address setup (called by platform before connect) ─── */

int
mqvpn_client_set_server_addr(mqvpn_client_t *c, const struct sockaddr *addr,
                             socklen_t addrlen)
{
    if (!c || !addr) return MQVPN_ERR_INVALID_ARG;
    /* Exported FFI entry: a bad addrlen is refused, not copied. Too long would
     * overrun server_addr and over-read the caller's sockaddr (and xquic
     * refuses a peer address longer than sockaddr_in6); too short fits no IP
     * address. */
    if (addrlen > sizeof(struct sockaddr_in6) || addrlen < sizeof(struct sockaddr_in))
        return MQVPN_ERR_INVALID_ARG;
    socklen_t need = addr->sa_family == AF_INET6 ? sizeof(struct sockaddr_in6)
                                                 : sizeof(struct sockaddr_in);
    if (addrlen < need) return MQVPN_ERR_INVALID_ARG;
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    memcpy(&ss, addr, need);
    return mqvpn_client_set_server_addrs(c, &ss, 1);
}

int
mqvpn_client_set_server_addrs(mqvpn_client_t *c, const struct sockaddr_storage *addrs,
                              int n)
{
    if (!c || !addrs) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(c);
    if (mqvpn_server_addrs_set(&c->server_addrs, addrs, n) < 0)
        return MQVPN_ERR_INVALID_ARG;
    /* a live connection keeps the address it was made to */
    if (!c->conn) client_apply_server_addr(c);
    return MQVPN_OK;
}

int
mqvpn_client_get_server_addr(const mqvpn_client_t *c, struct sockaddr_storage *out,
                             socklen_t *out_len)
{
    if (!c || !out || !out_len || c->server_addrlen == 0) return MQVPN_ERR_INVALID_ARG;
    *out = c->server_addr;
    *out_len = c->server_addrlen;
    return MQVPN_OK;
}

int
mqvpn_client_connect_ready(mqvpn_client_t *c)
{
    if (!c) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(c);
    c->prepare_pending = 0;
    return MQVPN_OK;
}

/* ── Redundant-mode test hooks (declared in mqvpn_internal.h) ── */

MQVPN_INTERNAL
int
mqvpn_client_test_set_dedup(mqvpn_client_t *c, int peer)
{
    if (!c || !c->conn) return -1;
    c->conn->peer_dedup_supported = peer;
    cli_dedup_update(c->conn, cli_known_udp_mss(c->conn));
    return 0;
}

MQVPN_INTERNAL
int
mqvpn_client_test_set_addr(mqvpn_client_t *c, int family)
{
    if (!c || !c->conn) return -1;
    if (family == 4) {
        static const uint8_t ip4[4] = {10, 0, 0, 2}; /* rt_udp_pkt's source */
        c->conn->addr_assigned = 1;
        memcpy(c->conn->assigned_ip, ip4, 4);
        c->conn->assigned_prefix = 24;
    } else {
        c->conn->addr6_assigned = 1;
        c->conn->assigned_ip6[0] = 0xfd;
        c->conn->assigned_ip6[15] = 2;
        c->conn->assigned_prefix6 = 128;
    }
    return 0;
}

MQVPN_INTERNAL
int
mqvpn_client_test_drain(mqvpn_client_t *c, mqvpn_test_send_fn send, void *ud)
{
    if (!c || !c->conn) return -1;
    c->conn->tx.test_send = send;
    c->conn->tx.test_send_ud = ud;
    mqvpn_dgram_tx_drain(&c->conn->tx, client_now_us(c));
    c->conn->tx.test_send = NULL;
    c->conn->tx.test_send_ud = NULL;
    return 0;
}

MQVPN_INTERNAL
int
mqvpn_client_test_dedup_active(const mqvpn_client_t *c)
{
    return c && c->conn ? cli_dedup_on(c->conn) : -1;
}

MQVPN_INTERNAL
uint32_t
mqvpn_client_test_dedup_next_seq(const mqvpn_client_t *c)
{
    return c && c->conn ? c->conn->tx.dedup_next_seq : 0;
}

MQVPN_INTERNAL
int
mqvpn_client_test_redundant_fixture(mqvpn_client_t *c, int n_paths, size_t dgram_mss,
                                    int reorder_peer)
{
    if (!c || !c->config.redundant || n_paths < 0 || n_paths > MQVPN_MAX_PATHS) return -1;
    if (!c->conn && mqvpn_client_test_conn_alloc(c) != 0) return -1;
    cli_conn_t *conn = c->conn;
    conn->tx.redundant_tx = mqvpn_redundant_tx_new();
    if (!conn->tx.redundant_tx) return -1;
    conn->tunnel_ok = 1;
    conn->tx.dgram_mss = dgram_mss;
    conn->tx.masque_stream_id = 4;
    if (reorder_peer) {
        conn->tx.reorder_tx = mqvpn_reorder_tx_new(&c->config.reorder, 1);
        if (!conn->tx.reorder_tx) return -1;
        conn->tx.peer_reorder_supported = 1;
    }
    for (int i = 0; i < n_paths; i++) {
        path_entry_t *p = &c->paths[i];
        p->xquic_path_live = 1;             /* LINT-ALLOW: test wrapper seed */
        p->state = PATH_LC_ACTIVE;          /* LINT-ALLOW: test wrapper seed */
        p->xqc_path_id = 100 + (uint64_t)i; /* LINT-ALLOW: test wrapper seed */
    }
    if (c->n_paths < n_paths) c->n_paths = n_paths; /* LINT-ALLOW: test wrapper seed */
    return 0;
}

MQVPN_INTERNAL
int
mqvpn_client_test_mss_updated(mqvpn_client_t *c, size_t dgram_mss, int reorder_peer)
{
    if (!c) return -1;
    if (!c->conn && mqvpn_client_test_conn_alloc(c) != 0) return -1;
    cli_conn_t *conn = c->conn;
    conn->tx.masque_stream_id = 4;
    conn->tx.peer_reorder_supported = reorder_peer;
    c->tun_active = 1;
    cb_dgram_mss_updated(NULL, dgram_mss, conn);
    return c->mtu;
}

MQVPN_INTERNAL
int
mqvpn_client_test_dgram_read(mqvpn_client_t *c, const uint8_t *data, size_t len,
                             int tun_active)
{
    if (!c) return -1;
    if (!c->conn && mqvpn_client_test_conn_alloc(c) != 0) return -1;
    cli_conn_t *conn = c->conn;
    conn->tx.masque_stream_id = 4;
    c->tun_active = tun_active;
    cb_dgram_read(NULL, data, len, conn, 0);
    return 0;
}

MQVPN_INTERNAL
int
mqvpn_client_test_reorder_peek_hdr(mqvpn_client_t *c, const uint8_t *pkt, size_t len,
                                   uint8_t hdr_out[MQVPN_REORDER_HDR_LEN])
{
    cli_conn_t *conn = c ? c->conn : NULL;
    if (!conn || !conn->tx.reorder_tx) return -1;
    size_t udp_mss = xqc_h3_ext_masque_udp_mss(conn->tx.dgram_mss,
                                               conn->tx.masque_stream_id, MQVPN_CTX_IP);
    mqvpn_reorder_tx_peek_t peek = {0};
    int act = (int)mqvpn_reorder_tx_peek(conn->tx.reorder_tx, pkt, len, client_now_us(c),
                                         (uint32_t)udp_mss, &peek);
    if (act == MQVPN_REORDER_TX_STAMP) memcpy(hdr_out, peek.hdr, MQVPN_REORDER_HDR_LEN);
    return act;
}

MQVPN_INTERNAL
int
mqvpn_client_test_redundant_send(mqvpn_client_t *c, const uint8_t *pkt, size_t len,
                                 mqvpn_test_send_fn send, void *ud)
{
    if (!c || !c->conn) return -1;
    c->conn->tx.test_send = send;
    c->conn->tx.test_send_ud = ud;
    int r = mqvpn_client_on_tun_packet(c, pkt, len);
    c->conn->tx.test_send = NULL;
    c->conn->tx.test_send_ud = NULL;
    return r;
}

MQVPN_INTERNAL
int
mqvpn_client_test_decide_lane(mqvpn_client_t *c, const uint8_t *pkt, size_t len,
                              int *do_stamp, int *redundant)
{
    mqvpn_reorder_tx_peek_t peek = {0};
    *do_stamp = 0;
    *redundant = 0;
    return (int)tun_decide_lane(c, c->conn, pkt, len, pkt[0] >> 4, do_stamp, &peek,
                                redundant);
}

MQVPN_INTERNAL
const mqvpn_hybrid_config_t *
mqvpn_client_test_hybrid_policy(const mqvpn_client_t *c)
{
    return &c->config.hybrid;
}

MQVPN_INTERNAL
void
mqvpn_client_test_dgram_notify(mqvpn_client_t *c, uint64_t dgram_id, int acked)
{
    cli_dgram_notify(c ? c->conn : NULL, dgram_id, acked);
}

MQVPN_INTERNAL
int
mqvpn_client_test_redundant_outstanding(mqvpn_client_t *c, int idx)
{
    if (!c || !c->conn || !c->conn->tx.redundant_tx) return -1;
    return mqvpn_redundant_tx_outstanding(c->conn->tx.redundant_tx, idx);
}

MQVPN_INTERNAL
struct mqvpn_redundant_tx_s *
mqvpn_client_test_redundant_tx(mqvpn_client_t *c)
{
    return (c && c->conn) ? c->conn->tx.redundant_tx : NULL;
}

MQVPN_INTERNAL
void
mqvpn_client_test_set_slot(mqvpn_client_t *c, int idx, int live, uint64_t xqc_path_id)
{
    path_entry_t *p = &c->paths[idx];
    p->xquic_path_live = live ? 1 : 0; /* LINT-ALLOW: test wrapper seed */
    p->xqc_path_id = xqc_path_id;      /* LINT-ALLOW: test wrapper seed */
}
