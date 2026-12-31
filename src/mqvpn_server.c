// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * mqvpn_server.c — Server lifecycle, xquic engine, MASQUE CONNECT-IP (server)
 *
 * Part of libmqvpn. No platform I/O — all I/O via callbacks.
 */

#include "libmqvpn.h"
#include "mqvpn_internal.h"
#include "mqvpn_path_stats.h"
#include "mqvpn_scheduler.h"
#include "mqvpn_sched_names.h"
#include "mqvpn_server_internal.h"

#include <stddef.h> /* offsetof for the struct_size-guarded field copies */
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
#  include <sys/resource.h>
#  include <arpa/inet.h>
#  include <pthread.h>
#endif
#ifndef _WIN32
#  include <errno.h>
#endif
#include <inttypes.h>
#include <limits.h>
#include <time.h>
#include <assert.h>

#include <xquic/xquic.h>
#include <xquic/xqc_http3.h>

#include "addr_pool.h"
#include "auth.h"
#include "dedup_rx.h"
#include "dgram_ctx.h"
#include "dgram_frame.h"
#include "dgram_fq.h"
#include "dgram_tx.h"
#include "icmp.h"
#include "reorder.h"
#include "reorder_gate.h"
#include "reorder_rx.h"
#include "reorder_tx.h"
#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
#  include "hybrid/tcp_egress.h"
#endif

/* ─── Constants ─── */

#define MAX_CAPSULE_BUF 65536

/* ─── Forward declarations ─── */

typedef struct svr_conn_s svr_conn_t;
typedef struct svr_stream_s svr_stream_t;

/* ─── Internal types ─── */

struct svr_conn_s {
    mqvpn_server_t *server;
    /* The DATAGRAM send half (dgram_tx.h). Its dgram_fq is created when a
     * tunnel is established and freed with the session. */
    mqvpn_dgram_tx_t tx;
    xqc_cid_t cid;
    struct sockaddr_storage peer_addr;
    socklen_t peer_addrlen;

    /* MASQUE session */
    struct in_addr assigned_ip;
    struct in6_addr assigned_ip6;
    int has_v6;
    int tunnel_established;
    uint64_t dgram_lost_cnt;
    uint64_t dgram_acked_cnt;
    uint64_t dgram_dropped_cnt;        /* refused by xquic, or dropped by tx.dgram_fq */
    uint64_t dgram_fq_dropped_counted; /* queue drops in dgram_dropped_cnt */
    uint64_t src_mismatch_cnt;         /* inner src not the assigned address (v4 + v6) */

    /* Auth identity (set on CONNECT-IP auth success). named_user: a user's
     * key, not the global PSK, which is also named "(global)". */
    char username[64];
    int named_user;
    uint64_t connected_at_us;

    /* Transport scope, issued in cb_accept, released exactly once in
     * svr_conn_free. Lets the transport keep per-destination sticky state
     * (GSO fallback) with a lifetime equal to this QUIC connection. */
    mqvpn_server_tx_scope_t tx_scope;

    /* Flow-aware reorder shim, with tx.reorder_tx: see
     * svr_conn_reorder_engines_init. Freed with the session. */
    mqvpn_reorder_rx_t *reorder_rx;

    /* Duplicate-copy filter for Context ID 4: exists exactly while the tunnel
     * negotiated mqvpn-dedup (freed with the session). The counters are the
     * session's and are zeroed with it. */
    mqvpn_dedup_rx_t *dedup_rx;
    uint64_t dedup_dropped_cnt;
    uint64_t dedup_too_old_cnt;

    /* Download copies [DD §17]: tx.redundant_tx (with tx.dedup_on) exists
     * while the tunnel negotiated mqvpn-dedup and the client asked with
     * mqvpn-redundant-ports; freed with the session. Copies go to UDP from
     * down_ports (none: all UDP). Copy slot i carries xquic path
     * down_path_id[i] while down_live[i], refreshed from the connection's
     * stats at most every 100 ms, at once after a path came or went
     * (down_paths_us = 0): the server does not manage paths. */
    uint16_t down_ports[MQVPN_REDUNDANT_MAX_PORTS];
    int down_n_ports;
    uint64_t down_paths_us;
    uint64_t down_path_id[MQVPN_MAX_PATHS];
    int down_live[MQVPN_MAX_PATHS];
    int down_n_slots;

    /* Whether a client request already swapped the scheduler this connection
     * runs, tx.sched (at most one swap per connection). Per connection: NOT
     * reset by svr_session_release, so a re-established tunnel keeps both. */
    int sched_swapped;

#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    int tcp_flow_count; /* connect-tcp flows open, capped by tcp_max_flows */
#endif
};

/* Forward decl: the reorder RX deliver callback. */
static void svr_reorder_deliver(const uint8_t *pkt, size_t len, void *ctx);

/* Forward decl: per-conn context teardown, used by cb_refuse. */
static void svr_conn_free(svr_conn_t *conn);

static void svr_fq_count_drops(svr_conn_t *conn);

/* Role of an inbound H3 request stream, decided at header parse.
 * Unrecognized requests stay ROLE_UNKNOWN and get a 501 (cb_request_read). */
typedef enum {
    SVR_STREAM_ROLE_UNKNOWN = 0,
    SVR_STREAM_ROLE_CONNECT_IP,
#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    SVR_STREAM_ROLE_CONNECT_TCP,
#endif
} svr_stream_role_t;

struct svr_stream_s {
    svr_conn_t *conn;
    xqc_h3_request_t *h3_request;
    svr_stream_role_t role;
    int header_sent;
    uint8_t *capsule_buf;
    size_t capsule_len;
    size_t capsule_cap;
    uint64_t capsule_skip; /* bytes left of a capsule the server does not handle */

#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    /* Egress flow state (svr_tcp_egress_flow_t *, opaque here). It lives
     * here so the request's user_data stays this svr_stream_t. */
    void *tcp_egress_flow;
#endif
};

/* ─── Server handle (opaque mqvpn_server_t) ─── */

struct mqvpn_server_s {
    /* Config (deep copy) */
    mqvpn_config_t config;
    mqvpn_server_callbacks_t cbs;
    void *user_ctx;

    /* Set once the server has held a credential (at creation or by
     * add_user) and never cleared: removing the last one then refuses every
     * client instead of opening the server. */
    int auth_required;

    /* xquic engine */
    xqc_engine_t *engine;
    /* The user_data a connection starts with, until cb_accept binds its own
     * context: only .server is set and it never holds a session, so every
     * transport callback can take its user_data as an svr_conn_t. */
    svr_conn_t pre_accept;
    /* holds a share of the process's xquic clock (mqvpn_xqc_clock_acquire) */
    int xqc_clock_held;

    /* Shared transport, installed once by set_transport (tops.send != NULL
     * iff installed; transport_ctx may be NULL). It lives as long as the
     * server. svr_tx_totals reads its UDP TX totals via tops.get_stats. */
    mqvpn_server_transport_ops_t tops;
    void *transport_ctx;
    mqvpn_server_tx_scope_t next_tx_scope; /* last issued scope; 0 = none yet */
    int tx_zero_return_logged; /* once-per-server guard for the 0-return log */
    /* 1 = cb_write_mmsg_ex was registered; also passed as defer_send_flush
     * (mqvpn_conn_settings.h). A bind without GSO still batches its writes. */
    int tx_batch;
    struct sockaddr_storage local_addr;
    socklen_t local_addrlen;

    /* Address pool */
    mqvpn_addr_pool_t pool;

    /* Session table: indexed by IP offset (1-254) within subnet */
    svr_conn_t *sessions[MQVPN_ADDR_POOL_MAX + 1];
    int n_sessions;
    int max_clients;

    /* Backpressure: TUN packets dropped because xquic returned -XQC_EAGAIN
     * for their client (all clients) */
    uint64_t tun_drop_cnt;

    /* Timer: next wake (from xquic set_event_timer) */
    uint64_t next_wake_us;

    /* Actual TUN device MTU (set at startup) */
    int tun_mtu;

    /* ICMP rate limits: Packet Too Big has its own bucket, so expiring or
     * misaddressed packets (err_bucket) cannot starve path MTU discovery */
    mqvpn_ptb_bucket_t ptb_bucket;
    mqvpn_ptb_bucket_t err_bucket;

    /* Stats */
    uint64_t bytes_tx;
    uint64_t bytes_rx;

    /* Server-wide datagram counters (aggregated across all sessions). */
    uint64_t dgram_sent;
    uint64_t dgram_recv;
    uint64_t dgram_lost;
    uint64_t dgram_acked;
    /* Set in mqvpn_server_new; mqvpn_server_uptime_seconds counts from it. */
    uint64_t boot_us;

    /* Egress fd budget (svr_compute_egress_fd_budget), fixed at
     * mqvpn_server_new: the platform sizes its fd registry from it at
     * startup, so admission must not grow past it after a setrlimit. */
    int egress_fd_budget;

    /* Log filtering */
    mqvpn_log_level_t log_level;

    int started;

#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    /* Storage for src/hybrid/tcp_egress.c, which alone changes these
     * through svr_get_tcp_egress_ctx. flow_list_head heads its intrusive
     * list of flows. */
    int tcp_egress_global_fd_count;
    /* Cumulative, for get_stats' tcp_flows_total / tcp_flows_rejected:
     * admitted flows, and flows refused with 503 by the fd budget or
     * tcp_max_flows (not ACL 403s or other 5xx). */
    uint64_t tcp_egress_flows_total_opened;
    uint64_t tcp_egress_flows_rejected_cap;
    struct svr_tcp_egress_flow_s *tcp_egress_flow_list_head;
#endif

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

/* ─── Helpers ─── */

static const char *
mqvpn_scheduler_label(int s)
{
    return mqvpn_sched_to_name((mqvpn_scheduler_t)s);
}

/* Wall clock, for the times the API reports as dates (connected_at_us). */
static uint64_t
wall_us(void)
{
#ifdef _WIN32
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    uint64_t t = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    return t / 10 - 11644473600000000ULL;
#else
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000000 + (uint64_t)tv.tv_usec;
#endif
}

/* Clock of the server's timers and of its xquic engine: the library's
 * (mqvpn_clock.c), not the wall clock, which NTP or an admin can step. */
static uint64_t
now_us(void)
{
    return mqvpn_clock_us();
}

/* min(RLIMIT_NOFILE - 64 (POSIX), configured_max), where configured_max is
 * config.hybrid.tcp_max_global_flows. Run once; see egress_fd_budget. */
static int
svr_compute_egress_fd_budget(uint32_t configured_max)
{
    int budget = (configured_max > (uint32_t)INT_MAX) ? INT_MAX : (int)configured_max;
#ifndef _WIN32
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY &&
        rl.rlim_cur <= (rlim_t)LLONG_MAX) {
        /* Widen before subtracting/comparing: rlim_cur is unsigned and may
         * exceed int range; the guards above keep the cast well-defined. */
        long long headroom = (long long)rl.rlim_cur - 64;
        if (headroom < 0) headroom = 0;
        if (headroom < budget) budget = (int)headroom;
    }
#endif
    if (budget < 0) budget = 0;
    return budget;
}

#ifndef _MSC_VER
static void server_log(mqvpn_server_t *s, mqvpn_log_level_t level, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));
#endif

#include "mqvpn_conn_settings.h"
#include "mqvpn_engine_keys.h"

static void
server_log(mqvpn_server_t *s, mqvpn_log_level_t level, const char *fmt, ...)
{
    if (!s->cbs.log || level < s->log_level) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    s->cbs.log(level, buf, s->user_ctx);
}

#define LOG_D(s, ...) server_log(s, MQVPN_LOG_DEBUG, __VA_ARGS__)
#define LOG_I(s, ...) server_log(s, MQVPN_LOG_INFO, __VA_ARGS__)
#define LOG_W(s, ...) server_log(s, MQVPN_LOG_WARN, __VA_ARGS__)
#define LOG_E(s, ...) server_log(s, MQVPN_LOG_ERROR, __VA_ARGS__)

#ifndef NDEBUG
#  ifdef _WIN32
#    define ASSERT_TICK_THREAD(s)                                   \
        do {                                                        \
            if (!(s)->owner_thread_set) {                           \
                (s)->owner_thread = GetCurrentThreadId();           \
                (s)->owner_thread_set = 1;                          \
            } else {                                                \
                assert((s)->owner_thread == GetCurrentThreadId() && \
                       "mqvpn_server: called from wrong thread");   \
            }                                                       \
        } while (0)
#  else
#    define ASSERT_TICK_THREAD(s)                                          \
        do {                                                               \
            if (!(s)->owner_thread_set) {                                  \
                (s)->owner_thread = pthread_self();                        \
                (s)->owner_thread_set = 1;                                 \
            } else {                                                       \
                assert(pthread_equal((s)->owner_thread, pthread_self()) && \
                       "mqvpn_server: called from wrong thread");          \
            }                                                              \
        } while (0)
#  endif
#else
#  define ASSERT_TICK_THREAD(s) ((void)0)
#endif

static void
svr_log_conn_stats(mqvpn_server_t *s, const char *tag, const xqc_cid_t *cid)
{
    if (!s->engine || !cid) return;
    xqc_conn_stats_t st = xqc_conn_get_stats(s->engine, cid);
    LOG_I(s,
          "%s: send=%u recv=%u lost=%u lost_dgram=%u srtt=%.2fms "
          "min_rtt=%.2fms inflight=%" PRIu64 " app_bytes=%" PRIu64
          " standby_bytes=%" PRIu64 " mp_state=%d "
          "fec_enable=%u fec_send=%u fec_recover=%u",
          tag, st.send_count, st.recv_count, st.lost_count, st.lost_dgram_count,
          (double)st.srtt / 1000.0, (double)st.min_rtt / 1000.0, st.inflight_bytes,
          st.total_app_bytes, st.standby_path_app_bytes, st.mp_state, st.enable_fec,
          st.send_fec_cnt, st.fec_recover_pkt_cnt);
    free(st.paths_info);
}

/* ─── ICMP errors ───
 * Send an ICMP(v6) Time Exceeded or Destination Unreachable about pkt from the
 * pool's server address, rate-limited by s->err_bucket (Packet Too Big goes
 * through mqvpn_rgate_send_ptb and s->ptb_bucket). icmp.c refuses the packets
 * no error may be sent about, except one to the pool subnet's broadcast
 * address, which only the server can recognise (RFC 1812 4.3.2.7). Callers
 * pass ip_ver 6 only with an IPv6 pool. Returns 1 if sent, so the caller can
 * log it. */
static int
svr_send_icmp(mqvpn_server_t *s, mqvpn_tun_output_fn cb, void *ctx, uint8_t ip_ver,
              uint8_t type, uint8_t code, const uint8_t *pkt, size_t len)
{
    if (ip_ver == 4) {
        struct in_addr srv, dst;
        memcpy(&dst.s_addr, pkt + 16, 4);
        if (mqvpn_addr_pool_is_broadcast(&s->pool, &dst)) return 0;
        mqvpn_addr_pool_server_addr(&s->pool, &srv);
        return mqvpn_icmp_send_v4(cb, ctx, &s->err_bucket, mqvpn_clock_mono_ms(),
                                  (const uint8_t *)&srv.s_addr, type, code, 0, pkt,
                                  len) == MQVPN_ICMP_SENT;
    }
    struct in6_addr srv6;
    mqvpn_addr_pool_server_addr6(&s->pool, &srv6);
    return mqvpn_icmp_send_v6(cb, ctx, &s->err_bucket, mqvpn_clock_mono_ms(),
                              srv6.s6_addr, type, code, 0, pkt, len) == MQVPN_ICMP_SENT;
}

/* ─── Thin wrapper: send ICMP packet via MASQUE datagram to client ─── */

static void
send_icmp_via_datagram(const uint8_t *pkt, size_t len, void *ctx)
{
    svr_conn_t *conn = (svr_conn_t *)ctx;
    uint8_t frame[1400];
    size_t fw = 0;
    xqc_int_t xret = xqc_h3_ext_masque_frame_udp(
        frame, sizeof(frame), &fw, conn->tx.masque_stream_id, MQVPN_CTX_IP, pkt, len);
    if (xret == XQC_OK) {
        uint64_t dgram_id;
        xqc_int_t sret = xqc_h3_ext_datagram_send(conn->tx.h3_conn, frame, fw, &dgram_id,
                                                  XQC_DATA_QOS_LOW);
        if (sret == XQC_OK) conn->server->dgram_sent++;
    }
}

static void
svr_tx_log(void *owner, mqvpn_log_level_t level, const char *msg)
{
    server_log(((svr_conn_t *)owner)->server, level, "%s", msg);
}

/* Download copies [DD §17]: the connection's active paths that are neither
 * standby nor frozen, each kept in the copy slot it had. */
static void
svr_down_paths_update(svr_conn_t *conn, uint64_t now)
{
    if (conn->down_paths_us && now - conn->down_paths_us < 100000) return;
    conn->down_paths_us = now ? now : 1;
    xqc_conn_stats_t st = xqc_conn_get_stats(conn->server->engine, &conn->cid);
    int keep[MQVPN_MAX_PATHS] = {0};
    uint64_t fresh[MQVPN_MAX_PATHS];
    int n_fresh = 0;
    for (uint32_t i = 0; i < st.paths_info_count; i++) {
        const xqc_path_metrics_t *pm = &st.paths_info[i];
        if (pm->path_state != MQVPN_XQC_PATH_STATE_ACTIVE ||
            pm->path_app_status == XQC_APP_PATH_STATUS_STANDBY ||
            pm->path_app_status == XQC_APP_PATH_STATUS_FROZEN)
            continue;
        int slot = -1;
        for (int j = 0; j < conn->down_n_slots; j++)
            if (conn->down_live[j] && conn->down_path_id[j] == pm->path_id) slot = j;
        if (slot >= 0)
            keep[slot] = 1;
        else if (n_fresh < MQVPN_MAX_PATHS)
            fresh[n_fresh++] = pm->path_id;
    }
    free(st.paths_info);
    for (int j = 0; j < conn->down_n_slots; j++)
        if (!keep[j]) conn->down_live[j] = 0;
    for (int k = 0, j = 0; k < n_fresh; k++) {
        while (j < MQVPN_MAX_PATHS && conn->down_live[j])
            j++;
        if (j == MQVPN_MAX_PATHS) break;
        conn->down_live[j] = 1;
        conn->down_path_id[j] = fresh[k];
        if (j >= conn->down_n_slots) conn->down_n_slots = j + 1;
    }
}

static int
svr_tx_paths(void *owner, uint64_t *xqc_path_id, int *live)
{
    svr_conn_t *conn = owner;
    svr_down_paths_update(conn, now_us());
    for (int i = 0; i < conn->down_n_slots; i++) {
        xqc_path_id[i] = conn->down_path_id[i];
        live[i] = conn->down_live[i];
    }
    return conn->down_n_slots;
}

/* A queued download copy no longer fits: a Packet Too Big back to the TUN
 * side, as for a packet too big to send at all. */
static void
svr_tx_send_ptb(void *owner, uint8_t ip_ver, size_t mtu, const uint8_t *pkt, size_t len)
{
    mqvpn_server_t *s = ((svr_conn_t *)owner)->server;
    if (ip_ver == 4) {
        struct in_addr srv;
        mqvpn_addr_pool_server_addr(&s->pool, &srv);
        mqvpn_rgate_send_ptb(&s->ptb_bucket, mqvpn_clock_mono_ms(), 4, /*addr_ok=*/1,
                             (const uint8_t *)&srv.s_addr, mtu, s->cbs.tun_output,
                             s->user_ctx, pkt, len);
    } else {
        struct in6_addr srv6;
        mqvpn_addr_pool_server_addr6(&s->pool, &srv6);
        mqvpn_rgate_send_ptb(&s->ptb_bucket, mqvpn_clock_mono_ms(), 6, /*addr_ok=*/1,
                             srv6.s6_addr, mtu, s->cbs.tun_output, s->user_ctx, pkt, len);
    }
}

/* paths and send_ptb serve download copies [DD §17] only. */
static const mqvpn_dgram_tx_ops_t svr_tx_ops = {
    .paths = svr_tx_paths,
    .send_ptb = svr_tx_send_ptb,
    .log = svr_tx_log,
};

/* ================================================================
 *  xquic engine callbacks
 * ================================================================ */

static void
cb_set_event_timer(xqc_usec_t wake_after, void *user_data)
{
    mqvpn_server_t *s = (mqvpn_server_t *)user_data;
    s->next_wake_us = wake_after;
}

static void
cb_xqc_log_write(xqc_log_level_t lvl, const void *buf, size_t size, void *user_data)
{
    mqvpn_server_t *s = (mqvpn_server_t *)user_data;
    if (!s->cbs.log) return;

    /* xquic -> mqvpn severity. Not the inverse of mqvpn_xqc_log_level, which
     * maps INFO to WARN to quiet the engine: an xquic warning stays a
     * warning here. */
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

    if (ml < s->log_level) return;

    char msg[512];
    snprintf(msg, sizeof(msg), "[xquic] %.*s", (int)size, (const char *)buf);
    s->cbs.log(ml, msg, s->user_ctx);
}

/* ─── Transport send helpers ─── */

/* Offer n datagrams to the shared transport under `scope`; counts bytes_tx
 * for the accepted prefix, and treats a 0 return as MQVPN_TX_FAILED (logged
 * once). Callers must map the result: MQVPN_TX_WOULD_BLOCK (-1) and
 * MQVPN_TX_FAILED (-2) equal XQC_SOCKET_ERROR and XQC_SOCKET_EAGAIN with the
 * meanings swapped. */
static int
svr_transport_send(mqvpn_server_t *s, mqvpn_server_tx_scope_t scope,
                   const mqvpn_datagram_t *bufs, unsigned n, const struct sockaddr *peer,
                   socklen_t peerlen)
{
    int k = s->tops.send(s->transport_ctx, scope, bufs, n, peer, peerlen);
    if (k == 0) {
        if (!s->tx_zero_return_logged) {
            s->tx_zero_return_logged = 1;
            LOG_W(s,
                  "transport: send returned 0 (contract violation), treating as FAILED");
        }
        return MQVPN_TX_FAILED;
    }
    if (k < 0)
        return (k == MQVPN_TX_WOULD_BLOCK) ? MQVPN_TX_WOULD_BLOCK : MQVPN_TX_FAILED;
    if ((unsigned)k > n) k = (int)n; /* defensive: never trust more than offered */
    for (int i = 0; i < k; i++)
        s->bytes_tx += bufs[i].len;
    return k;
}

/* Single-datagram send. Scope 0 is legal here (pre-accept / stateless
 * reset); a server started without a transport maps every send to a hard
 * error rather than crashing. */
static ssize_t
svr_do_send(mqvpn_server_t *s, mqvpn_server_tx_scope_t scope, const unsigned char *buf,
            size_t size, const struct sockaddr *peer, socklen_t peerlen)
{
    if (!s->tops.send) return XQC_SOCKET_ERROR; /* no transport installed */
    mqvpn_datagram_t d = {buf, size};
    int k = svr_transport_send(s, scope, &d, 1, peer, peerlen);
    if (k >= 1) return (ssize_t)size;
    if (k == MQVPN_TX_WOULD_BLOCK) return XQC_SOCKET_EAGAIN;
    LOG_E(s, "transport send failed");
    return XQC_SOCKET_ERROR;
}

/* ─── xquic transport callbacks ─── */

static ssize_t
cb_write_socket(const unsigned char *buf, size_t size, const struct sockaddr *peer,
                socklen_t peerlen, void *conn_user_data)
{
    svr_conn_t *conn = (svr_conn_t *)conn_user_data;
    return svr_do_send(conn->server, conn->tx_scope, buf, size, peer, peerlen);
}

static ssize_t
cb_write_socket_ex(uint64_t path_id, const unsigned char *buf, size_t size,
                   const struct sockaddr *peer, socklen_t peerlen, void *conn_user_data)
{
    (void)path_id;
    return cb_write_socket(buf, size, peer, peerlen, conn_user_data);
}

#if defined(__linux__)
/* Batched send for accepted connections, tagged with the connection's
 * scope. One transport serves every client, so path_id is unused. */
static ssize_t
cb_write_mmsg_ex(uint64_t path_id, const struct iovec *msg_iov, unsigned int vlen,
                 const struct sockaddr *peer, socklen_t peerlen, void *conn_user_data)
{
    (void)path_id;
    svr_conn_t *conn = (svr_conn_t *)conn_user_data;
    mqvpn_server_t *s = conn->server;
    if (!s->tops.send) return XQC_SOCKET_ERROR;
    if (vlen == 0) return 0;
    if (vlen > XQC_MAX_SEND_MSG_ONCE) vlen = XQC_MAX_SEND_MSG_ONCE;

    mqvpn_datagram_t bufs[XQC_MAX_SEND_MSG_ONCE];
    for (unsigned int i = 0; i < vlen; i++) {
        bufs[i].data = (const uint8_t *)msg_iov[i].iov_base;
        bufs[i].len = msg_iov[i].iov_len;
    }
    int k = svr_transport_send(s, conn->tx_scope, bufs, vlen, peer, peerlen);
    if (k >= 1) return (ssize_t)k;
    if (k == MQVPN_TX_WOULD_BLOCK) return XQC_SOCKET_EAGAIN;
    LOG_E(s, "batch transport send failed");
    return XQC_SOCKET_ERROR;
}
#endif

static ssize_t
cb_write_before_accept(const unsigned char *buf, size_t size, const struct sockaddr *peer,
                       socklen_t peerlen, void *user_data)
{
    mqvpn_server_t *s = ((svr_conn_t *)user_data)->server;
    return svr_do_send(s, 0, buf, size, peer, peerlen); /* scope 0 = transient */
}

static int
cb_accept(xqc_engine_t *engine, xqc_connection_t *conn, const xqc_cid_t *cid,
          void *user_data)
{
    (void)engine;
    mqvpn_server_t *s = ((svr_conn_t *)user_data)->server;

    /* Bind the per-connection context now: once this returns, xquic sends
     * through cb_write_socket, which needs it. cb_h3_conn_create fills in
     * the rest; cb_h3_conn_close or, before H3, cb_refuse frees it. */
    svr_conn_t *conn_ctx = calloc(1, sizeof(*conn_ctx));
    if (!conn_ctx) {
        LOG_E(s, "accept: connection context alloc failed");
        return -1; /* refuse: SERVER_ACCEPT is not set, nothing to free */
    }
    conn_ctx->server = s;
    mqvpn_dgram_tx_init(&conn_ctx->tx, &svr_tx_ops, conn_ctx, &s->dgram_sent,
                        mqvpn_sched_effective(s->config.scheduler),
                        s->config.reorder.mode, /*dec_ttl=*/1);
    /* Transport scopes are never reused; wrapping counts as exhaustion. */
    if (s->next_tx_scope == UINT64_MAX) {
        LOG_E(s, "accept: transport scope counter exhausted");
        free(conn_ctx);
        return -1;
    }
    conn_ctx->tx_scope = ++s->next_tx_scope;
    /* cid may be misaligned inside xquic's internal structures */
    memcpy(&conn_ctx->cid, (const void *)cid, sizeof(conn_ctx->cid));
    xqc_conn_set_transport_user_data(conn, conn_ctx);

    LOG_I(s, "connection accepted");
    return 0;
}

static void
cb_refuse(xqc_engine_t *engine, xqc_connection_t *conn, const xqc_cid_t *cid,
          void *user_data)
{
    (void)engine;
    (void)conn;
    (void)cid;
    /* An accepted connection that never reached H3: free the context bound
     * in cb_accept. xqc_conn_destroy calls either this or cb_h3_conn_close,
     * never both. It holds no session or pool address. */
    svr_conn_t *conn_ctx = (svr_conn_t *)user_data;
    if (conn_ctx) svr_conn_free(conn_ctx);
}

static ssize_t
cb_stateless_reset(const unsigned char *buf, size_t size, const struct sockaddr *peer,
                   socklen_t peerlen, const struct sockaddr *local, socklen_t locallen,
                   void *user_data)
{
    (void)local;
    (void)locallen;
    mqvpn_server_t *s = ((svr_conn_t *)user_data)->server;
    return svr_do_send(s, 0, buf, size, peer, peerlen); /* scope 0 = transient */
}

/* ─── Multipath callbacks ─── */

static int
cb_path_created(xqc_connection_t *conn, const xqc_cid_t *cid, uint64_t path_id,
                void *conn_user_data)
{
    (void)conn;
    (void)cid;
    svr_conn_t *sc = (svr_conn_t *)conn_user_data;
    sc->down_paths_us = 0;
    LOG_I(sc->server, "new path created: path_id=%" PRIu64, path_id);
    return 0;
}

static void
cb_path_removed(const xqc_cid_t *cid, uint64_t path_id, void *conn_user_data)
{
    (void)cid;
    svr_conn_t *sc = (svr_conn_t *)conn_user_data;
    sc->down_paths_us = 0;
    LOG_I(sc->server, "path removed: path_id=%" PRIu64, path_id);
}

/* ================================================================
 *  H3 connection callbacks
 * ================================================================ */

/* Create the reorder shim engines when enabled locally and not yet present:
 * from cb_h3_conn_create, and from svr_connect_ip_on_request for each
 * re-established tunnel (fresh state each time). Nothing is stamped until the
 * client advertises mqvpn-reorder (tx.peer_reorder_supported). The hash seeds
 * need not match the peer. On alloc failure both stay NULL and traffic goes
 * RAW. */
static void
svr_conn_reorder_engines_init(mqvpn_server_t *s, svr_conn_t *conn)
{
    if (s->config.reorder.mode == MQVPN_REORDER_OFF) return;
    if (conn->tx.reorder_tx || conn->reorder_rx) return; /* already provisioned */

    uint64_t seed_base = now_us();
    conn->tx.reorder_tx = mqvpn_reorder_tx_new(&s->config.reorder, seed_base);
    conn->reorder_rx = mqvpn_reorder_rx_new(&s->config.reorder, seed_base ^ 0x9e3779b9,
                                            svr_reorder_deliver, conn);
    if (!conn->tx.reorder_tx || !conn->reorder_rx) {
        LOG_W(s, "reorder engine alloc failed; falling back to RAW");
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

static int
cb_h3_conn_create(xqc_h3_conn_t *h3_conn, const xqc_cid_t *cid, void *conn_user_data)
{
    /* The context cb_accept bound; fill in the H3 fields. */
    svr_conn_t *conn = (svr_conn_t *)conn_user_data;
    if (!conn) return -1;
    mqvpn_server_t *s = conn->server;

    conn->tx.h3_conn = h3_conn;
    /* cid may be misaligned inside xquic's internal structures */
    memcpy(&conn->cid, (const void *)cid, sizeof(conn->cid));

    xqc_h3_conn_set_user_data(h3_conn, conn);
    xqc_h3_ext_datagram_set_user_data(h3_conn, conn);
    xqc_h3_conn_get_peer_addr(h3_conn, (struct sockaddr *)&conn->peer_addr,
                              sizeof(conn->peer_addr), &conn->peer_addrlen);

    svr_conn_reorder_engines_init(s, conn);

    LOG_I(s, "H3 connection created");
    return 0;
}

/* Free what the conn owns (datagram queue, reorder and dedup engines,
 * transport scope) and the conn. The session and pool address are released
 * first, by svr_session_release. */
/* Download copies end with the tunnel [DD §17]. */
static void
svr_down_release(svr_conn_t *conn)
{
    mqvpn_redundant_tx_free(conn->tx.redundant_tx);
    conn->tx.redundant_tx = NULL;
    conn->tx.dedup_on = 0;
    conn->tx.dedup_next_seq = 0;
    conn->tx.redundant_refresh_us = 0;
    conn->tx.redundant_full_warned = 0;
    conn->down_n_ports = 0;
    conn->down_paths_us = 0;
    conn->down_n_slots = 0;
    memset(conn->down_live, 0, sizeof(conn->down_live));
}

static void
svr_conn_free(svr_conn_t *conn)
{
    if (!conn) return;
    mqvpn_dgram_fq_free(conn->tx.dgram_fq);
    conn->tx.dgram_fq = NULL;
    if (conn->tx.reorder_tx) {
        mqvpn_reorder_tx_free(conn->tx.reorder_tx);
        conn->tx.reorder_tx = NULL;
    }
    if (conn->reorder_rx) {
        mqvpn_reorder_rx_free(conn->reorder_rx);
        conn->reorder_rx = NULL;
    }
    mqvpn_dedup_rx_free(conn->dedup_rx);
    conn->dedup_rx = NULL;
    svr_down_release(conn);
    /* Clear before calling out, so a re-entrant call cannot release it
     * twice. Scope 0 is transient and never released. */
    mqvpn_server_tx_scope_t scope = conn->tx_scope;
    conn->tx_scope = 0;
    if (scope != 0 && conn->server && conn->server->tops.release_scope)
        conn->server->tops.release_scope(conn->server->transport_ctx, scope);
    free(conn);
}

/* Debug-only session table check: aborts at the tick the table goes
 * inconsistent, rather than as a use-after-free at teardown. No-op under
 * NDEBUG. */
#ifndef NDEBUG
static void
svr_check_session_invariants(const mqvpn_server_t *s)
{
    uint32_t base_h = ntohl(s->pool.base.s_addr);
    int counted = 0;
    for (int off = 1; off <= MQVPN_ADDR_POOL_MAX; off++) {
        const svr_conn_t *c = s->sessions[off];
        if (!c) continue;
        counted++;
        /* A registered slot must hold a live address... */
        assert(c->assigned_ip.s_addr != 0 &&
               "session slot points at a conn with no assigned address");
        /* ...that maps back to this slot (a second establishment on the
         * same conn would break this). */
        uint32_t mapped = ntohl(c->assigned_ip.s_addr) - base_h;
        assert(mapped == (uint32_t)off &&
               "session slot offset does not match its conn's assigned address");
    }
    assert(counted == s->n_sessions &&
           "n_sessions disagrees with the non-NULL sessions[] count");
    assert(s->n_sessions >= 0 && s->n_sessions <= s->max_clients &&
           "n_sessions outside [0, max_clients]");
}
#else
#  define svr_check_session_invariants(s) ((void)(s))
#endif

/* Deregister `conn`'s session and release its pool address(es), then zero the
 * conn-scoped tunnel fields so the conn can host a fresh CONNECT-IP
 * establishment. The dedup window is always freed; the address and session
 * part is a no-op when the conn never completed an ADDRESS_ASSIGN
 * (assigned_ip zero — including after fail_release_ip). */
static void
svr_session_release(mqvpn_server_t *s, svr_conn_t *conn)
{
    /* released whether or not an address was assigned */
    mqvpn_dedup_rx_free(conn->dedup_rx);
    conn->dedup_rx = NULL;
    conn->dedup_dropped_cnt = 0;
    conn->dedup_too_old_cnt = 0;

    if (!conn->assigned_ip.s_addr) return;

    uint32_t offset = ntohl(conn->assigned_ip.s_addr) - ntohl(s->pool.base.s_addr);
    if (offset > 0 && offset <= MQVPN_ADDR_POOL_MAX && s->sessions[offset] == conn) {
        s->sessions[offset] = NULL;
        s->n_sessions--;
        char ip_str[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &conn->assigned_ip, ip_str, sizeof(ip_str));
        LOG_I(s, "session removed: %s (active=%d)", ip_str, s->n_sessions);

        if (s->cbs.on_client_disconnected)
            s->cbs.on_client_disconnected(offset, MQVPN_ERR_CLOSED, s->user_ctx);
    }
    mqvpn_addr_pool_release(&s->pool, &conn->assigned_ip);
    memset(&conn->assigned_ip, 0, sizeof(conn->assigned_ip));
    conn->has_v6 = 0;
    memset(&conn->assigned_ip6, 0, sizeof(conn->assigned_ip6));
    conn->tx.masque_stream_id = 0;
    conn->tunnel_established = 0;
    conn->tx.peer_reorder_supported = 0;
    conn->tx.gen++;
    /* packets queued for this tunnel must not reach a later one; this can run
     * inside a send of the queue's own drain (see mqvpn_dgram_fq_free) */
    svr_fq_count_drops(conn);
    mqvpn_dgram_fq_free(conn->tx.dgram_fq);
    conn->tx.dgram_fq = NULL;
    conn->tx.dgram_fq_dropped_logged = 0;
    conn->dgram_fq_dropped_counted = 0;
    svr_down_release(conn);

    /* Free the reorder engines with the session, so packets buffered for
     * this tunnel cannot flush into a later one. */
    if (conn->tx.reorder_tx) {
        mqvpn_reorder_tx_free(conn->tx.reorder_tx);
        conn->tx.reorder_tx = NULL;
    }
    if (conn->reorder_rx) {
        mqvpn_reorder_rx_free(conn->reorder_rx);
        conn->reorder_rx = NULL;
    }

    svr_check_session_invariants(s);
}

/* Reserved tunnel address of `username` (network order), 0 when it has none. */
static uint32_t
svr_user_fixed_ip(const mqvpn_server_t *s, const char *username)
{
    if (!username || username[0] == '\0') return 0;
    for (int i = 0; i < s->config.n_users; i++) {
        if (strcmp(s->config.users[i].name, username) == 0) return s->config.users[i].ip4;
    }
    return 0;
}

/* Drop a live session now and close its connection. The release is synchronous,
 * so the slot and the address are free before the caller continues; the
 * connection's later cb_h3_conn_close finds assigned_ip == 0 and does nothing. */
static void
svr_evict_session(mqvpn_server_t *s, svr_conn_t *conn)
{
    svr_session_release(s, conn);
    xqc_h3_conn_close(s->engine, &conn->cid);
}

/* xquic refuses sends on a closing connection but keeps it for 3×PTO: end the
 * session now, not at teardown. Before cb_accept, conn_user_data is
 * s->pre_accept, which has no session to end. */
static xqc_int_t
cb_conn_closing(xqc_connection_t *xconn, const xqc_cid_t *cid, xqc_int_t err_code,
                void *conn_user_data)
{
    (void)xconn;
    (void)cid;
    (void)err_code;
    svr_conn_t *conn = (svr_conn_t *)conn_user_data;
    svr_session_release(conn->server, conn);
    return XQC_OK;
}

/* svr_auth_check matches a login to the first user holding the key, so a later
 * user with the same key is never selected. Warn when that hides a reservation. */
static void
svr_warn_shared_keys(mqvpn_server_t *s)
{
    for (int i = 0; i < s->config.n_users; i++) {
        if (s->config.users[i].key[0] == '\0') continue;
        for (int j = i + 1; j < s->config.n_users; j++) {
            if (strcmp(s->config.users[i].key, s->config.users[j].key) != 0) continue;
            if (!s->config.users[i].ip4 && !s->config.users[j].ip4) continue;
            LOG_W(s,
                  "users %s and %s share a key: logins are matched to %s, so %s's "
                  "settings are never used",
                  s->config.users[i].name, s->config.users[j].name,
                  s->config.users[i].name, s->config.users[j].name);
        }
    }
}

static int
cb_h3_conn_close(xqc_h3_conn_t *h3_conn, const xqc_cid_t *cid, void *conn_user_data)
{
    (void)h3_conn;
    svr_conn_t *conn = (svr_conn_t *)conn_user_data;
    if (!conn) return 0;

    mqvpn_server_t *s = conn->server;
    svr_log_conn_stats(s, "server conn stats", cid ? cid : &conn->cid);
    LOG_I(s,
          "server dgram summary: acked=%" PRIu64 " lost=%" PRIu64 " dropped=%" PRIu64
          " src_mismatch=%" PRIu64,
          conn->dgram_acked_cnt, conn->dgram_lost_cnt, conn->dgram_dropped_cnt,
          conn->src_mismatch_cnt);

    svr_session_release(s, conn);

    LOG_I(s, "H3 connection closed");
    svr_conn_free(conn);
    return 0;
}

static void
cb_h3_handshake_finished(xqc_h3_conn_t *h3_conn, void *conn_user_data)
{
    (void)h3_conn;
    svr_conn_t *conn = (svr_conn_t *)conn_user_data;
    LOG_I(conn->server, "H3 handshake finished");
}

/* ================================================================
 *  MASQUE session handling
 * ================================================================ */

/* Canned error responses. Callers on the read-notify path ignore the result:
 * returning an error from the callback would close the whole H3 connection. */
static int
svr_masque_send_403(xqc_h3_request_t *h3_request)
{
    xqc_http_header_t resp[] = {
        {.name = {.iov_base = ":status", .iov_len = 7},
         .value = {.iov_base = "403", .iov_len = 3},
         .flags = 0},
    };
    xqc_http_headers_t hdrs = {.headers = resp, .count = 1, .capacity = 1};
    return xqc_h3_request_send_headers(h3_request, &hdrs, 1) < 0 ? -1 : 0;
}

/* Unrecognized :protocol, or no Extended CONNECT: 501. */
static int
svr_masque_send_501(xqc_h3_request_t *h3_request)
{
    xqc_http_header_t resp[] = {
        {.name = {.iov_base = ":status", .iov_len = 7},
         .value = {.iov_base = "501", .iov_len = 3},
         .flags = 0},
    };
    xqc_http_headers_t hdrs = {.headers = resp, .count = 1, .capacity = 1};
    return xqc_h3_request_send_headers(h3_request, &hdrs, 1) < 0 ? -1 : 0;
}

/* Second CONNECT-IP request on a connection that holds a tunnel: 409. One
 * tunnel per H3 connection; refusing the request keeps the existing tunnel
 * working. RFC 9484 §4.1 leaves this to proxy policy. */
static int
svr_masque_send_409(xqc_h3_request_t *h3_request)
{
    xqc_http_header_t resp[] = {
        {.name = {.iov_base = ":status", .iov_len = 7},
         .value = {.iov_base = "409", .iov_len = 3},
         .flags = 0},
    };
    xqc_http_headers_t hdrs = {.headers = resp, .count = 1, .capacity = 1};
    return xqc_h3_request_send_headers(h3_request, &hdrs, 1) < 0 ? -1 : 0;
}

/* Encode one capsule and send it on the tunnel stream; `what` names it in the
 * error logs. */
static int
svr_send_capsule(mqvpn_server_t *s, xqc_h3_request_t *h3_request, uint64_t type,
                 const uint8_t *payload, size_t len, const char *what)
{
    uint8_t buf[128];
    size_t written = 0;
    xqc_int_t xret =
        xqc_h3_ext_capsule_encode(buf, sizeof(buf), &written, type, payload, len);
    if (xret != XQC_OK) {
        LOG_E(s, "capsule encode %s: %d", what, xret);
        return -1;
    }
    ssize_t ret = xqc_h3_request_send_body(h3_request, buf, written, 0);
    if (ret < 0) {
        LOG_E(s, "send %s: %zd", what, ret);
        return -1;
    }
    return 0;
}

/* Write one Assigned Address (RFC 9484 §4.7.1) with request ID 0; returns its
 * length. */
static size_t
svr_put_assigned_addr(uint8_t *p, uint8_t ip_ver, const void *addr, uint8_t prefix)
{
    const size_t alen = ip_ver == 4 ? 4 : 16;
    p[0] = 0x00; /* request_id=0 */
    p[1] = ip_ver;
    memcpy(p + 2, addr, alen);
    p[2 + alen] = prefix;
    return alen + 3;
}

/* Write the IP Address Range (RFC 9484 §4.7.3) that covers every address of
 * one IP version, any protocol; returns its length. */
static size_t
svr_put_route_all(uint8_t *p, uint8_t ip_ver)
{
    const size_t alen = ip_ver == 4 ? 4 : 16;
    p[0] = ip_ver;
    memset(p + 1, 0x00, alen);
    memset(p + 1 + alen, 0xFF, alen);
    p[1 + 2 * alen] = 0;
    return 2 * alen + 2;
}

/* Take the session's IPv4 address from the pool: the user's reserved one, or
 * the next free one. */
static int
svr_assign_client_ip(mqvpn_server_t *s, svr_conn_t *conn)
{
    uint32_t fixed_ip = svr_user_fixed_ip(s, conn->username);
    if (fixed_ip) {
        struct in_addr fa = {.s_addr = fixed_ip};
        char fstr[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &fa, fstr, sizeof(fstr));
        if (mqvpn_addr_pool_claim(&s->pool, &fa) < 0) {
            LOG_E(s, "fixed IP %s of user %s is in use", fstr, conn->username);
            return -1;
        }
        conn->assigned_ip = fa;
        LOG_I(s, "assigned fixed IP %s to user %s", fstr, conn->username);
    } else if (mqvpn_addr_pool_alloc(&s->pool, &conn->assigned_ip) < 0) {
        LOG_E(s, "IP pool exhausted");
        return -1;
    }
    return 0;
}

/* Send the session's ADDRESS_ASSIGN and ROUTE_ADVERTISEMENT capsules. A
 * failure is fatal for the tunnel (the stream that carried the 200 is broken),
 * and the caller releases the IPv4 address. has_v6 is set only once the IPv6
 * address was sent. */
static int
svr_send_tunnel_capsules(mqvpn_server_t *s, svr_conn_t *conn,
                         xqc_h3_request_t *h3_request)
{
    uint8_t payload[48];
    size_t n = svr_put_assigned_addr(payload, 4, &conn->assigned_ip.s_addr, 32);
    if (svr_send_capsule(s, h3_request, XQC_H3_CAPSULE_ADDRESS_ASSIGN, payload, n,
                         "ADDRESS_ASSIGN") < 0)
        return -1;

    char ip_str[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &conn->assigned_ip, ip_str, sizeof(ip_str));
    LOG_I(s, "ADDRESS_ASSIGN: client=%s/32", ip_str);

    if (s->pool.has_v6) {
        struct in6_addr v6;
        uint32_t ip_offset = ntohl(conn->assigned_ip.s_addr) - ntohl(s->pool.base.s_addr);
        mqvpn_addr_pool_get6(&s->pool, ip_offset, &v6);

        /* /128 = this client's own address. A shorter prefix would need zero host
         * bits and would permit the whole prefix as sources — more than
         * svr_src_allowed's exact match (RFC 9484 §4.7.1). The client widens its
         * interface width locally (mqvpn_tunnel_prefix6_effective). */
        n = svr_put_assigned_addr(payload, 6, &v6, 128);
        if (svr_send_capsule(s, h3_request, XQC_H3_CAPSULE_ADDRESS_ASSIGN, payload, n,
                             "ADDRESS_ASSIGN (IPv6)") < 0)
            return -1;

        conn->assigned_ip6 = v6;
        conn->has_v6 = 1;

        char v6str[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, &conn->assigned_ip6, v6str, sizeof(v6str));
        LOG_I(s, "ADDRESS_ASSIGN: client=%s/128", v6str);
    }

    /* 0.0.0.0 — 255.255.255.255 */
    n = svr_put_route_all(payload, 4);
    if (svr_send_capsule(s, h3_request, XQC_H3_CAPSULE_ROUTE_ADVERTISEMENT, payload, n,
                         "ROUTE_ADVERTISEMENT") < 0)
        return -1;

    /* IPv6 only when its ADDRESS_ASSIGN was sent */
    if (conn->has_v6) {
        n = svr_put_route_all(payload, 6);
        if (svr_send_capsule(s, h3_request, XQC_H3_CAPSULE_ROUTE_ADVERTISEMENT, payload,
                             n, "ROUTE_ADVERTISEMENT (IPv6)") < 0)
            return -1;
    }
    return 0;
}

/* Tell the platform about an established session: its addresses and the
 * inner MTU it can use. */
static void
svr_notify_client_connected(mqvpn_server_t *s, svr_conn_t *conn, uint32_t ip_off)
{
    if (!s->cbs.on_client_connected) return;
    mqvpn_tunnel_info_t client_info = {0};
    client_info.struct_size = sizeof(client_info);
    memcpy(client_info.assigned_ip, &conn->assigned_ip.s_addr, 4);
    client_info.assigned_prefix = 32;
    memcpy(client_info.server_ip, &s->pool.base.s_addr, 4);
    client_info.server_prefix = (uint8_t)s->pool.prefix_len;
    int client_mtu = IPV6_MIN_MTU;
    if (conn->tx.dgram_mss > 0) {
        size_t udp_mss = xqc_h3_ext_masque_udp_mss(
            conn->tx.dgram_mss, conn->tx.masque_stream_id, MQVPN_CTX_IP);
        if (udp_mss >= 68) client_mtu = (int)udp_mss;
    }
    if (s->tun_mtu > 0 && client_mtu > s->tun_mtu) {
        LOG_D(s, "capping client MTU %d to TUN MTU %d", client_mtu, s->tun_mtu);
        client_mtu = s->tun_mtu;
    }
    /* A negotiated reorder shim adds its header to every stamped packet, so
     * the inner MTU shrinks by its length (once, after the caps above). */
    if (mqvpn_reorder_should_advertise(s->config.reorder.mode, conn->reorder_rx) &&
        conn->tx.peer_reorder_supported) {
        client_mtu -= (int)mqvpn_dgram_ext_overhead(1, 0);
        if (conn->has_v6 && client_mtu < IPV6_MIN_MTU) client_mtu = IPV6_MIN_MTU;
    }
    client_info.mtu = client_mtu;
    if (conn->has_v6) {
        memcpy(client_info.assigned_ip6, &conn->assigned_ip6, 16);
        client_info.assigned_prefix6 = (uint8_t)s->pool.prefix6;
        client_info.has_v6 = 1;
    }
    s->cbs.on_client_connected(&client_info, ip_off, s->user_ctx);
}

static void svr_negotiate_scheduler(mqvpn_server_t *s, svr_conn_t *conn,
                                    const svr_req_headers_t *hdrs);

/* Download copies [DD §17]: only on a tunnel that negotiated mqvpn-dedup (the
 * client then numbers its own copies and keeps a window for ours), and not
 * under backup_fec, whose standby paths carry repair data instead. An
 * unreadable port list is ignored: the tunnel comes up without copies. */
static void
svr_down_enable(svr_conn_t *conn, const svr_req_headers_t *hdrs)
{
    svr_down_release(conn);
    size_t len = hdrs->down_ports_len;
    if (!conn->dedup_rx || !hdrs->down_ports || !len ||
        conn->tx.sched == MQVPN_SCHED_BACKUP_FEC)
        return;
    int n = 0;
    if (len != 3 || memcmp(hdrs->down_ports, "all", 3) != 0) {
        char buf[MQVPN_REDUNDANT_PORTS_BUFSIZE];
        if (len >= sizeof(buf) || memchr(hdrs->down_ports, 0, len)) return;
        memcpy(buf, hdrs->down_ports, len);
        buf[len] = 0;
        n = mqvpn_redundant_parse_ports(buf, conn->down_ports, MQVPN_REDUNDANT_MAX_PORTS);
        if (n <= 0) {
            LOG_W(conn->server, "unreadable %s value; no download copies",
                  MQVPN_REDUNDANT_PORTS_HDR_NAME);
            return;
        }
    }
    conn->tx.redundant_tx = mqvpn_redundant_tx_new();
    if (!conn->tx.redundant_tx) {
        LOG_W(conn->server, "download copies: allocation failed; sending once");
        return;
    }
    conn->tx.dedup_on = 1;
    conn->down_n_ports = n;
    char ports[MQVPN_REDUNDANT_PORTS_BUFSIZE];
    mqvpn_redundant_format_ports(conn->down_ports, n, ports);
    LOG_I(conn->server, "download copies on every path: ports=%s", ports);
}

static int
svr_masque_send_response(xqc_h3_request_t *h3_request, svr_stream_t *stream,
                         const svr_req_headers_t *req_hdrs)
{
    svr_conn_t *conn = stream->conn;
    mqvpn_server_t *s = conn->server;
    ssize_t ret;

    if (s->n_sessions >= s->max_clients) {
        LOG_W(s, "max clients reached (%d), rejecting", s->max_clients);
        svr_masque_send_403(h3_request);
        return -1;
    }

    /* Only a connection that gets the 200 may swap its scheduler; the echo
     * below carries the post-swap value. */
    svr_negotiate_scheduler(s, conn, req_hdrs);
    svr_down_enable(conn, req_hdrs);

    /* 1. Send 200 response headers */
    xqc_http_header_t resp_hdrs[6] = {
        {.name = {.iov_base = ":status", .iov_len = 7},
         .value = {.iov_base = "200", .iov_len = 3},
         .flags = 0},
        {.name = {.iov_base = "capsule-protocol", .iov_len = 16},
         .value = {.iov_base = "?1", .iov_len = 2},
         .flags = 0},
    };
    int resp_count = 2;
    /* Echo mqvpn-reorder only when it is enabled here, the rx engine exists
     * and the client advertised it: without the engine the client would stamp
     * packets this side then drops. */
    if (mqvpn_reorder_should_advertise(s->config.reorder.mode, conn->reorder_rx) &&
        conn->tx.peer_reorder_supported) {
        resp_hdrs[resp_count].name =
            (struct iovec){.iov_base = MQVPN_REORDER_HDR_NAME,
                           .iov_len = sizeof(MQVPN_REORDER_HDR_NAME) - 1};
        resp_hdrs[resp_count].value =
            (struct iovec){.iov_base = MQVPN_REORDER_HDR_VALUE,
                           .iov_len = sizeof(MQVPN_REORDER_HDR_VALUE) - 1};
        resp_hdrs[resp_count].flags = 0;
        resp_count++;
    }
    /* The window was allocated only for a client that advertised mqvpn-dedup
     * while the server has it on, so the window is the whole condition. */
    if (conn->dedup_rx) {
        resp_hdrs[resp_count].name =
            (struct iovec){.iov_base = MQVPN_DEDUP_HDR_NAME,
                           .iov_len = sizeof(MQVPN_DEDUP_HDR_NAME) - 1};
        resp_hdrs[resp_count].value =
            (struct iovec){.iov_base = MQVPN_DEDUP_HDR_VALUE,
                           .iov_len = sizeof(MQVPN_DEDUP_HDR_VALUE) - 1};
        resp_hdrs[resp_count].flags = 0;
        resp_count++;
        LOG_I(s, "client advertised mqvpn-dedup");
    }
    if (conn->tx.redundant_tx) {
        resp_hdrs[resp_count].name =
            (struct iovec){.iov_base = MQVPN_REDUNDANT_PORTS_HDR_NAME,
                           .iov_len = sizeof(MQVPN_REDUNDANT_PORTS_HDR_NAME) - 1};
        resp_hdrs[resp_count].value = (struct iovec){.iov_base = "1", .iov_len = 1};
        resp_hdrs[resp_count].flags = 0;
        resp_count++;
    }
    /* Always echo the scheduler this connection runs, whether or not the
     * client asked: lets a client tell "server default" from "applied". */
    const char *eff_name = mqvpn_sched_to_name(conn->tx.sched);
    resp_hdrs[resp_count].name = (struct iovec){
        .iov_base = MQVPN_SCHED_HDR_NAME, .iov_len = sizeof(MQVPN_SCHED_HDR_NAME) - 1};
    resp_hdrs[resp_count].value =
        (struct iovec){.iov_base = (void *)eff_name, .iov_len = strlen(eff_name)};
    resp_hdrs[resp_count].flags = 0;
    resp_count++;
    xqc_http_headers_t hdrs = {
        .headers = resp_hdrs,
        .count = resp_count,
        .capacity = 6,
    };
    ret = xqc_h3_request_send_headers(h3_request, &hdrs, 0);
    if (ret < 0) {
        LOG_E(s, "send 200 headers: %zd", ret);
        return -1;
    }
    stream->header_sent = 1;
    conn->tx.masque_stream_id = xqc_h3_stream_id(h3_request);

    /* 2. Allocate client IP (a reserved user gets its own address) */
    if (svr_assign_client_ip(s, conn) < 0) return -1;

    /* 3-4. ADDRESS_ASSIGN and ROUTE_ADVERTISEMENT capsules */
    if (svr_send_tunnel_capsules(s, conn, h3_request) < 0) goto fail_release_ip;

    assert(!conn->tx.dgram_fq);
    conn->tx.dgram_fq = mqvpn_dgram_fq_new(
        MQVPN_DGRAM_FQ_MAX_BYTES, MQVPN_DGRAM_FQ_MAX_WAIT_US, MQVPN_DGRAM_FQ_QUANTUM);
    if (!conn->tx.dgram_fq)
        LOG_W(s, "datagram queue alloc failed; dropping datagrams xquic cannot take");
    conn->tunnel_established = 1;

    /* Register in session table */
    uint32_t ip_off = ntohl(conn->assigned_ip.s_addr) - ntohl(s->pool.base.s_addr);
    if (ip_off > 0 && ip_off <= MQVPN_ADDR_POOL_MAX) {
        s->sessions[ip_off] = conn;
        s->n_sessions++;
    }
    svr_check_session_invariants(s);
    LOG_I(s, "MASQUE tunnel established (stream_id=%" PRIu64 ", clients=%d)",
          conn->tx.masque_stream_id, s->n_sessions);

    svr_notify_client_connected(s, conn, ip_off);
    return 0;

fail_release_ip:
    mqvpn_addr_pool_release(&s->pool, &conn->assigned_ip);
    memset(&conn->assigned_ip, 0, sizeof(conn->assigned_ip));
    /* Defensive: these are still zero on every path here. */
    conn->has_v6 = 0;
    memset(&conn->assigned_ip6, 0, sizeof(conn->assigned_ip6));
    conn->tx.masque_stream_id = 0;
    return -1;
}

/* ================================================================
 *  H3 request callbacks
 * ================================================================ */

static int
cb_request_create(xqc_h3_request_t *h3_request, void *strm_user_data)
{
    (void)strm_user_data;
    svr_conn_t *conn = xqc_h3_get_conn_user_data_by_request(h3_request);

    /* calloc zero-inits role to SVR_STREAM_ROLE_UNKNOWN. */
    svr_stream_t *stream = calloc(1, sizeof(*stream));
    if (!stream) return -1;
    stream->conn = conn;
    stream->h3_request = h3_request;
    xqc_h3_request_set_user_data(h3_request, stream);
    return 0;
}

static int
cb_request_close(xqc_h3_request_t *h3_request, void *strm_user_data)
{
    (void)h3_request;
    svr_stream_t *stream = (svr_stream_t *)strm_user_data;
    if (stream) {
        /* RFC 9484 §4.1: the tunnel lives as long as its request stream, so
         * closing it releases the whole session, or a client that keeps the
         * H3 connection would pin its address and slot. Only the CONNECT-IP
         * stream does this (a duplicate gets 409 with role UNKNOWN). xquic
         * closes streams before the connection, so the release in
         * cb_h3_conn_close then finds nothing to do. */
        if (stream->conn && stream->role == SVR_STREAM_ROLE_CONNECT_IP)
            svr_session_release(stream->conn->server, stream->conn);
#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
        /* The stream can close while its egress flow is still connecting or
         * active: destroy the flow. A flow already destroyed has NULLed this
         * field, and destroy never touches h3_request. */
        if (stream->role == SVR_STREAM_ROLE_CONNECT_TCP && stream->conn &&
            stream->tcp_egress_flow) {
            svr_tcp_egress_flow_destroy(stream->conn->server, stream->tcp_egress_flow);
        }
#endif
        free(stream->capsule_buf);
        free(stream);
    }
    return 0;
}

/* Fills `out` only, writing no conn state: every request on the connection
 * reaches this, and only the one that establishes the tunnel may apply what
 * it advertised (svr_connect_ip_on_request). */
static void
svr_parse_request_headers(mqvpn_server_t *s, xqc_http_headers_t *headers,
                          svr_req_headers_t *out)
{
    memset(out, 0, sizeof(*out));

    for (int i = 0; i < (int)headers->count; i++) {
        xqc_http_header_t *h = &headers->headers[i];
        if (h->name.iov_len == 7 && memcmp(h->name.iov_base, ":method", 7) == 0 &&
            h->value.iov_len == 7 && memcmp(h->value.iov_base, "CONNECT", 7) == 0)
            out->is_connect = 1;
        if (h->name.iov_len == 9 && memcmp(h->name.iov_base, ":protocol", 9) == 0) {
            out->protocol = (const char *)h->value.iov_base;
            out->protocol_len = h->value.iov_len;
            if (h->value.iov_len == 10 &&
                memcmp(h->value.iov_base, "connect-ip", 10) == 0)
                out->is_connect_ip = 1;
        }
        if (h->name.iov_len == 7 && memcmp(h->name.iov_base, ":scheme", 7) == 0 &&
            h->value.iov_len == 5 && memcmp(h->value.iov_base, "https", 5) == 0)
            out->has_scheme_https = 1;
        if (h->name.iov_len == 5 && memcmp(h->name.iov_base, ":path", 5) == 0) {
            /* Raw for connect-tcp (svr_tcp_egress_parse_path); has_valid_path
             * is CONNECT-IP's prefix check. */
            out->path = (const char *)h->value.iov_base;
            out->path_len = h->value.iov_len;
            if (h->value.iov_len >= 24 &&
                memcmp(h->value.iov_base, "/.well-known/masque/ip/", 22) == 0)
                out->has_valid_path = 1;
        }
        if (h->name.iov_len == 16 &&
            memcmp(h->name.iov_base, "capsule-protocol", 16) == 0 &&
            h->value.iov_len == 2 && memcmp(h->value.iov_base, "?1", 2) == 0)
            out->has_capsule_proto = 1;
        if (h->name.iov_len == 13 && memcmp(h->name.iov_base, "authorization", 13) == 0 &&
            h->value.iov_len > 7 && memcmp(h->value.iov_base, "Bearer ", 7) == 0) {
            out->auth_token = (const char *)h->value.iov_base + 7;
            out->auth_token_len = h->value.iov_len - 7;
        }
        if (h->name.iov_len == sizeof(MQVPN_SCHED_HDR_NAME) - 1 &&
            memcmp(h->name.iov_base, MQVPN_SCHED_HDR_NAME, h->name.iov_len) == 0) {
            out->has_sched_hdr = 1;
            out->sched = (const char *)h->value.iov_base;
            out->sched_len = h->value.iov_len;
        }
        if (mqvpn_reorder_header_match(h->name.iov_base, h->name.iov_len,
                                       h->value.iov_base, h->value.iov_len)) {
            out->has_reorder_hdr = 1;
            LOG_I(s, "client advertised mqvpn-reorder");
        } else if (mqvpn_reorder_header_name_match(h->name.iov_base, h->name.iov_len)) {
            out->has_other_reorder_value = 1;
        }
        if (mqvpn_dedup_header_match(h->name.iov_base, h->name.iov_len, h->value.iov_base,
                                     h->value.iov_len))
            out->has_dedup_hdr = 1;
        if (h->name.iov_len == sizeof(MQVPN_REDUNDANT_PORTS_HDR_NAME) - 1 &&
            memcmp(h->name.iov_base, MQVPN_REDUNDANT_PORTS_HDR_NAME, h->name.iov_len) ==
                0) {
            out->down_ports = (const char *)h->value.iov_base;
            out->down_ports_len = h->value.iov_len;
        }
    }
}

/* See mqvpn_server_internal.h. */
int
svr_auth_required(const mqvpn_server_t *s)
{
    return s->auth_required;
}

static int
svr_has_credential(const mqvpn_server_t *s)
{
    return (s->config.auth_key[0] != '\0') || (s->config.n_users > 0);
}

/* See mqvpn_server_internal.h. Writes no conn state and does not log: the
 * caller records the username, logs and sends the 403. */
int
svr_auth_check(const mqvpn_server_t *s, const char *auth_token, size_t auth_token_len,
               char *out_username, size_t username_cap, int *out_named)
{
    int authed = 0;

    if (username_cap > 0) out_username[0] = '\0';
    if (out_named) *out_named = 0;

    if (auth_token) {
        if (s->config.auth_key[0] != '\0' &&
            mqvpn_auth_ct_compare(auth_token, auth_token_len, s->config.auth_key,
                                  strlen(s->config.auth_key)) == 0) {
            authed = 1;
        }

        /* Always iterate all users to keep timing constant */
        for (int i = 0; i < s->config.n_users; i++) {
            const char *expected_key = s->config.users[i].key;
            if (expected_key[0] == '\0') continue;
            authed |= (mqvpn_auth_ct_compare(auth_token, auth_token_len, expected_key,
                                             strlen(expected_key)) == 0);
        }
    }

    if (!authed) return -1;

    /* Record which user matched (second pass, not timing-sensitive) */
    if (s->config.auth_key[0] != '\0' &&
        mqvpn_auth_ct_compare(auth_token, auth_token_len, s->config.auth_key,
                              strlen(s->config.auth_key)) == 0) {
        snprintf(out_username, username_cap, "(global)");
    } else {
        for (int i = 0; i < s->config.n_users; i++) {
            const char *ek = s->config.users[i].key;
            if (ek[0] != '\0' &&
                mqvpn_auth_ct_compare(auth_token, auth_token_len, ek, strlen(ek)) == 0) {
                snprintf(out_username, username_cap, "%s", s->config.users[i].name);
                if (out_named) *out_named = 1;
                break;
            }
        }
    }

    return 0;
}

/* Why xqc_conn_reapply_settings refused: -XQC_ESTATE means a second path (or
 * datagram redundancy, which mqvpn never enables) blocks the swap. */
static const char *
svr_sched_refusal_reason(int xqc_rc)
{
    return xqc_rc == -XQC_ESTATE ? "paths" : "engine";
}

MQVPN_INTERNAL int
mqvpn_server_test_pool_used(const mqvpn_server_t *s, uint32_t off)
{
    return off <= MQVPN_ADDR_POOL_MAX ? s->pool.used[off] : 0;
}

/* Test-only: the dropped count of the session holding pool offset off (the
 * figure in its closing "server dgram summary" line), -1 without one. */
MQVPN_INTERNAL int64_t
mqvpn_server_test_dgram_dropped(const mqvpn_server_t *s, uint32_t off)
{
    if (off > MQVPN_ADDR_POOL_MAX || !s->sessions[off]) return -1;
    return (int64_t)s->sessions[off]->dgram_dropped_cnt;
}

MQVPN_INTERNAL int64_t
mqvpn_server_test_reorder_next_seq(mqvpn_server_t *s, uint32_t off, const uint8_t *pkt,
                                   size_t len)
{
    svr_conn_t *conn = off <= MQVPN_ADDR_POOL_MAX ? s->sessions[off] : NULL;
    if (!conn || !conn->tx.reorder_tx) return -1;
    mqvpn_reorder_tx_peek_t peek = {0};
    size_t udp_mss = xqc_h3_ext_masque_udp_mss(conn->tx.dgram_mss,
                                               conn->tx.masque_stream_id, MQVPN_CTX_IP);
    if (mqvpn_reorder_tx_peek(conn->tx.reorder_tx, pkt, len, now_us(), (uint32_t)udp_mss,
                              &peek) != MQVPN_REORDER_TX_STAMP)
        return -1;
    uint8_t flags;
    uint64_t seq;
    mqvpn_reorder_wire_decode(peek.hdr, sizeof(peek.hdr), &flags, &seq);
    return (int64_t)seq;
}

MQVPN_INTERNAL const char *
mqvpn_server_test_sched_refusal_reason(int xqc_rc)
{
    return svr_sched_refusal_reason(xqc_rc);
}

/* Apply a client-requested scheduler to this connection (if allowed) and log
 * the outcome. The raw client value is never logged. Refusal never rejects
 * the connection; tx.sched stays what it was. */
static void
svr_negotiate_scheduler(mqvpn_server_t *s, svr_conn_t *conn,
                        const svr_req_headers_t *hdrs)
{
    int requested =
        hdrs->has_sched_hdr ? mqvpn_sched_from_name_n(hdrs->sched, hdrs->sched_len) : -1;
    mqvpn_sched_neg_t neg = mqvpn_sched_negotiate(
        s->config.allow_client_scheduler, mqvpn_sched_effective(s->config.scheduler),
        hdrs->has_sched_hdr, requested, conn->sched_swapped);
    if (neg == MQVPN_SCHED_NEG_NONE) return;

    const char *reason = mqvpn_sched_neg_reason(neg);
    const char *req_name =
        requested < 0 ? "(invalid)" : mqvpn_sched_to_name((mqvpn_scheduler_t)requested);
    if (neg == MQVPN_SCHED_NEG_APPLY) {
        xqc_conn_settings_t cs = {0};
        mqvpn_apply_scheduler(&cs, (mqvpn_scheduler_t)requested);
        xqc_int_t rc = xqc_conn_reapply_settings(
            xqc_h3_conn_get_xqc_conn(conn->tx.h3_conn), &cs, XQC_CONN_REAPPLY_SCHEDULER);
        if (rc == XQC_OK) {
            conn->tx.sched = (mqvpn_scheduler_t)requested;
            conn->sched_swapped = 1;
            LOG_I(s, "client requested scheduler %s: applied (user=%s)", req_name,
                  conn->username);
            return;
        }
        reason = svr_sched_refusal_reason(rc);
    }
    LOG_I(s, "client requested scheduler %s: not applied (%s), using %s (user=%s)",
          req_name, reason, mqvpn_sched_to_name(conn->tx.sched), conn->username);
}

/* CONNECT-IP request: header-phase handling (validate, auth, 200 response).
 * Returns 0 on success, -1 to reset the stream. */
static int
svr_connect_ip_on_request(mqvpn_server_t *s, svr_stream_t *stream,
                          xqc_h3_request_t *h3_request, const svr_req_headers_t *hdrs)
{
    if (!hdrs->has_scheme_https || !hdrs->has_valid_path || !hdrs->has_capsule_proto) {
        LOG_W(s,
              "rejecting CONNECT-IP: missing headers "
              "(scheme=%d path=%d capsule=%d)",
              hdrs->has_scheme_https, hdrs->has_valid_path, hdrs->has_capsule_proto);
        return -1;
    }

    if (svr_auth_required(s)) {
        char username[sizeof(stream->conn->username)];

        int named = 0;
        if (svr_auth_check(s, hdrs->auth_token, hdrs->auth_token_len, username,
                           sizeof(username), &named) != 0) {
            LOG_W(s, "authentication failed: invalid or missing PSK");
            svr_masque_send_403(h3_request);
            return -1;
        }
        stream->conn->named_user = named;

        stream->conn->connected_at_us = wall_us();
        snprintf(stream->conn->username, sizeof(stream->conn->username), "%s", username);

        LOG_I(s, "client authenticated successfully (user=%s)", stream->conn->username);
    }

    /* Release any session left from this conn's previous tunnel (RFC 9484
     * §4.1: it ended with its stream): after auth, so an unauthenticated
     * request changes nothing, and before svr_masque_send_response, so the
     * stale slot does not count against max_clients. A live tunnel got a 409
     * in cb_request_read. */
    svr_session_release(s, stream->conn);

    /* A reserved user's previous session (another connection) still holds the
     * address: take it over before the max_clients check, so a full server
     * does not turn the reconnect away. */
    uint32_t fixed_ip = svr_user_fixed_ip(s, stream->conn->username);
    if (fixed_ip) {
        struct in_addr fa = {.s_addr = fixed_ip};
        uint32_t off = mqvpn_addr_pool_offset(&s->pool, &fa);
        svr_conn_t *old = off ? s->sessions[off] : NULL;
        if (old && old != stream->conn) {
            char fstr[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &fa, fstr, sizeof(fstr));
            LOG_I(s, "user %s reconnected: closing the previous session holding %s",
                  stream->conn->username, fstr);
            svr_evict_session(s, old);
        }
    }

    /* Before svr_masque_send_response, whose mqvpn-reorder echo checks
     * conn->reorder_rx. */
    svr_conn_reorder_engines_init(s, stream->conn);

    /* Only the request that establishes the tunnel negotiates reorder. */
    stream->conn->tx.peer_reorder_supported = hdrs->has_reorder_hdr;

    /* The window is per tunnel generation (svr_session_release freed any old
     * one). On OOM the tunnel still comes up, without dedup and without the
     * echo; the client then lets copies through. */
    if (s->config.redundant_dedup && hdrs->has_dedup_hdr) {
        stream->conn->dedup_rx = mqvpn_dedup_rx_new();
        if (!stream->conn->dedup_rx)
            LOG_W(s, "dedup window alloc failed; continuing without dedup");
    }

    LOG_I(s, "Extended CONNECT for connect-ip received");
    if (svr_masque_send_response(h3_request, stream, hdrs) < 0) return -1;
    /* After the response: a request turned away (403, no address) sets up no
     * tunnel and logs nothing about reorder. */
    if (!hdrs->has_reorder_hdr && hdrs->has_other_reorder_value) {
        LOG_I(s, "client sent an unsupported mqvpn-reorder value; reorder is off "
                 "for this connection");
    }
    return 0;
}

/* See mqvpn_server_internal.h. The pool's prefix lengths are validated at
 * init, so mqvpn_cidr_premask gets a valid one. */
void
svr_get_egress_policy(const mqvpn_server_t *s, const mqvpn_cidr_entry_t **allow,
                      int *n_allow, const mqvpn_cidr_entry_t **deny, int *n_deny,
                      mqvpn_cidr_entry_t tunnels[2])
{
    *allow = s->config.hybrid.egress_allow;
    *n_allow = s->config.hybrid.n_egress_allow;
    *deny = s->config.hybrid.egress_deny;
    *n_deny = s->config.hybrid.n_egress_deny;

    memset(&tunnels[0], 0, sizeof(tunnels[0]));
    tunnels[0].family = 4;
    tunnels[0].prefix_len = (uint8_t)s->pool.prefix_len;
    uint32_t net_hip = ntohl(s->pool.base.s_addr);
    tunnels[0].net[0] = (uint8_t)(net_hip >> 24);
    tunnels[0].net[1] = (uint8_t)(net_hip >> 16);
    tunnels[0].net[2] = (uint8_t)(net_hip >> 8);
    tunnels[0].net[3] = (uint8_t)(net_hip);
    mqvpn_cidr_premask(tunnels[0].net, tunnels[0].prefix_len);

    memset(&tunnels[1], 0, sizeof(tunnels[1]));
    if (s->pool.has_v6) {
        tunnels[1].family = 6;
        tunnels[1].prefix_len = (uint8_t)s->pool.prefix6;
        memcpy(tunnels[1].net, s->pool.base6.s6_addr, 16);
        mqvpn_cidr_premask(tunnels[1].net, tunnels[1].prefix_len);
    }
    /* else family 0 (unset), not ::/0, which would deny all v6 egress */
}

#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
/* ---- connect()/relay boundary accessors for src/hybrid/tcp_egress.c ----
 * See mqvpn_server_internal.h. */

void **
svr_stream_tcp_egress_flow_ptr(void *stream)
{
    svr_stream_t *st = (svr_stream_t *)stream;
    return st ? &st->tcp_egress_flow : NULL;
}

int *
svr_conn_tcp_flow_count_ptr(void *stream)
{
    svr_stream_t *st = (svr_stream_t *)stream;
    if (!st || !st->conn) return NULL;
    return &st->conn->tcp_flow_count;
}

void
svr_get_tcp_egress_ctx(mqvpn_server_t *s, svr_tcp_egress_srv_ctx_t *out)
{
    out->flow_list_head = &s->tcp_egress_flow_list_head;
    out->global_fd_count = &s->tcp_egress_global_fd_count;
    out->flows_total_opened = &s->tcp_egress_flows_total_opened;
    out->flows_rejected_cap = &s->tcp_egress_flows_rejected_cap;
    out->tcp_max_flows = s->config.hybrid.tcp_max_flows;
    out->tcp_connect_timeout_sec = s->config.hybrid.tcp_connect_timeout_sec;
    out->tcp_idle_timeout_sec = s->config.hybrid.tcp_idle_timeout_sec;
    out->global_fd_budget = s->egress_fd_budget; /* frozen at server_new */
}

int
svr_egress_fd_register(mqvpn_server_t *s, int fd, int want_read, int want_write,
                       void *fd_ctx)
{
    if (!s->cbs.egress_fd_register) return -1;
    s->cbs.egress_fd_register(fd, want_read, want_write, fd_ctx, s->user_ctx);
    return 0;
}

int
svr_egress_fd_register_is_set(mqvpn_server_t *s)
{
    return s->cbs.egress_fd_register != NULL;
}

void
svr_egress_fd_unregister(mqvpn_server_t *s, int fd)
{
    if (s->cbs.egress_fd_unregister) s->cbs.egress_fd_unregister(fd, s->user_ctx);
}

int
svr_egress_dst_is_local(mqvpn_server_t *s, uint8_t family, const uint8_t addr[16])
{
    if (!s->cbs.egress_dst_is_local) return 0;
    struct sockaddr_storage dst;
    memset(&dst, 0, sizeof(dst));
    socklen_t len;
    if (family == 6) {
        struct sockaddr_in6 *d6 = (struct sockaddr_in6 *)&dst;
        d6->sin6_family = AF_INET6;
        memcpy(&d6->sin6_addr, addr, 16);
        len = sizeof(*d6);
    } else {
        struct sockaddr_in *d4 = (struct sockaddr_in *)&dst;
        d4->sin_family = AF_INET;
        memcpy(&d4->sin_addr, addr, 4);
        len = sizeof(*d4);
    }
    return s->cbs.egress_dst_is_local((struct sockaddr *)&dst, len, s->user_ctx);
}

uint64_t
svr_now_us(void)
{
    return now_us();
}

/* server_log takes no va_list, so format here and pass the result as "%s". */
void
svr_log(mqvpn_server_t *s, mqvpn_log_level_t level, const char *fmt, ...)
{
    if (!s->cbs.log || level < s->log_level) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    server_log(s, level, "%s", buf);
}
#endif /* MQVPN_HYBRID_TCP_EGRESS_ENABLED */

/* Outside the egress block: mqvpn_server_destroy calls it on every platform. */
void
svr_flush_deferred_sends(mqvpn_server_t *s)
{
    /* Without tx_batch nothing is deferred. Contract: see
     * mqvpn_server_internal.h. */
    if (s->tx_batch && s->engine) xqc_engine_main_logic(s->engine);
}

/* Public udp_tx_* view: the shared transport's cumulative snapshot. */
static void
svr_tx_totals(const mqvpn_server_t *s, uint64_t *sends, uint64_t *datagrams)
{
    /* A failing get_stats may have scribbled on the buffer: consume the
     * snapshot only on MQVPN_OK, otherwise report zeros. */
    mqvpn_transport_stats_t st = {0}, tmp = {0};
    if (s->tops.get_stats && s->tops.get_stats(s->transport_ctx, &tmp) == MQVPN_OK)
        st = tmp;
    *sends = st.tx_sends;
    *datagrams = st.tx_datagrams;
}

/* Copy a caller's ops table, taking an optional pointer only when
 * struct_size covers the whole field (a byte prefix copy could yield half a
 * pointer). The caller checks `send`. */
static void
svr_copy_transport_ops(mqvpn_server_transport_ops_t *dst,
                       const mqvpn_server_transport_ops_t *src)
{
    memset(dst, 0, sizeof(*dst));
    dst->struct_size = sizeof(*dst);
    dst->send = src->send;
#define SVR_OPS_HAS(f) \
    (src->struct_size >= offsetof(mqvpn_server_transport_ops_t, f) + sizeof(src->f))
    if (SVR_OPS_HAS(release_scope)) dst->release_scope = src->release_scope;
    if (SVR_OPS_HAS(get_stats)) dst->get_stats = src->get_stats;
    if (SVR_OPS_HAS(release)) dst->release = src->release;
#undef SVR_OPS_HAS
}

/* QUIC varint (RFC 9000 Section 16). Returns its size, 0 if incomplete. */
static size_t
svr_read_varint(const uint8_t *p, size_t len, uint64_t *v)
{
    if (len == 0) return 0;
    size_t size = (size_t)1 << (p[0] >> 6);
    if (len < size) return 0;
    *v = p[0] & 0x3f;
    for (size_t i = 1; i < size; i++)
        *v = *v << 8 | p[i];
    return size;
}

/* Encoded size of the capsule at `p` if its header is complete and the server
 * does not handle its type, else 0. */
static uint64_t
svr_unhandled_capsule_size(const uint8_t *p, size_t len)
{
    uint64_t type, payload_len;
    size_t type_size = svr_read_varint(p, len, &type);
    if (type_size == 0 || type == XQC_H3_CAPSULE_ADDRESS_REQUEST) return 0;
    size_t len_size = svr_read_varint(p + type_size, len - type_size, &payload_len);
    if (len_size == 0) return 0;
    return type_size + len_size + payload_len;
}

/* CONNECT-IP stream body: capsule reassembly + ADDRESS_REQUEST handling. */
static int
svr_connect_ip_on_body(mqvpn_server_t *s, svr_stream_t *stream,
                       xqc_h3_request_t *h3_request)
{
    unsigned char fin = 0;
    unsigned char buf[4096];
    ssize_t n;
    do {
        /* Never 0: a buffer still full after decoding fails below. */
        size_t room = MAX_CAPSULE_BUF - stream->capsule_len;
        n = xqc_h3_request_recv_body(h3_request, buf,
                                     room < sizeof(buf) ? room : sizeof(buf), &fin);
        if (n <= 0) break;

        if (stream->capsule_skip > 0) {
            size_t skip = stream->capsule_skip < (uint64_t)n
                              ? (size_t)stream->capsule_skip
                              : (size_t)n;
            stream->capsule_skip -= skip;
            n -= (ssize_t)skip;
            if (n == 0) continue;
            memmove(buf, buf + skip, (size_t)n);
        }

        size_t need = stream->capsule_len + (size_t)n;
        if (need > stream->capsule_cap) {
            size_t new_cap = stream->capsule_cap ? stream->capsule_cap * 2 : 4096;
            while (new_cap < need) {
                if (new_cap > SIZE_MAX / 2) {
                    new_cap = need;
                    break;
                }
                new_cap *= 2;
            }
            uint8_t *nb = realloc(stream->capsule_buf, new_cap);
            if (!nb) {
                LOG_E(s, "server capsule buffer allocation failed, closing connection");
                return -1;
            }
            stream->capsule_buf = nb;
            stream->capsule_cap = new_cap;
        }
        memcpy(stream->capsule_buf + stream->capsule_len, buf, (size_t)n);
        stream->capsule_len += (size_t)n;

        while (stream->capsule_len > 0) {
            uint64_t cap_type;
            const uint8_t *cap_payload;
            size_t cap_len, consumed;
            xqc_int_t xr =
                xqc_h3_ext_capsule_decode(stream->capsule_buf, stream->capsule_len,
                                          &cap_type, &cap_payload, &cap_len, &consumed);
            if (xr != XQC_OK) {
                /* Incomplete. An unknown type is skipped whatever its length
                 * (RFC 9297 Section 3.2), so do not buffer it. */
                uint64_t size =
                    svr_unhandled_capsule_size(stream->capsule_buf, stream->capsule_len);
                if (size > 0) {
                    stream->capsule_skip = size - stream->capsule_len;
                    stream->capsule_len = 0;
                }
                break;
            }

            if (cap_type == XQC_H3_CAPSULE_ADDRESS_REQUEST && stream->conn &&
                stream->conn->tunnel_established) {
                uint64_t req_id;
                uint8_t ip_ver, ip_addr[16], prefix;
                size_t ip_len = 16, aa_consumed;
                xr = xqc_h3_ext_connectip_parse_address_assign(
                    cap_payload, cap_len, &req_id, &ip_ver, ip_addr, &ip_len, &prefix,
                    &aa_consumed);
                if (xr == XQC_OK && req_id != 0) {
                    LOG_I(s, "ADDRESS_REQUEST: req_id=%" PRIu64 " ipv%d", req_id, ip_ver);
                    uint8_t resp_payload[64];
                    size_t resp_written = 0;
                    uint8_t resp_ip[4];
                    memcpy(resp_ip, &stream->conn->assigned_ip.s_addr, 4);
                    xqc_h3_ext_connectip_build_address_request(
                        resp_payload, sizeof(resp_payload), &resp_written, req_id, 4,
                        resp_ip, 32);
                    uint8_t cap_buf[128];
                    size_t cap_w = 0;
                    xqc_h3_ext_capsule_encode(cap_buf, sizeof(cap_buf), &cap_w,
                                              XQC_H3_CAPSULE_ADDRESS_ASSIGN, resp_payload,
                                              resp_written);
                    xqc_h3_request_send_body(h3_request, cap_buf, cap_w, 0);
                }
            }

            if (consumed < stream->capsule_len)
                memmove(stream->capsule_buf, stream->capsule_buf + consumed,
                        stream->capsule_len - consumed);
            stream->capsule_len -= consumed;
        }

        if (stream->capsule_len == MAX_CAPSULE_BUF) {
            /* An incomplete capsule fills the buffer. Dropping bytes would lose
             * the capsule framing for good, so fail the connection: xquic closes
             * it on a negative return. */
            LOG_E(s, "server capsule buffer overflow, closing connection");
            return -1;
        }
    } while (1);

    return 0;
}

/*
 * cb_request_read — xquic H3 request read callback for MASQUE streams.
 *
 * Parses request headers, tags the stream's role, and dispatches to the
 * role's handlers (header phase and body phase).
 */
static int
cb_request_read(xqc_h3_request_t *h3_request, xqc_request_notify_flag_t flag,
                void *strm_user_data)
{
    svr_stream_t *stream = (svr_stream_t *)strm_user_data;
    mqvpn_server_t *s = stream->conn->server;
    unsigned char fin = 0;

    if (flag & XQC_REQ_NOTIFY_READ_HEADER) {
        xqc_http_headers_t *headers = xqc_h3_request_recv_headers(h3_request, &fin);
        if (!headers) return -1;

        svr_req_headers_t hdrs;
        svr_parse_request_headers(s, headers, &hdrs);

        if (hdrs.is_connect && hdrs.is_connect_ip) {
            /* One live tunnel per connection: a second would overwrite
             * assigned_ip and leave a dangling sessions[] entry. Refuse with
             * 409 and keep the role UNKNOWN, so this stream's close does not
             * end the live tunnel. A request after the tunnel stream closed
             * is a re-establishment (svr_connect_ip_on_request). */
            if (stream->conn && stream->conn->tunnel_established) {
                LOG_W(s, "rejecting duplicate CONNECT-IP: connection already has "
                         "a tunnel");
                svr_masque_send_409(h3_request);
                return 0;
            }
            /* Harmless if the handler fails: a reset stream's role is not
             * read again. */
            stream->role = SVR_STREAM_ROLE_CONNECT_IP;
            return svr_connect_ip_on_request(s, stream, h3_request, &hdrs);
        }
#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
        /* Needs [Hybrid] Enabled as well as the build flag; when disabled
         * the request gets the 501 below like any unknown protocol. */
        if (hdrs.is_connect && hdrs.protocol_len == 9 &&
            memcmp(hdrs.protocol, "mqvpn-tcp", 9) == 0 && s->config.hybrid.enabled) {
            stream->role = SVR_STREAM_ROLE_CONNECT_TCP;
            return svr_tcp_egress_on_request(s, stream, h3_request, &hdrs);
        }
#endif
        /* Unrecognized request: 501. Role stays UNKNOWN. */
        svr_masque_send_501(h3_request);
        return 0;
    }

#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    /* A FIN on a drained stream arrives as READ_EMPTY_FIN without READ_BODY
     * (xqc_h3_request_on_recv_empty_fin). Missing it would never half-close
     * the upstream socket, and a peer waiting for EOF would hang. The body
     * handler sees both as n == 0 with fin set. Same as the client. */
    if (stream->role == SVR_STREAM_ROLE_CONNECT_TCP &&
        (flag & (XQC_REQ_NOTIFY_READ_BODY | XQC_REQ_NOTIFY_READ_EMPTY_FIN))) {
        return svr_tcp_egress_on_body(s, stream, h3_request);
    }
#endif

    if (flag & XQC_REQ_NOTIFY_READ_BODY) {
        switch (stream->role) {
        case SVR_STREAM_ROLE_CONNECT_IP:
            return svr_connect_ip_on_body(s, stream, h3_request);
#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
        case SVR_STREAM_ROLE_CONNECT_TCP:
            /* Handled above; listed for -Wswitch. */
            return 0;
#endif
        case SVR_STREAM_ROLE_UNKNOWN: {
            /* 501 already sent; discard the body so it does not hold flow
             * control. */
            unsigned char drain[4096];
            while (xqc_h3_request_recv_body(h3_request, drain, sizeof(drain), &fin) > 0) {
            }
            return 0;
        }
        }
        return 0;
    }

    return 0;
}

static int
cb_request_write(xqc_h3_request_t *h3_request, void *strm_user_data)
{
    (void)h3_request;
    svr_stream_t *stream = (svr_stream_t *)strm_user_data;
#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    if (stream && stream->role == SVR_STREAM_ROLE_CONNECT_TCP && stream->conn) {
        svr_tcp_egress_on_h3_writable(stream->conn->server, stream);
    }
#else
    (void)stream;
#endif
    return 0;
}

/* The peer sent RESET_STREAM (only that; not STOP_SENDING or a clean FIN).
 * Only a connect-tcp flow needs tearing down here; whichever of this and
 * cb_request_close comes first destroys it (destroy NULLs tcp_egress_flow). */
static void
cb_request_closing_notify(xqc_h3_request_t *h3_request, xqc_int_t err,
                          void *strm_user_data)
{
    (void)h3_request;
    (void)err;
#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    svr_stream_t *stream = (svr_stream_t *)strm_user_data;
    if (stream && stream->role == SVR_STREAM_ROLE_CONNECT_TCP && stream->conn &&
        stream->tcp_egress_flow) {
        svr_tcp_egress_flow_destroy(stream->conn->server, stream->tcp_egress_flow);
    }
#else
    (void)strm_user_data;
#endif
}

/* ================================================================
 *  Datagram callbacks
 * ================================================================ */

/* Whether the session may send from the packet's source address (RFC 9484
 * §4.7.1): only the address it was assigned. The caller has checked that the
 * IP header is whole. */
static int
svr_src_allowed(const svr_conn_t *conn, const uint8_t *pkt, uint8_t ip_ver)
{
    if (ip_ver == 4) return memcmp(pkt + 12, &conn->assigned_ip.s_addr, 4) == 0;
    return conn->has_v6 && memcmp(pkt + 8, &conn->assigned_ip6, 16) == 0;
}

/*
 * forward_inner_ip — hand one bare inner IP packet from a client to the TUN,
 * for cb_dgram_read and the reorder RX deliver callback alike. Unlike the
 * client, it first drops a packet whose source is not the session's address;
 * then an expiring TTL gets an ICMP Time Exceeded back over the tunnel.
 */
static void
forward_inner_ip(svr_conn_t *conn, const uint8_t *pkt, size_t len)
{
    mqvpn_server_t *s = conn->server;
    if (len < 1) return;

    uint8_t ip_ver = pkt[0] >> 4;
    if (len > PACKET_BUF_SIZE) return;

    if (ip_ver == 4) {
        if (len < 20) return;
        if (!svr_src_allowed(conn, pkt, 4)) {
            /* Rate-limited: a modified client can send these at packet rate. */
            conn->src_mismatch_cnt++;
            if ((conn->src_mismatch_cnt % 1024) == 1) {
                LOG_W(s, "dropping packet: src IP mismatch (dropped=%" PRIu64 ")",
                      conn->src_mismatch_cnt);
            }
            return;
        }
        if (pkt[8] <= 1) {
            if (svr_send_icmp(s, send_icmp_via_datagram, conn, 4, 11, 0, pkt, len))
                LOG_D(s, "sent ICMP Time Exceeded to client");
            return;
        }
    } else if (ip_ver == 6) {
        if (len < 40) return;
        if (!svr_src_allowed(conn, pkt, 6)) {
            conn->src_mismatch_cnt++;
            if ((conn->src_mismatch_cnt % 1024) == 1) {
                LOG_W(s, "dropping IPv6 packet: src IP mismatch (dropped=%" PRIu64 ")",
                      conn->src_mismatch_cnt);
            }
            return;
        }
        if (pkt[7] <= 1) {
            if (svr_send_icmp(s, send_icmp_via_datagram, conn, 6, 3, 0, pkt, len))
                LOG_D(s, "sent ICMPv6 Time Exceeded to client");
            return;
        }
    } else {
        return;
    }

    /* The TTL / hop limit is decremented in a copy: pkt is xquic's buffer. */
    uint8_t stack_buf[MQVPN_DGRAM_STACK_BUF];
    uint8_t *fwd_pkt = len <= sizeof(stack_buf) ? stack_buf : malloc(len);
    if (!fwd_pkt) return;
    memcpy(fwd_pkt, pkt, len);
    mqvpn_ip_dec_ttl(fwd_pkt, ip_ver);

    s->bytes_rx += len;
    s->dgram_recv++;
    s->cbs.tun_output(fwd_pkt, len, s->user_ctx);
    if (fwd_pkt != stack_buf) free(fwd_pkt);
}

/* Reorder RX deliver callback. */
static void
svr_reorder_deliver(const uint8_t *pkt, size_t len, void *ctx)
{
    forward_inner_ip((svr_conn_t *)ctx, pkt, len);
}

static void
cb_dgram_read(xqc_h3_conn_t *h3_conn, const void *data, size_t data_len, void *user_data,
              uint64_t ts)
{
    (void)h3_conn;
    (void)ts;
    svr_conn_t *conn = (svr_conn_t *)user_data;
    if (!conn || !conn->tunnel_established) return;
    mqvpn_server_t *s = conn->server;

    uint64_t qsid = 0, ctx_id = 0;
    const uint8_t *payload = NULL;
    size_t payload_len = 0;

    xqc_int_t xret = xqc_h3_ext_masque_unframe_udp((const uint8_t *)data, data_len, &qsid,
                                                   &ctx_id, &payload, &payload_len);
    if (xret != XQC_OK) return;

    /* RFC 9297 §2.1: the quarter stream ID names the request stream. Only the
     * current tunnel's are accepted, so a late datagram of a previous tunnel
     * on this connection is not delivered into the new one. */
    if (qsid != conn->tx.masque_stream_id / 4) {
        LOG_D(s, "dgram: qsid %" PRIu64 " is not the tunnel stream; dropping", qsid);
        return;
    }
    switch (ctx_id) {
    case MQVPN_CTX_IP: {
        uint8_t ver = payload_len ? (uint8_t)(payload[0] >> 4) : 0;
        if (ver != 4 && ver != 6) {
            LOG_D(s, "dgram: context 0 payload is not an IP packet; dropping");
            return;
        }
        forward_inner_ip(conn, payload, payload_len);
        return;
    }
    case MQVPN_CTX_REORDER:
        /* the engine exists whenever the server has Reorder on; only the
         * client's advertisement registers the context */
        if (!conn->reorder_rx || !conn->tx.peer_reorder_supported) {
            LOG_D(s, "dgram: reorder context not registered; dropping");
            return;
        }
        mqvpn_reorder_rx_on_packet(conn->reorder_rx, payload, payload_len, now_us());
        return;
    case MQVPN_CTX_DEDUP: {
        if (!conn->dedup_rx) {
            LOG_D(s, "dgram: dedup context not registered; dropping");
            return;
        }
        if (payload_len <= MQVPN_DEDUP_HDR_LEN) return;
        switch (mqvpn_dedup_rx_check(conn->dedup_rx, mqvpn_dedup_get_seq(payload))) {
        case MQVPN_DEDUP_PASS:
            forward_inner_ip(conn, payload + MQVPN_DEDUP_HDR_LEN,
                             payload_len - MQVPN_DEDUP_HDR_LEN);
            break;
        case MQVPN_DEDUP_DUP: conn->dedup_dropped_cnt++; break;
        case MQVPN_DEDUP_TOO_OLD: conn->dedup_too_old_cnt++; break;
        }
        return;
    }
    default: LOG_D(s, "dgram: unknown context ID %" PRIu64 "; dropping", ctx_id); return;
    }
}

MQVPN_INTERNAL int
mqvpn_server_test_dgram_read(mqvpn_server_t *s, uint32_t off, uint64_t ctx_id,
                             const uint8_t *payload, size_t len)
{
    svr_conn_t *conn = off <= MQVPN_ADDR_POOL_MAX ? s->sessions[off] : NULL;
    if (!conn) return -1;
    uint8_t frame[2048];
    size_t fw = 0;
    if (xqc_h3_ext_masque_frame_udp(frame, sizeof(frame), &fw, conn->tx.masque_stream_id,
                                    ctx_id, payload, len) != XQC_OK)
        return -1;
    cb_dgram_read(NULL, frame, fw, conn, 0);
    return 0;
}

/* Adds the packets the queue dropped since the last call (queue full, or a
 * queued send that failed) to the session's dropped count. */
static void
svr_fq_count_drops(svr_conn_t *conn)
{
    if (!conn->tx.dgram_fq) return;
    uint64_t dropped = mqvpn_dgram_fq_dropped(conn->tx.dgram_fq);
    uint64_t n = dropped - conn->dgram_fq_dropped_counted;
    conn->dgram_dropped_cnt += n;
    conn->server->tun_drop_cnt += n;
    conn->dgram_fq_dropped_counted = dropped;
}

static void
svr_fq_drain(svr_conn_t *conn)
{
    if (!conn->tx.dgram_fq || mqvpn_dgram_fq_empty(conn->tx.dgram_fq)) return;
    mqvpn_dgram_tx_drain(&conn->tx, now_us());
    svr_fq_count_drops(conn);
}

static void
cb_dgram_write(xqc_h3_conn_t *h3_conn, void *user_data)
{
    (void)h3_conn;
    svr_conn_t *conn = (svr_conn_t *)user_data;
    if (conn) svr_fq_drain(conn);
}

static void
cb_dgram_acked(xqc_h3_conn_t *h, uint64_t id, void *ud)
{
    (void)h;
    svr_conn_t *conn = (svr_conn_t *)ud;
    if (conn) {
        /* a download copy counts once per original, as on the client */
        if (!mqvpn_dgram_tx_on_ack(&conn->tx, id, 1)) return;
        conn->dgram_acked_cnt++;
        conn->server->dgram_acked++;
    }
}

static int
cb_dgram_lost(xqc_h3_conn_t *h, uint64_t id, void *ud)
{
    (void)h;
    svr_conn_t *conn = (svr_conn_t *)ud;
    if (!conn) return 0;
    mqvpn_server_t *s = conn->server;
    if (!mqvpn_dgram_tx_on_ack(&conn->tx, id, 0)) return 0;
    conn->dgram_lost_cnt++;
    conn->server->dgram_lost++;
    if ((conn->dgram_lost_cnt % 256) == 0) {
        LOG_W(s,
              "datagram loss: lost=%" PRIu64 " acked=%" PRIu64 " (last_dgram_id=%" PRIu64
              ")",
              conn->dgram_lost_cnt, conn->dgram_acked_cnt, id);
        svr_log_conn_stats(s, "server loss checkpoint", &conn->cid);
    }
    return 0;
}

static void
cb_dgram_mss_updated(xqc_h3_conn_t *h3_conn, size_t mss, void *user_data)
{
    (void)h3_conn;
    svr_conn_t *conn = (svr_conn_t *)user_data;
    if (conn) conn->tx.dgram_mss = mss;
    if (conn) LOG_I(conn->server, "datagram MSS updated: %zu", mss);
}

/* ================================================================
 *  Public API — Lifecycle
 * ================================================================ */

mqvpn_server_t *
mqvpn_server_new(const mqvpn_config_t *cfg, const mqvpn_server_callbacks_t *cbs,
                 void *user_ctx)
{
    if (!cfg || !cbs) return NULL;
    if (cbs->abi_version != MQVPN_CALLBACKS_ABI_VERSION) return NULL;
    if (!cbs->tun_output || !cbs->tunnel_config_ready) return NULL;

    mqvpn_server_t *s = calloc(1, sizeof(*s));
    if (!s) return NULL;

    memcpy(&s->config, cfg, sizeof(*cfg));
    s->pre_accept.server = s;
    s->auth_required = svr_has_credential(s);
    /* Copy no more than the caller's struct_size: callbacks appended since
     * stay NULL (unset). */
    size_t cbs_size = (cbs->struct_size && cbs->struct_size < sizeof(*cbs))
                          ? cbs->struct_size
                          : sizeof(*cbs);
    memcpy(&s->cbs, cbs, cbs_size);
    s->user_ctx = user_ctx; // lgtm[cpp/stack-address-escape]
    s->log_level = cfg->log_level;
    s->max_clients = cfg->max_clients;
    mqvpn_ptb_bucket_init(&s->ptb_bucket);
    mqvpn_ptb_bucket_init(&s->err_bucket);
    s->boot_us = now_us();
    /* Sanitize [Hybrid] here: the file loaders store raw values (only the
     * public setters range-check), and TcpMaxGlobalFlows = 0 would refuse
     * every connect-tcp request. Reset per field with a warning; resetting
     * the whole block would drop the EgressAllow/EgressDeny policy. */
    {
        const char *bad_fields[8];
        int n_bad = mqvpn_hybrid_config_sanitize(&s->config.hybrid, bad_fields, 8);
        for (int i = 0; i < n_bad && i < 8; i++)
            LOG_W(s, "invalid [Hybrid] %s; using default", bad_fields[i]);
    }
    /* From s->config, the sanitized copy, not `cfg`. */
    s->egress_fd_budget =
        svr_compute_egress_fd_budget(s->config.hybrid.tcp_max_global_flows);

    /* Initialize address pool */
    if (cfg->subnet[0] == '\0') {
        LOG_E(s, "subnet not configured");
        goto cleanup;
    }
    if (mqvpn_addr_pool_init(&s->pool, cfg->subnet) < 0) {
        LOG_E(s, "failed to init address pool: %s", cfg->subnet);
        goto cleanup;
    }
    if (cfg->subnet6[0] != '\0') {
        if (mqvpn_addr_pool_init6(&s->pool, cfg->subnet6) < 0) {
            LOG_E(s, "failed to init IPv6 pool: %s", cfg->subnet6);
            goto cleanup;
        }
    }

    for (int i = 0; i < s->config.n_users; i++) {
        if (!s->config.users[i].ip4) continue;
        struct in_addr ua = {.s_addr = s->config.users[i].ip4};
        if (mqvpn_addr_pool_reserve(&s->pool, &ua) < 0) {
            char ustr[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &ua, ustr, sizeof(ustr));
            LOG_E(s, "user %s: fixed IP %s is not a free client address of %s",
                  s->config.users[i].name, ustr, cfg->subnet);
            goto cleanup;
        }
    }
    svr_warn_shared_keys(s);

    /* A warning, not a refusal: the client treats a /24 around its address
     * as the tunnel subnet, while the egress ACL denies the whole pool, so
     * hybrid TCP between clients outside a shared /24 is reset. */
    if (s->config.hybrid.enabled && s->pool.prefix_len < 24) {
        LOG_W(s,
              "hybrid TCP-lane: pool subnet is wider than /24 (prefix_len=%u) — "
              "client-to-client TCP between clients outside a shared /24 will be "
              "denied by the egress ACL; use a /24-or-narrower pool or add an "
              "EgressAllow entry",
              (unsigned)s->pool.prefix_len);
    }

    /* ── xquic engine setup ── */
    xqc_engine_ssl_config_t engine_ssl;
    memset(&engine_ssl, 0, sizeof(engine_ssl));
    engine_ssl.private_key_file = cfg->tls_key[0] ? (char *)cfg->tls_key : NULL;
    engine_ssl.cert_file = cfg->tls_cert[0] ? (char *)cfg->tls_cert : NULL;
    engine_ssl.ciphers = XQC_TLS_CIPHERS;
    engine_ssl.groups = XQC_TLS_GROUPS;

    xqc_engine_callback_t engine_cbs = {
        .set_event_timer = cb_set_event_timer,
        .log_callbacks =
            {
                .xqc_log_write_err = cb_xqc_log_write,
                .xqc_log_write_stat = cb_xqc_log_write,
            },
        /* the clock of the receive times handed to
         * xqc_engine_packet_process(): now_us() */
        .monotonic_ts = mqvpn_xqc_clock_now,
    };

    xqc_transport_callbacks_t tcbs = {
        .server_accept = cb_accept,
        .server_refuse = cb_refuse,
        .write_socket = cb_write_socket,
        .write_socket_ex = cb_write_socket_ex,
        .stateless_reset = cb_stateless_reset,
        .conn_send_packet_before_accept = cb_write_before_accept,
        .path_created_notify = cb_path_created,
        .path_removed_notify = cb_path_removed,
        .conn_closing = cb_conn_closing,
    };

    xqc_config_t xconfig;
    if (xqc_engine_get_default_config(&xconfig, XQC_ENGINE_SERVER) < 0) goto cleanup;
    xconfig.cfg_log_level = mqvpn_xqc_log_level(cfg->log_level);
    if (mqvpn_engine_keys_set_server(&xconfig, cfg->tls_key) != 0) {
        LOG_E(s, "cannot make the engine keys from the TLS key file '%s'", cfg->tls_key);
        goto cleanup;
    }

#if defined(__linux__)
    /* tx_batch is stored and passed as defer_send_flush below. xquic batches
     * only accepted server connections; earlier sends go through
     * cb_write_before_accept with scope 0. */
    if (mqvpn_tx_batch_register(cfg->udp_gso, cb_write_mmsg_ex, &tcbs, &xconfig))
        s->tx_batch = 1;
#endif

    /* xquic's clock is process-wide (see mqvpn_clock.c): refused while a
     * client of this process runs on an injected clock */
    if (mqvpn_xqc_clock_acquire(NULL, NULL) != 0) {
        LOG_E(s, "a client of this process runs on a different clock (xquic's "
                 "clock is process-wide)");
        goto cleanup;
    }
    s->xqc_clock_held = 1;
    s->engine = xqc_engine_create(XQC_ENGINE_SERVER, &xconfig, &engine_ssl, &engine_cbs,
                                  &tcbs, s);
    if (!s->engine) goto cleanup;

        /* Connection settings: see mqvpn_build_conn_settings. */
#if !defined(XQC_ENABLE_FEC) || !defined(XQC_ENABLE_XOR)
    if (cfg->scheduler == MQVPN_SCHED_BACKUP_FEC) {
        LOG_W(s, "backup_fec scheduler requested but library built without FEC "
                 "support (XQC_ENABLE_FEC/XQC_ENABLE_XOR); downgrading to minrtt");
    }
#endif
    xqc_conn_settings_t conn_settings;
    mqvpn_conn_settings_input_t cs_input = {
        .is_server = true,
        .enable_multipath = true, /* server: always on */
        .scheduler = cfg->scheduler,
        .cc = cfg->cc,
        .init_max_path_id = cfg->init_max_path_id,
        .path_mtu = cfg->path_mtu,
        .pmtud = cfg->pmtud != 0,
        .reorder = cfg->reorder.mode != MQVPN_REORDER_OFF,
        /* recv_rate_bytes_per_sec: client only, left 0 */
        .reinjection = cfg->reinjection,
        .reinj_srtt_factor_pct = cfg->reinj_srtt_factor_pct,
        .reinj_hard_deadline_ms = cfg->reinj_hard_deadline_ms,
        .reinj_deadline_lower_bound_ms = cfg->reinj_deadline_lower_bound_ms,
        /* from mqvpn_tx_batch_register above; 0 off Linux */
        .defer_send_flush = (s->tx_batch != 0),
        .disable_bbr2_fast_convergence = (s->config.bbr2_fast_convergence == 0),
        .disable_bbr2_rttvar_compensation = (s->config.bbr2_rttvar_compensation == 0),
        .hybrid = s->config.hybrid.enabled != 0,
    };
    mqvpn_build_conn_settings(&cs_input, &conn_settings);
    /* Read back from the built settings, so this is the flag set xquic is
     * handed (xqc_server_set_conn_settings copies cc_params whole). The
     * "bbr2 flags: " line is byte-identical on both endpoints. */
    if (conn_settings.cong_ctrl_callback.xqc_cong_ctl_init ==
        xqc_bbr2_cb.xqc_cong_ctl_init) {
        uint32_t f = conn_settings.cc_params.cc_optimization_flags;
        LOG_I(s, "bbr2 flags: fast_convergence=%s rttvar_compensation=%s",
              (f & XQC_BBR2_FLAG_FAST_CONVERGENCE) ? "on" : "off",
              (f & XQC_BBR2_FLAG_RTTVAR_COMPENSATION) ? "on" : "off");
    }
    xqc_server_set_conn_settings(s->engine, &conn_settings);

    if (cfg->reinjection == MQVPN_REINJ_DEADLINE) {
        /* From the built settings, so defaults and the lower <= hard clamp
         * show. */
        LOG_I(s,
              "reinjection enabled: mode=deadline factor_pct=%d hard_ms=%d lower_ms=%d",
              (int)(conn_settings.reinj_flexible_deadline_srtt_factor * 100 + 0.5),
              (int)(conn_settings.reinj_hard_deadline / 1000),
              (int)(conn_settings.reinj_deadline_lower_bound / 1000));
        if (!s->config.hybrid.enabled) {
            LOG_W(s, "reinjection mode=deadline protects only stream traffic; hybrid "
                     "lane is disabled, effect limited to control streams");
        }
    } else if (cfg->reinjection == MQVPN_REINJ_IDLE) {
        LOG_I(s, "reinjection enabled: mode=%s", mqvpn_reinj_to_name(cfg->reinjection));
    }

    /* H3 callbacks */
    xqc_h3_callbacks_t h3_cbs = {
        .h3c_cbs =
            {
                .h3_conn_create_notify = cb_h3_conn_create,
                .h3_conn_close_notify = cb_h3_conn_close,
                .h3_conn_handshake_finished = cb_h3_handshake_finished,
            },
        .h3r_cbs =
            {
                .h3_request_create_notify = cb_request_create,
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
    if (xqc_h3_ctx_init(s->engine, &h3_cbs) != XQC_OK) goto cleanup;

    xqc_h3_conn_settings_t h3s = {
        .max_field_section_size = 32 * 1024,
        .qpack_blocked_streams = 64,
        .qpack_enc_max_table_capacity = 16 * 1024,
        .qpack_dec_max_table_capacity = 16 * 1024,
        .enable_connect_protocol = 1,
        .h3_datagram = 1,
    };
    xqc_h3_engine_set_local_settings(s->engine, &h3s);

    return s;

cleanup:
    if (s->engine) {
        xqc_engine_destroy(s->engine);
        s->engine = NULL;
    }
    if (s->xqc_clock_held) mqvpn_xqc_clock_release();
    free(s);
    return NULL;
}

void
mqvpn_server_destroy(mqvpn_server_t *s)
{
    if (!s) return;

    /* xqc_engine_destroy does not send what is queued, so flush deferred
     * sends first. Best effort: what gets EAGAIN is still dropped. */
    svr_flush_deferred_sends(s);

    /* After the flush, and the teardown below sends nothing: final totals. */
    uint64_t tx_sends, tx_datagrams;
    svr_tx_totals(s, &tx_sends, &tx_datagrams);
    LOG_I(s, MQVPN_UDP_TX_LINE_FMT, tx_sends, tx_datagrams, s->config.udp_gso);

    /* Step 1: xqc_engine_destroy triggers h3_conn_close → session free */
    if (s->engine) {
        xqc_engine_destroy(s->engine);
        s->engine = NULL;
    }
    if (s->xqc_clock_held) {
        mqvpn_xqc_clock_release();
        s->xqc_clock_held = 0;
    }

#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    /* Step 2: destroy egress flows the engine teardown left (their fds would
     * leak). Before the session sweep: destroying a flow decrements its
     * conn's flow count, and the sweep frees conns. */
    svr_tcp_egress_destroy_all(s);
#endif

    /* Normally empty after the teardown; consistent either way. */
    svr_check_session_invariants(s);

    /* Step 3: free sessions the engine callbacks did not. */
    for (int i = 1; i <= MQVPN_ADDR_POOL_MAX; i++) {
        if (s->sessions[i]) {
            svr_conn_free(s->sessions[i]);
            s->sessions[i] = NULL;
        }
    }

    /* Step 4: every scope is released, so finalise the transport. Clear
     * before calling out. */
    {
        mqvpn_server_transport_ops_t tops = s->tops;
        void *tctx = s->transport_ctx;
        memset(&s->tops, 0, sizeof(s->tops));
        s->transport_ctx = NULL;
        if (tops.release) tops.release(tctx);
    }

    /* Step 5: free server handle */
    free(s);
}

int
mqvpn_server_set_transport(mqvpn_server_t *s, const mqvpn_server_transport_ops_t *ops,
                           void *transport_ctx, const struct sockaddr *local_addr,
                           socklen_t local_addrlen)
{
    /* Validate before mutating any state, and before the state check, so a
     * bad table is always INVALID_ARG. */
    if (!s || !ops) return MQVPN_ERR_INVALID_ARG;
    if (ops->struct_size <
        offsetof(mqvpn_server_transport_ops_t, send) + sizeof(ops->send))
        return MQVPN_ERR_INVALID_ARG;
    if (!ops->send) return MQVPN_ERR_INVALID_ARG;
    /* Every real sockaddr fits sockaddr_storage, so a longer addrlen is a
     * caller bug; reject it rather than clamp. */
    if (local_addr && local_addrlen > sizeof(s->local_addr)) return MQVPN_ERR_INVALID_ARG;
    /* Once, before start, so ownership of the ctx stays clear. A refusal
     * leaves both ctxs untouched. */
    if (s->started || s->tops.send) return MQVPN_ERR_INVALID_STATE;

    svr_copy_transport_ops(&s->tops, ops);
    s->transport_ctx = transport_ctx;
    if (local_addr && local_addrlen > 0) {
        memcpy(&s->local_addr, local_addr, local_addrlen);
        s->local_addrlen = local_addrlen;
    }
    return MQVPN_OK;
}

int
mqvpn_server_start(mqvpn_server_t *s)
{
    if (!s) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(s);

    if (s->started) return MQVPN_ERR_INVALID_ARG;
    int inner_mtu = (int)mqvpn_pkt_out_size(s->config.path_mtu) - MQVPN_DGRAM_HEADROOM;
    inner_mtu -=
        (int)mqvpn_dgram_ext_overhead(s->config.reorder.mode != MQVPN_REORDER_OFF, 0);
    if (s->pool.has_v6 && inner_mtu < IPV6_MIN_MTU) {
        LOG_E(s, "IPv6 requires an inner MTU of at least 1280 (PathMTU=%d, available=%d)",
              s->config.path_mtu, inner_mtu);
        return MQVPN_ERR_INVALID_ARG;
    }
    if (s->config.tun_mtu > inner_mtu) {
        LOG_W(s,
              "config MTU %d exceeds available inner MTU %d (PathMTU=%d); "
              "oversized tunnel packets may be dropped",
              s->config.tun_mtu, inner_mtu, s->config.path_mtu);
    }
    s->started = 1;

    /* Notify platform of TUN configuration via callback */
    mqvpn_tunnel_info_t info = {0};
    info.struct_size = sizeof(info);

    struct in_addr srv_addr;
    mqvpn_addr_pool_server_addr(&s->pool, &srv_addr);
    memcpy(info.assigned_ip, &srv_addr.s_addr, 4);
    info.assigned_prefix = (uint8_t)s->pool.prefix_len;
    memcpy(info.server_ip, &s->pool.base.s_addr, 4);
    info.server_prefix = (uint8_t)s->pool.prefix_len;
    s->tun_mtu = s->config.tun_mtu > 0
                     ? s->config.tun_mtu
                     : (int)mqvpn_pkt_out_size(s->config.path_mtu) - MQVPN_DGRAM_HEADROOM;
    info.mtu = s->tun_mtu;

    if (s->pool.has_v6) {
        struct in6_addr srv_addr6;
        mqvpn_addr_pool_server_addr6(&s->pool, &srv_addr6);
        memcpy(info.assigned_ip6, &srv_addr6, 16);
        info.assigned_prefix6 = (uint8_t)s->pool.prefix6;
        info.has_v6 = 1;
    }

    s->cbs.tunnel_config_ready(&info, s->user_ctx);

    LOG_I(s, "server started (subnet=%s, max_clients=%d)", s->config.subnet,
          s->max_clients);
    return MQVPN_OK;
}

int
mqvpn_server_stop(mqvpn_server_t *s)
{
    if (!s) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(s);
    s->started = 0;
    return MQVPN_OK;
}

/* ─── I/O feed ─── */

int
mqvpn_server_on_socket_recv(mqvpn_server_t *s, const uint8_t *pkt, size_t len,
                            const struct sockaddr *peer, socklen_t peer_len)
{
    if (!s || !pkt || len == 0 || len > 65536) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(s);
    if (!s->engine) return MQVPN_ERR_ENGINE;

    uint64_t recv_time = now_us();
    xqc_int_t ret = xqc_engine_packet_process(
        s->engine, pkt, len, (struct sockaddr *)&s->local_addr, s->local_addrlen, peer,
        peer_len, (xqc_usec_t)recv_time, &s->pre_accept);
    if (ret != XQC_OK) {
        LOG_D(s, "packet_process: %d", ret);
    }
    return MQVPN_OK;
}

void
mqvpn_server_on_egress_fd_ready(mqvpn_server_t *s, int fd, void *fd_ctx, int readable,
                                int writable)
{
#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    svr_tcp_egress_fd_ready(s, fd, fd_ctx, readable, writable);
#else
    (void)s;
    (void)fd;
    (void)fd_ctx;
    (void)readable;
    (void)writable;
#endif
}

int
mqvpn_server_egress_fd_budget(mqvpn_server_t *s)
{
    /* Fixed at mqvpn_server_new: see the egress_fd_budget field. */
    if (!s) return 0;
    return s->egress_fd_budget;
}

/* The session a packet from the TUN is addressed to. Returns 0 for a packet
 * that is no client's (the caller drops it silently); 1 otherwise, with *out
 * NULL when the address has no session. */
static int
svr_conn_for_dst(const mqvpn_server_t *s, const uint8_t *pkt, size_t len,
                 svr_conn_t **out)
{
    uint8_t ip_ver = pkt[0] >> 4;
    uint32_t offset;
    if (ip_ver == 4 && len >= 20) {
        struct in_addr dst_ip;
        memcpy(&dst_ip.s_addr, pkt + 16, 4);
        offset = ntohl(dst_ip.s_addr) - ntohl(s->pool.base.s_addr);
    } else if (ip_ver == 6 && len >= 40 && s->pool.has_v6) {
        struct in6_addr dst_ip6;
        memcpy(&dst_ip6, pkt + 24, 16);
        offset = mqvpn_addr_pool_offset6(&s->pool, &dst_ip6);
    } else {
        return 0;
    }
    if (offset == 0 || offset > MQVPN_ADDR_POOL_MAX) return 0;
    *out = s->sessions[offset];
    return 1;
}

int
mqvpn_server_on_tun_packet(mqvpn_server_t *s, const uint8_t *pkt, size_t len)
{
    if (!s || !pkt || len == 0) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(s);

    if (s->n_sessions == 0) return MQVPN_OK;
    uint8_t ip_ver = pkt[0] >> 4;
    svr_conn_t *target = NULL;
    if (!svr_conn_for_dst(s, pkt, len, &target)) return MQVPN_OK;

    if (!target || !target->tunnel_established) {
        /* ICMP Dest Unreachable for an unknown destination (rate limited) */
        if (ip_ver == 4) {
            if (svr_send_icmp(s, s->cbs.tun_output, s->user_ctx, 4, 3, 1, pkt, len))
                LOG_D(s, "sent ICMP Dest Unreachable to TUN");
        } else {
            if (svr_send_icmp(s, s->cbs.tun_output, s->user_ctx, 6, 1, 3, pkt, len))
                LOG_D(s, "sent ICMPv6 Dest Unreachable to TUN");
        }
        return MQVPN_OK;
    }

    /* The reorder gate picks STAMP, RAW or an MTU drop; RAW until the client
     * advertised mqvpn-reorder. udp_mss is the inner size without the reorder
     * header, which a STAMP takes from it. */
    size_t udp_mss = 0;
    if (target->tx.dgram_mss > 0)
        udp_mss = xqc_h3_ext_masque_udp_mss(target->tx.dgram_mss,
                                            target->tx.masque_stream_id, MQVPN_CTX_IP);

    const uint64_t now = now_us();
    /* Download copies [DD §17]: a packet from a listed port that fits with the
     * dedup header goes out on every path, numbered, never reorder-stamped. One
     * that does not fit takes the ordinary path below: sent once, or a PTB. */
    const int down =
        target->tx.redundant_tx && udp_mss >= len + MQVPN_DEDUP_HDR_LEN &&
        mqvpn_redundant_match_src(target->down_ports, target->down_n_ports, pkt, len);
    if (down) {
        int mode = mqvpn_dgram_tx_refresh(&target->tx, s->engine, &target->cid, now);
        if (mode > 0)
            LOG_I(s, "download copies: no path can carry the stream alone; sending "
                     "without copies");
        else if (mode < 0)
            LOG_I(s, "download copies: sending copies on every path again");
    }
    mqvpn_reorder_tx_peek_t peek = {0};
    size_t ptb_mtu = 0;
    mqvpn_rgate_verdict_t rv =
        down
            ? MQVPN_RGATE_RAW
            : mqvpn_rgate_decide(target->tx.reorder_tx, target->tx.peer_reorder_supported,
                                 s->config.reorder.mode, pkt, len, now, (uint32_t)udp_mss,
                                 &peek, &ptb_mtu);
    int do_stamp = (rv == MQVPN_RGATE_STAMP);
    if (rv == MQVPN_RGATE_DROP_REORDER_MTU || rv == MQVPN_RGATE_DROP_RAW_MTU) {
        int sent;
        if (ip_ver == 4) {
            struct in_addr srv;
            mqvpn_addr_pool_server_addr(&s->pool, &srv);
            sent =
                mqvpn_rgate_send_ptb(&s->ptb_bucket, mqvpn_clock_mono_ms(), 4,
                                     /*addr_ok=*/1, (const uint8_t *)&srv.s_addr, ptb_mtu,
                                     s->cbs.tun_output, s->user_ctx, pkt, len);
        } else {
            struct in6_addr srv6;
            mqvpn_addr_pool_server_addr6(&s->pool, &srv6);
            /* addr_ok: an IPv6 packet gets here only with an IPv6 pool */
            sent = mqvpn_rgate_send_ptb(&s->ptb_bucket, mqvpn_clock_mono_ms(), 6,
                                        /*addr_ok=*/1, srv6.s6_addr, ptb_mtu,
                                        s->cbs.tun_output, s->user_ctx, pkt, len);
        }
        if (sent) {
            if (rv == MQVPN_RGATE_DROP_REORDER_MTU) {
                if (ip_ver == 4)
                    LOG_D(s, "sent ICMP Frag Needed (reorder mtu=%zu) to TUN", ptb_mtu);
                else
                    LOG_D(s, "sent ICMPv6 PTB (reorder mtu=%zu) to TUN", ptb_mtu);
            } else {
                if (ip_ver == 4)
                    LOG_D(s, "sent ICMP Fragmentation Needed (mtu=%zu) to TUN", ptb_mtu);
                else
                    LOG_D(s, "sent ICMPv6 Packet Too Big (mtu=%zu) to TUN", ptb_mtu);
            }
        }
        return MQVPN_OK;
    }

    /* TTL / Hop Limit (RFC 9484 §7.2). An expiring packet is
     * answered here; tx.dec_ttl decrements the others in the frame. */
    if (len > PACKET_BUF_SIZE) return MQVPN_ERR_INVALID_ARG;

    if (ip_ver == 4) {
        if (pkt[8] <= 1) {
            /* DL: source is on TUN side → ICMP goes via tun_output */
            if (svr_send_icmp(s, s->cbs.tun_output, s->user_ctx, 4, 11, 0, pkt, len))
                LOG_D(s, "sent ICMP Time Exceeded via TUN");
            return MQVPN_OK;
        }
    } else {
        if (pkt[7] <= 1) {
            if (svr_send_icmp(s, s->cbs.tun_output, s->user_ctx, 6, 3, 0, pkt, len))
                LOG_D(s, "sent ICMPv6 Time Exceeded via TUN");
            return MQVPN_OK;
        }
    }

    int r = mqvpn_dgram_tx_send(&target->tx, pkt, len, do_stamp ? &peek : NULL,
                                /*redundant=*/down, now);
    svr_fq_count_drops(target);
    if (r == MQVPN_ERR_AGAIN) {
        /* No queue (allocation failed): drop it, as the client does. The TUN
         * is shared by every client, so pausing it here would stall all of
         * them until this one could send again. */
        target->dgram_dropped_cnt++;
        s->tun_drop_cnt++;
        if ((target->dgram_dropped_cnt % 1024) == 1) {
            LOG_I(s, "datagram dropped on EAGAIN: dropped=%" PRIu64,
                  target->dgram_dropped_cnt);
        }
        return MQVPN_OK;
    }
    /* Refused by xquic or not framed: the module logged it, and the packet is
     * dropped without being counted. */
    return r == MQVPN_ERR_ENGINE ? MQVPN_OK : r;
}

/* ─── Tick ─── */

/* Tick interval while no connection exists. Packets are pushed in and wake the
 * server on their own. */
#define SVR_IDLE_WAKE_US 1000000ULL

int
mqvpn_server_tick(mqvpn_server_t *s)
{
    if (!s) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(s);

    /* datagram queues are normally drained from dgram_write_notify; this
     * only keeps one that missed it from waiting forever */
    if (s->n_sessions > 0) {
        for (int i = 1; i <= MQVPN_ADDR_POOL_MAX; i++) {
            if (s->sessions[i]) svr_fq_drain(s->sessions[i]);
        }
    }
    /* xquic arms its timer only while a connection exists. Without this the
     * last value stays (0 after start) and get_interest() asks for 1 ms. */
    s->next_wake_us = SVR_IDLE_WAKE_US;
    if (s->engine) xqc_engine_main_logic(s->engine);

    /* Reorder RX gap timeouts and idle eviction. Only sessions[] conns are
     * ticked; a conn's reorder_rx exists before its slot is set. */
    if (s->config.reorder.mode != MQVPN_REORDER_OFF && s->n_sessions > 0) {
        uint64_t t = now_us();
        for (int i = 1; i <= MQVPN_ADDR_POOL_MAX; i++) {
            svr_conn_t *conn = s->sessions[i];
            if (conn && conn->reorder_rx) mqvpn_reorder_rx_tick(conn->reorder_rx, t);
        }
    }

#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    /* Egress flow timeouts. */
    svr_tcp_egress_tick(s, now_us());
#endif

    return MQVPN_OK;
}

/* ─── Query functions ─── */

int
mqvpn_server_get_stats(const mqvpn_server_t *s, mqvpn_stats_t *out)
{
    if (!s || !out) return MQVPN_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
    out->struct_size = sizeof(*out);
    out->bytes_tx = s->bytes_tx;
    out->bytes_rx = s->bytes_rx;
    out->dgram_sent = s->dgram_sent;
    out->dgram_recv = s->dgram_recv;
    out->dgram_lost = s->dgram_lost;
    out->dgram_acked = s->dgram_acked;
#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    /* tcp_flows_active is the open egress fd count; the other two: see the
     * tcp_egress_flows_* fields. */
    out->tcp_flows_active = (uint64_t)s->tcp_egress_global_fd_count;
    out->tcp_flows_total = s->tcp_egress_flows_total_opened;
    out->tcp_flows_rejected = s->tcp_egress_flows_rejected_cap;
#endif
    svr_tx_totals(s, &out->udp_tx_sends, &out->udp_tx_datagrams);
    return MQVPN_OK;
}

uint64_t
mqvpn_server_uptime_seconds(const mqvpn_server_t *s)
{
    if (!s) return 0;
    uint64_t cur = now_us();
    if (cur <= s->boot_us) return 0;
    return (cur - s->boot_us) / 1000000;
}

const char *
mqvpn_server_scheduler_label(const mqvpn_server_t *s)
{
    if (!s) return "unknown";
    return mqvpn_scheduler_label(s->config.scheduler);
}

/* xqc_path_state_t labels, via mqvpn's mirror constants so no xquic-internal
 * header is needed. tests/test_xquic_abi_pin.c pins them to the real enum. */
const char *
mqvpn_path_state_label(int state)
{
    switch (state) {
    case MQVPN_XQC_PATH_STATE_INIT: return "init";
    case MQVPN_XQC_PATH_STATE_VALIDATING: return "validating";
    case MQVPN_XQC_PATH_STATE_ACTIVE: return "active";
    case MQVPN_XQC_PATH_STATE_CLOSING: return "closing";
    case MQVPN_XQC_PATH_STATE_CLOSED: return "closed";
    default: return "unknown";
    }
}

#ifdef XQC_ENABLE_FEC
/* A readable multipath label from the per-path metrics. xqc_conn_stats_t's
 * mp_state cannot tell whether only the standby path carries traffic;
 * paths_info[].path_app_status can.
 *
 * Result classes (returned as static strings):
 *   single_path           <= 1 active path, or multipath disabled
 *   active_with_standby   >= 2 active paths, mix of available + standby (good)
 *   standby_only          >= 1 standby active and 0 available (degraded)
 *   active_only           >= 2 active paths, all available, no standby
 *   unknown               NULL stats argument */
static const char *
derive_mp_state_label(const xqc_conn_stats_t *st)
{
    if (!st) return "unknown";

    int available = 0, standby = 0;
    /* paths_info has paths_info_count entries; NULL when there are none. */
    for (uint32_t i = 0; st->paths_info && i < st->paths_info_count; i++) {
        const xqc_path_metrics_t *p = &st->paths_info[i];
        /* Only ACTIVE paths count. */
        if (p->path_state != MQVPN_XQC_PATH_STATE_ACTIVE) continue;
        /* A FROZEN path forwards nothing, so it counts as neither. NONE
         * counts as available, as in xqc_request_path_metrics_print. */
        if (p->path_app_status == XQC_APP_PATH_STATUS_FROZEN) continue;
        if (p->path_app_status == XQC_APP_PATH_STATUS_STANDBY) {
            standby++;
        } else {
            available++;
        }
    }

    int total = available + standby;
    if (total <= 1) return "single_path";
    if (available > 0 && standby > 0) return "active_with_standby";
    if (standby > 0) return "standby_only"; /* available == 0 */
    return "active_only";                   /* standby == 0 */
}
#endif /* XQC_ENABLE_FEC */

int
mqvpn_server_get_client_fec_stats(const mqvpn_server_t *s, const char *user,
                                  mqvpn_internal_fec_stats_t *out)
{
    /* -1 for NULL args, distinct from 0 = user not found. */
    if (!s || !user || !out) return -1;
    memset(out, 0, sizeof(*out));

#ifndef XQC_ENABLE_FEC
    (void)s;
    (void)user;
    return -1;
#else
    /* Skip conns without an established tunnel: their stats are all zero.
     * Same guard as mqvpn_server_get_client_info. */
    for (int i = 1; i <= MQVPN_ADDR_POOL_MAX; i++) {
        svr_conn_t *conn = s->sessions[i];
        if (!conn || !conn->tunnel_established) continue;
        if (strncmp(conn->username, user, sizeof(conn->username)) != 0) continue;

        xqc_conn_stats_t st = xqc_conn_get_stats(s->engine, &conn->cid);
        out->enable_fec = (uint8_t)st.enable_fec;
        out->mp_state = (uint8_t)st.mp_state;
        out->mp_state_label = derive_mp_state_label(&st);
        out->fec_send_cnt = (uint64_t)st.send_fec_cnt;
        out->fec_recover_cnt = (uint64_t)st.fec_recover_pkt_cnt;
        out->lost_dgram_cnt = (uint64_t)st.lost_dgram_count;
        out->total_app_bytes = st.total_app_bytes;
        out->standby_app_bytes = st.standby_path_app_bytes;
        free(st.paths_info);
        return 1;
    }
    return 0;
#endif
}

int
mqvpn_server_get_all_fec_stats(const mqvpn_server_t *s, mqvpn_internal_fec_entry_t *out,
                               int max)
{
    if (!s || !out || max <= 0) return -1;

#ifndef XQC_ENABLE_FEC
    (void)s;
    (void)out;
    (void)max;
    return -1;
#else
    int n = 0;
    for (int i = 1; i <= MQVPN_ADDR_POOL_MAX && n < max; i++) {
        svr_conn_t *conn = s->sessions[i];
        if (!conn || !conn->tunnel_established) continue;

        xqc_conn_stats_t st = xqc_conn_get_stats(s->engine, &conn->cid);
        mqvpn_internal_fec_entry_t *e = &out[n];

        size_t ulen = strnlen(conn->username, sizeof(e->user) - 1);
        memcpy(e->user, conn->username, ulen);
        e->user[ulen] = '\0';

        e->stats.enable_fec = (uint8_t)st.enable_fec;
        e->stats.mp_state = (uint8_t)st.mp_state;
        e->stats.mp_state_label = derive_mp_state_label(&st);
        e->stats.fec_send_cnt = (uint64_t)st.send_fec_cnt;
        e->stats.fec_recover_cnt = (uint64_t)st.fec_recover_pkt_cnt;
        e->stats.lost_dgram_cnt = (uint64_t)st.lost_dgram_count;
        e->stats.total_app_bytes = st.total_app_bytes;
        e->stats.standby_app_bytes = st.standby_path_app_bytes;
        free(st.paths_info);
        n++;
    }
    return n;
#endif
}

int
mqvpn_server_get_reorder_stats(const mqvpn_server_t *s, mqvpn_reorder_stats_t *out)
{
    if (!s || !out) return -1;
    memset(out, 0, sizeof(*out));

    /* Sum over sessions with a reorder engine (NULL when reorder is off or
     * its alloc failed). No tunnel_established check: an engine is fed only
     * by a tunnel, so its counters are zero until then. */
    for (int i = 1; i <= MQVPN_ADDR_POOL_MAX; i++) {
        svr_conn_t *conn = s->sessions[i];
        if (!conn || !conn->reorder_rx) continue;

        mqvpn_reorder_stats_t st;
        mqvpn_reorder_rx_get_stats(conn->reorder_rx, &st);

        /* The engine's own accumulator, so no field is left out. */
        mqvpn_reorder_stats_accumulate(out, &st);
    }
    return 0;
}

int
mqvpn_server_get_n_clients(const mqvpn_server_t *s)
{
    if (!s) return 0;
    return s->n_sessions;
}

int
mqvpn_server_list_users(const mqvpn_server_t *s, char names[][64], int max)
{
    if (!s || !names || max <= 0) return 0;
    int n = s->config.n_users < max ? s->config.n_users : max;
    for (int i = 0; i < n; i++)
        snprintf(names[i], 64, "%s", s->config.users[i].name);
    return n;
}

int
mqvpn_server_add_user(mqvpn_server_t *s, const char *username, const char *key)
{
    return mqvpn_server_add_user_ip(s, username, key, NULL);
}

int
mqvpn_server_add_user_ip(mqvpn_server_t *s, const char *username, const char *key,
                         const char *ip)
{
    if (!s || !username || !key) return MQVPN_ERR_INVALID_ARG;

    /* The pool check is the server's; every other check is the config's. */
    if (ip) {
        struct in_addr a;
        if (inet_pton(AF_INET, ip, &a) == 1 && !mqvpn_addr_pool_offset(&s->pool, &a))
            return MQVPN_ERR_INVALID_ARG;
    }

    uint32_t old_ip = svr_user_fixed_ip(s, username);
    int rc = mqvpn_config_add_user_ip(&s->config, username, key, ip);
    if (rc != MQVPN_OK) return rc;
    s->auth_required = 1;

    uint32_t new_ip = svr_user_fixed_ip(s, username);
    if (new_ip != old_ip) {
        if (old_ip) {
            struct in_addr oa = {.s_addr = old_ip};
            mqvpn_addr_pool_unreserve(&s->pool, &oa);
        }
        struct in_addr na = {.s_addr = new_ip};
        mqvpn_addr_pool_reserve(&s->pool, &na);

        /* Whoever holds the new address right now loses it. */
        uint32_t off = mqvpn_addr_pool_offset(&s->pool, &na);
        svr_conn_t *occupant = off ? s->sessions[off] : NULL;
        if (occupant) {
            LOG_I(s, "closing session of user %s: %s is now reserved for %s",
                  occupant->username, ip, username);
            svr_evict_session(s, occupant);
        }
        /* The user's other sessions hold the old address: reconnect. */
        for (int i = 1; i <= MQVPN_ADDR_POOL_MAX; i++) {
            svr_conn_t *conn = s->sessions[i];
            if (conn && strcmp(conn->username, username) == 0) {
                LOG_I(s, "closing session of user %s: fixed IP changed to %s", username,
                      ip);
                svr_evict_session(s, conn);
            }
        }
    }
    svr_warn_shared_keys(s);
    return MQVPN_OK;
}

int
mqvpn_server_remove_user(mqvpn_server_t *s, const char *username)
{
    if (!s || !username || username[0] == '\0') return MQVPN_ERR_INVALID_ARG;

    uint32_t old_ip = svr_user_fixed_ip(s, username);
    if (mqvpn_config_remove_user(&s->config, username) != MQVPN_OK)
        return MQVPN_ERR_INVALID_ARG;
    if (old_ip) {
        struct in_addr oa = {.s_addr = old_ip};
        mqvpn_addr_pool_unreserve(&s->pool, &oa);
    }

    /* Disconnect active sessions for the removed user */
    for (int i = 1; i <= MQVPN_ADDR_POOL_MAX; i++) {
        svr_conn_t *conn = s->sessions[i];
        if (!conn) continue;
        /* named_user: a session of the global PSK is no user's */
        if (conn->named_user && strcmp(conn->username, username) == 0) {
            LOG_I(s, "disconnecting session for removed user '%s'", username);
            svr_evict_session(s, conn);
        }
    }
#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    /* Its connect-tcp flows are not sessions: end them now, also on a
     * connection that has none of its tunnels. */
    svr_tcp_egress_close_user(s, username);
#endif

    if (!svr_has_credential(s))
        LOG_W(s, "no credential left: every client is refused until a user is added");

    return MQVPN_OK;
}

/* The paths_info entries a client's status reports, in xquic's order: every
 * path not yet CLOSED, and closed ones while room is left. Open paths are
 * counted first so none is lost whatever the order. xquic keeps
 * closed paths listed until the connection ends, and each returning network
 * takes a new path ID, so closed paths alone can exceed MQVPN_MAX_PATHS.
 * Writes up to MQVPN_MAX_PATHS indices to idx and returns how many. */
static int
svr_status_paths(const xqc_conn_stats_t *st, uint32_t idx[MQVPN_MAX_PATHS])
{
    int n_open = 0;
    for (uint32_t p = 0; st->paths_info && p < st->paths_info_count; p++)
        if (st->paths_info[p].path_state < MQVPN_XQC_PATH_STATE_CLOSED) n_open++;

    int room_closed = n_open < MQVPN_MAX_PATHS ? MQVPN_MAX_PATHS - n_open : 0;
    int n = 0;
    for (uint32_t p = 0;
         st->paths_info && p < st->paths_info_count && n < MQVPN_MAX_PATHS; p++) {
        if (st->paths_info[p].path_state < MQVPN_XQC_PATH_STATE_CLOSED) {
            idx[n++] = p;
        } else if (room_closed > 0) {
            idx[n++] = p;
            room_closed--;
        }
    }
    return n;
}

/* mqvpn_server_get_client_reinject(), _sched() and _dedup() repeat this walk
 * (order and tunnel_established guard) so their arrays stay index-aligned:
 * change them together. */
int
mqvpn_server_get_client_info(const mqvpn_server_t *server, mqvpn_client_info_t *out,
                             int max_clients, int *n_clients)
{
    if (!server || !out || max_clients <= 0 || !n_clients) return MQVPN_ERR_INVALID_ARG;

    mqvpn_server_t *s = (mqvpn_server_t *)server;
    int count = 0;

    for (int i = 1; i <= MQVPN_ADDR_POOL_MAX && count < max_clients; i++) {
        svr_conn_t *conn = s->sessions[i];
        if (!conn || !conn->tunnel_established) continue;

        mqvpn_client_info_t *ci = &out[count];
        memset(ci, 0, sizeof(*ci));
        ci->struct_size = sizeof(*ci);
        snprintf(ci->username, sizeof(ci->username), "%s", conn->username);

        /* Endpoint; an IPv4-mapped IPv6 address is shown as IPv4. */
        char addr_str[INET6_ADDRSTRLEN] = {0};
        uint16_t port = 0;
        if (conn->peer_addr.ss_family == AF_INET) {
            const struct sockaddr_in *s4 = (const struct sockaddr_in *)&conn->peer_addr;
            inet_ntop(AF_INET, &s4->sin_addr, addr_str, sizeof(addr_str));
            port = ntohs(s4->sin_port);
        } else if (conn->peer_addr.ss_family == AF_INET6) {
            const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)&conn->peer_addr;
            const uint8_t *b = s6->sin6_addr.s6_addr;
            if (b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0 && b[4] == 0 &&
                b[5] == 0 && b[6] == 0 && b[7] == 0 && b[8] == 0 && b[9] == 0 &&
                b[10] == 0xff && b[11] == 0xff) {
                struct in_addr v4;
                memcpy(&v4, &b[12], 4);
                inet_ntop(AF_INET, &v4, addr_str, sizeof(addr_str));
            } else {
                inet_ntop(AF_INET6, &s6->sin6_addr, addr_str, sizeof(addr_str));
            }
            port = ntohs(s6->sin6_port);
        }
        snprintf(ci->endpoint, sizeof(ci->endpoint), "%s:%u", addr_str, port);

        ci->connected_at_us = conn->connected_at_us;

        /* paths_info is heap-allocated; free it. */
        xqc_conn_stats_t st = xqc_conn_get_stats(s->engine, &conn->cid);
        /* Not st.total_app_bytes: that one adds the received bytes too. */
        ci->bytes_tx = 0;
        ci->bytes_rx = 0;
        for (uint32_t p = 0; st.paths_info && p < st.paths_info_count; p++) {
            ci->bytes_tx += st.paths_info[p].path_send_bytes;
            ci->bytes_rx += st.paths_info[p].path_recv_bytes;
        }

        uint32_t idx[MQVPN_MAX_PATHS];
        int np = svr_status_paths(&st, idx);
        for (int k = 0; k < np; k++) {
            xqc_path_metrics_t *pm = &st.paths_info[idx[k]];

            mqvpn_path_stats_t *ps = &ci->paths[k];
            mqvpn_path_stats_from_metrics(ps, pm);
        }
        ci->n_paths = np;
        free(st.paths_info);
        count++;
    }

    *n_clients = count;
    return MQVPN_OK;
}

int
mqvpn_server_get_client_reinject(const mqvpn_server_t *s,
                                 mqvpn_internal_client_reinject_t *out, int max)
{
    if (!s || !out || max <= 0) return -1;

    mqvpn_server_t *srv = (mqvpn_server_t *)s;
    int count = 0;

    /* Same walk as mqvpn_server_get_client_info(); keep them in step. */
    for (int i = 1; i <= MQVPN_ADDR_POOL_MAX && count < max; i++) {
        svr_conn_t *conn = srv->sessions[i];
        if (!conn || !conn->tunnel_established) continue;

        mqvpn_internal_client_reinject_t *e = &out[count];
        e->n_paths = 0;

        xqc_conn_stats_t st = xqc_conn_get_stats(srv->engine, &conn->cid);
        /* The same paths as mqvpn_server_get_client_info() reports. */
        uint32_t idx[MQVPN_MAX_PATHS];
        int np = svr_status_paths(&st, idx);
        for (int k = 0; k < np; k++) {
            xqc_path_metrics_t *pm = &st.paths_info[idx[k]];
            e->paths[e->n_paths].path_id = pm->path_id;
            e->paths[e->n_paths].reinject_tx_bytes = pm->path_send_reinject_bytes;
            e->n_paths++;
        }
        free(st.paths_info);
        count++;
    }

    return count;
}

int
mqvpn_server_get_client_sched(const mqvpn_server_t *s, mqvpn_internal_client_sched_t *out,
                              int max)
{
    if (!s || !out || max <= 0) return -1;

    mqvpn_server_t *srv = (mqvpn_server_t *)s;
    int count = 0;

    /* Same walk as mqvpn_server_get_client_info(); keep them in step. */
    for (int i = 1; i <= MQVPN_ADDR_POOL_MAX && count < max; i++) {
        svr_conn_t *conn = srv->sessions[i];
        if (!conn || !conn->tunnel_established) continue;
        snprintf(out[count].scheduler, sizeof(out[count].scheduler), "%s",
                 mqvpn_sched_to_name(conn->tx.sched));
        out[count].vpn_ip[0] = out[count].vpn_ip6[0] = '\0';
        if (conn->assigned_ip.s_addr)
            inet_ntop(AF_INET, &conn->assigned_ip, out[count].vpn_ip,
                      sizeof(out[count].vpn_ip));
        if (conn->has_v6)
            inet_ntop(AF_INET6, &conn->assigned_ip6, out[count].vpn_ip6,
                      sizeof(out[count].vpn_ip6));
        count++;
    }
    return count;
}

int
mqvpn_server_get_client_dedup(const mqvpn_server_t *s, mqvpn_internal_client_dedup_t *out,
                              int max, int *n)
{
    if (!s || !out || max <= 0 || !n) return -1;

    mqvpn_server_t *srv = (mqvpn_server_t *)s;
    int count = 0;

    /* Same walk as mqvpn_server_get_client_info(); keep them in step. */
    for (int i = 1; i <= MQVPN_ADDR_POOL_MAX && count < max; i++) {
        svr_conn_t *conn = srv->sessions[i];
        if (!conn || !conn->tunnel_established) continue;
        out[count].dedup_dropped = conn->dedup_dropped_cnt;
        out[count].dedup_too_old = conn->dedup_too_old_cnt;
        count++;
    }
    *n = count;
    return 0;
}

int
mqvpn_server_get_interest(const mqvpn_server_t *s, mqvpn_interest_t *out)
{
    if (!s || !out) return MQVPN_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
    out->struct_size = sizeof(*out);

    int ms = (int)(s->next_wake_us / 1000);
    out->next_timer_ms = ms > 0 ? ms : 1;
#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    /* xquic's timer knows nothing of the egress deadlines (connect timeout,
     * idle eviction), so wake at least every second while a flow is live;
     * those deadlines are in whole seconds. */
    if (s->tcp_egress_flow_list_head != NULL && out->next_timer_ms > 1000)
        out->next_timer_ms = 1000;
#endif
    /* Reorder gap deadlines are not xquic timers either: a flow stalled behind
     * a lost datagram sends nothing, so without this the timeout waits for the
     * next unrelated wake (seconds on a quiet connection). */
    if (s->config.reorder.mode != MQVPN_REORDER_OFF && s->n_sessions > 0) {
        uint64_t deadline = UINT64_MAX;
        for (int i = 1; i <= MQVPN_ADDR_POOL_MAX; i++) {
            const svr_conn_t *conn = s->sessions[i];
            if (!conn || !conn->reorder_rx) continue;
            uint64_t d = mqvpn_reorder_rx_next_deadline_us(conn->reorder_rx);
            if (d < deadline) deadline = d;
        }
        if (deadline != UINT64_MAX) {
            uint64_t t = now_us();
            /* Compared as uint64: MaxWaitMs has no upper bound, so the
             * remaining time may not fit an int. */
            uint64_t gms = deadline > t ? (deadline - t) / 1000 + 1 : 1;
            if (gms < (uint64_t)out->next_timer_ms) out->next_timer_ms = (int)gms;
        }
    }
    out->tun_readable = 1;
    out->is_idle = (s->n_sessions == 0) ? 1 : 0;
    return MQVPN_OK;
}
