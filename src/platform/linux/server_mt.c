// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * server_mt.c — Multi-threaded Linux server (1 I/O Dispatcher + N Workers).
 *
 * Architecture:
 *   - Main thread owns the single udp_fd RX (recvmmsg + UDP_GRO split) and
 *     single tun_fd RX (mqvpn_tun_read + GSO iterator), plus signal handling.
 *   - Each of the N worker threads owns an independent event_base,
 *     mqvpn_server_t (xqc_engine), TX bind_server_ctx_t (borrowing udp_fd),
 *     and two lock-free SPSC rings (udp_rx_ring, tun_rx_ring) + eventfd.
 *   - Engine creation and destruction are serialized on the main thread before
 *     workers start and after all workers join, avoiding races on xquic's
 *     process-wide clock registration (mqvpn_clock.c).
 */

#define _GNU_SOURCE

#include "server_mt.h"
#include "server_mt_ring.h"
#include "server_mt_route.h"
#include "server_mt_ctrl.h"
#include "control_socket.h"
#include "server_cid.h"
#include "addr_pool.h"
#include "bind/posix_offload.h"
#include "compat/socket_compat.h"
#include "libmqvpn.h"
#include "log.h"
#include "mqvpn_bind_posix.h"
#include "mqvpn_engine_keys.h"
#include "mqvpn_internal.h"
#include "platform/posix/tun.h"
#include "tun_offload.h"

#include <arpa/inet.h>
#include <errno.h>
#include <event2/event.h>
#include <fcntl.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <netinet/udp.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>
#include <linux/virtio_net.h>

#define MT_MAX_WORKERS     64
#define MT_RING_CAP        8192
#define MT_RX_MMSG_BATCH   32
#define MT_TUN_READ_BATCH  64
#define MT_DRAIN_BUDGET    256 /* per ring per wakeup (fair between UDP & TUN) */
#define MT_INIT_CID_CAP    256
#define MT_INIT_CID_TTL_US (10ULL * 1000000ULL)
#define MT_UDP_RX_BUF_SZ   65536
#define MT_TUN_RX_BUF_SZ   65536
#define MT_CMSG_BUF_SZ     128
#define MT_UDP_RX_LINE_FMT \
    "udp-rx: receives=%" PRIu64 " datagrams=%" PRIu64 " gro_config=%d"

/* ── Synchronous cross-worker control command ──
 * The dispatcher (control socket) hands a worker a function to run on that
 * worker's thread against its mqvpn_server_t, and waits until it has run. */

typedef void (*mt_ctrl_fn)(mqvpn_server_t *server, void *arg);

typedef struct {
    mt_ctrl_fn fn;
    void *arg;
    int done;
} mt_ctrl_req_t;

typedef struct mt_server_ctx_s mt_server_ctx_t;

typedef struct {
    int worker_id;
    mt_server_ctx_t *mt;
    pthread_t tid;
    int thread_started;

    struct event_base *eb;
    struct event *ev_wakeup;
    struct event *ev_tick;
    int wakeup_evfd;
    _Atomic int notified;
    _Atomic int stop;

    mqvpn_server_t *server;
    void *bind_ctx;       /* independent TX bind_server_ctx_t borrowing mt->udp_fd */
    mqvpn_gro_t *tun_gro; /* independent per-worker TX TUN GRO aggregator */

    mt_spsc_ring_t udp_rx_ring;
    mt_spsc_ring_t tun_rx_ring;

    /* Startup handshake with main thread */
    pthread_mutex_t start_mu;
    pthread_cond_t start_cv;
    int start_done;
    int start_rc;

    /* Synchronous control command slot (dispatcher -> worker) */
    pthread_mutex_t ctrl_mu;
    pthread_cond_t ctrl_cv;
    mt_ctrl_req_t *pending_cmd;
} mt_worker_t;

typedef struct {
    uint8_t dcid[20];
    uint8_t dcid_len;
    int worker_id;
    uint64_t ts_us;
} mt_init_cid_entry_t;

struct mt_server_ctx_s {
    const mqvpn_server_cfg_t *cfg;
    int n_workers;
    mt_worker_t workers[MT_MAX_WORKERS];

    /* Dispatcher-only sticky cache for client-selected Initial/0-RTT DCIDs
     * paired with round-robin assignment across workers. */
    mt_init_cid_entry_t init_cids[MT_INIT_CID_CAP];
    uint32_t init_cid_next_slot;
    uint32_t init_rr;

    /* Shared immutable sharding state */
    uint8_t cid_key[MQVPN_MT_CID_KEY_LEN];
    mqvpn_server_token_keys_t shared_tokens;
    mqvpn_addr_pool_t pool_view; /* read-only after init; used by TUN router */
    _Atomic int global_active_clients;

    /* Single-owner platform I/O */
    int udp_fd;
    void *rx_bind_ctx; /* owns socket options, UDP_GRO & SO_RXQ_OVFL probe */
    mqvpn_tun_t tun;
    int tun_up;
    int tun_has_vnet_hdr;

    /* Dispatcher event loop (main thread) */
    struct event_base *eb;
    ctrl_socket_t *ctrl; /* control API, served on the dispatcher loop */
    struct event *ev_udp;
    struct event *ev_tun;
    struct event *ev_sigint;
    struct event *ev_sigterm;
    int shutting_down;

    /* Dispatcher RX telemetry */
    uint64_t rx_receives;
    uint64_t rx_datagrams;
    uint64_t rx_queue_drops;
    uint32_t rx_queue_last;
    uint64_t rx_unknown_cid_drops;

    /* Pre-allocated recvmmsg buffers (dispatcher-only, avoids 2 MiB stack frame) */
    uint8_t *rx_bufs; /* MT_RX_MMSG_BATCH * MT_UDP_RX_BUF_SZ */
};

/* ── Worker callbacks ── */

static void
mt_cb_log(mqvpn_log_level_t level, const char *msg, void *user_ctx)
{
    (void)user_ctx;
    switch (level) {
    case MQVPN_LOG_DEBUG: LOG_DBG("[svr] %s", msg); break;
    case MQVPN_LOG_INFO: LOG_INF("[svr] %s", msg); break;
    case MQVPN_LOG_WARN: LOG_WRN("[svr] %s", msg); break;
    case MQVPN_LOG_ERROR: LOG_ERR("[svr] %s", msg); break;
    }
}

static void
mt_worker_cb_tunnel_config_ready(const mqvpn_tunnel_info_t *info, void *user_ctx)
{
    /* Shared TUN is created and configured once on the main thread before
     * worker threads start. */
    (void)info;
    (void)user_ctx;
}

static int
mt_worker_gro_emit(void *ctx, const struct virtio_net_hdr *vh, const uint8_t *pkt,
                   size_t len)
{
    mt_worker_t *w = (mt_worker_t *)ctx;
    mt_server_ctx_t *mt = w->mt;
    if (!mt->tun_up || mt->tun.fd < 0) return -ENODEV;
    struct iovec iov[2] = {{(void *)vh, sizeof(*vh)}, {(void *)pkt, len}};
    ssize_t n;
    do {
        n = writev(mt->tun.fd, iov, 2);
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
        return -errno;
    }
    return 0;
}

static void
mt_worker_cb_tun_output(const uint8_t *pkt, size_t len, void *user_ctx)
{
    mt_worker_t *w = (mt_worker_t *)user_ctx;
    mt_server_ctx_t *mt = w->mt;
    if (!mt->tun_up || mt->tun.fd < 0) return;
    if (w->tun_gro) {
        mqvpn_gro_push(w->tun_gro, pkt, len);
    } else {
        (void)mqvpn_tun_write_direct(mt->tun.fd, mt->tun_has_vnet_hdr, pkt, len);
    }
}

static void
mt_worker_schedule_next_tick(mt_worker_t *w)
{
    if (w->tun_gro) mqvpn_gro_flush(w->tun_gro);

    mqvpn_interest_t interest;
    mqvpn_server_get_interest(w->server, &interest);

    int ms = interest.next_timer_ms;
    struct timeval tv = {
        .tv_sec = ms / 1000,
        .tv_usec = (ms % 1000) * 1000,
    };
    event_add(w->ev_tick, &tv);
}

static void
mt_worker_process_ctrl(mt_worker_t *w)
{
    pthread_mutex_lock(&w->ctrl_mu);
    mt_ctrl_req_t *req = w->pending_cmd;
    if (req) {
        req->fn(w->server, req->arg);
        req->done = 1;
        w->pending_cmd = NULL;
        pthread_cond_signal(&w->ctrl_cv);
    }
    pthread_mutex_unlock(&w->ctrl_mu);
}

static int
mt_worker_drain_udp(mt_worker_t *w, int budget)
{
    int count = 0;
    while (count < budget) {
        const uint8_t *data = NULL;
        const mt_pkt_slot_t *s = mt_spsc_ring_peek(&w->udp_rx_ring, &data);
        if (!s) break;
        (void)mqvpn_server_on_socket_recv_ts(w->server, data, s->len,
                                             (const struct sockaddr *)&s->peer,
                                             s->peer_len, s->recv_time_us);
        mt_spsc_ring_pop_commit(&w->udp_rx_ring);
        count++;
    }
    return !mt_spsc_ring_empty(&w->udp_rx_ring);
}

static int
mt_worker_drain_tun(mt_worker_t *w, int budget)
{
    int count = 0;
    while (count < budget) {
        const uint8_t *data = NULL;
        const mt_pkt_slot_t *s = mt_spsc_ring_peek(&w->tun_rx_ring, &data);
        if (!s) break;
        (void)mqvpn_server_on_tun_packet(w->server, data, s->len);
        mt_spsc_ring_pop_commit(&w->tun_rx_ring);
        count++;
    }
    return !mt_spsc_ring_empty(&w->tun_rx_ring);
}

static void
mt_worker_on_wakeup(evutil_socket_t fd, short what, void *arg)
{
    (void)fd;
    (void)what;
    mt_worker_t *w = (mt_worker_t *)arg;

    /* Acknowledge eventfd and clear notified with acq_rel BEFORE draining. */
    mt_worker_ack_wakeup(w->wakeup_evfd, &w->notified);

    mt_worker_process_ctrl(w);

    if (atomic_load_explicit(&w->stop, memory_order_acquire)) {
        event_base_loopbreak(w->eb);
        return;
    }

    int more_udp = mt_worker_drain_udp(w, MT_DRAIN_BUDGET);
    int more_tun = mt_worker_drain_tun(w, MT_DRAIN_BUDGET);

    mqvpn_server_tick(w->server);
    mt_worker_schedule_next_tick(w);

    if (more_udp || more_tun) {
        (void)mt_wake_worker(w->wakeup_evfd, &w->notified);
    }
}

static void
mt_worker_on_tick(evutil_socket_t fd, short what, void *arg)
{
    (void)fd;
    (void)what;
    mt_worker_t *w = (mt_worker_t *)arg;
    if (atomic_load_explicit(&w->stop, memory_order_acquire)) {
        event_base_loopbreak(w->eb);
        return;
    }
    mqvpn_server_tick(w->server);
    mt_worker_schedule_next_tick(w);
}

static void *
mt_worker_thread_main(void *arg)
{
    mt_worker_t *w = (mt_worker_t *)arg;

    /* Call mqvpn_server_start() on the worker thread so ASSERT_TICK_THREAD
     * binds to this worker's pthread_self(). */
    int rc = mqvpn_server_start(w->server);

    pthread_mutex_lock(&w->start_mu);
    w->start_rc = rc;
    w->start_done = 1;
    pthread_cond_signal(&w->start_cv);
    pthread_mutex_unlock(&w->start_mu);

    if (rc != MQVPN_OK) return NULL;

    mt_worker_schedule_next_tick(w);
    event_base_dispatch(w->eb);
    return NULL;
}

/* ── Dispatcher RX handlers (main thread) ── */

#ifndef UDP_GRO
#  define UDP_GRO 104
#endif
#ifndef SO_RXQ_OVFL
#  define SO_RXQ_OVFL 40
#endif

/* ── Control API backend (dispatcher thread) ──
 *
 * Each op runs on every worker's thread in turn (mt_run_on_worker) and merges
 * the answers with the server_mt_ctrl.h rules. The dispatcher blocks while a
 * worker runs the op; workers never wait on the dispatcher, so this cannot
 * deadlock, and the control API is rare enough that the pause does not
 * matter. Users: every worker holds the same user table (built from the same
 * config and changed only through here), so add/remove go to all workers and
 * list_users asks worker 0. */

static int
mt_run_on_worker(mt_worker_t *w, mt_ctrl_fn fn, void *arg)
{
    if (!w->thread_started || atomic_load_explicit(&w->stop, memory_order_acquire))
        return -1;
    mt_ctrl_req_t req = {.fn = fn, .arg = arg, .done = 0};
    pthread_mutex_lock(&w->ctrl_mu);
    w->pending_cmd = &req;
    pthread_mutex_unlock(&w->ctrl_mu);
    if (mt_wake_worker(w->wakeup_evfd, &w->notified) < 0) {
        pthread_mutex_lock(&w->ctrl_mu);
        int ran = req.done;
        if (!ran) w->pending_cmd = NULL;
        pthread_mutex_unlock(&w->ctrl_mu);
        return ran ? 0 : -1;
    }
    pthread_mutex_lock(&w->ctrl_mu);
    while (!req.done)
        pthread_cond_wait(&w->ctrl_cv, &w->ctrl_mu);
    pthread_mutex_unlock(&w->ctrl_mu);
    return 0;
}

typedef struct {
    const char *name;
    const char *key;
    const char *ip;
    int rc;
} mt_user_op_t;

static void
mt_w_add_user(mqvpn_server_t *server, void *arg)
{
    mt_user_op_t *op = arg;
    op->rc = mqvpn_server_add_user_ip(server, op->name, op->key, op->ip);
}

static void
mt_w_remove_user(mqvpn_server_t *server, void *arg)
{
    mt_user_op_t *op = arg;
    op->rc = mqvpn_server_remove_user(server, op->name);
}

static int
mt_ctrl_add_user(void *ctx, const char *name, const char *key, const char *ip)
{
    mt_server_ctx_t *mt = ctx;
    if (ip) {
        /* see linux_platform_run_server_mt(): no fixed addresses here */
        LOG_ERR("control API: add_user '%s' with a fixed IP is not supported with "
                "Workers > 1",
                name);
        return MQVPN_ERR_INVALID_ARG;
    }
    int rcs[MT_MAX_WORKERS];
    for (int i = 0; i < mt->n_workers; i++) {
        mt_user_op_t op = {
            .name = name, .key = key, .ip = ip, .rc = MQVPN_ERR_INVALID_ARG};
        (void)mt_run_on_worker(&mt->workers[i], mt_w_add_user, &op);
        rcs[i] = op.rc;
    }
    int diverged = 0;
    int rc = mt_ctrl_merge_add_rc(rcs, mt->n_workers, &diverged);
    if (diverged)
        LOG_ERR("control API: add_user '%s' succeeded on some workers only (%d); "
                "worker user tables differ",
                name, rc);
    return rc;
}

static int
mt_ctrl_remove_user(void *ctx, const char *name)
{
    mt_server_ctx_t *mt = ctx;
    int rcs[MT_MAX_WORKERS];
    for (int i = 0; i < mt->n_workers; i++) {
        mt_user_op_t op = {.name = name, .rc = MQVPN_ERR_INVALID_ARG};
        (void)mt_run_on_worker(&mt->workers[i], mt_w_remove_user, &op);
        rcs[i] = op.rc;
    }
    return mt_ctrl_merge_remove_rc(rcs, mt->n_workers);
}

typedef struct {
    char (*names)[64];
    int max;
    int n;
} mt_list_users_op_t;

static void
mt_w_list_users(mqvpn_server_t *server, void *arg)
{
    mt_list_users_op_t *op = arg;
    op->n = mqvpn_server_list_users(server, op->names, op->max);
}

static int
mt_ctrl_list_users(void *ctx, char names[][64], int max)
{
    mt_server_ctx_t *mt = ctx;
    mt_list_users_op_t op = {.names = names, .max = max, .n = 0};
    if (mt_run_on_worker(&mt->workers[0], mt_w_list_users, &op) < 0) return 0;
    return op.n;
}

typedef struct {
    mqvpn_stats_t st;
    int n_clients;
    uint64_t uptime_sec;
} mt_stats_op_t;

static void
mt_w_get_stats(mqvpn_server_t *server, void *arg)
{
    mt_stats_op_t *op = arg;
    op->st.struct_size = sizeof(op->st);
    mqvpn_server_get_stats(server, &op->st);
    op->n_clients = mqvpn_server_get_n_clients(server);
    op->uptime_sec = mqvpn_server_uptime_seconds(server);
}

static void
mt_ctrl_get_stats(void *ctx, mqvpn_stats_t *st, int *n_clients, uint64_t *uptime_sec)
{
    mt_server_ctx_t *mt = ctx;
    *n_clients = 0;
    *uptime_sec = 0;
    for (int i = 0; i < mt->n_workers; i++) {
        mt_stats_op_t op = {0};
        if (mt_run_on_worker(&mt->workers[i], mt_w_get_stats, &op) < 0) continue;
        mt_ctrl_stats_accumulate(st, &op.st);
        *n_clients += op.n_clients;
        if (i == 0) *uptime_sec = op.uptime_sec;
    }
}

typedef struct {
    mqvpn_client_info_t *clients;
    mqvpn_internal_client_reinject_t *reinj;
    mqvpn_internal_client_sched_t *sched;
    mqvpn_internal_client_dedup_t *dedup;
    int max;
    int n_clients, n_reinj, n_sched, n_dedup;
} mt_status_op_t;

static void
mt_w_get_status(mqvpn_server_t *server, void *arg)
{
    mt_status_op_t *op = arg;
    op->n_clients = 0;
    mqvpn_server_get_client_info(server, op->clients, op->max, &op->n_clients);
    op->n_reinj = mqvpn_server_get_client_reinject(server, op->reinj, op->max);
    op->n_sched = mqvpn_server_get_client_sched(server, op->sched, op->max);
    op->n_dedup = 0;
    if (mqvpn_server_get_client_dedup(server, op->dedup, op->max, &op->n_dedup) != 0)
        op->n_dedup = 0;
}

static void
mt_ctrl_get_status(void *ctx, mqvpn_client_info_t *clients, int *n_clients,
                   mqvpn_internal_client_reinject_t *reinj, int *n_reinj,
                   mqvpn_internal_client_sched_t *sched, int *n_sched,
                   mqvpn_internal_client_dedup_t *dedup, int *n_dedup, int max)
{
    mt_server_ctx_t *mt = ctx;
    int total = 0;
    for (int i = 0; i < mt->n_workers && total < max; i++) {
        /* Each worker writes its segment in place after the previous ones;
         * the arrays stay index-aligned because each segment is padded to
         * its own client count. */
        mt_status_op_t op = {.clients = clients + total,
                             .reinj = reinj + total,
                             .sched = sched + total,
                             .dedup = dedup + total,
                             .max = max - total};
        if (mt_run_on_worker(&mt->workers[i], mt_w_get_status, &op) < 0) continue;
        if (op.n_clients < 0) op.n_clients = 0;
        if (op.n_clients > max - total) op.n_clients = max - total;
        mt_ctrl_status_pad(op.reinj, op.n_reinj, op.sched, op.n_sched, op.n_clients);
        mt_ctrl_dedup_pad(op.dedup, op.n_dedup, op.n_clients);
        total += op.n_clients;
    }
    *n_clients = total;
    *n_reinj = total;
    *n_sched = total;
    *n_dedup = total;
}

typedef struct {
    const char *label;
} mt_sched_label_op_t;

static void
mt_w_scheduler_label(mqvpn_server_t *server, void *arg)
{
    ((mt_sched_label_op_t *)arg)->label = mqvpn_server_scheduler_label(server);
}

static const char *
mt_ctrl_scheduler_label(void *ctx)
{
    mt_server_ctx_t *mt = ctx;
    mt_sched_label_op_t op = {.label = "unknown"};
    (void)mt_run_on_worker(&mt->workers[0], mt_w_scheduler_label, &op);
    return op.label; /* a static string in the library */
}

typedef struct {
    const char *user;
    mqvpn_internal_fec_stats_t *out;
    int rc;
} mt_fec_op_t;

static void
mt_w_get_client_fec_stats(mqvpn_server_t *server, void *arg)
{
    mt_fec_op_t *op = arg;
    op->rc = mqvpn_server_get_client_fec_stats(server, op->user, op->out);
}

static int
mt_ctrl_get_client_fec_stats(void *ctx, const char *user, mqvpn_internal_fec_stats_t *out)
{
    mt_server_ctx_t *mt = ctx;
    for (int i = 0; i < mt->n_workers; i++) {
        mt_fec_op_t op = {.user = user, .out = out, .rc = 0};
        if (mt_run_on_worker(&mt->workers[i], mt_w_get_client_fec_stats, &op) < 0)
            continue;
        if (op.rc != 0) return op.rc; /* found (>0) or FEC not built (<0) */
    }
    return 0;
}

typedef struct {
    mqvpn_internal_fec_entry_t *out;
    int max;
    int n;
} mt_all_fec_op_t;

static void
mt_w_get_all_fec_stats(mqvpn_server_t *server, void *arg)
{
    mt_all_fec_op_t *op = arg;
    op->n = mqvpn_server_get_all_fec_stats(server, op->out, op->max);
}

static int
mt_ctrl_get_all_fec_stats(void *ctx, mqvpn_internal_fec_entry_t *out, int max)
{
    mt_server_ctx_t *mt = ctx;
    int total = 0;
    for (int i = 0; i < mt->n_workers && total < max; i++) {
        mt_all_fec_op_t op = {.out = out + total, .max = max - total, .n = 0};
        if (mt_run_on_worker(&mt->workers[i], mt_w_get_all_fec_stats, &op) < 0) continue;
        if (op.n < 0) return op.n; /* FEC not built */
        total += op.n;
    }
    return total;
}

typedef struct {
    mqvpn_reorder_stats_t rs;
    int rc;
} mt_reorder_op_t;

static void
mt_w_get_reorder_stats(mqvpn_server_t *server, void *arg)
{
    mt_reorder_op_t *op = arg;
    op->rc = mqvpn_server_get_reorder_stats(server, &op->rs);
}

static int
mt_ctrl_get_reorder_stats(void *ctx, mqvpn_reorder_stats_t *out)
{
    mt_server_ctx_t *mt = ctx;
    memset(out, 0, sizeof(*out));
    for (int i = 0; i < mt->n_workers; i++) {
        mt_reorder_op_t op = {.rc = -1};
        if (mt_run_on_worker(&mt->workers[i], mt_w_get_reorder_stats, &op) < 0) continue;
        if (op.rc < 0) return -1;
        mqvpn_reorder_stats_accumulate(out, &op.rs);
    }
    return 0;
}

static const ctrl_backend_ops_t mt_ctrl_ops = {
    .add_user = mt_ctrl_add_user,
    .remove_user = mt_ctrl_remove_user,
    .list_users = mt_ctrl_list_users,
    .get_stats = mt_ctrl_get_stats,
    .get_status = mt_ctrl_get_status,
    .scheduler_label = mt_ctrl_scheduler_label,
    .get_client_fec_stats = mt_ctrl_get_client_fec_stats,
    .get_all_fec_stats = mt_ctrl_get_all_fec_stats,
    .get_reorder_stats = mt_ctrl_get_reorder_stats,
};

/* get_stats' udp_rx_* come from the dispatcher's own receive counters, which
 * only the dispatcher thread (the one serving the control socket) updates. */
static void
mt_ctrl_rx_stats(void *ctx, uint64_t *receives, uint64_t *datagrams,
                 uint64_t *queue_drops)
{
    mt_server_ctx_t *mt = ctx;
    *receives = mt->rx_receives;
    *datagrams = mt->rx_datagrams;
    *queue_drops = mt->rx_queue_drops;
}

static void
mt_parse_udp_cmsgs(struct msghdr *mh, size_t *out_gro_seg, uint32_t *out_drops,
                   int *has_drops)
{
    *out_gro_seg = 0;
    *has_drops = 0;
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(mh); cm != NULL; cm = CMSG_NXTHDR(mh, cm)) {
        if (cm->cmsg_level == SOL_UDP && cm->cmsg_type == UDP_GRO &&
            cm->cmsg_len >= CMSG_LEN(sizeof(uint16_t))) {
            uint16_t g = 0;
            memcpy(&g, CMSG_DATA(cm), sizeof(g));
            if (g > 0) *out_gro_seg = (size_t)g;
        } else if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SO_RXQ_OVFL &&
                   cm->cmsg_len >= CMSG_LEN(sizeof(uint32_t))) {
            memcpy(out_drops, CMSG_DATA(cm), sizeof(*out_drops));
            *has_drops = 1;
        }
    }
}

static int
mt_disp_assign_client_dcid(mt_server_ctx_t *mt, const uint8_t *dcid, size_t dcid_len,
                           uint64_t now_us)
{
    for (int i = 0; i < MT_INIT_CID_CAP; i++) {
        mt_init_cid_entry_t *e = &mt->init_cids[i];
        if (e->dcid_len == dcid_len && (now_us - e->ts_us) <= MT_INIT_CID_TTL_US &&
            memcmp(e->dcid, dcid, dcid_len) == 0) {
            e->ts_us = now_us;
            return e->worker_id;
        }
    }
    int wid = (int)(mt->init_rr++ % (uint32_t)mt->n_workers);
    mt_init_cid_entry_t *slot =
        &mt->init_cids[mt->init_cid_next_slot++ % MT_INIT_CID_CAP];
    memcpy(slot->dcid, dcid, dcid_len);
    slot->dcid_len = (uint8_t)dcid_len;
    slot->worker_id = wid;
    slot->ts_us = now_us;
    return wid;
}

static void
mt_disp_on_udp_read(evutil_socket_t fd, short what, void *arg)
{
    (void)what;
    mt_server_ctx_t *mt = (mt_server_ctx_t *)arg;

    struct mmsghdr msgs[MT_RX_MMSG_BATCH];
    struct iovec iovs[MT_RX_MMSG_BATCH];
    struct sockaddr_storage peers[MT_RX_MMSG_BATCH];
    uint8_t cmsgs[MT_RX_MMSG_BATCH][MT_CMSG_BUF_SZ];

    memset(msgs, 0, sizeof(msgs));
    for (int i = 0; i < MT_RX_MMSG_BATCH; i++) {
        iovs[i].iov_base = mt->rx_bufs + (size_t)i * MT_UDP_RX_BUF_SZ;
        iovs[i].iov_len = MT_UDP_RX_BUF_SZ;
        msgs[i].msg_hdr.msg_iov = &iovs[i];
        msgs[i].msg_hdr.msg_iovlen = 1;
        msgs[i].msg_hdr.msg_name = &peers[i];
        msgs[i].msg_hdr.msg_namelen = sizeof(peers[i]);
        msgs[i].msg_hdr.msg_control = cmsgs[i];
        msgs[i].msg_hdr.msg_controllen = sizeof(cmsgs[i]);
    }

    int nmsg;
    do {
        nmsg = recvmmsg((int)fd, msgs, MT_RX_MMSG_BATCH, MSG_DONTWAIT, NULL);
    } while (nmsg < 0 && errno == EINTR);
    if (nmsg <= 0) return;

    uint64_t recv_ts = mqvpn_clock_us();
    uint64_t touched = 0;

    for (int i = 0; i < nmsg; i++) {
        struct msghdr *mh = &msgs[i].msg_hdr;
        size_t len = (size_t)msgs[i].msg_len;
        if (len == 0) continue;

        /* Track kernel RX queue drops via SO_RXQ_OVFL cmsg and read UDP_GRO. */
        size_t gso_seg = 0;
        uint32_t drops_now = 0;
        int has_drops = 0;
        mt_parse_udp_cmsgs(mh, &gso_seg, &drops_now, &has_drops);
        if (has_drops) {
            uint32_t delta = drops_now - mt->rx_queue_last;
            if (delta < 0x80000000U) {
                mt->rx_queue_drops += delta;
                mt->rx_queue_last = drops_now;
            }
        }

        if (mh->msg_flags & (MSG_TRUNC | MSG_CTRUNC)) continue;

        mt->rx_receives++;
        const uint8_t *base = (const uint8_t *)iovs[i].iov_base;
        const struct sockaddr *peer = (const struct sockaddr *)&peers[i];
        socklen_t peer_len = mh->msg_namelen;

        for (size_t off = 0; off < len;) {
            size_t slen = mqvpn_gro_seg_len(len, gso_seg, off);
            if (slen == 0) break;

            mt->rx_datagrams++;
            const uint8_t *client_dcid = NULL;
            size_t client_dcid_len = 0;
            int wid = mt_route_quic_classify(base + off, slen, mt->n_workers, mt->cid_key,
                                             &client_dcid, &client_dcid_len);
            if (wid == -2) {
                wid =
                    mt_disp_assign_client_dcid(mt, client_dcid, client_dcid_len, recv_ts);
            } else if (wid == -3) {
                /* Unknown short-header CID (e.g. issued before a restart): one
                 * worker answers with a Stateless Reset. A stateless hash, not
                 * the Initial table, so these never displace real Initials. */
                wid = mqvpn_server_cid_hash_client(client_dcid, client_dcid_len,
                                                   mt->cid_key, mt->n_workers);
            }
            if (wid >= 0 && wid < mt->n_workers) {
                if (mt_spsc_ring_push(&mt->workers[wid].udp_rx_ring, base + off, slen,
                                      peer, peer_len, recv_ts) == 0) {
                    touched |= (1ULL << wid);
                }
            } else {
                mt->rx_unknown_cid_drops++;
            }
            off += slen;
        }
    }

    while (touched) {
        int wid = __builtin_ctzll(touched);
        touched &= touched - 1;
        (void)mt_wake_worker(mt->workers[wid].wakeup_evfd, &mt->workers[wid].notified);
    }
}

static void
mt_disp_on_tun_read(evutil_socket_t fd, short what, void *arg)
{
    (void)fd;
    (void)what;
    mt_server_ctx_t *mt = (mt_server_ctx_t *)arg;
    uint8_t buf[MT_TUN_RX_BUF_SZ];
    uint64_t touched = 0;

    for (int i = 0; i < MT_TUN_READ_BATCH; i++) {
        int n = mqvpn_tun_read(&mt->tun, buf, sizeof(buf));
        if (n <= 0) break;

        int wid = mt_route_tun_packet(&mt->pool_view, buf, (size_t)n, mt->n_workers);
        /* Route unknown destinations to worker 0 for rate-limited ICMP reply. */
        if (wid < 0 || wid >= mt->n_workers) wid = 0;

        /* Never pause the shared TUN when a single worker ring is full: drop
         * the packet and keep servicing all other workers. */
        if (mt_spsc_ring_push(&mt->workers[wid].tun_rx_ring, buf, (size_t)n, NULL, 0,
                              0) == 0) {
            touched |= (1ULL << wid);
        }
    }

    while (touched) {
        int wid = __builtin_ctzll(touched);
        touched &= touched - 1;
        (void)mt_wake_worker(mt->workers[wid].wakeup_evfd, &mt->workers[wid].notified);
    }

    /* If TUN offload still holds segments from an earlier super-packet, re-arm
     * immediately since the fd itself may not be readable. */
    if (mqvpn_tun_has_pending(&mt->tun) && mt->ev_tun) {
        event_active(mt->ev_tun, EV_READ, 1);
    }
}

static void
mt_disp_on_signal(evutil_socket_t sig, short what, void *arg)
{
    (void)sig;
    (void)what;
    mt_server_ctx_t *mt = (mt_server_ctx_t *)arg;
    LOG_INF("received signal, shutting down multi-worker server...");
    mt->shutting_down = 1;
    event_base_loopbreak(mt->eb);
}

/* ── Helpers ── */

static int
mt_create_udp_socket(const char *addr, int port, struct sockaddr_storage *out_addr,
                     socklen_t *out_addrlen)
{
    sa_family_t af = AF_INET;
    struct in_addr addr4;
    struct in6_addr addr6;
    if (addr && addr[0]) {
        if (inet_pton(AF_INET6, addr, &addr6) == 1)
            af = AF_INET6;
        else if (inet_pton(AF_INET, addr, &addr4) == 1)
            af = AF_INET;
        else {
            LOG_ERR("invalid listen address: %s", addr);
            return -1;
        }
    }

    int fd = socket(af, SOCK_DGRAM, 0);
    if (fd < 0) {
        LOG_ERR("socket: %s", strerror(errno));
        return -1;
    }

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        LOG_ERR("fcntl: %s", strerror(errno));
        close(fd);
        return -1;
    }

    int optval = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &optval, sizeof(optval));

    memset(out_addr, 0, sizeof(*out_addr));
    if (af == AF_INET6) {
        int v6only = 1;
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)out_addr;
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons((uint16_t)port);
        sin6->sin6_addr = (addr && addr[0]) ? addr6 : in6addr_any;
        *out_addrlen = sizeof(struct sockaddr_in6);
    } else {
        struct sockaddr_in *sin = (struct sockaddr_in *)out_addr;
        sin->sin_family = AF_INET;
        sin->sin_port = htons((uint16_t)port);
        sin->sin_addr.s_addr = (addr && addr[0]) ? addr4.s_addr : htonl(INADDR_ANY);
        *out_addrlen = sizeof(struct sockaddr_in);
    }

    if (bind(fd, (struct sockaddr *)out_addr, *out_addrlen) < 0) {
        LOG_ERR("bind %s:%d: %s", addr ? addr : (af == AF_INET6 ? "::" : "0.0.0.0"), port,
                strerror(errno));
        close(fd);
        return -1;
    }

    LOG_INF("UDP socket bound to %s:%d",
            addr ? addr : (af == AF_INET6 ? "::" : "0.0.0.0"), port);
    return fd;
}

static mqvpn_config_t *
mt_build_worker_lib_cfg(const mqvpn_server_cfg_t *cfg, mt_server_ctx_t *mt, int wid)
{
    mqvpn_config_t *lib_cfg = mqvpn_config_new();
    if (!lib_cfg) return NULL;

    mqvpn_config_set_listen(lib_cfg, cfg->listen_addr, cfg->listen_port);
    mqvpn_config_set_subnet(lib_cfg, cfg->subnet);
    if (cfg->subnet6) mqvpn_config_set_subnet6(lib_cfg, cfg->subnet6);
    if (cfg->cert_file && cfg->key_file)
        mqvpn_config_set_tls_cert(lib_cfg, cfg->cert_file, cfg->key_file);
    if (cfg->auth_key) mqvpn_config_set_auth_key(lib_cfg, cfg->auth_key);
    /* Keep in step with linux_platform_run_server()'s lib_cfg. */
    for (int i = 0; i < cfg->n_users; i++) {
        const mqvpn_user_spec_t *u = &cfg->users[i];
        const char *uip = u->ip[0] ? u->ip : NULL;
        if (mqvpn_config_add_user_ip(lib_cfg, u->name, u->key, uip) != MQVPN_OK) {
            LOG_ERR("invalid user '%s' (fixed IP %s)", u->name, uip ? uip : "none");
            mqvpn_config_free(lib_cfg);
            return NULL;
        }
    }
    mqvpn_config_set_max_clients(lib_cfg, cfg->max_clients);
    /* main.c fills scheduler from the name table; the setter rejects others. */
    mqvpn_config_set_scheduler(lib_cfg, (mqvpn_scheduler_t)cfg->scheduler);
    mqvpn_config_set_allow_client_scheduler(lib_cfg, cfg->allow_client_scheduler);
    mqvpn_config_set_cc(lib_cfg, (mqvpn_cc_t)cfg->cc);
    mqvpn_config_set_reinjection(lib_cfg, (mqvpn_reinjection_t)cfg->reinjection);
    mqvpn_config_set_reinjection_deadline_params(lib_cfg, cfg->reinj_srtt_factor_pct,
                                                 cfg->reinj_hard_deadline_ms,
                                                 cfg->reinj_deadline_lower_bound_ms);
    mqvpn_config_set_redundant_dedup(lib_cfg, cfg->redundant_dedup);
    mqvpn_config_set_init_max_path_id(lib_cfg, cfg->init_max_path_id);
    mqvpn_config_set_bbr2_fast_convergence(lib_cfg, cfg->bbr2_fast_convergence);
    mqvpn_config_set_bbr2_rttvar_compensation(lib_cfg, cfg->bbr2_rttvar_compensation);
    mqvpn_config_set_tun_mtu(lib_cfg, cfg->tun_mtu);
    mqvpn_config_set_path_mtu(lib_cfg, cfg->path_mtu);
    mqvpn_config_set_pmtud(lib_cfg, cfg->pmtud);
    mqvpn_config_apply_reorder(lib_cfg, &cfg->reorder);
    mqvpn_config_apply_hybrid(lib_cfg, &cfg->hybrid);
    mqvpn_config_set_udp_gso(lib_cfg, cfg->udp_gso);
    mqvpn_config_set_log_level(lib_cfg, (mqvpn_log_level_t)cfg->log_level);

    if (mqvpn_config_set_worker_shard(lib_cfg, wid, mt->n_workers, mt->cid_key,
                                      &mt->shared_tokens,
                                      &mt->global_active_clients) != MQVPN_OK) {
        mqvpn_config_free(lib_cfg);
        return NULL;
    }
    return lib_cfg;
}

static int
mt_setup_tun_once(mt_server_ctx_t *mt, const mqvpn_server_cfg_t *cfg)
{
    const char *tun_name = (cfg->tun_name && cfg->tun_name[0]) ? cfg->tun_name : "mqvpn0";
    /* Disable shared TX GRO on the TUN struct; workers write directly with
     * mqvpn_tun_write_direct() so they never mutate shared GRO state. */
    if (mqvpn_tun_create_opts(&mt->tun, tun_name, cfg->tun_offload, 0) < 0) {
        LOG_ERR("TUN create failed");
        return -1;
    }
    mt->tun_has_vnet_hdr = (mt->tun.offload != NULL);

    struct in_addr srv_ip;
    mqvpn_addr_pool_server_addr(&mt->pool_view, &srv_ip);
    char srv_str[INET_ADDRSTRLEN], base_str[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &srv_ip, srv_str, sizeof(srv_str));
    inet_ntop(AF_INET, &mt->pool_view.base, base_str, sizeof(base_str));

    int eff_mtu = cfg->tun_mtu > 0 ? cfg->tun_mtu : MQVPN_TUN_MTU_AUTO;
    if (mqvpn_tun_set_addr(&mt->tun, srv_str, base_str, mt->pool_view.prefix_len) < 0)
        return -1;
    if (mqvpn_tun_set_mtu(&mt->tun, eff_mtu) < 0) return -1;
    if (mqvpn_tun_up(&mt->tun) < 0) return -1;

    if (mt->pool_view.has_v6) {
        struct in6_addr srv6;
        mqvpn_addr_pool_server_addr6(&mt->pool_view, &srv6);
        char v6str[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, &srv6, v6str, sizeof(v6str));
        if (mqvpn_tun_set_addr6(&mt->tun, v6str, mt->pool_view.prefix6) < 0)
            LOG_WRN("failed to set IPv6 on TUN (continuing IPv4-only)");
    }

    mt->tun_up = 1;
    LOG_INF("TUN %s configured: %s (mtu=%d)", mt->tun.name, srv_str, eff_mtu);
    return 0;
}

int
linux_platform_run_server_mt(const mqvpn_server_cfg_t *cfg)
{
    int rc = 1;
    if (!cfg || cfg->workers < 2 || cfg->workers > MT_MAX_WORKERS) {
        LOG_ERR("invalid worker count: %d (expected 2..%d)", cfg ? cfg->workers : 0,
                MT_MAX_WORKERS);
        return 1;
    }
    if (cfg->hybrid.enabled) {
        LOG_ERR("multi-worker server (Workers=%d) cannot be combined with [Hybrid] "
                "Enabled = true",
                cfg->workers);
        return 1;
    }
    /* TUN packets go to the worker that owns the destination's pool shard, but
     * a fixed address is claimed by whichever worker took the connection:
     * its download traffic would go to the wrong worker. */
    for (int i = 0; i < cfg->n_users; i++) {
        if (cfg->users[i].ip[0]) {
            LOG_ERR("multi-worker server (Workers=%d) cannot be combined with a fixed "
                    "user IP (user '%s')",
                    cfg->workers, cfg->users[i].name);
            return 1;
        }
    }
    mt_server_ctx_t *mt = calloc(1, sizeof(*mt));
    if (!mt) {
        LOG_ERR("failed to allocate multi-worker server context");
        return 1;
    }
    mt->cfg = cfg;
    mt->n_workers = cfg->workers;
    mt->udp_fd = -1;
    mt->tun.fd = -1;
    atomic_init(&mt->global_active_clients, 0);
    for (int i = 0; i < mt->n_workers; i++) {
        mt->workers[i].worker_id = i;
        mt->workers[i].mt = mt;
        mt->workers[i].wakeup_evfd = -1;
        pthread_mutex_init(&mt->workers[i].start_mu, NULL);
        pthread_cond_init(&mt->workers[i].start_cv, NULL);
        pthread_mutex_init(&mt->workers[i].ctrl_mu, NULL);
        pthread_cond_init(&mt->workers[i].ctrl_cv, NULL);
        atomic_init(&mt->workers[i].notified, 0);
        atomic_init(&mt->workers[i].stop, 0);
    }

    /* 1. Validate subnet and shard capacity up front */
    if (!cfg->subnet || mqvpn_addr_pool_init(&mt->pool_view, cfg->subnet) < 0) {
        LOG_ERR("failed to init address pool: %s", cfg->subnet ? cfg->subnet : "(null)");
        goto cleanup;
    }
    if (cfg->subnet6 && mqvpn_addr_pool_init6(&mt->pool_view, cfg->subnet6) < 0) {
        LOG_ERR("failed to init IPv6 pool: %s", cfg->subnet6);
        goto cleanup;
    }
    for (int i = 0; i < mt->n_workers; i++) {
        mqvpn_addr_pool_t check = mt->pool_view;
        if (mqvpn_addr_pool_set_shard(&check, i, mt->n_workers) < 0) {
            LOG_ERR("subnet %s cannot be sharded across %d workers", cfg->subnet,
                    mt->n_workers);
            goto cleanup;
        }
    }

    /* 2. Generate shared CID key and address-validation token keys */
    if (mqvpn_engine_keys_random(mt->cid_key, sizeof(mt->cid_key)) != 0 ||
        mqvpn_engine_keys_generate_token_keys(&mt->shared_tokens) != 0) {
        LOG_ERR("failed to generate server sharding keys");
        goto cleanup;
    }

    /* 3. Create single UDP socket + dispatcher RX bind ctx */
    struct sockaddr_storage local_addr;
    socklen_t local_addrlen;
    mt->udp_fd = mt_create_udp_socket(cfg->listen_addr, cfg->listen_port, &local_addr,
                                      &local_addrlen);
    if (mt->udp_fd < 0) goto cleanup;
    if (cfg->pmtud && mqvpn_socket_set_dontfrag(mt->udp_fd, local_addr.ss_family) < 0) {
        LOG_ERR("cannot set DF on the UDP socket, which PMTUD needs: %s",
                strerror(errno));
        goto cleanup;
    }

    mqvpn_bind_posix_opts_t rx_opts = {0};
    rx_opts.struct_size = sizeof(rx_opts);
    rx_opts.udp_gso = cfg->udp_gso;
    rx_opts.udp_gro = cfg->udp_gro;
    rx_opts.socket_buf_bytes = 0; /* 7 MiB default */
    snprintf(rx_opts.tag, sizeof(rx_opts.tag), "server-rx");
    if (mqvpn_bind_posix_server_new(mt->udp_fd, &rx_opts, &mt->rx_bind_ctx) != MQVPN_OK) {
        LOG_ERR("dispatcher UDP transport setup failed");
        goto cleanup;
    }
    if (cfg->udp_gro) {
        if (mqvpn_bind_posix_server_gro_enabled(mt->rx_bind_ctx))
            LOG_INF("udp-gro: enabled");
        else
            LOG_INF("udp-gro: unavailable (%s); receiving one datagram per syscall",
                    strerror(mqvpn_bind_posix_server_gro_errno(mt->rx_bind_ctx)));
    }

    /* 4. Create single TUN device once */
    if (mt_setup_tun_once(mt, cfg) < 0) goto cleanup;

    /* 5. Allocate dispatcher RX scratch buffers */
    mt->rx_bufs = (uint8_t *)malloc((size_t)MT_RX_MMSG_BATCH * MT_UDP_RX_BUF_SZ);
    if (!mt->rx_bufs) {
        LOG_ERR("failed to allocate UDP RX buffers");
        goto cleanup;
    }

    /* 6. Phased engine creation (sequential on main thread before spawning
     * worker threads, avoiding races on mqvpn_clock's process-wide state). */
    for (int i = 0; i < mt->n_workers; i++) {
        mt_worker_t *w = &mt->workers[i];

        if (mt_spsc_ring_init(&w->udp_rx_ring, MT_RING_CAP) < 0 ||
            mt_spsc_ring_init(&w->tun_rx_ring, MT_RING_CAP) < 0) {
            LOG_ERR("worker %d: ring allocation failed", i);
            goto cleanup;
        }
        w->wakeup_evfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (w->wakeup_evfd < 0) {
            LOG_ERR("worker %d: eventfd: %s", i, strerror(errno));
            goto cleanup;
        }
        w->eb = event_base_new();
        if (!w->eb) {
            LOG_ERR("worker %d: event_base_new failed", i);
            goto cleanup;
        }
        w->ev_wakeup = event_new(w->eb, w->wakeup_evfd, EV_READ | EV_PERSIST,
                                 mt_worker_on_wakeup, w);
        w->ev_tick = event_new(w->eb, -1, 0, mt_worker_on_tick, w);
        if (!w->ev_wakeup || !w->ev_tick || event_add(w->ev_wakeup, NULL) < 0) {
            LOG_ERR("worker %d: event setup failed", i);
            goto cleanup;
        }

        if (mt->tun_has_vnet_hdr && cfg->tun_gro) {
            w->tun_gro = mqvpn_gro_new(mt_worker_gro_emit, w);
            if (!w->tun_gro) {
                LOG_WRN("worker %d: TUN GRO alloc failed; using direct writes", i);
            }
        }

        mqvpn_config_t *lib_cfg = mt_build_worker_lib_cfg(cfg, mt, i);
        if (!lib_cfg) {
            LOG_ERR("worker %d: config build failed", i);
            goto cleanup;
        }
        mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
        cbs.tun_output = mt_worker_cb_tun_output;
        cbs.tunnel_config_ready = mt_worker_cb_tunnel_config_ready;
        cbs.log = mt_cb_log;

        w->server = mqvpn_server_new(lib_cfg, &cbs, w);
        mqvpn_config_free(lib_cfg);
        if (!w->server) {
            LOG_ERR("worker %d: mqvpn_server_new failed", i);
            goto cleanup;
        }

        /* Independent TX bind_server_ctx_t borrowing mt->udp_fd without
         * touching socket options or RX offload settings. */
        mqvpn_bind_posix_opts_t tx_opts = {0};
        tx_opts.struct_size = sizeof(tx_opts);
        tx_opts.udp_gso = cfg->udp_gso;
        tx_opts.udp_gro = 0;
        tx_opts.socket_buf_bytes = -1;
        snprintf(tx_opts.tag, sizeof(tx_opts.tag), "svr-w%d", i);
        if (mqvpn_bind_posix_server_new(mt->udp_fd, &tx_opts, &w->bind_ctx) != MQVPN_OK) {
            LOG_ERR("worker %d: TX bind setup failed", i);
            goto cleanup;
        }
        if (mqvpn_server_set_transport(w->server, mqvpn_bind_posix_server_ops(),
                                       w->bind_ctx, (struct sockaddr *)&local_addr,
                                       local_addrlen) != MQVPN_OK) {
            LOG_ERR("worker %d: transport install failed", i);
            mqvpn_bind_posix_server_free(w->bind_ctx);
            w->bind_ctx = NULL;
            goto cleanup;
        }
    }

    /* 7. Launch worker threads and wait for all to start.
     * Pin threads only when the process is confined to some of the CPUs (a
     * cgroup cpuset or taskset): the dispatcher takes the first allowed CPU
     * and the workers share the rest. Unconfined, leave placement to the
     * kernel (see mt_should_pin). */
    int allowed[CPU_SETSIZE];
    int n_allowed = 0;
    {
        cpu_set_t cur;
        CPU_ZERO(&cur);
        if (sched_getaffinity(0, sizeof(cur), &cur) == 0) {
            for (int c = 0; c < CPU_SETSIZE; c++)
                if (CPU_ISSET(c, &cur)) allowed[n_allowed++] = c;
        }
        if (!mt_should_pin(n_allowed, (int)sysconf(_SC_NPROCESSORS_ONLN))) {
            LOG_INF("server threads not pinned (%d CPUs allowed)", n_allowed);
            n_allowed = 0; /* mt_pick_cpu() then returns -1 for every thread */
        }
    }
    int any_start_failed = 0;
    for (int i = 0; i < mt->n_workers; i++) {
        mt_worker_t *w = &mt->workers[i];
        if (pthread_create(&w->tid, NULL, mt_worker_thread_main, w) != 0) {
            LOG_ERR("worker %d: pthread_create failed: %s", i, strerror(errno));
            any_start_failed = 1;
            break;
        }
        w->thread_started = 1;

        /* Best-effort CPU affinity (see the allowed-CPU list above). */
        int cpu = mt_pick_cpu(allowed, n_allowed, i + 1);
        if (cpu >= 0) {
            cpu_set_t set;
            CPU_ZERO(&set);
            CPU_SET(cpu, &set);
            if (pthread_setaffinity_np(w->tid, sizeof(set), &set) == 0)
                LOG_INF("worker %d pinned to cpu %d", i, cpu);
        }
    }
    {
        int cpu = mt_pick_cpu(allowed, n_allowed, 0);
        if (cpu >= 0) {
            cpu_set_t set;
            CPU_ZERO(&set);
            CPU_SET(cpu, &set);
            if (pthread_setaffinity_np(pthread_self(), sizeof(set), &set) == 0)
                LOG_INF("dispatcher pinned to cpu %d", cpu);
        }
    }

    for (int i = 0; i < mt->n_workers; i++) {
        mt_worker_t *w = &mt->workers[i];
        if (!w->thread_started) continue;
        pthread_mutex_lock(&w->start_mu);
        while (!w->start_done)
            pthread_cond_wait(&w->start_cv, &w->start_mu);
        if (w->start_rc != MQVPN_OK) {
            LOG_ERR("worker %d: mqvpn_server_start failed (%d)", i, w->start_rc);
            any_start_failed = 1;
        }
        pthread_mutex_unlock(&w->start_mu);
    }
    if (any_start_failed) goto cleanup;

    /* 8. Dispatcher event loop on main thread */
    mt->eb = event_base_new();
    if (!mt->eb) {
        LOG_ERR("dispatcher: event_base_new failed");
        goto cleanup;
    }
    mt->ev_udp =
        event_new(mt->eb, mt->udp_fd, EV_READ | EV_PERSIST, mt_disp_on_udp_read, mt);
    mt->ev_tun =
        event_new(mt->eb, mt->tun.fd, EV_READ | EV_PERSIST, mt_disp_on_tun_read, mt);
    mt->ev_sigint = evsignal_new(mt->eb, SIGINT, mt_disp_on_signal, mt);
    mt->ev_sigterm = evsignal_new(mt->eb, SIGTERM, mt_disp_on_signal, mt);
    if (!mt->ev_udp || !mt->ev_tun || !mt->ev_sigint || !mt->ev_sigterm ||
        event_add(mt->ev_udp, NULL) < 0 || event_add(mt->ev_tun, NULL) < 0 ||
        event_add(mt->ev_sigint, NULL) < 0 || event_add(mt->ev_sigterm, NULL) < 0) {
        LOG_ERR("dispatcher: event registration failed");
        goto cleanup;
    }

    /* Control API (optional), served on the dispatcher loop. Created after
     * every worker has started, since each request runs on all workers. */
    if (cfg->control_port > 0) {
        mt->ctrl =
            ctrl_socket_create_backend(mt->eb, cfg->control_addr, cfg->control_port,
                                       &mt_ctrl_ops, mt, mt_ctrl_rx_stats, mt);
        if (!mt->ctrl) LOG_WRN("control API setup failed — continuing without it");
    }

    LOG_INF("mqvpn server ready — listening on %s:%d, subnet %s (workers=%d)",
            cfg->listen_addr ? cfg->listen_addr : "0.0.0.0", cfg->listen_port,
            cfg->subnet, mt->n_workers);

    event_base_dispatch(mt->eb);
    rc = 0;

cleanup:
    LOG_INF("server shutting down");

    /* No control request can be in flight: they run on the dispatcher loop,
     * which has exited. Close the socket before the workers stop. */
    ctrl_socket_destroy(mt->ctrl);
    mt->ctrl = NULL;

    /* Phased teardown:
     * 1. Dispatcher loop has exited — no more pushes into any worker ring.
     * 2. Stop and join all worker threads while engines, udp_fd and tun_fd
     *    remain alive. */
    for (int i = 0; i < mt->n_workers; i++) {
        mt_worker_t *w = &mt->workers[i];
        atomic_store_explicit(&w->stop, 1, memory_order_release);
        if (w->wakeup_evfd >= 0) (void)mt_wake_worker(w->wakeup_evfd, &w->notified);
    }
    for (int i = 0; i < mt->n_workers; i++) {
        mt_worker_t *w = &mt->workers[i];
        if (w->thread_started) {
            pthread_join(w->tid, NULL);
            w->thread_started = 0;
        }
    }

    /* 3. Sequentially destroy all engines on main thread (safe for
     * mqvpn_clock's process-wide state) while udp_fd and tun_fd are open so
     * destroy-time final flush & late tun_output still succeed. */
    uint64_t total_udp_drops = 0, total_tun_drops = 0;
    for (int i = 0; i < mt->n_workers; i++) {
        mt_worker_t *w = &mt->workers[i];
        total_udp_drops +=
            atomic_load_explicit(&w->udp_rx_ring.drops, memory_order_relaxed) +
            atomic_load_explicit(&w->udp_rx_ring.big_drops, memory_order_relaxed);
        total_tun_drops +=
            atomic_load_explicit(&w->tun_rx_ring.drops, memory_order_relaxed) +
            atomic_load_explicit(&w->tun_rx_ring.big_drops, memory_order_relaxed);
        if (w->server) {
            mqvpn_server_destroy(w->server);
            w->server = NULL;
            w->bind_ctx = NULL; /* finalised by destroy */
        }
        if (w->tun_gro) {
            mqvpn_gro_flush(w->tun_gro);
            mqvpn_gro_free(w->tun_gro);
            w->tun_gro = NULL;
        }
    }

    if (mt->rx_bind_ctx) {
        mqvpn_bind_posix_server_free(mt->rx_bind_ctx);
        mt->rx_bind_ctx = NULL;
    }
    if (mt->udp_fd >= 0) {
        close(mt->udp_fd);
        mt->udp_fd = -1;
    }

    LOG_INF(MT_UDP_RX_LINE_FMT, mt->rx_receives, mt->rx_datagrams, cfg->udp_gro);
    if (total_udp_drops || total_tun_drops || mt->rx_unknown_cid_drops) {
        LOG_INF("mt-drops: udp_ring=%" PRIu64 " tun_ring=%" PRIu64 " unknown_cid=%" PRIu64
                " rxq_ovfl=%" PRIu64,
                total_udp_drops, total_tun_drops, mt->rx_unknown_cid_drops,
                mt->rx_queue_drops);
    }

    if (mt->ev_tun) {
        event_del(mt->ev_tun);
        event_free(mt->ev_tun);
    }
    if (mt->tun_up) {
        mqvpn_tun_destroy(&mt->tun);
        mt->tun_up = 0;
    }
    if (mt->ev_udp) {
        event_del(mt->ev_udp);
        event_free(mt->ev_udp);
    }
    if (mt->ev_sigint) {
        event_del(mt->ev_sigint);
        event_free(mt->ev_sigint);
    }
    if (mt->ev_sigterm) {
        event_del(mt->ev_sigterm);
        event_free(mt->ev_sigterm);
    }
    if (mt->eb) event_base_free(mt->eb);

    for (int i = 0; i < mt->n_workers; i++) {
        mt_worker_t *w = &mt->workers[i];
        if (w->ev_wakeup) {
            event_del(w->ev_wakeup);
            event_free(w->ev_wakeup);
        }
        if (w->ev_tick) {
            event_del(w->ev_tick);
            event_free(w->ev_tick);
        }
        if (w->eb) event_base_free(w->eb);
        if (w->wakeup_evfd >= 0) close(w->wakeup_evfd);
        mt_spsc_ring_free(&w->udp_rx_ring);
        mt_spsc_ring_free(&w->tun_rx_ring);
        pthread_mutex_destroy(&w->start_mu);
        pthread_cond_destroy(&w->start_cv);
        pthread_mutex_destroy(&w->ctrl_mu);
        pthread_cond_destroy(&w->ctrl_cv);
    }

    free(mt->rx_bufs);
    free(mt);
    return rc;
}
