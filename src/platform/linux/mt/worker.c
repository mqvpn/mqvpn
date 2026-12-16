// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#define _GNU_SOURCE

#include "mt_internal.h"
#include "server_config_bridge.h"
#include "log.h"
#include "mqvpn_bind_posix.h"
#include "mqvpn_internal.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/uio.h>
#include <unistd.h>
#include <linux/virtio_net.h>

#define MT_RING_CAP     8192
#define MT_DRAIN_BUDGET 256 /* per ring per wakeup (fair between UDP & TUN) */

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

void *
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

static mqvpn_config_t *
mt_build_worker_lib_cfg(const mqvpn_server_cfg_t *cfg, mt_server_ctx_t *mt, int wid)
{
    mqvpn_config_t *lib_cfg = linux_server_config_new(cfg);
    if (!lib_cfg) return NULL;

    if (mqvpn_config_set_worker_shard(lib_cfg, wid, mt->n_workers, mt->cid_key,
                                      &mt->shared_tokens,
                                      &mt->global_active_clients) != MQVPN_OK) {
        mqvpn_config_free(lib_cfg);
        return NULL;
    }
    return lib_cfg;
}

/* On partial failure the caller tears down all prepared resources in order. */
int
mt_worker_prepare(mt_worker_t *w, struct sockaddr *local_addr, socklen_t local_addrlen)
{
    mt_server_ctx_t *mt = w->mt;
    const mqvpn_server_cfg_t *cfg = mt->cfg;
    int i = w->worker_id;

    if (mt_spsc_ring_init(&w->udp_rx_ring, MT_RING_CAP) < 0 ||
        mt_spsc_ring_init(&w->tun_rx_ring, MT_RING_CAP) < 0) {
        LOG_ERR("worker %d: ring allocation failed", i);
        return -1;
    }
    w->wakeup_evfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (w->wakeup_evfd < 0) {
        LOG_ERR("worker %d: eventfd: %s", i, strerror(errno));
        return -1;
    }
    w->eb = event_base_new();
    if (!w->eb) {
        LOG_ERR("worker %d: event_base_new failed", i);
        return -1;
    }
    w->ev_wakeup =
        event_new(w->eb, w->wakeup_evfd, EV_READ | EV_PERSIST, mt_worker_on_wakeup, w);
    w->ev_tick = event_new(w->eb, -1, 0, mt_worker_on_tick, w);
    if (!w->ev_wakeup || !w->ev_tick || event_add(w->ev_wakeup, NULL) < 0) {
        LOG_ERR("worker %d: event setup failed", i);
        return -1;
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
        return -1;
    }
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mt_worker_cb_tun_output;
    cbs.tunnel_config_ready = mt_worker_cb_tunnel_config_ready;
    cbs.log = mt_cb_log;

    w->server = mqvpn_server_new(lib_cfg, &cbs, w);
    mqvpn_config_free(lib_cfg);
    if (!w->server) {
        LOG_ERR("worker %d: mqvpn_server_new failed", i);
        return -1;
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
        return -1;
    }
    if (mqvpn_server_set_transport(w->server, mqvpn_bind_posix_server_ops(), w->bind_ctx,
                                   local_addr, local_addrlen) != MQVPN_OK) {
        LOG_ERR("worker %d: transport install failed", i);
        mqvpn_bind_posix_server_free(w->bind_ctx);
        w->bind_ctx = NULL;
        return -1;
    }
    return 0;
}
