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

#include "mt_internal.h"
#include "server_mt_route.h"
#include "bind/posix_offload.h"
#include "compat/socket_compat.h"
#include "log.h"
#include "mqvpn_bind_posix.h"
#include "mqvpn_internal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MT_UDP_RX_LINE_FMT \
    "udp-rx: receives=%" PRIu64 " datagrams=%" PRIu64 " gro_config=%d"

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
        if (mt_worker_prepare(&mt->workers[i], (struct sockaddr *)&local_addr,
                              local_addrlen) < 0)
            goto cleanup;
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
    if (mt_dispatcher_setup(mt) < 0) goto cleanup;

    /* Control API (optional), served on the dispatcher loop. Created after
     * every worker has started, since each request runs on all workers. */
    if (cfg->control_port > 0) {
        mt->ctrl = mt_control_create(mt);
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
