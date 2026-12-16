// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#ifndef MQVPN_MT_INTERNAL_H
#define MQVPN_MT_INTERNAL_H

#include "server_mt.h"
#include "server_mt_ring.h"
#include "control_socket.h"
#include "server_cid.h"
#include "addr_pool.h"
#include "libmqvpn.h"
#include "mqvpn_engine_keys.h"
#include "platform/posix/tun.h"
#include "tun_offload.h"

#include <event2/event.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <sys/socket.h>

#define MT_MAX_WORKERS   64
#define MT_RX_MMSG_BATCH 32
#define MT_INIT_CID_CAP  256
#define MT_UDP_RX_BUF_SZ 65536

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

/* The main thread prepares every engine before starting any worker. */
int mt_worker_prepare(mt_worker_t *w, struct sockaddr *local_addr,
                      socklen_t local_addrlen);
void *mt_worker_thread_main(void *arg);
int mt_dispatcher_setup(mt_server_ctx_t *mt);
ctrl_socket_t *mt_control_create(mt_server_ctx_t *mt);

#endif
