// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * control_socket.h — TCP control API for mqvpn server
 *
 * Listens on a TCP port (default: 127.0.0.1 only) and accepts JSON commands.
 * All I/O is driven by the same libevent loop as the VPN — no locking needed.
 *
 * Protocol: one JSON object per connection (newline-terminated or EOF).
 * Response: one JSON object followed by a newline, then connection closes.
 *
 * Example:
 *   echo '{"cmd":"add_user","name":"carol","key":"carol-secret"}' \
 *       | nc 127.0.0.1 9090
 */

#ifndef MQVPN_CONTROL_SOCKET_H
#define MQVPN_CONTROL_SOCKET_H

#include "libmqvpn.h"
#include "mqvpn_internal.h" /* control-API data types used by ctrl_backend_ops_t */

/* Forward-declared so users of CTRL_MAX_RESP_BYTES need no libevent headers. */
struct event_base;

/* Maximum response size. Worst-case get_status (254 clients x 8 paths) is
 * ~853 KiB (checked by tests/test_control_socket.c). Keep equal to
 * STATUS_BUF_MAX in src/platform/posix/status.c; raise both if a limit grows. */
#define CTRL_MAX_RESP_BYTES (1024 * 1024)

typedef struct ctrl_socket_s ctrl_socket_t;

/* Reads the RX offload counters, owned by the platform's transport ctx, at
 * request time. Runs on the RX path's loop, so no locking. */
typedef void (*ctrl_rx_stats_fn)(void *rx_ctx, uint64_t *receives, uint64_t *datagrams,
                                 uint64_t *queue_drops);

/* addr defaults to "127.0.0.1" when NULL. rx_stats (may be NULL) feeds
 * get_stats' udp_rx_*: RX offload belongs to the transport, so it is not in
 * mqvpn_stats_t, which carries only udp_tx_* (the library issues the sends). */
ctrl_socket_t *ctrl_socket_create(struct event_base *eb, const char *addr, int port,
                                  mqvpn_server_t *server, ctrl_rx_stats_fn rx_stats,
                                  void *rx_ctx);

/* Where the control API reads and changes server state. The handlers build the
 * JSON replies; a backend only fetches or applies data, with the same return
 * conventions as the mqvpn_server_* getter each op is named after.
 * ctrl_socket_create() uses a backend that calls one mqvpn_server_t directly;
 * the multi-worker server supplies one that runs each op on every worker's
 * thread and merges the results. Every op is called on the control socket's
 * event loop thread. */
typedef struct {
    /* ip: the user's fixed address, or NULL for one from the pool. */
    int (*add_user)(void *ctx, const char *name, const char *key, const char *ip);
    int (*remove_user)(void *ctx, const char *name);
    int (*list_users)(void *ctx, char names[][64], int max);
    /* One snapshot of the whole-server counters, client count and uptime. */
    void (*get_stats)(void *ctx, mqvpn_stats_t *st, int *n_clients, uint64_t *uptime_sec);
    /* Connected clients, plus the reinject, scheduler and dedup entries that
     * are index-aligned with them (see mqvpn_server_get_client_reinject(),
     * mqvpn_server_get_client_sched() and mqvpn_server_get_client_dedup());
     * *n_reinj, *n_sched and *n_dedup may be smaller than *n_clients. */
    void (*get_status)(void *ctx, mqvpn_client_info_t *clients, int *n_clients,
                       mqvpn_internal_client_reinject_t *reinj, int *n_reinj,
                       mqvpn_internal_client_sched_t *sched, int *n_sched,
                       mqvpn_internal_client_dedup_t *dedup, int *n_dedup, int max);
    const char *(*scheduler_label)(void *ctx);
    int (*get_client_fec_stats)(void *ctx, const char *user,
                                mqvpn_internal_fec_stats_t *out);
    int (*get_all_fec_stats)(void *ctx, mqvpn_internal_fec_entry_t *out, int max);
    int (*get_reorder_stats)(void *ctx, mqvpn_reorder_stats_t *out);
} ctrl_backend_ops_t;

/* Like ctrl_socket_create(), with the server state behind ops/ops_ctx. ops and
 * ops_ctx are borrowed and must outlive the socket. */
ctrl_socket_t *ctrl_socket_create_backend(struct event_base *eb, const char *addr,
                                          int port, const ctrl_backend_ops_t *ops,
                                          void *ops_ctx, ctrl_rx_stats_fn rx_stats,
                                          void *rx_ctx);

void ctrl_socket_destroy(ctrl_socket_t *cs);

#endif /* MQVPN_CONTROL_SOCKET_H */
