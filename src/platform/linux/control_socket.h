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

void ctrl_socket_destroy(ctrl_socket_t *cs);

#endif /* MQVPN_CONTROL_SOCKET_H */
