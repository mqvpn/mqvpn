// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * server_mt_route.h — Pure packet-to-worker routing for multi-worker Linux
 * mqvpn servers (QUIC UDP ingress and IPv4/IPv6 TUN ingress).
 */
#ifndef MQVPN_SERVER_MT_ROUTE_H
#define MQVPN_SERVER_MT_ROUTE_H

#include "addr_pool.h"
#include "server_cid.h"

#include <stddef.h>
#include <stdint.h>

/* Route an incoming UDP QUIC datagram to a worker in [0, n_workers).
 *
 * Rules:
 *   - Long Header:
 *     - Version 0 (Version Negotiation) or truncated/invalid DCID len -> -1.
 *     - If DCID passes server CID MAC validation -> owning worker_id (covers
 *       Handshake, post-Retry Initial, and 0-RTT carrying server-issued CID).
 *     - Otherwise (client-selected DCID on first Initial or early 0-RTT) ->
 *       stable keyed hash of DCID % n_workers so Initial + 0-RTT stay on the
 *       same worker.
 *   - Short Header:
 *     - Shorter than 1 + 8 bytes -> -1.
 *     - If 8-byte DCID passes server CID MAC validation -> owning worker_id.
 *     - Otherwise (a CID from a previous server process, whose cid_key was
 *       different, or garbage) -> keyed hash of the DCID % n_workers, one
 *       worker, never all of them. That worker's engine does not know the
 *       connection and answers with a Stateless Reset, so a client whose
 *       server restarted reconnects at once, as with the single-thread
 *       server, instead of waiting for its idle timeout.
 */
int mt_route_quic_packet(const uint8_t *pkt, size_t len, int n_workers,
                         const uint8_t cid_key[MQVPN_MT_CID_KEY_LEN]);

/* Same as mt_route_quic_packet(), except when a Long Header carries a
 * client-selected DCID (first Initial or early 0-RTT) it sets *out_client_dcid
 * and *out_client_dcid_len and returns -2 so the dispatcher can apply a
 * balanced (e.g. round-robin + sticky cache) worker assignment.
 * Returns worker_id [0, n_workers) for server-issued CIDs, -2 for valid
 * client-selected Long Header DCIDs, -3 for a full-length Short Header whose
 * CID fails validation (*out_client_dcid is then that 8-byte CID), or -1 to
 * drop. */
int mt_route_quic_classify(const uint8_t *pkt, size_t len, int n_workers,
                           const uint8_t cid_key[MQVPN_MT_CID_KEY_LEN],
                           const uint8_t **out_client_dcid, size_t *out_client_dcid_len);

/* Route an incoming raw IPv4/IPv6 packet from TUN to a worker in [0, n_workers).
 * Returns -1 if destination is outside the pool or malformed. */
int mt_route_tun_packet(const mqvpn_addr_pool_t *pool, const uint8_t *pkt, size_t len,
                        int n_workers);

/* Pick the CPU for a server thread from the CPUs the process may run on
 * (sched_getaffinity order, e.g. a cgroup cpuset). thread_idx 0 is the I/O
 * dispatcher; worker i is thread_idx i + 1. The dispatcher gets allowed[0];
 * workers share the remaining CPUs round-robin. Returns -1 (do not pin) when
 * fewer than two CPUs are allowed or the input is invalid. */
int mt_pick_cpu(const int *allowed, int n_allowed, int thread_idx);

/* Whether to pin server threads at all: only when the process is confined to
 * a subset of the online CPUs (an operator-chosen cpuset or taskset). On an
 * unrestricted host the kernel scheduler places threads better, because it
 * knows SMT siblings and hybrid P/E cores; pinning worker i to CPU i+1 can put
 * two busy workers on one physical core. n_online <= 0 means unknown. */
int mt_should_pin(int n_allowed, int n_online);

#endif /* MQVPN_SERVER_MT_ROUTE_H */
