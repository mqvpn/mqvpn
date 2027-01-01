// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * server_addrs.h — the addresses of the server a client may dial, and which
 * one the next connection attempt uses. Pure data: no clock, no I/O.
 */
#ifndef MQVPN_SERVER_ADDRS_H
#define MQVPN_SERVER_ADDRS_H

#include "libmqvpn.h"

typedef struct {
    struct sockaddr_storage addrs[MQVPN_MAX_SERVER_ADDRS];
    int n;
    /* the address the last tunnel came up on; ss_family 0 = none */
    struct sockaddr_storage last_good;
    /* Attempts since the list was last at its start. One lap is one attempt
     * per path; lap_pos is the place in it, -1 right after a tunnel came up. */
    int lap;
    int lap_pos;
} mqvpn_server_addrs_t;

/* sizeof(struct sockaddr_in) or sizeof(struct sockaddr_in6); 0 for any other family. */
socklen_t mqvpn_server_addr_len(const struct sockaddr_storage *ss);

/* Replace the list with in[0..n). Duplicates are dropped, the two families
 * alternate starting with in[0]'s (each keeps its order), and the last good
 * address, when still listed, goes first; at most MQVPN_MAX_SERVER_ADDRS are
 * kept. The place in the lap is kept. Returns 0, or -1 (nothing changed)
 * when n < 1 or an entry is neither IPv4 nor IPv6. */
int mqvpn_server_addrs_set(mqvpn_server_addrs_t *a, const struct sockaddr_storage *in,
                           int n);

/* The address the next attempt (or the live connection) uses; NULL when the
 * list is empty. */
const struct sockaddr_storage *mqvpn_server_addrs_current(const mqvpn_server_addrs_t *a);

/* A connection attempt ended without a tunnel: move to the next address.
 * The caller moves to its next path at the same time, and each lap of
 * n_paths attempts starts one address later than the one before, so
 * n_paths * n attempts try every path with every address. */
void mqvpn_server_addrs_next(mqvpn_server_addrs_t *a, int n_paths);

/* The tunnel came up on the current address: it is the last good one, and
 * the attempt after this connection ends starts with it. */
void mqvpn_server_addrs_connected(mqvpn_server_addrs_t *a);

#endif /* MQVPN_SERVER_ADDRS_H */
