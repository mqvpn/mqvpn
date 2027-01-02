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
    /* when path p last tried the address (a count); 0 = never */
    uint32_t tried_at[MQVPN_MAX_SERVER_ADDRS][MQVPN_MAX_PATHS];
    uint32_t n_started;
    int n;
    int cur;       /* the address in use, an index into addrs */
    int next_path; /* the path the next attempt starts on */
    /* the address the last tunnel came up on; ss_family 0 = none */
    struct sockaddr_storage last_good;
    int stay;      /* a tunnel came up: the attempt after it keeps cur */
    int in_flight; /* an attempt started and has not ended */
    int picked;    /* a list set during that attempt already chose cur */
} mqvpn_server_addrs_t;

/* sizeof(struct sockaddr_in) or sizeof(struct sockaddr_in6); 0 for any other family. */
socklen_t mqvpn_server_addr_len(const struct sockaddr_storage *ss);

/* Replace the list with in[0..n). Duplicates are dropped; the last good
 * address, when still listed, goes first; the two families alternate after
 * it (without it, starting with in[0]'s), each keeping its order; at most
 * MQVPN_MAX_SERVER_ADDRS are kept. What is known about an address stays with
 * it, whatever its place, and the current one becomes the address the next
 * path has gone longest without trying. Returns 0, or -1 (nothing changed)
 * when n < 1 or an entry is neither IPv4 nor IPv6. */
int mqvpn_server_addrs_set(mqvpn_server_addrs_t *a, const struct sockaddr_storage *in,
                           int n);

/* The address the next attempt (or the live connection) uses; NULL when the
 * list is empty. */
const struct sockaddr_storage *mqvpn_server_addrs_current(const mqvpn_server_addrs_t *a);

/* A connection attempt starts on path (its slot) to the current address. */
void mqvpn_server_addrs_started(mqvpn_server_addrs_t *a, int path);

/* An attempt ended without a tunnel and the next one will start on path:
 * move to the address that path has gone longest without trying. An attempt
 * that could not start (no mqvpn_server_addrs_started) counts as a try. */
void mqvpn_server_addrs_next(mqvpn_server_addrs_t *a, int path);

/* A tunnel came up on `used`. While it is listed it is the last good
 * address, and the attempt after this connection ends starts with it; when
 * a list set meanwhile dropped it, that attempt starts with the list's
 * current address. */
void mqvpn_server_addrs_connected(mqvpn_server_addrs_t *a,
                                  const struct sockaddr_storage *used);

#endif /* MQVPN_SERVER_ADDRS_H */
