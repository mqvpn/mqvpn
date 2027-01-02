// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * server_follow.h — the address side of a connection attempt, the same on
 * every desktop OS: resolve the server name before each reconnect, give the
 * library the addresses, and have the platform follow the one it picks. What
 * following takes (kill switch, path sockets) is the platform's use_addr.
 * Event loop thread only.
 */
#ifndef MQVPN_SERVER_FOLLOW_H
#define MQVPN_SERVER_FOLLOW_H

#include "libmqvpn.h"
#include "server_reresolve.h"

#ifndef _WIN32
#  include <netinet/in.h> /* INET6_ADDRSTRLEN */
#endif

typedef struct {
    /* The next attempt goes to addr; ip is its text form. Called once at
     * session start, before there is a client, a path or a kill switch, and
     * then before each reconnect, whether or not the address changed. */
    void (*use_addr)(void *pctx, const struct sockaddr_storage *addr, socklen_t len,
                     const char *ip);
    /* Runs mqvpn_client_tick() and arms the timer for the next one. */
    void (*drive)(void *pctx);
} server_follow_ops_t;

/* One per session, embedded in the platform ctx; fields are private. */
typedef struct {
    struct event_base *eb;
    const server_follow_ops_t *ops;
    void *pctx;
    mqvpn_client_t *client;
    mqvpn_reresolve_t *reresolve; /* NULL = none running */
    char host[256];               /* as configured: a name or an IP literal */
    uint16_t port;
    char ip[INET6_ADDRSTRLEN]; /* the address in use, or the next attempt's */
} server_follow_t;

/* Session start: resolves host, blocking, into addrs (room for
 * MQVPN_SERVER_ADDRS_MAX) and calls use_addr with the first one. Returns how
 * many, or -1 (logged). */
int server_follow_start(server_follow_t *f, struct event_base *eb,
                        const server_follow_ops_t *ops, void *pctx, const char *host,
                        uint16_t port, struct sockaddr_storage *addrs);

/* The client's prepare_connect callback. Ends in mqvpn_client_connect_ready(),
 * now or once the name is resolved. */
void server_follow_prepare(server_follow_t *f, mqvpn_client_t *client);

/* Session end, before the event base goes: forgets a resolution still
 * running. Fine on a zeroed or stopped f. */
void server_follow_stop(server_follow_t *f);

#endif /* MQVPN_SERVER_FOLLOW_H */
