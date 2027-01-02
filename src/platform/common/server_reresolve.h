// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * server_reresolve.h — resolve the server name without blocking the event
 * loop: mqvpn_server_resolve() on a thread, its answer on the loop.
 */
#ifndef MQVPN_SERVER_RERESOLVE_H
#define MQVPN_SERVER_RERESOLVE_H

#include "server_resolve.h"

struct event_base;

#define MQVPN_RERESOLVE_TIMEOUT_MS 10000

typedef struct mqvpn_reresolve mqvpn_reresolve_t;

/* Runs once, on the loop. addrs[0..n) as mqvpn_server_resolve() gives them;
 * n < 1 when the name did not resolve: gai_err is getaddrinfo's error, or 0
 * when there was no answer in time or no thread to ask. */
typedef void (*mqvpn_reresolve_cb)(const struct sockaddr_storage *addrs, int n,
                                   int gai_err, void *arg);

/* Never calls cb before it returns; the request is gone once cb runs. NULL (out of
 * memory): cb will not run. */
mqvpn_reresolve_t *mqvpn_reresolve_start(struct event_base *eb, const char *host,
                                         uint16_t port, int timeout_ms,
                                         mqvpn_reresolve_cb cb, void *arg);

/* Forget a request whose cb has not run; NULL is fine. Does not wait for the
 * thread, whose late answer goes nowhere. */
void mqvpn_reresolve_cancel(mqvpn_reresolve_t *r);

#endif /* MQVPN_SERVER_RERESOLVE_H */
