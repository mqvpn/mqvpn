// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "server_follow.h"
#include "log.h"

#include <stdio.h>
#include <string.h>

#ifndef _WIN32
#  include <arpa/inet.h>
#endif

static void
ip_text(const struct sockaddr_storage *ss, char *buf, size_t len)
{
    const void *ip = ss->ss_family == AF_INET
                         ? (const void *)&((const struct sockaddr_in *)ss)->sin_addr
                         : (const void *)&((const struct sockaddr_in6 *)ss)->sin6_addr;
    if (!inet_ntop(ss->ss_family, ip, buf, len)) buf[0] = '\0';
}

/* Make the platform use the address the library's next attempt goes to. */
static void
follow(server_follow_t *f)
{
    struct sockaddr_storage next;
    socklen_t next_len;
    if (mqvpn_client_get_server_addr(f->client, &next, &next_len) != MQVPN_OK) return;

    char ip[INET6_ADDRSTRLEN];
    ip_text(&next, ip, sizeof(ip));
    if (strcmp(ip, f->ip) != 0) LOG_INF("server address: %s (was %s)", ip, f->ip);
    snprintf(f->ip, sizeof(f->ip), "%s", ip);
    f->ops->use_addr(f->pctx, &next, next_len, f->ip);
}

static void
on_resolved(const struct sockaddr_storage *addrs, int n, int gai_err, void *arg)
{
    server_follow_t *f = arg;
    f->reresolve = NULL;
    if (mqvpn_client_get_state(f->client) != MQVPN_STATE_RECONNECTING) return;

    if (n > 0)
        mqvpn_client_set_server_addrs(f->client, addrs, n);
    else
        LOG_WRN("could not resolve %s again (%s), using the addresses known so far",
                f->host, gai_err ? gai_strerror(gai_err) : "no answer");
    follow(f);

    mqvpn_client_connect_ready(f->client);
    f->ops->drive(f->pctx);
}

void
server_follow_prepare(server_follow_t *f, mqvpn_client_t *client)
{
    server_follow_stop(f);
    f->client = client;
    if (mqvpn_server_host_is_literal(f->host)) {
        mqvpn_client_connect_ready(client); /* the one address stays */
        return;
    }
    f->reresolve = mqvpn_reresolve_start(f->eb, f->host, f->port,
                                         MQVPN_RERESOLVE_TIMEOUT_MS, on_resolved, f);
    if (!f->reresolve) { /* out of memory */
        follow(f);
        mqvpn_client_connect_ready(client);
    }
}

int
server_follow_start(server_follow_t *f, struct event_base *eb,
                    const server_follow_ops_t *ops, void *pctx, const char *host,
                    uint16_t port, struct sockaddr_storage *addrs)
{
    socklen_t lens[MQVPN_SERVER_ADDRS_MAX];
    int gai = 0;
    int n = mqvpn_server_resolve(host, port, addrs, lens, MQVPN_SERVER_ADDRS_MAX, &gai);
    if (n < 0) {
        LOG_ERR("could not resolve server address: %s%s%s", host, gai ? ": " : "",
                gai ? gai_strerror(gai) : "");
        return -1;
    }
    memset(f, 0, sizeof(*f));
    f->eb = eb;
    f->ops = ops;
    f->pctx = pctx;
    f->port = port;
    snprintf(f->host, sizeof(f->host), "%s", host);
    /* the library tries the first one first */
    ip_text(&addrs[0], f->ip, sizeof(f->ip));
    ops->use_addr(pctx, &addrs[0], lens[0], f->ip);
    return n;
}

void
server_follow_stop(server_follow_t *f)
{
    mqvpn_reresolve_cancel(f->reresolve);
    f->reresolve = NULL;
}
