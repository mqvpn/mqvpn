// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * server_follow.c — before each reconnect: resolve the server name again,
 * hand the addresses to the library, and make the host side (kill switch,
 * path sockets) match the one it picked. Shared by Linux and macOS.
 */

#include "platform_internal.h"
#include "netmon_common.h"
#include "server_reresolve.h"
#include "log.h"

#include <string.h>

/* Make the platform use the address the library's next attempt goes to. */
static void
follow_server_addr(platform_ctx_t *p)
{
    struct sockaddr_storage next;
    socklen_t next_len;
    if (mqvpn_client_get_server_addr(p->client, &next, &next_len) != MQVPN_OK) return;

    char ip[INET6_ADDRSTRLEN], was[INET6_ADDRSTRLEN];
    mqvpn_sa_ntop(&next, ip, sizeof(ip));
    mqvpn_sa_ntop(&p->server_addr, was, sizeof(was));
    if (strcmp(ip, was) != 0) LOG_INF("server address: %s (was %s)", ip, was);
    p->server_addr = next;
    p->server_addrlen = next_len;
    snprintf(p->server_ip_str, sizeof(p->server_ip_str), "%s", ip);

    /* Both also make up for a step that failed before an earlier attempt. */
    if (killswitch_follow_server(p) < 0)
        LOG_WRN("the kill switch does not let %s through; the next attempt may fail", ip);
    netmon_paths_follow_family(p);
}

static void
on_resolved(const struct sockaddr_storage *addrs, int n, int gai_err, void *arg)
{
    platform_ctx_t *p = arg;
    p->reresolve = NULL;
    if (mqvpn_client_get_state(p->client) != MQVPN_STATE_RECONNECTING) return;

    if (n > 0)
        mqvpn_client_set_server_addrs(p->client, addrs, n);
    else
        LOG_WRN("could not resolve %s again (%s), using the addresses known so far",
                p->server_host, gai_err ? gai_strerror(gai_err) : "no answer");
    follow_server_addr(p);

    mqvpn_client_connect_ready(p->client);
    mqvpn_client_tick(p->client);
    schedule_next_tick(p);
}

void
platform_prepare_connect(void *user_ctx)
{
    platform_ctx_t *p = user_ctx;
    platform_server_follow_stop(p);
    if (!mqvpn_server_host_is_literal(p->server_host))
        p->reresolve =
            mqvpn_reresolve_start(p->eb, p->server_host, (uint16_t)p->server_port,
                                  MQVPN_RERESOLVE_TIMEOUT_MS, on_resolved, p);
    /* nothing to wait for: a literal, or out of memory */
    if (!p->reresolve) mqvpn_client_connect_ready(p->client);
}

int
platform_server_resolve(platform_ctx_t *p, const mqvpn_client_cfg_t *cfg,
                        struct sockaddr_storage *addrs)
{
    socklen_t lens[MQVPN_SERVER_ADDRS_MAX];
    int gai = 0;
    int n = mqvpn_server_resolve(cfg->server_addr, (uint16_t)cfg->server_port, addrs,
                                 lens, MQVPN_SERVER_ADDRS_MAX, &gai);
    if (n < 0) {
        LOG_ERR("could not resolve server address: %s%s%s", cfg->server_addr,
                gai ? ": " : "", gai ? gai_strerror(gai) : "");
        return -1;
    }
    snprintf(p->server_host, sizeof(p->server_host), "%s", cfg->server_addr);
    /* the library tries the first one first */
    p->server_addr = addrs[0];
    p->server_addrlen = lens[0];
    mqvpn_sa_ntop(&p->server_addr, p->server_ip_str, sizeof(p->server_ip_str));
    return n;
}

void
platform_server_follow_stop(platform_ctx_t *p)
{
    mqvpn_reresolve_cancel(p->reresolve);
    p->reresolve = NULL;
}
