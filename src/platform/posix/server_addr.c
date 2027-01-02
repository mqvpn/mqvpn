// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * server_addr.c — what Linux and macOS do when the server's address changes
 * between connections. When that happens is common/server_follow.c.
 */

#include "platform_internal.h"
#include "netmon_common.h"
#include "log.h"

#include <stdio.h>

static void
use_addr(void *pctx, const struct sockaddr_storage *addr, socklen_t len, const char *ip)
{
    platform_ctx_t *p = pctx;
    p->server_addr = *addr;
    p->server_addrlen = len;
    snprintf(p->server_ip_str, sizeof(p->server_ip_str), "%s", ip);

    /* Both also make up for a step that failed before an earlier attempt. */
    if (killswitch_follow_server(p) < 0)
        LOG_WRN("the kill switch does not let %s through; the next attempt may fail", ip);
    netmon_paths_follow_family(p);
}

static void
drive(void *pctx)
{
    platform_ctx_t *p = pctx;
    mqvpn_client_tick(p->client);
    schedule_next_tick(p);
}

const server_follow_ops_t platform_server_follow_ops = {use_addr, drive};
