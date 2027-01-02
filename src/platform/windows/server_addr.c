// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * server_addr.c — what Windows does when the server's address changes
 * between connections. When that happens is common/server_follow.c.
 */

#ifdef _WIN32

#  include "platform_internal_win.h"
#  include "net_mon.h"
#  include "log.h"

#  include <stdio.h>

static void
use_addr(void *pctx, const struct sockaddr_storage *addr, socklen_t len, const char *ip)
{
    platform_win_ctx_t *p = pctx;
    p->server_addr = *addr;
    p->server_addrlen = len;
    snprintf(p->server_ip_str, sizeof(p->server_ip_str), "%s", ip);

    /* Both also make up for a step that failed before an earlier attempt. */
    if (win_killswitch_follow_server(p) < 0)
        LOG_WRN("the kill switch does not let %s through; the next attempt may fail", ip);
    netmon_paths_follow_family(p);
}

static void
drive(void *pctx)
{
    platform_win_ctx_t *p = pctx;
    mqvpn_client_tick(p->client);
    schedule_next_tick(p);
}

const server_follow_ops_t win_server_follow_ops = {use_addr, drive};

#endif /* _WIN32 */
