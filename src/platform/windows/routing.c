// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * routing.c — Split-tunnel route management for Windows
 *
 * Uses IPHLPAPI (CreateIpForwardEntry2 / DeleteIpForwardEntry2) to
 * install VPN routes:
 *   - Route 0.0.0.0/1 + 128.0.0.0/1 through TUN (split default)
 *   - IPv6 ::/1 + 8000::/1 through TUN
 *
 * No host route to the server: it would take SSH and the like to that address
 * outside the tunnel. The path sockets do not need one, as each is bound to
 * its adapter (IP_UNICAST_IF / IPV6_UNICAST_IF) and Windows then uses that
 * adapter's own routes (wireguard-windows 0.3 did the same).
 */

#ifdef _WIN32

#  include "platform_internal_win.h"
#  include "log.h"

#  include <stdio.h>
#  include <string.h>

/* Helper: store a route entry for later cleanup */
static int
store_route(platform_win_ctx_t *p, const MIB_IPFORWARD_ROW2 *row)
{
    if (p->n_installed_routes >= MAX_INSTALLED_ROUTES) {
        LOG_WRN("routing: too many routes to track");
        return -1;
    }
    p->installed_routes[p->n_installed_routes++] = *row;
    return 0;
}

/* Helper: add a single on-link IPv4 route */
static int
add_route4(platform_win_ctx_t *p, const char *dst, int prefix, const NET_LUID *luid,
           ULONG metric)
{
    MIB_IPFORWARD_ROW2 row;
    InitializeIpForwardEntry(&row);

    row.InterfaceLuid = *luid;
    row.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
    inet_pton(AF_INET, dst, &row.DestinationPrefix.Prefix.Ipv4.sin_addr);
    row.DestinationPrefix.PrefixLength = (UINT8)prefix;

    row.Metric = metric;
    row.Protocol = MIB_IPPROTO_NETMGMT;

    DWORD err = CreateIpForwardEntry2(&row);
    if (err != NO_ERROR && err != ERROR_OBJECT_ALREADY_EXISTS) {
        LOG_ERR("CreateIpForwardEntry2(%s/%d): error %lu", dst, prefix, err);
        return -1;
    }

    store_route(p, &row);
    return 0;
}

/* Helper: add a single on-link IPv6 route */
static int
add_route6(platform_win_ctx_t *p, const char *dst, int prefix, const NET_LUID *luid,
           ULONG metric)
{
    MIB_IPFORWARD_ROW2 row;
    InitializeIpForwardEntry(&row);

    row.InterfaceLuid = *luid;
    row.DestinationPrefix.Prefix.Ipv6.sin6_family = AF_INET6;
    inet_pton(AF_INET6, dst, &row.DestinationPrefix.Prefix.Ipv6.sin6_addr);
    row.DestinationPrefix.PrefixLength = (UINT8)prefix;

    row.Metric = metric;
    row.Protocol = MIB_IPPROTO_NETMGMT;

    DWORD err = CreateIpForwardEntry2(&row);
    if (err != NO_ERROR && err != ERROR_OBJECT_ALREADY_EXISTS) {
        LOG_ERR("CreateIpForwardEntry2(%s/%d v6): error %lu", dst, prefix, err);
        return -1;
    }

    store_route(p, &row);
    return 0;
}

int
win_setup_routes(platform_win_ctx_t *p)
{
    if (p->routing_configured) return 0;

    p->n_installed_routes = 0;

    /*
     * 1. Route all traffic through TUN (split default).
     */
    if (add_route4(p, "0.0.0.0", 1, &p->tun.luid, 5) < 0) return -1;
    if (add_route4(p, "128.0.0.0", 1, &p->tun.luid, 5) < 0) return -1;

    p->routing_configured = 1;
    LOG_INF("routes configured (split default)");

    /*
     * 2. IPv6 routes if available.
     */
    if (p->has_v6) {
        if (add_route6(p, "::", 1, &p->tun.luid, 5) == 0 &&
            add_route6(p, "8000::", 1, &p->tun.luid, 5) == 0) {
            p->routing6_configured = 1;
            LOG_INF("IPv6 routes configured");
        }
    }

    return 0;
}

void
win_cleanup_routes(platform_win_ctx_t *p)
{
    for (int i = 0; i < p->n_installed_routes; i++) {
        DWORD err = DeleteIpForwardEntry2(&p->installed_routes[i]);
        if (err != NO_ERROR && err != ERROR_NOT_FOUND)
            LOG_WRN("DeleteIpForwardEntry2 [%d]: error %lu", i, err);
    }

    if (p->n_installed_routes > 0)
        LOG_INF("routes cleaned up (%d entries)", p->n_installed_routes);

    p->n_installed_routes = 0;
    p->routing_configured = 0;
    p->routing6_configured = 0;
}

#endif /* _WIN32 */
