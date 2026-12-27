// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* The routes win_setup_routes() installs, with the IP Helper calls replaced:
 * no adapter or admin rights. */
#undef NDEBUG
#include <assert.h>
#include "platform_internal_win.h"

static MIB_IPFORWARD_ROW2 table[MAX_INSTALLED_ROUTES];
static int n_table;

static DWORD
fake_create(const MIB_IPFORWARD_ROW2 *row)
{
    assert(n_table < MAX_INSTALLED_ROUTES);
    table[n_table++] = *row;
    return NO_ERROR;
}

static DWORD
fake_delete(const MIB_IPFORWARD_ROW2 *row)
{
    for (int i = 0; i < n_table; i++) {
        if (memcmp(&table[i], row, sizeof(*row)) != 0) continue;
        table[i] = table[--n_table];
        return NO_ERROR;
    }
    return ERROR_NOT_FOUND;
}

#define CreateIpForwardEntry2 fake_create
#define DeleteIpForwardEntry2 fake_delete
#include "routing.c"

/* Only the split default on the TUN: a host route to the server would take
 * SSH and the like outside the tunnel (issue #671). */
static void
check(const char *server, int has_v6, int want)
{
    static platform_win_ctx_t p;
    memset(&p, 0, sizeof(p));
    p.tun.luid.Value = 42;
    p.has_v6 = has_v6;
    snprintf(p.server_ip_str, sizeof(p.server_ip_str), "%s", server);
    struct sockaddr_in *sin = (struct sockaddr_in *)&p.server_addr;
    struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&p.server_addr;
    if (inet_pton(AF_INET, server, &sin->sin_addr) == 1)
        sin->sin_family = AF_INET;
    else if (inet_pton(AF_INET6, server, &sin6->sin6_addr) == 1)
        sin6->sin6_family = AF_INET6;

    assert(win_setup_routes(&p) == 0);
    printf("server %s, tunnel IPv6 %d: %d routes\n", server, has_v6, n_table);
    assert(n_table == want);
    for (int i = 0; i < n_table; i++) {
        assert(table[i].InterfaceLuid.Value == 42);
        assert(table[i].DestinationPrefix.PrefixLength == 1);
    }

    win_cleanup_routes(&p);
    assert(n_table == 0);
    assert(!p.routing_configured && !p.routing6_configured);
}

int
main(void)
{
    WSADATA data;
    assert(WSAStartup(MAKEWORD(2, 2), &data) == 0);
    check("203.0.113.9", 0, 2);
    check("203.0.113.9", 1, 4);
    check("2001:db8::9", 1, 4);
    WSACleanup();
    puts("test_routing_win: OK");
    return 0;
}
