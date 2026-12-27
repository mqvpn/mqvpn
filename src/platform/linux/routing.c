// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * routing.c — Split tunnel routing for Linux
 *
 * Manages ip route commands for VPN split tunneling:
 *   - Pin the tunnel's own packets to the server via original gateway
 *   - Catch-all 0.0.0.0/1 + 128.0.0.0/1 via TUN
 *   - IPv6 catch-all ::/1 + 8000::/1 via TUN
 */

#include "platform_internal.h"
#include "log.h"
#include "helper_proc.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>

static int
run_ip_cmd(const char *const argv[])
{
    return helper_run(argv, HELPER_OPTS_DEFAULT);
}

static int
discover_route(const char *server_ip, sa_family_t af, char *gateway, size_t gw_len,
               char *iface, size_t if_len)
{
    int fds[2];
    if (pipe(fds) < 0) return -1;

    const char *const argv[] = {
        "ip", af == AF_INET6 ? "-6" : "-4", "route", "get", server_ip, NULL};
    pid_t pid = helper_spawn(argv, (helper_opts_t){.stdout_fd = fds[1]});
    close(fds[1]);
    if (pid < 0) {
        close(fds[0]);
        return -1;
    }

    /* Read until EOF (as Darwin's route_get_and_parse): a musl iproute2
     * (Alpine, OpenWrt) writes the two lines of `ip route get` with two
     * write()s, so one read() may return only the first. Closing the pipe
     * then makes ip exit with EPIPE, and the exit-status check below would
     * discard a complete answer. A full buffer before EOF is a failed
     * capture. */
    char out[1024];
    size_t used = 0;
    int read_failed = 0, overflowed = 0;
    for (;;) {
        if (used >= sizeof(out) - 1) {
            /* Buffer full — probe one more byte to distinguish "output
             * exactly fits" from truncation. */
            char probe;
            ssize_t r = read(fds[0], &probe, 1);
            if (r < 0) {
                if (errno == EINTR) continue;
                read_failed = 1;
            } else if (r > 0) {
                overflowed = 1;
            }
            break;
        }
        ssize_t r = read(fds[0], out + used, sizeof(out) - 1 - used);
        if (r < 0) {
            if (errno == EINTR) continue;
            read_failed = 1;
            break;
        }
        if (r == 0) break; /* EOF */
        used += (size_t)r;
    }
    close(fds[0]);

    if (helper_wait(pid) < 0 || read_failed || overflowed || used == 0) return -1;

    out[used] = '\0';
    gateway[0] = '\0';
    iface[0] = '\0';

    char *saveptr = NULL;
    for (char *tok = strtok_r(out, " \t\r\n", &saveptr); tok;
         tok = strtok_r(NULL, " \t\r\n", &saveptr)) {
        if (strcmp(tok, "via") == 0) {
            tok = strtok_r(NULL, " \t\r\n", &saveptr);
            if (tok) snprintf(gateway, gw_len, "%s", tok);
        } else if (strcmp(tok, "dev") == 0) {
            tok = strtok_r(NULL, " \t\r\n", &saveptr);
            if (tok) snprintf(iface, if_len, "%s", tok);
        }
    }
    return iface[0] ? 0 : -1;
}

/* ── Server pin ──
 *
 * A policy rule sends only UDP to the server's port, the tunnel's own
 * packets, to a table that holds the route via the original gateway. A plain
 * host route would also take everyone else's traffic to the server's address
 * (SSH, HTTPS) outside the tunnel, where the kill switch drops it.
 *
 * Bound path sockets would work with no pin at all. An unbound one needs it,
 * and so does strict rp_filter, which drops the server's replies when the
 * route back to it is the TUN. */
#define SERVER_PIN_TABLE "28017"
/* Just before the main table (32766), so the user's own rules still win. */
#define SERVER_PIN_PRIO "32765"

/* op: "replace" or "del"; table NULL = main. */
static int
server_pin_route(const platform_ctx_t *p, const char *op, const char *table)
{
    char host[INET6_ADDRSTRLEN + 5];
    snprintf(host, sizeof(host), "%s/%d", p->server_ip_str,
             mqvpn_sa_host_prefix(&p->server_addr));
    const char *const argv[] = {"ip",
                                p->server_addr.ss_family == AF_INET6 ? "-6" : "-4",
                                "route",
                                op,
                                host,
                                "via",
                                p->orig_gateway,
                                "dev",
                                p->orig_iface,
                                table ? "table" : NULL,
                                table,
                                NULL};
    return run_ip_cmd(argv);
}

/* op: "add" or "del"; any_port: "del" the rule for this server whatever its
 * port. */
static int
server_pin_rule(const platform_ctx_t *p, const char *op, int any_port, helper_opts_t opts)
{
    char host[INET6_ADDRSTRLEN + 5], port[8];
    snprintf(host, sizeof(host), "%s/%d", p->server_ip_str,
             mqvpn_sa_host_prefix(&p->server_addr));
    snprintf(port, sizeof(port), "%d", p->server_port);
    const char *const argv[] = {"ip",
                                p->server_addr.ss_family == AF_INET6 ? "-6" : "-4",
                                "rule",
                                op,
                                "priority",
                                SERVER_PIN_PRIO,
                                "to",
                                host,
                                "lookup",
                                SERVER_PIN_TABLE,
                                any_port ? NULL : "ipproto",
                                "udp",
                                "dport",
                                port,
                                NULL};
    return helper_run(argv, opts);
}

static int
server_pin_add(platform_ctx_t *p)
{
    if (server_pin_route(p, "replace", SERVER_PIN_TABLE) == 0) {
        /* A killed run leaves its rule, perhaps for another port, and `add`
         * refuses a duplicate. */
        (void)server_pin_rule(p, "del", 1,
                              (helper_opts_t){.stdout_fd = -1, .discard_output = 1});
        if (server_pin_rule(p, "add", 0, HELPER_OPTS_DEFAULT) == 0) {
            p->server_pin_rule = 1;
            return 0;
        }
        (void)server_pin_route(p, "del", SERVER_PIN_TABLE);
    }
    LOG_WRN("split tunnel: cannot add a policy rule for the server (needs iproute2 "
            "and kernel 4.17 or later); other traffic to it stays outside the tunnel");
    return server_pin_route(p, "replace", NULL);
}

static void
server_pin_delete(platform_ctx_t *p)
{
    if (p->orig_gateway[0] == '\0') return;
    if (p->server_pin_rule) {
        (void)server_pin_rule(p, "del", 0, HELPER_OPTS_DEFAULT);
        p->server_pin_rule = 0;
        (void)server_pin_route(p, "del", SERVER_PIN_TABLE);
    } else {
        (void)server_pin_route(p, "del", NULL);
    }
}

int
setup_routes(platform_ctx_t *p)
{
    sa_family_t af = p->server_addr.ss_family;
    mqvpn_sa_ntop(&p->server_addr, p->server_ip_str, sizeof(p->server_ip_str));

    if (discover_route(p->server_ip_str, af, p->orig_gateway, sizeof(p->orig_gateway),
                       p->orig_iface, sizeof(p->orig_iface)) < 0) {
        LOG_WRN("could not determine original iface for %s", p->server_ip_str);
        return -1;
    }

    if (p->orig_gateway[0] != '\0') {
        LOG_INF("split tunnel: server %s via %s dev %s", p->server_ip_str,
                p->orig_gateway, p->orig_iface);
        if (server_pin_add(p) < 0) {
            LOG_WRN("failed to pin server route");
            return -1;
        }
    } else {
        LOG_INF("split tunnel: server %s on-link dev %s", p->server_ip_str,
                p->orig_iface);
    }

    const char *const low[] = {"ip",  "route",     "replace", "0.0.0.0/1",
                               "dev", p->tun.name, NULL};
    const char *const high[] = {"ip",  "route",     "replace", "128.0.0.0/1",
                                "dev", p->tun.name, NULL};
    if (run_ip_cmd(low) < 0 || run_ip_cmd(high) < 0) {
        LOG_WRN("failed to set catch-all routes via %s", p->tun.name);
        const char *u1[] = {"ip", "route", "del", "0.0.0.0/1", "dev", p->tun.name, NULL};
        const char *u2[] = {"ip",  "route",     "del", "128.0.0.0/1",
                            "dev", p->tun.name, NULL};
        (void)run_ip_cmd(u1);
        (void)run_ip_cmd(u2);
        server_pin_delete(p);
        return -1;
    }
    p->routing_configured = 1;

    /* IPv6 catch-all routes */
    if (p->has_v6) {
        const char *v6l[] = {"ip",   "-6",  "route",     "replace",
                             "::/1", "dev", p->tun.name, NULL};
        const char *v6h[] = {"ip",       "-6",  "route",     "replace",
                             "8000::/1", "dev", p->tun.name, NULL};
        if (run_ip_cmd(v6l) == 0) {
            if (run_ip_cmd(v6h) == 0) {
                p->routing6_configured = 1;
                LOG_INF("IPv6 catch-all routes set via %s", p->tun.name);
            } else {
                /* Partial install must not outlive the failure: with
                 * routing6_configured still 0, cleanup_routes() skips the
                 * IPv6 deletes, so a ::/1 left behind here would keep
                 * routing half the v6 space into the TUN after disconnect. */
                const char *v6u[] = {"ip",   "-6",  "route",     "del",
                                     "::/1", "dev", p->tun.name, NULL};
                (void)run_ip_cmd(v6u);
                LOG_WRN("failed to set IPv6 catch-all routes (continuing IPv4-only)");
            }
        } else {
            LOG_WRN("failed to set IPv6 catch-all routes (continuing IPv4-only)");
        }
    }

    /* A host route to the server may already exist: the user's own, or left
     * by a killed run of an older version. Warn, and keep it. */
    if (p->server_pin_rule && (af == AF_INET || p->routing6_configured)) {
        char gw[INET6_ADDRSTRLEN], dev[IFNAMSIZ];
        if (discover_route(p->server_ip_str, af, gw, sizeof(gw), dev, sizeof(dev)) == 0 &&
            strcmp(dev, p->tun.name) != 0)
            LOG_WRN("other traffic to server %s stays outside the tunnel: it already "
                    "has a route via %s",
                    p->server_ip_str, dev);
    }
    return 0;
}

void
cleanup_routes(platform_ctx_t *p)
{
    if (!p->routing_configured) return;

    if (p->routing6_configured) {
        const char *d1[] = {"ip", "-6", "route", "del", "::/1", "dev", p->tun.name, NULL};
        const char *d2[] = {"ip",       "-6",  "route",     "del",
                            "8000::/1", "dev", p->tun.name, NULL};
        (void)run_ip_cmd(d1);
        (void)run_ip_cmd(d2);
        p->routing6_configured = 0;
    }

    const char *d3[] = {"ip", "route", "del", "0.0.0.0/1", "dev", p->tun.name, NULL};
    const char *d4[] = {"ip", "route", "del", "128.0.0.0/1", "dev", p->tun.name, NULL};
    (void)run_ip_cmd(d3);
    (void)run_ip_cmd(d4);

    server_pin_delete(p);
    p->routing_configured = 0;
    LOG_INF("split tunnel routes cleaned up");
}
