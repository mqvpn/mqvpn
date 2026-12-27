// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * routing.c — Split tunnel routing for Darwin
 *
 * route(8) counterpart of linux/routing.c:
 *   - Pin server route per path interface (RTF_IFSCOPE), and via the
 *     original gateway only when a path socket needs it
 *   - Catch-all 0.0.0.0/1 + 128.0.0.0/1 via TUN
 *   - IPv6 catch-all ::/1 + 8000::/1 via TUN
 */

#include "platform_internal.h"
#include "log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <sys/wait.h>

static int
run_route_cmd(const char *const argv[])
{
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        /* SIG_IGN for SIGPIPE survives exec on purpose: at shutdown stdout
         * may be a dead pipe (`| tee`), and route must get EPIPE rather than
         * die mid-cleanup. */
        execvp("route", (char *const *)argv);
        _exit(127);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0)
        if (errno != EINTR) return -1;
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

/* `route -n get [-inet6] <dest>` output parsing.
 *
 * Verified on macOS 26.5 (arm64): indented "key: value" lines, then a
 * metrics table without colons (skipped), e.g.:
 *
 *      route to: 160.251.143.149
 *   destination: default
 *          mask: default
 *       gateway: 192.168.1.1
 *     interface: en0
 *         flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
 *      recvpipe  sendpipe  ...
 *             0         0  ...
 *
 * (tests/test_route_parse_darwin.c case (a)).
 *
 * With `-n` a usable gateway is always an IP literal. Anything else
 * ("link#N", an lladdr MAC) means on-link, and `gateway` is left empty.
 * Not yet checked on hardware: real on-link outputs and zoned v6 gateways.
 *
 * Input past 1023 bytes is truncated (route_get_and_parse never passes
 * more).
 */
int
mqvpn_parse_route_get_output(const char *out, char *gateway, size_t gw_len, char *iface,
                             size_t if_len)
{
    gateway[0] = '\0';
    iface[0] = '\0';

    char buf[1024];
    snprintf(buf, sizeof(buf), "%s", out);

    char *saveptr = NULL;
    for (char *line = strtok_r(buf, "\r\n", &saveptr); line;
         line = strtok_r(NULL, "\r\n", &saveptr)) {
        char *colon = strchr(line, ':');
        if (!colon) continue;
        *colon = '\0';

        char *key = line;
        while (*key == ' ' || *key == '\t')
            key++;
        size_t klen = strlen(key);
        while (klen > 0 && (key[klen - 1] == ' ' || key[klen - 1] == '\t'))
            key[--klen] = '\0';

        char *value = colon + 1;
        while (*value == ' ' || *value == '\t')
            value++;
        size_t vlen = strlen(value);
        while (vlen > 0 && (value[vlen - 1] == ' ' || value[vlen - 1] == '\t'))
            value[--vlen] = '\0';

        if (strcmp(key, "gateway") == 0) {
            /* Test "fe80::1%en0" without the zone (inet_pton rejects it),
             * but keep the zoned value: route(8) accepts it. */
            const char *zone = strchr(value, '%');
            size_t ip_len = zone ? (size_t)(zone - value) : strlen(value);
            char ip_part[INET6_ADDRSTRLEN];
            if (ip_len > 0 && ip_len < sizeof(ip_part)) {
                memcpy(ip_part, value, ip_len);
                ip_part[ip_len] = '\0';
                unsigned char scratch[sizeof(struct in6_addr)];
                if (inet_pton(AF_INET, ip_part, scratch) == 1 ||
                    inet_pton(AF_INET6, ip_part, scratch) == 1)
                    snprintf(gateway, gw_len, "%s", value);
            }
        } else if (strcmp(key, "interface") == 0) {
            snprintf(iface, if_len, "%s", value);
        }
    }
    return iface[0] ? 0 : -1;
}

/* Runs a route command and captures what it writes to target_fd (stdout or
 * stderr) in out, NUL-terminated. Returns -1 if it fails or out is too small. */
static int
run_route_capture(const char *const argv[], int target_fd, char *out, size_t out_len)
{
    int fds[2];
    if (pipe(fds) < 0) return -1;

    pid_t pid = fork();
    if (pid < 0) {
        close(fds[0]);
        close(fds[1]);
        return -1;
    }

    if (pid == 0) {
        close(fds[0]);
        if (dup2(fds[1], target_fd) < 0) _exit(127);
        close(fds[1]);
        /* SIGPIPE stays SIG_IGN (inherited) — see run_route_cmd. */
        execvp("route", (char *const *)argv);
        _exit(127);
    }

    close(fds[1]);

    /* Read to EOF and fail on overflow: a truncated capture can lose the
     * "gateway:" or "interface:" line. */
    size_t used = 0;
    int read_failed = 0, overflowed = 0;
    for (;;) {
        if (used >= out_len - 1) {
            /* Buffer full: probe one byte to tell "exact fit" from overflow. */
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
        ssize_t r = read(fds[0], out + used, out_len - 1 - used);
        if (r < 0) {
            if (errno == EINTR) continue;
            read_failed = 1;
            break;
        }
        if (r == 0) break; /* EOF */
        used += (size_t)r;
    }
    close(fds[0]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0)
        if (errno != EINTR) return -1;
    out[used] = '\0';
    if (read_failed || overflowed || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
        return -1;
    return 0;
}

/* Run a `route -n get ...` command and parse its stdout into gateway/iface. */
static int
route_get_and_parse(const char *const argv[], char *gateway, size_t gw_len, char *iface,
                    size_t if_len)
{
    char out[1024];
    if (run_route_capture(argv, STDOUT_FILENO, out, sizeof(out)) < 0) return -1;
    return mqvpn_parse_route_get_output(out, gateway, gw_len, iface, if_len);
}

static int
discover_route(const char *server_ip, sa_family_t af, char *gateway, size_t gw_len,
               char *iface, size_t if_len)
{
    const char *const a4[] = {"route", "-n", "get", server_ip, NULL};
    const char *const a6[] = {"route", "-n", "get", "-inet6", server_ip, NULL};
    return route_get_and_parse((af == AF_INET6) ? a6 : a4, gateway, gw_len, iface,
                               if_len);
}

/* ── Per-interface scoped server pins (multipath) ──
 *
 * Without a pin the server resolves through the utun catch-all, and xnu's
 * scoped lookup for an IP_BOUND_IF socket rejects that route without
 * falling back to the interface's own default: every send fails
 * ENETUNREACH and the path never validates (seen on macOS 26.5).
 *
 * So every path interface gets its own RTF_IFSCOPE host route to the
 * server. The kernel flushes it with the interface; route_mon.c's pre-readd
 * and pre-reactivate adapters put it back.
 *
 * Only sockets bound to the interface use a scoped route. An unscoped pin
 * also takes everyone else's traffic to the server's address (SSH, HTTPS)
 * outside the tunnel, where the kill switch drops it, so setup_routes adds
 * one only for a path that cannot do without. */

/* Gateway of ifname's own (scoped) default route, via
 * `route -n get [-inet6] -ifscope <if> default`. Empty gateway = on-link
 * upstream (link#N / lladdr rendering, same filter as discover_route).
 * Returns 0 on success, -1 if the interface has no default route. */
static int
discover_scoped_gateway(const char *ifname, sa_family_t af, char *gateway, size_t gw_len)
{
    char gw_iface[IFNAMSIZ];
    const char *const a4[] = {"route", "-n", "get", "-ifscope", ifname, "default", NULL};
    const char *const a6[] = {"route",    "-n",   "get",     "-inet6",
                              "-ifscope", ifname, "default", NULL};
    if (route_get_and_parse((af == AF_INET6) ? a6 : a4, gateway, gw_len, gw_iface,
                            sizeof(gw_iface)) < 0)
        return -1;
    /* A scoped default get answers for exactly this interface; a reply
     * naming another iface means there is no usable default via ifname. */
    if (strcmp(gw_iface, ifname) != 0) return -1;
    return 0;
}

/* route(8) exits 0 even when the kernel refuses the command (Apple's
 * network_cmds route.c): only the error it prints tells. */
static int
scoped_pin_cmd(const char *const argv[], char *err, size_t err_len)
{
    int rc = run_route_capture(argv, STDERR_FILENO, err, err_len);
    err[strcspn(err, "\r\n")] = '\0';
    return (rc < 0 || strstr(err, "writing to routing socket")) ? -1 : 0;
}

int
darwin_scoped_server_pin(platform_ctx_t *p, const char *ifname)
{
    sa_family_t af = p->server_addr.ss_family;
    char host_cidr[INET6_ADDRSTRLEN + 5];
    snprintf(host_cidr, sizeof(host_cidr), "%s/%d", p->server_ip_str,
             mqvpn_sa_host_prefix(&p->server_addr));

    char gw[INET6_ADDRSTRLEN];
    if (discover_scoped_gateway(ifname, af, gw, sizeof(gw)) < 0) {
        LOG_WRN("scoped server pin: no default route via %s", ifname);
        return -1;
    }

    /* add, then change: see setup_routes. */
    const char *argv[10];
    int n = 0;
    argv[n++] = "route";
    argv[n++] = "-n";
    argv[n++] = "add";
    if (af == AF_INET6) argv[n++] = "-inet6";
    argv[n++] = "-ifscope";
    argv[n++] = ifname;
    argv[n++] = host_cidr;
    if (gw[0] != '\0') {
        argv[n++] = gw;
    } else {
        /* On-link upstream: pin via the interface itself. */
        argv[n++] = "-interface";
        argv[n++] = ifname;
    }
    argv[n] = NULL;

    char err[256] = "";
    int ok = (scoped_pin_cmd(argv, err, sizeof(err)) == 0);
    if (!ok) {
        argv[2] = "change";
        ok = (scoped_pin_cmd(argv, err, sizeof(err)) == 0);
    }
    if (!ok) {
        LOG_WRN("scoped server pin for %s failed: %s", ifname, err);
        return -1;
    }
    for (int i = 0; i < p->n_paths; i++)
        if (strcmp(p->paths[i].iface, ifname) == 0) p->paths[i].server_pin_scoped = 1;
    LOG_INF("scoped server pin: %s via %s dev %s", p->server_ip_str,
            gw[0] ? gw : "on-link", ifname);
    return 0;
}

/* Best effort: a pin already flushed with its interface just fails. */
static void
scoped_server_pin_delete(platform_ctx_t *p, const char *ifname)
{
    sa_family_t af = p->server_addr.ss_family;
    char host_cidr[INET6_ADDRSTRLEN + 5];
    snprintf(host_cidr, sizeof(host_cidr), "%s/%d", p->server_ip_str,
             mqvpn_sa_host_prefix(&p->server_addr));

    const char *argv[8];
    int n = 0;
    argv[n++] = "route";
    argv[n++] = "-n";
    argv[n++] = "delete";
    if (af == AF_INET6) argv[n++] = "-inet6";
    argv[n++] = "-ifscope";
    argv[n++] = ifname;
    argv[n++] = host_cidr;
    argv[n] = NULL;
    (void)run_route_cmd(argv);
}

/* Adds the scoped pin of every path interface. One without upstream yet gets
 * it at re-add/reactivate. Returns 1 if a path still needs the unscoped pin:
 * its socket is not bound to an interface, or its scoped pin failed on
 * orig_iface, the one interface the unscoped pin works for. */
static int
scoped_server_pins_add(platform_ctx_t *p)
{
    int need_unscoped = 0;
    for (int i = 0; i < p->n_paths; i++) {
        const char *ifname = p->paths[i].iface;
        if (ifname[0] == '\0' || (darwin_scoped_server_pin(p, ifname) < 0 &&
                                  strcmp(ifname, p->orig_iface) == 0))
            need_unscoped = 1;
    }
    return need_unscoped;
}

/* Removes the server pins mqvpn added or took over with `change`, and only
 * those: a path interface can have a scoped route of the user's own. */
static void
server_pins_delete(platform_ctx_t *p)
{
    for (int i = 0; i < p->n_paths; i++) {
        if (!p->paths[i].server_pin_scoped) continue;
        scoped_server_pin_delete(p, p->paths[i].iface);
        p->paths[i].server_pin_scoped = 0;
    }

    if (!p->server_pin_unscoped) return;
    char hc[INET6_ADDRSTRLEN + 5];
    snprintf(hc, sizeof(hc), "%s/%d", p->server_ip_str,
             mqvpn_sa_host_prefix(&p->server_addr));
    if (p->server_addr.ss_family == AF_INET6) {
        const char *d6[] = {"route", "-n", "delete", "-inet6", hc, p->orig_gateway, NULL};
        (void)run_route_cmd(d6);
    } else {
        const char *d4[] = {"route", "-n", "delete", hc, p->orig_gateway, NULL};
        (void)run_route_cmd(d4);
    }
    p->server_pin_unscoped = 0;
}

int
setup_routes(platform_ctx_t *p)
{
    sa_family_t af = p->server_addr.ss_family;
    int prefix = mqvpn_sa_host_prefix(&p->server_addr);
    mqvpn_sa_ntop(&p->server_addr, p->server_ip_str, sizeof(p->server_ip_str));

    if (discover_route(p->server_ip_str, af, p->orig_gateway, sizeof(p->orig_gateway),
                       p->orig_iface, sizeof(p->orig_iface)) < 0) {
        LOG_WRN("could not determine original iface for %s", p->server_ip_str);
        return -1;
    }

    char host_cidr[INET6_ADDRSTRLEN + 5];
    snprintf(host_cidr, sizeof(host_cidr), "%s/%d", p->server_ip_str, prefix);

    /* Before the catch-alls, which would cut off a path without its pin. */
    int need_unscoped = scoped_server_pins_add(p);

    if (p->orig_gateway[0] == '\0') {
        LOG_INF("split tunnel: server %s on-link dev %s", p->server_ip_str,
                p->orig_iface);
    } else if (need_unscoped) {
        LOG_INF("split tunnel: server %s via %s dev %s", p->server_ip_str,
                p->orig_gateway, p->orig_iface);

        /* route(8) has no `replace`: add, and on any failure try `change`
         * (a bad gateway fails both). UNVERIFIED on real macOS. */
        int pin_ok;
        if (af == AF_INET6) {
            const char *const add6[] = {"route",         "-n", "add", "-inet6", host_cidr,
                                        p->orig_gateway, NULL};
            const char *const chg6[] = {
                "route", "-n", "change", "-inet6", host_cidr, p->orig_gateway, NULL};
            pin_ok = (run_route_cmd(add6) == 0) || (run_route_cmd(chg6) == 0);
        } else {
            const char *const add4[] = {"route",         "-n", "add", host_cidr,
                                        p->orig_gateway, NULL};
            const char *const chg4[] = {"route",         "-n", "change", host_cidr,
                                        p->orig_gateway, NULL};
            pin_ok = (run_route_cmd(add4) == 0) || (run_route_cmd(chg4) == 0);
        }
        if (!pin_ok) {
            LOG_WRN("failed to pin server route");
            server_pins_delete(p);
            return -1;
        }
        p->server_pin_unscoped = 1;
    }

    /* `-interface` catch-all routes on a utun point-to-point interface are
     * UNVERIFIED on real macOS hardware. */
    const char *const low[] = {"route",     "-n",         "add",       "-net",
                               "0.0.0.0/1", "-interface", p->tun.name, NULL};
    const char *const high[] = {"route",       "-n",         "add",       "-net",
                                "128.0.0.0/1", "-interface", p->tun.name, NULL};
    if (run_route_cmd(low) < 0 || run_route_cmd(high) < 0) {
        LOG_WRN("failed to set catch-all routes via %s", p->tun.name);
        const char *u1[] = {"route",     "-n",         "delete",    "-net",
                            "0.0.0.0/1", "-interface", p->tun.name, NULL};
        const char *u2[] = {"route",       "-n",         "delete",    "-net",
                            "128.0.0.0/1", "-interface", p->tun.name, NULL};
        (void)run_route_cmd(u1);
        (void)run_route_cmd(u2);
        server_pins_delete(p);
        return -1;
    }
    p->routing_configured = 1;

    /* IPv6 catch-all routes */
    if (p->has_v6) {
        const char *v6l[] = {"route", "-n",         "add",       "-inet6",
                             "::/1",  "-interface", p->tun.name, NULL};
        const char *v6h[] = {"route",    "-n",         "add",       "-inet6",
                             "8000::/1", "-interface", p->tun.name, NULL};
        if (run_route_cmd(v6l) == 0) {
            if (run_route_cmd(v6h) == 0) {
                p->routing6_configured = 1;
                LOG_INF("IPv6 catch-all routes set via %s", p->tun.name);
            } else {
                /* cleanup_routes() skips v6 while routing6_configured is
                 * 0, so remove the ::/1 now. */
                const char *v6u[] = {"route", "-n",         "delete",    "-inet6",
                                     "::/1",  "-interface", p->tun.name, NULL};
                (void)run_route_cmd(v6u);
                LOG_WRN("failed to set IPv6 catch-all routes (continuing IPv4-only)");
            }
        } else {
            LOG_WRN("failed to set IPv6 catch-all routes (continuing IPv4-only)");
        }
    }

    /* A host route to the server may already exist: the user's own, or left
     * by a killed run. mqvpn cannot tell which, so it warns and keeps it. */
    if (p->orig_gateway[0] != '\0' && !p->server_pin_unscoped &&
        (af == AF_INET || p->routing6_configured)) {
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
        const char *d1[] = {"route", "-n",         "delete",    "-inet6",
                            "::/1",  "-interface", p->tun.name, NULL};
        const char *d2[] = {"route",    "-n",         "delete",    "-inet6",
                            "8000::/1", "-interface", p->tun.name, NULL};
        (void)run_route_cmd(d1);
        (void)run_route_cmd(d2);
        p->routing6_configured = 0;
    }

    const char *d3[] = {"route",     "-n",         "delete",    "-net",
                        "0.0.0.0/1", "-interface", p->tun.name, NULL};
    const char *d4[] = {"route",       "-n",         "delete",    "-net",
                        "128.0.0.0/1", "-interface", p->tun.name, NULL};
    (void)run_route_cmd(d3);
    (void)run_route_cmd(d4);

    server_pins_delete(p);
    p->routing_configured = 0;
    LOG_INF("split tunnel routes cleaned up");
}
