// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * killswitch.c — pf anchor kill switch for Darwin, twin of
 * linux/killswitch.c (iptables).
 *
 * Blocks all outbound traffic outside the VPN tunnel via a pf anchor
 * ("com.apple/250.mqvpn") loaded through `pfctl -a <anchor> -f -`. The
 * policy is the one linux/killswitch.c installs, in both inet and inet6:
 * allow lo0, the tunnel, UDP to the server (the server's address family
 * only) and, in inet6, the ICMPv6 the link needs; drop the rest. IPv6 is
 * blocked whether or not the tunnel carries it, so a host with native IPv6
 * cannot route around an IPv4-only tunnel.
 *
 * Verified on macOS 26.5 (arm64), except the inet6 rules:
 *   1. The stock /etc/pf.conf evaluates anchors under "com.apple/", and
 *      rules loaded into ours do block traffic.
 *   2. `pfctl -E` prints "Token : <N>" on stderr; tokens are 19-20 digits,
 *      within ks_pf_token[24].
 *   3. `pfctl -X <token>` releases exactly our enable reference. Without a
 *      token (e.g. after kill -9) the reference leaks, which is harmless
 *      once the anchor is flushed.
 *
 * The anchor lives in the kernel and outlives a crash (fail-closed, like
 * the Linux iptables rules). kill_switch_flush_stale_anchor() removes it at
 * startup (restore_stale_host_state in platform_darwin.c).
 */

#include "platform_internal.h"
#include "log.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>

#define MQVPN_PF_ANCHOR "com.apple/250.mqvpn"

/* Without neighbour discovery the host cannot reach its IPv6 router or an
 * on-link server at all: router solicitation, neighbour solicitation and
 * advertisement, and the MLD reports a snooping switch needs before it
 * delivers solicitations to us (RFC 4890 section 4.4.1). The same types as
 * linux/killswitch.c. */
static const int KS_ICMP6_LINK[] = {133, 135, 136, 131, 143};

/* ------------------------------------------------------------------ */
/* exec helpers (like routing.c's, for pfctl)                          */
/* ------------------------------------------------------------------ */

static int
run_pfctl(const char *const argv[])
{
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        /* SIG_IGN for SIGPIPE survives exec on purpose: at shutdown stderr
         * may be a dead pipe, and pfctl writes its ALTQ banner there before
         * acting. Killed by SIGPIPE, it would leave the anchor loaded. */
        execvp("pfctl", (char *const *)argv);
        _exit(127);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0)
        if (errno != EINTR) return -1;
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

/* Pipes `text` into the child's stdin (for `pfctl -a <anchor> -f -`). */
static int
run_pfctl_stdin(const char *const argv[], const char *text)
{
    int fds[2];
    if (pipe(fds) < 0) return -1;

    /* A child that exits before reading (exec failure, not root) would raise
     * SIGPIPE on our write. The process ignores SIGPIPE already; this keeps
     * the helper safe without relying on that. */
    if (fcntl(fds[1], F_SETNOSIGPIPE, 1) < 0) {
        close(fds[0]);
        close(fds[1]);
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(fds[0]);
        close(fds[1]);
        return -1;
    }

    if (pid == 0) {
        close(fds[1]);
        if (dup2(fds[0], STDIN_FILENO) < 0) _exit(127);
        close(fds[0]);
        /* SIGPIPE stays SIG_IGN (inherited) — see run_pfctl. */
        execvp("pfctl", (char *const *)argv);
        _exit(127);
    }

    close(fds[0]);

    size_t len = strlen(text);
    size_t off = 0;
    int write_failed = 0;
    while (off < len) {
        ssize_t w = write(fds[1], text + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            /* EPIPE or other error: fail after reaping the child. */
            write_failed = 1;
            break;
        }
        off += (size_t)w;
    }
    close(fds[1]); /* EOF for the child */

    int status = 0;
    while (waitpid(pid, &status, 0) < 0)
        if (errno != EINTR) return -1;

    if (write_failed) return -1;
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

/* Runs argv and captures stdout and stderr together (the `pfctl -E` token
 * is on stderr). A full buffer just stops the read: a truncated capture
 * loses only the token, which setup_killswitch tolerates. */
static int
run_pfctl_capture(const char *const argv[], char *out, size_t outlen)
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
        if (dup2(fds[1], STDOUT_FILENO) < 0) _exit(127);
        if (dup2(fds[1], STDERR_FILENO) < 0) _exit(127);
        close(fds[1]);
        /* SIGPIPE stays SIG_IGN (inherited) — see run_pfctl. */
        execvp("pfctl", (char *const *)argv);
        _exit(127);
    }

    close(fds[1]);

    size_t used = 0;
    int read_failed = 0;
    for (;;) {
        if (used >= outlen - 1)
            break; /* stop before overflowing `out`; see comment above */
        ssize_t r = read(fds[0], out + used, outlen - 1 - used);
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

    if (read_failed) return -1;
    out[used] = '\0';
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

/* ------------------------------------------------------------------ */
/* rule text builder                                                    */
/* ------------------------------------------------------------------ */

/* Builds the anchor's ruleset. With `quick` the first match wins, so each
 * family's passes precede its block. Per family: lo0, tun, server, block;
 * the server pass only in the server's family, the inet6 tun pass only
 * with `has_v6`, plus the ICMPv6 in KS_ICMP6_LINK. `to <ip>` with no mask
 * matches that host only. Returns -1 if `buf` is too small (the longest
 * ruleset is about 600 bytes).
 */
static int
build_pf_rules(const platform_ctx_t *p, char *buf, size_t buflen)
{
    int is_v6 = (p->server_addr.ss_family == AF_INET6);
    size_t off = 0;
    int n;

    /* An empty host makes the server pass match ANY destination. */
    if (p->server_ip_str[0] == '\0') {
        LOG_ERR("kill switch: server IP string is empty; refusing to emit a "
                "match-any pass rule");
        return -1;
    }

#define APPEND(...)                                         \
    do {                                                    \
        n = snprintf(buf + off, buflen - off, __VA_ARGS__); \
        if (n < 0 || (size_t)n >= buflen - off) return -1;  \
        off += (size_t)n;                                   \
    } while (0)

    /* lo0 `no state`: a local server's SYN-ACK also goes out on lo0, where
     * pf's default `flags S/SA keep state` matches neither it nor its
     * connection's state, and the block below would drop it. */
    APPEND("pass out quick on lo0 inet all no state\n");
    APPEND("pass out quick on %s inet\n", p->tun.name);
    if (!is_v6)
        APPEND("pass out quick inet proto udp to %s port = %d\n", p->server_ip_str,
               p->server_port);
    APPEND("block drop out quick inet\n");

    APPEND("pass out quick on lo0 inet6 all no state\n");
    if (p->has_v6) APPEND("pass out quick on %s inet6\n", p->tun.name);
    if (is_v6)
        APPEND("pass out quick inet6 proto udp to %s port = %d\n", p->server_ip_str,
               p->server_port);
    for (size_t i = 0; i < sizeof(KS_ICMP6_LINK) / sizeof(*KS_ICMP6_LINK); i++)
        APPEND("pass out quick inet6 proto ipv6-icmp all icmp6-type %d\n",
               KS_ICMP6_LINK[i]);
    APPEND("block drop out quick inet6\n");

#undef APPEND
    return 0;
}

/* ------------------------------------------------------------------ */
/* public API                                                           */
/* ------------------------------------------------------------------ */

int
setup_killswitch(platform_ctx_t *p)
{
    if (!p->killswitch_enabled) return 0;

    char rules[1024];
    if (build_pf_rules(p, rules, sizeof(rules)) < 0) {
        LOG_WRN("failed to build pf kill switch rule text");
        return -1;
    }

    /* Still loaded from before a reconnect (see cb_state_changed in
     * platform_darwin.c): the new tunnel can have another utun name, so
     * replace the rules. `-f -` swaps the anchor's ruleset in one step, and
     * pf stays enabled under the token already held. */
    if (p->killswitch_active) {
        const char *reload_argv[] = {"pfctl", "-a", MQVPN_PF_ANCHOR, "-f", "-", NULL};
        if (run_pfctl_stdin(reload_argv, rules) < 0) {
            LOG_WRN("failed to reload pf kill switch rules into anchor %s",
                    MQVPN_PF_ANCHOR);
            return -1;
        }
        p->ks_server = p->server_addr;
        LOG_INF("kill switch rules reloaded for %s", p->tun.name);
        return 0;
    }

    /* `-f -` replaces the ruleset atomically, but a -1 here does not prove
     * nothing loaded (e.g. a partial write that still parsed). Mark active
     * on any failure so cleanup_killswitch flushes the anchor. */
    p->ks_pf_token[0] = '\0'; /* before the failure path below can reach cleanup */
    const char *load_argv[] = {"pfctl", "-a", MQVPN_PF_ANCHOR, "-f", "-", NULL};
    if (run_pfctl_stdin(load_argv, rules) < 0) {
        LOG_WRN("failed to load pf kill switch rules into anchor %s", MQVPN_PF_ANCHOR);
        p->killswitch_active = 1;
        cleanup_killswitch(p);
        return -1;
    }

    /* The anchor is loaded: set killswitch_active before cleanup_killswitch
     * on any failure below, or the cleanup would skip the flush. */
    char cap[256];
    const char *enable_argv[] = {"pfctl", "-E", NULL};
    if (run_pfctl_capture(enable_argv, cap, sizeof(cap)) < 0) {
        LOG_WRN("failed to enable pf (pfctl -E)");
        p->killswitch_active = 1;
        cleanup_killswitch(p);
        return -1;
    }

    /* Strict match on "Token : " (item 2, file header); any other format
     * takes the non-fatal empty-token path. */
    const char *tok = strstr(cap, "Token : ");
    if (tok) {
        tok += strlen("Token : ");
        size_t toklen = strlen(tok);
        size_t i = 0;
        while (i < toklen && i < sizeof(p->ks_pf_token) - 1 && tok[i] >= '0' &&
               tok[i] <= '9') {
            p->ks_pf_token[i] = tok[i];
            i++;
        }
        p->ks_pf_token[i] = '\0';
        /* Truncated token: drop it, since `pfctl -X` with a wrong token
         * could release someone else's reference. */
        if (i == sizeof(p->ks_pf_token) - 1 && i < toklen && tok[i] >= '0' &&
            tok[i] <= '9')
            p->ks_pf_token[0] = '\0';
    }
    if (p->ks_pf_token[0] == '\0') {
        /* Non-fatal: the kill switch is active; only cleanup loses the
         * token (see cleanup_killswitch). */
        LOG_WRN("pfctl -E enabled pf but no reference token could be parsed from its "
                "output; kill switch remains active with an empty token");
    }

    p->killswitch_active = 1;
    p->ks_server = p->server_addr;
    LOG_INF("kill switch enabled (pf anchor %s)", MQVPN_PF_ANCHOR);
    return 0;
}

int
killswitch_follow_server(platform_ctx_t *p)
{
    if (!p->killswitch_active || mqvpn_sa_same_ip(&p->ks_server, &p->server_addr))
        return 0;
    return setup_killswitch(p); /* active: swaps the ruleset in one step */
}

void
cleanup_killswitch(platform_ctx_t *p)
{
    if (!p->killswitch_active) return;

    /* Flushing an empty or absent anchor is harmless; ignore failures. */
    const char *flush_argv[] = {"pfctl", "-a", MQVPN_PF_ANCHOR, "-F", "all", NULL};
    (void)run_pfctl(flush_argv);

    if (p->ks_pf_token[0] != '\0') {
        const char *disable_argv[] = {"pfctl", "-X", p->ks_pf_token, NULL};
        (void)run_pfctl(disable_argv);
        p->ks_pf_token[0] = '\0';
    } else {
        /* No token: leak our enable reference (harmless with the anchor
         * flushed; item 3, file header). Never `pfctl -d`: it disables pf
         * for every other holder too. */
        LOG_WRN("kill switch cleanup: no pf enable token captured; flushed anchor %s "
                "but leaving pf's enable reference count as-is (leaked +1, harmless — "
                "no filtering rules remain after the flush)",
                MQVPN_PF_ANCHOR);
    }

    p->killswitch_active = 0;
    LOG_INF("kill switch rules removed");
}

void
kill_switch_flush_stale_anchor(void)
{
    /* Runs at startup, not in setup_killswitch(): a stale anchor can block
     * the connection before tunnel-up, and a run without --kill-switch
     * must recover too. Failure is the normal no-crash case, hence DBG. */
    const char *argv[] = {"pfctl", "-a", MQVPN_PF_ANCHOR, "-F", "all", NULL};
    if (run_pfctl(argv) < 0)
        LOG_DBG("pf anchor %s flush at startup: no-op (anchor empty/absent) or pfctl "
                "unavailable",
                MQVPN_PF_ANCHOR);
}
