// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* server_follow.c against a scripted library, resolver and platform. Each
 * step of an attempt appends a letter to g_trace, so the order is checked. */
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include <arpa/inet.h>

#include "platform/common/server_follow.h"

static char g_trace[32];
static mqvpn_client_state_t g_state;
static struct sockaddr_storage g_next; /* what the library would try next */
static char g_used[INET6_ADDRSTRLEN];
static mqvpn_reresolve_cb g_cb; /* the running lookup's, NULL = none */
static void *g_cb_arg;
static int g_start_fails;

static mqvpn_client_t *const CLIENT = (mqvpn_client_t *)&g_trace;

static void
step(char c)
{
    size_t n = strlen(g_trace);
    assert(n + 1 < sizeof(g_trace));
    g_trace[n] = c;
    g_trace[n + 1] = '\0';
}

static void
expect(const char *trace)
{
    if (strcmp(g_trace, trace) != 0) printf("steps '%s', want '%s'\n", g_trace, trace);
    assert(strcmp(g_trace, trace) == 0);
    g_trace[0] = '\0';
}

static struct sockaddr_storage
v4(const char *ip)
{
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    ss.ss_family = AF_INET;
    assert(inet_pton(AF_INET, ip, &((struct sockaddr_in *)&ss)->sin_addr) == 1);
    return ss;
}

/* ── the library ── */

mqvpn_client_state_t
mqvpn_client_get_state(const mqvpn_client_t *c)
{
    assert(c == CLIENT);
    return g_state;
}

int
mqvpn_client_set_server_addrs(mqvpn_client_t *c, const struct sockaddr_storage *addrs,
                              int n)
{
    assert(c == CLIENT && n > 0);
    g_next = addrs[0];
    step('s');
    return MQVPN_OK;
}

int
mqvpn_client_get_server_addr(const mqvpn_client_t *c, struct sockaddr_storage *out,
                             socklen_t *out_len)
{
    assert(c == CLIENT);
    *out = g_next;
    *out_len = sizeof(struct sockaddr_in);
    return MQVPN_OK;
}

int
mqvpn_client_connect_ready(mqvpn_client_t *c)
{
    assert(c == CLIENT);
    step('r');
    return MQVPN_OK;
}

/* ── the resolver ── */

int
mqvpn_server_host_is_literal(const char *host)
{
    return strcmp(host, "192.0.2.1") == 0;
}

int
mqvpn_server_resolve(const char *host, uint16_t port, struct sockaddr_storage *out,
                     socklen_t *out_len, int max, int *gai_err)
{
    (void)port;
    assert(max == MQVPN_SERVER_ADDRS_MAX);
    *gai_err = 0;
    if (strcmp(host, "bad.example") == 0) return -1;
    out[0] = v4("192.0.2.1");
    out[1] = v4("192.0.2.2");
    out_len[0] = out_len[1] = sizeof(struct sockaddr_in);
    return 2;
}

mqvpn_reresolve_t *
mqvpn_reresolve_start(struct event_base *eb, const char *host, uint16_t port,
                      int timeout_ms, mqvpn_reresolve_cb cb, void *arg)
{
    (void)eb;
    assert(strcmp(host, "vpn.example") == 0 && port == 443 && timeout_ms > 0);
    assert(!g_cb); /* one at a time */
    if (g_start_fails) return NULL;
    g_cb = cb;
    g_cb_arg = arg;
    return (mqvpn_reresolve_t *)&g_cb;
}

void
mqvpn_reresolve_cancel(mqvpn_reresolve_t *r)
{
    if (r) g_cb = NULL;
}

static void
answer(const struct sockaddr_storage *addrs, int n)
{
    mqvpn_reresolve_cb cb = g_cb;
    assert(cb);
    g_cb = NULL;
    cb(addrs, n, 0, g_cb_arg);
}

/* ── the platform ── */

static void
use_addr(void *pctx, const struct sockaddr_storage *addr, socklen_t len, const char *ip)
{
    assert(pctx == g_used && addr->ss_family == AF_INET && len > 0);
    snprintf(g_used, sizeof(g_used), "%s", ip);
    step('u');
}

static void
drive(void *pctx)
{
    assert(pctx == g_used);
    step('d');
}

static const server_follow_ops_t OPS = {use_addr, drive};

static server_follow_t
started(const char *host)
{
    server_follow_t f;
    struct sockaddr_storage addrs[MQVPN_SERVER_ADDRS_MAX];
    assert(server_follow_start(&f, NULL, &OPS, g_used, host, 443, addrs) == 2);
    expect("u");
    assert(strcmp(g_used, "192.0.2.1") == 0);
    g_state = MQVPN_STATE_RECONNECTING;
    g_next = addrs[0];
    return f;
}

int
main(void)
{
    server_follow_t f;
    struct sockaddr_storage addrs[MQVPN_SERVER_ADDRS_MAX];
    assert(server_follow_start(&f, NULL, &OPS, g_used, "bad.example", 443, addrs) == -1);
    expect("");

    /* a literal starts no lookup */
    f = started("192.0.2.1");
    server_follow_prepare(&f, CLIENT);
    assert(!g_cb);
    expect("r");

    /* the name moved: the platform follows before the attempt may start */
    f = started("vpn.example");
    server_follow_prepare(&f, CLIENT);
    expect("");
    struct sockaddr_storage moved = v4("192.0.2.9");
    answer(&moved, 1);
    expect("surd");
    assert(strcmp(g_used, "192.0.2.9") == 0);

    /* no answer: the list stays, and the platform still follows the library,
     * which may have moved on to the next address */
    server_follow_prepare(&f, CLIENT);
    g_next = v4("192.0.2.2");
    answer(NULL, -1);
    expect("urd");
    assert(strcmp(g_used, "192.0.2.2") == 0);

    /* the client was closed while the lookup ran */
    server_follow_prepare(&f, CLIENT);
    g_state = MQVPN_STATE_CLOSED;
    answer(&moved, 1);
    expect("");
    g_state = MQVPN_STATE_RECONNECTING;

    /* a second attempt replaces a lookup still running; stop forgets it */
    server_follow_prepare(&f, CLIENT);
    server_follow_prepare(&f, CLIENT);
    assert(g_cb);
    server_follow_stop(&f);
    assert(!g_cb);
    server_follow_stop(&f);
    expect("");

    /* no lookup possible: as with no answer */
    g_start_fails = 1;
    g_next = v4("192.0.2.1");
    server_follow_prepare(&f, CLIENT);
    expect("ur");
    assert(strcmp(g_used, "192.0.2.1") == 0);

    printf("test_server_follow: all passed\n");
    return 0;
}
