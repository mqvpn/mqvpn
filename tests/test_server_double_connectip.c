// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * test_server_double_connectip.c — the server must reject a second
 * connect-ip request on an H3 connection that already owns a tunnel.
 *
 * Admitting it would re-allocate an address, overwrite conn->assigned_ip and
 * add a second sessions[] entry for the same svr_conn_t; connection close
 * releases only the current address, leaving the first entry dangling (UAF on
 * the next TUN packet to the old IP or at server destroy). cb_request_read
 * answers it with 409 Conflict and leaves the existing tunnel untouched.
 *
 * A real mqvpn server on loopback UDP (no PSK) is driven by a raw xquic H3
 * client, since the mqvpn client cannot open a second connect-ip. On one H3
 * connection:
 *   1. request #2 duplicates request #1: #1 gets 200, #2 gets 409, one
 *      session. The status pair is the real check: a broken guard that took
 *      the re-establishment path would also leave one session.
 *   2. closing request #1's stream releases the session at once
 *      (cb_request_close), not at connection close.
 *   3. request #3 on the same connection re-establishes (200, new address).
 *   4. a datagram on request #1's stale stream id is dropped by
 *      cb_dgram_read's qsid fence; the same packet on #3's stream is delivered.
 * Then a TUN packet to the released first IP, a stateless reset, the
 * tx-scope contract, and server destroy, all under ASan.
 *
 * The same raw client then checks the address list procedure (RFC 9484 §4.7)
 * on the wire: what a stream that declares mqvpn-addr-list gets, that a
 * stream without it gets the bytes it always got, ADDRESS_REQUEST and its
 * answer, and that a malformed capsule ends its stream, not the connection.
 * Last, on servers with UserRoutes, what a site user gets and when it is
 * refused.
 *
 * No root or TUN device: two loopback UDP sockets only.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <dirent.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#include <poll.h>

#include "fake_transport.h"
#include "libmqvpn.h"
#include "mqvpn_bind_posix.h"
#include "mqvpn_internal.h"
#include "dgram_ctx.h"
#include "mqvpn_server_internal.h"
#include "addr_list.h"
#include "reorder.h"

#include <xquic/xquic.h>
#include <xquic/xquic_typedef.h>
#include <xquic/xqc_http3.h>

/* ─── raw xquic H3 client plumbing ─── */

/* One-shot test: fd + engine + connection state live at file scope rather
 * than threading a context through every xquic callback. */
static int g_cli_fd = -1;
static xqc_engine_t *g_cli_engine = NULL;
static xqc_cid_t g_cli_cid;
static int g_handshake_finished = 0;

typedef struct {
    int status;          /* :status captured from the response, -1 = not yet seen */
    int closed;          /* h3_request_close_notify fired */
    int reset_code;      /* error code of the peer's RESET_STREAM, 0 = none */
    char sched_echo[16]; /* mqvpn-scheduler value from the response, "" = absent */
    int dedup_echo;      /* response carried the mqvpn-dedup echo */
    char hdrs[8][64];    /* every response header, as "name: value" */
    int n_hdrs;
    uint8_t *body; /* every body byte */
    size_t body_len;
} cli_req_ctx_t;

/* Body bytes the next request writes in the callback that reads its 200
 * headers; one shot. */
static const uint8_t *g_on_200;
static size_t g_on_200_len;

static cli_req_ctx_t g_req1 = {.status = -1};
static cli_req_ctx_t g_req2 = {.status = -1};
/* Third connect-ip request, sent in the re-establishment phase after
 * request #1's stream is closed and its session is eagerly released. */
static cli_req_ctx_t g_req3 = {.status = -1};

/* Captured in cli_h3_conn_create, for the qsid-fence phase's
 * xqc_h3_ext_datagram_send(). */
static xqc_h3_conn_t *g_cli_h3_conn = NULL;

/* IPv4 addresses assigned to request #1 and request #3, taken from the
 * server's on_client_connected rather than by parsing capsules. */
static uint8_t g_assigned_ip[4];
static uint8_t g_assigned_ip2[4];
static uint8_t g_last_assigned_ip[4]; /* the most recent on_client_connected */
static uint8_t g_last_assigned_ip6[16];
static int g_client_connected_calls = 0;
static int g_client_disconnected_calls = 0;
/* The qsid-fence phase expects exactly one tun_output call, and its
 * destination must be the live stream's packet: an inverted fence would
 * also deliver exactly one. */
static int g_tun_output_calls = 0;
static uint8_t g_tun_last_dst[4];

/* xquic's internal clock: not in xquic.h, so declared here as
 * third_party/xquic/tests/masque_client.c does. Both engines in this process
 * run on it, so recv_time must come from it too; any other clock makes the
 * idle timer look expired and kills the connection mid-handshake. */
extern xqc_timestamp_pt xqc_monotonic_timestamp;

static ssize_t
cli_write_socket(const unsigned char *buf, size_t size, const struct sockaddr *peer,
                 socklen_t peerlen, void *conn_user_data)
{
    (void)conn_user_data;
    ssize_t n = sendto(g_cli_fd, buf, size, 0, peer, peerlen);
    return n < 0 ? XQC_SOCKET_ERROR : n;
}

static ssize_t
cli_write_socket_ex(uint64_t path_id, const unsigned char *buf, size_t size,
                    const struct sockaddr *peer, socklen_t peerlen, void *conn_user_data)
{
    (void)path_id;
    return cli_write_socket(buf, size, peer, peerlen, conn_user_data);
}

static void
cli_set_event_timer(xqc_usec_t wake_after, void *engine_user_data)
{
    (void)wake_after;
    (void)engine_user_data; /* test pumps the engine manually */
}

static void
cli_log_write(xqc_log_level_t lvl, const void *buf, size_t size, void *engine_user_data)
{
    (void)lvl;
    (void)buf;
    (void)size;
    (void)engine_user_data;
}

static int
cli_cert_verify(const unsigned char *certs[], const size_t cert_len[], size_t certs_len,
                void *conn_user_data)
{
    (void)certs;
    (void)cert_len;
    (void)certs_len;
    (void)conn_user_data;
    return 0; /* self-signed test cert: accept anything */
}

/* xquic calls save_token/save_session_cb without a NULL check (unlike
 * save_tp_cb), so they must be set. No-ops: no 0-RTT here. */
static void
cli_save_token(const unsigned char *token, uint32_t token_len, void *conn_user_data)
{
    (void)token;
    (void)token_len;
    (void)conn_user_data;
}

static void
cli_save_session(const char *data, size_t data_len, void *conn_user_data)
{
    (void)data;
    (void)data_len;
    (void)conn_user_data;
}

static void
cli_save_tp(const char *data, size_t data_len, void *conn_user_data)
{
    (void)data;
    (void)data_len;
    (void)conn_user_data;
}

static int
cli_h3_conn_create(xqc_h3_conn_t *h3_conn, const xqc_cid_t *cid, void *user_data)
{
    (void)cid;
    (void)user_data;
    g_cli_h3_conn = h3_conn;
    return 0;
}

static int g_cli_dgrams; /* HTTP Datagrams the client received */

static void
cli_dgram_read(xqc_h3_conn_t *h3_conn, const void *data, size_t len, void *user_data,
               uint64_t recv_time)
{
    (void)h3_conn;
    (void)data;
    (void)len;
    (void)user_data;
    (void)recv_time;
    g_cli_dgrams++;
}

static int
cli_h3_conn_close(xqc_h3_conn_t *h3_conn, const xqc_cid_t *cid, void *user_data)
{
    (void)h3_conn;
    (void)cid;
    if (user_data) *(int *)user_data = 1; /* the connection's "closed" flag */
    return 0;
}

static void
cli_h3_conn_handshake_finished(xqc_h3_conn_t *h3_conn, void *user_data)
{
    (void)h3_conn;
    (void)user_data;
    g_handshake_finished = 1;
}

typedef struct {
    const char *sched; /* mqvpn-scheduler value, NULL = no header */
    int dedup;
    int reorder;
    int auth;
    const char *key; /* Bearer token, NULL = no header unless auth is set */
    int addr_list;   /* 0 none, 1 "1", 2 twice ("1", "1"), 3 "2", 4 twice ("1", "2") */
} cli_opts_t;

#define HDR(n, v)                                                            \
    (xqc_http_header_t)                                                      \
    {                                                                        \
        .name = {.iov_base = (void *)(n), .iov_len = strlen(n)},             \
        .value = {.iov_base = (void *)(v), .iov_len = strlen(v)}, .flags = 0 \
    }

/* Send the RFC 9484 Extended CONNECT connect-ip headers on a new request, as
 * cli_masque_start_tunnel does, plus the extension headers o asks for. */
static int
cli_send_connect_ip(xqc_h3_request_t *req, int svr_port, const cli_opts_t *o)
{
    const char *sched = o->sched;
    const int dedup = o->dedup;
    char authority[64];
    snprintf(authority, sizeof(authority), "127.0.0.1:%d", svr_port);

    xqc_http_header_t hdrs[12] = {
        {.name = {.iov_base = ":method", .iov_len = 7},
         .value = {.iov_base = "CONNECT", .iov_len = 7},
         .flags = 0},
        {.name = {.iov_base = ":protocol", .iov_len = 9},
         .value = {.iov_base = "connect-ip", .iov_len = 10},
         .flags = 0},
        {.name = {.iov_base = ":scheme", .iov_len = 7},
         .value = {.iov_base = "https", .iov_len = 5},
         .flags = 0},
        {.name = {.iov_base = ":authority", .iov_len = 10},
         .value = {.iov_base = authority, .iov_len = strlen(authority)},
         .flags = 0},
        {.name = {.iov_base = ":path", .iov_len = 5},
         .value = {.iov_base = "/.well-known/masque/ip/*/*/", .iov_len = 27},
         .flags = 0},
        {.name = {.iov_base = "capsule-protocol", .iov_len = 16},
         .value = {.iov_base = "?1", .iov_len = 2},
         .flags = 0},
    };
    int n_hdrs = 6;
    if (sched) {
        hdrs[n_hdrs++] = (xqc_http_header_t){
            .name = {.iov_base = "mqvpn-scheduler", .iov_len = 15},
            .value = {.iov_base = (void *)sched, .iov_len = strlen(sched)},
            .flags = 0};
    }
    if (dedup) {
        hdrs[n_hdrs++] =
            (xqc_http_header_t){.name = {.iov_base = MQVPN_DEDUP_HDR_NAME,
                                         .iov_len = sizeof(MQVPN_DEDUP_HDR_NAME) - 1},
                                .value = {.iov_base = MQVPN_DEDUP_HDR_VALUE,
                                          .iov_len = sizeof(MQVPN_DEDUP_HDR_VALUE) - 1},
                                .flags = 0};
    }
    if (o->reorder) hdrs[n_hdrs++] = HDR(MQVPN_REORDER_HDR_NAME, MQVPN_REORDER_HDR_VALUE);
    if (o->auth) hdrs[n_hdrs++] = HDR("authorization", "Bearer test");
    char bearer[32];
    if (o->key) {
        snprintf(bearer, sizeof(bearer), "Bearer %s", o->key);
        hdrs[n_hdrs++] = HDR("authorization", bearer);
    }
    static const char *const addr_list[5][2] = {
        {NULL, NULL}, {"1", NULL}, {"1", "1"}, {"2", NULL}, {"1", "2"}};
    for (int i = 0; i < 2 && addr_list[o->addr_list][i]; i++)
        hdrs[n_hdrs++] = HDR(MQVPN_ADDR_LIST_HDR_NAME, addr_list[o->addr_list][i]);
    xqc_http_headers_t headers = {
        .headers = hdrs, .count = n_hdrs, .capacity = sizeof(hdrs) / sizeof(hdrs[0])};

    /* fin=0: a connect-ip tunnel keeps the stream open for capsules. */
    return xqc_h3_request_send_headers(req, &headers, 0) < 0 ? -1 : 0;
}

static void
cli_h3_request_closing(xqc_h3_request_t *h3_request, xqc_int_t err, void *user_data)
{
    (void)h3_request;
    cli_req_ctx_t *ctx = user_data;
    if (ctx) ctx->reset_code = err;
}

static int
cli_h3_request_close(xqc_h3_request_t *h3_request, void *user_data)
{
    (void)h3_request;
    cli_req_ctx_t *ctx = (cli_req_ctx_t *)user_data;
    if (ctx) ctx->closed = 1;
    return 0;
}

static int
cli_h3_request_read(xqc_h3_request_t *h3_request, xqc_request_notify_flag_t flag,
                    void *user_data)
{
    cli_req_ctx_t *ctx = (cli_req_ctx_t *)user_data;

    if (flag & XQC_REQ_NOTIFY_READ_HEADER) {
        unsigned char fin = 0;
        xqc_http_headers_t *headers = xqc_h3_request_recv_headers(h3_request, &fin);
        if (headers) {
            for (size_t i = 0; i < headers->count; i++) {
                xqc_http_header_t *h = &headers->headers[i];
                if (h->name.iov_len == 7 && memcmp(h->name.iov_base, ":status", 7) == 0 &&
                    h->value.iov_len == 3) {
                    const unsigned char *v = h->value.iov_base;
                    if (v[0] >= '0' && v[0] <= '9' && v[1] >= '0' && v[1] <= '9' &&
                        v[2] >= '0' && v[2] <= '9' && ctx) {
                        ctx->status =
                            (v[0] - '0') * 100 + (v[1] - '0') * 10 + (v[2] - '0');
                    }
                }
                if (ctx && mqvpn_dedup_header_match(h->name.iov_base, h->name.iov_len,
                                                    h->value.iov_base, h->value.iov_len))
                    ctx->dedup_echo = 1;
                if (h->name.iov_len == 15 &&
                    memcmp(h->name.iov_base, "mqvpn-scheduler", 15) == 0 && ctx &&
                    h->value.iov_len < sizeof(ctx->sched_echo)) {
                    memcpy(ctx->sched_echo, h->value.iov_base, h->value.iov_len);
                    ctx->sched_echo[h->value.iov_len] = '\0';
                }
                if (ctx && ctx->n_hdrs < (int)(sizeof(ctx->hdrs) / sizeof(ctx->hdrs[0])))
                    snprintf(ctx->hdrs[ctx->n_hdrs++], sizeof(ctx->hdrs[0]), "%.*s: %.*s",
                             (int)h->name.iov_len, (const char *)h->name.iov_base,
                             (int)h->value.iov_len, (const char *)h->value.iov_base);
            }
        }
        if (ctx && ctx->status == 200 && g_on_200) {
            xqc_h3_request_send_body(h3_request, (unsigned char *)g_on_200, g_on_200_len,
                                     0);
            g_on_200 = NULL;
        }
    }

    if (flag & XQC_REQ_NOTIFY_READ_BODY) {
        unsigned char buf[4096];
        unsigned char fin = 0;
        ssize_t n;
        while ((n = xqc_h3_request_recv_body(h3_request, buf, sizeof(buf), &fin)) > 0) {
            if (!ctx) continue;
            uint8_t *nb = realloc(ctx->body, ctx->body_len + (size_t)n);
            if (!nb) abort();
            memcpy(nb + ctx->body_len, buf, (size_t)n);
            ctx->body = nb;
            ctx->body_len += (size_t)n;
        }
    }

    return 0;
}

/* ─── server plumbing ─── */

static void
svr_tun_output(const uint8_t *pkt, size_t len, void *user_ctx)
{
    (void)user_ctx;
    g_tun_output_calls++;
    /* Record the delivered packet's IPv4 destination for the qsid-fence
     * phase's which-generation assertion. */
    if (len >= 20 && (pkt[0] >> 4) == 4) memcpy(g_tun_last_dst, pkt + 16, 4);
}

static void
svr_tunnel_config_ready(const mqvpn_tunnel_info_t *info, void *user_ctx)
{
    (void)info;
    (void)user_ctx;
}

static void
svr_on_client_connected(const mqvpn_tunnel_info_t *info, uint32_t session_id,
                        void *user_ctx)
{
    (void)session_id;
    (void)user_ctx;
    if (g_client_connected_calls == 0) {
        memcpy(g_assigned_ip, info->assigned_ip, 4);
    } else if (g_client_connected_calls == 1) {
        memcpy(g_assigned_ip2, info->assigned_ip, 4);
    }
    memcpy(g_last_assigned_ip, info->assigned_ip, 4);
    memcpy(g_last_assigned_ip6, info->assigned_ip6, 16);
    g_client_connected_calls++;
}

static void
svr_on_client_disconnected(uint32_t session_id, mqvpn_error_t reason, void *user_ctx)
{
    (void)session_id;
    (void)reason;
    (void)user_ctx;
    g_client_disconnected_calls++;
}

static int
make_udp_loopback(struct sockaddr_in *out_addr)
{
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    if (fd < 0) return -1;
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(0); /* OS picks the port */
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
        close(fd);
        return -1;
    }
    socklen_t alen = sizeof(*out_addr);
    if (getsockname(fd, (struct sockaddr *)out_addr, &alen) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* One pump iteration: flush the client's sends, feed each socket's arrivals
 * to its engine, tick the server. */
static void
pump_once(mqvpn_server_t *svr, void *svr_tctx, struct sockaddr_in *cli_addr, int cli_fd)
{
    uint8_t buf[65536];

    xqc_engine_main_logic(g_cli_engine);

    mqvpn_bind_posix_server_drain(svr_tctx, svr, 64);

    mqvpn_server_tick(svr);

    for (;;) {
        struct sockaddr_storage from;
        socklen_t flen = sizeof(from);
        ssize_t n = recvfrom(cli_fd, buf, sizeof(buf), MSG_DONTWAIT,
                             (struct sockaddr *)&from, &flen);
        if (n <= 0) break;
        xqc_engine_packet_process(
            g_cli_engine, buf, (size_t)n, (struct sockaddr *)cli_addr, sizeof(*cli_addr),
            (struct sockaddr *)&from, flen, xqc_monotonic_timestamp(), NULL);
    }
}

static void
pump_wait(mqvpn_server_t *svr, void *svr_tctx, int svr_fd, struct sockaddr_in *cli_addr,
          int cli_fd, int max_iters, const volatile int *done)
{
    for (int i = 0; i < max_iters && !*done; i++) {
        pump_once(svr, svr_tctx, cli_addr, cli_fd);
        if (*done) return;
        struct pollfd pfds[2] = {
            {.fd = svr_fd, .events = POLLIN},
            {.fd = cli_fd, .events = POLLIN},
        };
        poll(pfds, 2, 5);
    }
}

/* 1500 iterations × 5 ms poll = 7.5 s per wait; ~5 waits stay under the 60 s
 * CTest timeout. On loopback each wait ends within a few iterations. */
#define PUMP_BUDGET_ITERS 1500

/* Condition for pump_until. Unused fields must be set to -1 / NULL ("don't
 * care"): 0 is a real value for min_clients/eq_clients. */
typedef struct {
    mqvpn_server_t *svr;
    int min_clients;    /* -1 = don't check; else require n_clients >= this */
    int eq_clients;     /* -1 = don't check; else require n_clients == this */
    cli_req_ctx_t *req; /* NULL = don't check; else require status != -1 ||
                         * closed (a captured response header, or the stream
                         * closing without one) */
    int *counter;       /* NULL = don't check */
    int counter_target; /* require *counter >= this */
} pump_cond_ctx_t;

static int
pump_cond(void *vctx)
{
    pump_cond_ctx_t *c = (pump_cond_ctx_t *)vctx;
    if (c->min_clients >= 0 && mqvpn_server_get_n_clients(c->svr) < c->min_clients)
        return 0;
    if (c->eq_clients >= 0 && mqvpn_server_get_n_clients(c->svr) != c->eq_clients)
        return 0;
    if (c->req && c->req->status == -1 && !c->req->closed) return 0;
    if (c->counter && *c->counter < c->counter_target) return 0;
    return 1;
}

/* Pump until pump_cond(ctx) holds or max_iters runs out (checked before the
 * first pump). Returns the final condition value; callers assert on it. */
static int
pump_until(mqvpn_server_t *svr, void *svr_tctx, int svr_fd, struct sockaddr_in *cli_addr,
           int cli_fd, int max_iters, pump_cond_ctx_t *ctx)
{
    if (pump_cond(ctx)) return 1;
    for (int i = 0; i < max_iters; i++) {
        pump_once(svr, svr_tctx, cli_addr, cli_fd);
        if (pump_cond(ctx)) return 1;
        struct pollfd pfds[2] = {
            {.fd = svr_fd, .events = POLLIN},
            {.fd = cli_fd, .events = POLLIN},
        };
        poll(pfds, 2, 5);
    }
    return pump_cond(ctx);
}


/* ─── mqvpn-dedup across a same-connection re-establishment ─── */

typedef struct {
    mqvpn_server_t *svr;
    void *tctx;
    int svr_fd;
    struct sockaddr_in *cli_addr;
    int cli_fd;
    int port;
    const xqc_cid_t *cid; /* the client connection requests go on */
} env_t;

static cli_req_ctx_t g_dedup_ctx[3];

/* One connect-ip request on the shared connection; pumps until the tunnel is
 * up (a response and a session). */
static xqc_h3_request_t *
send_req(const env_t *e, cli_req_ctx_t *ctx, const cli_opts_t *o)
{
    free(ctx->body);
    memset(ctx, 0, sizeof(*ctx));
    ctx->status = -1;
    xqc_h3_request_t *r = xqc_h3_request_create(g_cli_engine, e->cid, NULL, ctx);
    if (!r || cli_send_connect_ip(r, e->port, o) != 0) return NULL;
    pump_cond_ctx_t c = {.svr = e->svr,
                         .min_clients = 1,
                         .eq_clients = -1,
                         .req = ctx,
                         .counter = NULL,
                         .counter_target = 0};
    pump_until(e->svr, e->tctx, e->svr_fd, e->cli_addr, e->cli_fd, PUMP_BUDGET_ITERS, &c);
    return r;
}

static void
close_req_wait_empty(const env_t *e, xqc_h3_request_t *r)
{
    xqc_h3_request_close(r);
    pump_cond_ctx_t c = {.svr = e->svr,
                         .min_clients = -1,
                         .eq_clients = 0,
                         .req = NULL,
                         .counter = NULL,
                         .counter_target = 0};
    pump_until(e->svr, e->tctx, e->svr_fd, e->cli_addr, e->cli_fd, PUMP_BUDGET_ITERS, &c);
}

/* One Context ID 4 frame [seq32][IPv4 packet from the newest tunnel address]
 * into the server's session; returns how many packets reached the TUN. */
static int
inject_ctx4(mqvpn_server_t *svr, uint32_t seq)
{
    uint8_t buf[4 + 40] = {0};
    buf[0] = (uint8_t)(seq >> 24);
    buf[1] = (uint8_t)(seq >> 16);
    buf[2] = (uint8_t)(seq >> 8);
    buf[3] = (uint8_t)seq;
    uint8_t *p = buf + 4;
    p[0] = 0x45;
    p[3] = 40;
    p[8] = 64;
    p[9] = 17;
    memcpy(p + 12, g_last_assigned_ip, 4);
    p[16] = 8;
    p[17] = 8;
    p[18] = 8;
    p[19] = 9;
    int before = g_tun_output_calls;
    if (mqvpn_server_test_dgram_read(svr, g_last_assigned_ip[3], MQVPN_CTX_DEDUP, buf,
                                     sizeof(buf)) != 0)
        return -100;
    return g_tun_output_calls - before;
}

static int
check(int ok, const char *what)
{
    printf("  %-70s %s\n", what, ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}

static int
counters_are(mqvpn_server_t *svr, uint64_t dropped, uint64_t too_old)
{
    mqvpn_internal_client_row_t r[2];
    return mqvpn_server_get_client_rows(svr, r, 2) == 1 &&
           r[0].dedup_dropped == dropped && r[0].dedup_too_old == too_old;
}

/* The window and the counters belong to one tunnel. The tunnel stream closes
 * and a new CONNECT-IP follows on the same QUIC connection (the server's
 * connection state survives): the new tunnel starts with an empty window and
 * zero counters when it advertises again, and has neither (no echo, Context
 * ID 4 dropped) when it does not. */
static int
dedup_same_connection_phases(const env_t *e, xqc_h3_request_t **req)
{
    const cli_opts_t dedup = {.dedup = 1}, plain = {0};
    int rc = 0;
    close_req_wait_empty(e, *req);

    xqc_h3_request_t *r = send_req(e, &g_dedup_ctx[0], &dedup);
    rc |= check(r && g_dedup_ctx[0].status == 200 && g_dedup_ctx[0].dedup_echo == 1,
                "tunnel 1 advertises mqvpn-dedup: 200 with echo");
    if (!r) return 1;
    rc |= check(inject_ctx4(e->svr, 5) == 1, "tunnel 1: seq 5 passes");
    rc |= check(inject_ctx4(e->svr, 5) == 0, "tunnel 1: copy of seq 5 dropped");
    rc |= check(inject_ctx4(e->svr, 2000000) == 1, "tunnel 1: seq 2000000 passes");
    rc |= check(inject_ctx4(e->svr, 5) == 0, "tunnel 1: seq 5 now behind the window");
    rc |= check(counters_are(e->svr, 1, 1), "tunnel 1: counters dropped=1 too_old=1");

    close_req_wait_empty(e, r);
    r = send_req(e, &g_dedup_ctx[1], &dedup);
    rc |= check(r && g_dedup_ctx[1].status == 200 && g_dedup_ctx[1].dedup_echo == 1,
                "tunnel 2 (same connection) advertises again: 200 with echo");
    if (!r) return 1;
    rc |= check(counters_are(e->svr, 0, 0), "tunnel 2: counters are 0");
    rc |= check(inject_ctx4(e->svr, 5) == 1, "tunnel 2: seq 5 passes again");

    close_req_wait_empty(e, r);
    r = send_req(e, &g_dedup_ctx[2], &plain);
    rc |= check(r && g_dedup_ctx[2].status == 200 && g_dedup_ctx[2].dedup_echo == 0,
                "tunnel 3 (same connection) does not advertise: 200, no echo");
    if (!r) return 1;
    rc |= check(inject_ctx4(e->svr, 5) == 0, "tunnel 3: Context ID 4 not forwarded");
    rc |= check(counters_are(e->svr, 0, 0), "tunnel 3: counters are 0");
    *req = r;
    return rc;
}

/* ─── setup shared by the two servers ─── */

static int g_overflow_logs;   /* "server capsule buffer overflow" lines seen */
static int g_end_stream_logs; /* "ending the tunnel stream" lines seen */
static int g_answer_err_logs; /* "send ADDRESS_ASSIGN (answer)" lines seen */
static int g_flush_err_logs;  /* "send queued capsules" lines seen */
static int g_undeclared_logs; /* refusals of a site client without the header */

static void
svr_log_capture(mqvpn_log_level_t level, const char *msg, void *user_ctx)
{
    (void)level;
    (void)user_ctx;
    g_end_stream_logs += strstr(msg, "ending the tunnel stream: ") != NULL;
    g_answer_err_logs += strstr(msg, "send ADDRESS_ASSIGN (answer): ") != NULL;
    g_flush_err_logs += strstr(msg, "send queued capsules: ") != NULL;
    g_undeclared_logs +=
        strcmp(msg, "refusing user tokyo: it has UserRoutes and the client did not "
                    "declare mqvpn-addr-list (client too old?)") == 0;
    if (strstr(msg, "server capsule buffer overflow, closing connection"))
        g_overflow_logs++;
    /* xquic's per-stream and per-connection reports, and its line for every
     * reset the client sends; any other xquic error shows */
    else if (!strstr(msg, "[xquic]") ||
             (!strstr(msg, "[report]") && !strstr(msg, "xqc_stream_recv error")))
        fprintf(stderr, "[server] %s\n", msg);
}

/* A started server on svr_fd, without a PSK (so no auth token is needed
 * unless users adds some; it may be NULL). full: also an IPv6 pool, reorder
 * and dedup on, and its log captured. */
static mqvpn_server_t *
svr_start(int svr_fd, const struct sockaddr_in *svr_addr, int full,
          void (*users)(mqvpn_config_t *cfg), scope_rec_t *rec, void **tctx)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    mqvpn_config_set_listen(cfg, "127.0.0.1", ntohs(svr_addr->sin_port));
    mqvpn_config_set_subnet(cfg, "10.0.0.0/24");
    mqvpn_config_set_tls_cert(cfg, TEST_CERT_FILE, TEST_KEY_FILE);
    /* WARN: the stream-end line the phases count is a warning */
    mqvpn_config_set_log_level(cfg, MQVPN_LOG_WARN);
    mqvpn_config_set_scheduler(cfg, MQVPN_SCHED_WLB);
    mqvpn_config_set_allow_client_scheduler(cfg, 1);
    if (full) {
        mqvpn_config_set_subnet6(cfg, "fd00::/112");
        mqvpn_config_set_reorder_enabled(cfg, MQVPN_REORDER_ON);
        mqvpn_config_set_redundant_dedup(cfg, 1);
    }
    if (users) users(cfg);

    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = svr_tun_output;
    cbs.tunnel_config_ready = svr_tunnel_config_ready;
    cbs.on_client_connected = svr_on_client_connected;
    cbs.on_client_disconnected = svr_on_client_disconnected;
    if (full) cbs.log = svr_log_capture;

    mqvpn_server_t *svr = mqvpn_server_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    if (!svr) {
        printf("FAIL: mqvpn_server_new\n");
        return NULL;
    }
    mqvpn_bind_posix_opts_t svr_bopts = {0};
    svr_bopts.struct_size = sizeof(svr_bopts);
    svr_bopts.udp_gso = 1;
    svr_bopts.socket_buf_bytes = -1;
    snprintf(svr_bopts.tag, sizeof(svr_bopts.tag), "server");
    /* The core sends through the scope recorder, which forwards to the bind;
     * the pump still drains RX through the bind ctx itself. */
    if (mqvpn_bind_posix_server_new(svr_fd, &svr_bopts, tctx) != MQVPN_OK) {
        printf("FAIL: bind_posix_server_new\n");
        return NULL;
    }
    scope_rec_init(rec, *tctx);
    if (mqvpn_server_set_transport(svr, scope_rec_ops(), rec,
                                   (const struct sockaddr *)svr_addr,
                                   sizeof(*svr_addr)) != MQVPN_OK ||
        mqvpn_server_start(svr) != MQVPN_OK) {
        printf("FAIL: server start\n");
        /* A refused set_transport leaves the ctx caller-owned (a successful one
         * hands it to the library, which frees it in server_destroy). */
        mqvpn_bind_posix_server_free(*tctx);
        return NULL;
    }
    return svr;
}

/* The raw xquic H3 client engine, into g_cli_engine. */
static int
cli_engine_new(void)
{
    xqc_engine_ssl_config_t engine_ssl;
    memset(&engine_ssl, 0, sizeof(engine_ssl));
    engine_ssl.ciphers = XQC_TLS_CIPHERS;
    engine_ssl.groups = XQC_TLS_GROUPS;

    xqc_engine_callback_t engine_cbs = {
        .set_event_timer = cli_set_event_timer,
        .log_callbacks =
            {
                .xqc_log_write_err = cli_log_write,
                .xqc_log_write_stat = cli_log_write,
            },
    };
    xqc_transport_callbacks_t tcbs = {
        .write_socket = cli_write_socket,
        .write_socket_ex = cli_write_socket_ex,
        .save_token = cli_save_token,
        .save_session_cb = cli_save_session,
        .save_tp_cb = cli_save_tp,
        .cert_verify_cb = cli_cert_verify,
    };

    xqc_config_t xconfig;
    if (xqc_engine_get_default_config(&xconfig, XQC_ENGINE_CLIENT) < 0) {
        printf("FAIL: xqc default config\n");
        return -1;
    }
    xconfig.cfg_log_level = XQC_LOG_ERROR;

    g_cli_engine = xqc_engine_create(XQC_ENGINE_CLIENT, &xconfig, &engine_ssl,
                                     &engine_cbs, &tcbs, NULL);
    if (!g_cli_engine) {
        printf("FAIL: xqc_engine_create(client)\n");
        return -1;
    }

    xqc_h3_callbacks_t h3_cbs = {
        .h3c_cbs =
            {
                .h3_conn_create_notify = cli_h3_conn_create,
                .h3_conn_close_notify = cli_h3_conn_close,
                .h3_conn_handshake_finished = cli_h3_conn_handshake_finished,
            },
        .h3r_cbs =
            {
                .h3_request_close_notify = cli_h3_request_close,
                .h3_request_closing_notify = cli_h3_request_closing,
                .h3_request_read_notify = cli_h3_request_read,
            },
        .h3_ext_dgram_cbs = {.dgram_read_notify = cli_dgram_read},
    };
    if (xqc_h3_ctx_init(g_cli_engine, &h3_cbs) != XQC_OK) {
        printf("FAIL: xqc_h3_ctx_init\n");
        return -1;
    }

    /* Without enable_connect_protocol + h3_datagram the server refuses
     * Extended CONNECT before the duplicate check. */
    xqc_h3_conn_settings_t h3s = {
        .max_field_section_size = 32 * 1024,
        .qpack_blocked_streams = 64,
        .qpack_enc_max_table_capacity = 16 * 1024,
        .qpack_dec_max_table_capacity = 16 * 1024,
        .enable_connect_protocol = 1,
        .h3_datagram = 1,
    };
    xqc_h3_engine_set_local_settings(g_cli_engine, &h3s);
    return 0;
}

static int g_cli_small_window; /* the next connection reads through a small window */

/* Open an H3 connection to the server; *closed (may be NULL) is set when it
 * closes. */
static int
cli_connect(const struct sockaddr_in *svr_addr, int *closed, xqc_cid_t *out)
{
    xqc_conn_settings_t cs;
    memset(&cs, 0, sizeof(cs));
    cs.proto_version = XQC_VERSION_V1;
    cs.max_datagram_frame_size = 65535;
    if (g_cli_small_window) {
        /* what an mqvpn client with a receive rate set asks for */
        cs.enable_stream_rate_limit = 1;
        cs.init_recv_window = 15360;
        cs.recv_rate_bytes_per_sec = 100000;
        cs.max_body_buf_per_stream = 65536;
    }

    xqc_conn_ssl_config_t ssl_cfg;
    memset(&ssl_cfg, 0, sizeof(ssl_cfg));
    ssl_cfg.cert_verify_flag = XQC_TLS_CERT_FLAG_ALLOW_SELF_SIGNED;

    const xqc_cid_t *cid =
        xqc_h3_connect(g_cli_engine, &cs, NULL, 0, "mqvpn-test.invalid", 0, &ssl_cfg,
                       (const struct sockaddr *)svr_addr, sizeof(*svr_addr), closed);
    if (!cid) {
        printf("FAIL: xqc_h3_connect\n");
        return -1;
    }
    /* cid may be misaligned inside xquic's internal structures — copy via
     * an explicit (const void *) source, matching mqvpn_client.c. */
    memcpy(out, (const void *)cid, sizeof(*out));
    return 0;
}

/* ─── the address list on the wire (RFC 9484 §4.7) ─── */

/* Pump until cond holds or the budget runs out; the caller checks cond. */
#define WAIT(e, cond)                                                      \
    do {                                                                   \
        for (int i_ = 0; i_ < PUMP_BUDGET_ITERS && !(cond); i_++) {        \
            pump_once((e)->svr, (e)->tctx, (e)->cli_addr, (e)->cli_fd);    \
            struct pollfd p_[2] = {{.fd = (e)->svr_fd, .events = POLLIN},  \
                                   {.fd = (e)->cli_fd, .events = POLLIN}}; \
            poll(p_, 2, 5);                                                \
        }                                                                  \
    } while (0)

#define RUN_PHASE(e, fn)          \
    do {                          \
        if (rc == 0) {            \
            printf(" %s\n", #fn); \
            rc |= fn(e);          \
        }                         \
    } while (0)

/* Pump a little more, so anything sent that should not have been shows up. */
static void
settle(const env_t *e)
{
    for (int i = 0; i < 20; i++) {
        pump_once(e->svr, e->tctx, e->cli_addr, e->cli_fd);
        poll(NULL, 0, 1);
    }
}

typedef struct {
    uint64_t type;
    const uint8_t *payload; /* into the request's kept body */
    size_t len;
} cap_t;

/* Split the kept body into capsules: how many, or -1 when it ends inside one. */
static int
split_caps(const cli_req_ctx_t *ctx, cap_t *out, int max)
{
    size_t off = 0;
    int n = 0;
    while (off < ctx->body_len) {
        cap_t c;
        size_t used;
        if (xqc_h3_ext_capsule_decode(ctx->body + off, ctx->body_len - off, &c.type,
                                      &c.payload, &c.len, &used) != XQC_OK)
            return -1;
        if (n < max) out[n] = c;
        n++;
        off += used;
    }
    return n;
}

/* Wait for n capsules, then a little longer; returns how many arrived. */
static int
wait_caps(const env_t *e, const cli_req_ctx_t *ctx, int n, cap_t *out, int max)
{
    WAIT(e, split_caps(ctx, out, max) >= n);
    settle(e);
    return split_caps(ctx, out, max);
}

/* Response headers equal to line, or (prefix) starting with it. */
static int
hdr_count(const cli_req_ctx_t *ctx, const char *line, int prefix)
{
    int n = 0;
    for (int i = 0; i < ctx->n_hdrs; i++)
        n += (prefix ? strncmp(ctx->hdrs[i], line, strlen(line))
                     : strcmp(ctx->hdrs[i], line)) == 0;
    return n;
}

/* Write body bytes, pumping until the stream took them all; stops when the
 * request closed (the request object is gone then). */
static int
cli_send_all(const env_t *e, const cli_req_ctx_t *ctx, xqc_h3_request_t *r,
             const uint8_t *data, size_t len)
{
    size_t off = 0;
    for (int i = 0; i < PUMP_BUDGET_ITERS && off < len && !ctx->closed; i++) {
        ssize_t n =
            xqc_h3_request_send_body(r, (unsigned char *)data + off, len - off, 0);
        if (n > 0)
            off += (size_t)n;
        else if (n != -XQC_EAGAIN)
            return -1;
        pump_once(e->svr, e->tctx, e->cli_addr, e->cli_fd);
    }
    return off == len ? 0 : -1;
}

static int
cli_send_cap(const env_t *e, const cli_req_ctx_t *ctx, xqc_h3_request_t *r, uint64_t type,
             const uint8_t *payload, size_t len)
{
    uint8_t *buf = malloc(len + 16);
    size_t written = 0;
    if (!buf) abort();
    int rc =
        xqc_h3_ext_capsule_encode(buf, len + 16, &written, type, payload, len) == XQC_OK
            ? cli_send_all(e, ctx, r, buf, written)
            : -1;
    free(buf);
    return rc;
}

/* One Assigned/Requested Address with a 1-byte ID; returns its length. */
static size_t
put_ent(uint8_t *p, uint8_t id, uint8_t ver, const uint8_t *addr, uint8_t prefix)
{
    const size_t alen = ver == 4 ? 4 : 16;
    p[0] = id;
    p[1] = ver;
    memcpy(p + 2, addr, alen);
    p[2 + alen] = prefix;
    return alen + 3;
}

static int
cap_is(const cap_t *c, uint64_t type, const uint8_t *want, size_t n)
{
    return c->type == type && c->len == n && memcmp(c->payload, want, n) == 0;
}

static const uint8_t ZERO16[16];
static const uint8_t REQ_V4_ANY[] = {1, 4, 0, 0, 0, 0, 32}; /* ID 1, 0.0.0.0/32 */

static cli_req_ctx_t g_al; /* the request of the running phase */

/* A CONNECT-IP request; NULL unless it got 200 and a session. */
static xqc_h3_request_t *
al_open(const env_t *e, int addr_list)
{
    const cli_opts_t o = {.addr_list = addr_list};
    xqc_h3_request_t *r = send_req(e, &g_al, &o);
    return r && g_al.status == 200 && mqvpn_server_get_n_clients(e->svr) == 1 ? r : NULL;
}

/* Close the phase's request and wait until both sides are done with it: its
 * close notification must not land on the next request, which reuses g_al. */
static void
al_close(const env_t *e, xqc_h3_request_t *r)
{
    xqc_h3_request_close(r);
    WAIT(e, g_al.closed && mqvpn_server_get_n_clients(e->svr) == 0);
}

/* c[0], c[1] are what an agreed stream gets first, for the newest session:
 * one ADDRESS_ASSIGN with the whole list, one ROUTE_ADVERTISEMENT. */
static int
first_two_ok(const cap_t *c, int v6)
{
    uint8_t aa[32], ra[64];
    size_t na = put_ent(aa, 0, 4, g_last_assigned_ip, 32);
    if (v6) na += put_ent(aa + na, 0, 6, g_last_assigned_ip6, 128);
    size_t nr = mqvpn_route_adv_encode_all(v6, ra, sizeof(ra));
    return nr > 0 && cap_is(&c[0], XQC_H3_CAPSULE_ADDRESS_ASSIGN, aa, na) &&
           cap_is(&c[1], XQC_H3_CAPSULE_ROUTE_ADVERTISEMENT, ra, nr);
}

/* The answer to REQ_V4_ANY on a dual-stack session. */
static int
answer_ok(const cap_t *c)
{
    uint8_t aa[32];
    size_t na = put_ent(aa, 1, 4, g_last_assigned_ip, 32);
    na += put_ent(aa + na, 0, 6, g_last_assigned_ip6, 128);
    return cap_is(c, XQC_H3_CAPSULE_ADDRESS_ASSIGN, aa, na);
}

/* The body a stream without the agreement gets, byte for byte: ASSIGN(v4),
 * ROUTE(v4), or with an IPv6 pool ASSIGN(v4), ASSIGN(v6), ROUTE(v4), ROUTE(v6). */
static int
legacy_body_ok(const cli_req_ctx_t *ctx, int v6)
{
    uint8_t w[78];
    size_t n = 0;
    w[n++] = 0x01;
    w[n++] = 7;
    n += put_ent(w + n, 0, 4, g_last_assigned_ip, 32);
    if (v6) {
        w[n++] = 0x01;
        w[n++] = 19;
        n += put_ent(w + n, 0, 6, g_last_assigned_ip6, 128);
    }
    w[n++] = 0x03;
    w[n++] = 10;
    w[n++] = 4;
    memset(w + n, 0x00, 4);
    memset(w + n + 4, 0xff, 4);
    n += 8;
    w[n++] = 0;
    if (v6) {
        w[n++] = 0x03;
        w[n++] = 34;
        w[n++] = 6;
        memset(w + n, 0x00, 16);
        memset(w + n + 16, 0xff, 16);
        n += 32;
        w[n++] = 0;
    }
    return n == (v6 ? 78 : 21) && ctx->body_len == n && memcmp(ctx->body, w, n) == 0;
}

/* A request that does not declare the list (addr_list 0, 2, 3 or 4): no echo
 * and the legacy body. */
static int
legacy_case(const env_t *e, int addr_list, const char *what)
{
    cap_t c[8];
    xqc_h3_request_t *r = al_open(e, addr_list);
    if (check(r != NULL, "request gets 200")) return 1;
    int n = wait_caps(e, &g_al, 4, c, 8);
    int rc = check(n == 4 && hdr_count(&g_al, MQVPN_ADDR_LIST_HDR_NAME, 1) == 0 &&
                       legacy_body_ok(&g_al, 1),
                   what);
    al_close(e, r);
    return rc;
}

static int
legacy_body_without_v6_pool(const env_t *e)
{
    cap_t c[8];
    xqc_h3_request_t *r = al_open(e, 0);
    if (check(r != NULL, "request gets 200")) return 1;
    int n = wait_caps(e, &g_al, 2, c, 8);
    int rc = check(n == 2 && hdr_count(&g_al, MQVPN_ADDR_LIST_HDR_NAME, 1) == 0 &&
                       legacy_body_ok(&g_al, 0),
                   "no header, no IPv6 pool: no echo, ASSIGN (IPv4) and ROUTE (IPv4)");
    al_close(e, r);
    return rc;
}

/* An agreed request that has received its first two capsules. */
static xqc_h3_request_t *
agreed_open(const env_t *e, int v6)
{
    cap_t c[8];
    xqc_h3_request_t *r = al_open(e, 1);
    if (!r) return NULL;
    return wait_caps(e, &g_al, 2, c, 8) == 2 && first_two_ok(c, v6) ? r : NULL;
}

static int
addr_list_request_v6_without_pool(const env_t *e)
{
    const uint8_t reqs[] = {1, 4, 0, 0, 0, 0, 32, 2, 6, 0, 0, 0, 0,
                            0, 0, 0, 0, 0, 0, 0,  0, 0, 0, 0, 0, 128};
    cap_t c[8];
    uint8_t want[32];
    xqc_h3_request_t *r = agreed_open(e, 0);
    if (check(r != NULL && hdr_count(&g_al, "mqvpn-addr-list: 1", 0) == 1,
              "no IPv6 pool: echo, one ASSIGN (IPv4 only), one ROUTE (IPv4 only)"))
        return 1;
    int rc = check(cli_send_cap(e, &g_al, r, XQC_H3_CAPSULE_ADDRESS_REQUEST, reqs,
                                sizeof(reqs)) == 0,
                   "ADDRESS_REQUEST {1: IPv4 any, 2: IPv6 any} sent");
    int n = wait_caps(e, &g_al, 3, c, 8);
    size_t nw = put_ent(want, 1, 4, g_last_assigned_ip, 32);
    nw += put_ent(want + nw, 2, 6, ZERO16, 128);
    rc |= check(n == 3 && cap_is(&c[2], XQC_H3_CAPSULE_ADDRESS_ASSIGN, want, nw),
                "answer: ID 1 = the IPv4 host, ID 2 = ::/128");
    al_close(e, r);
    return rc;
}

static int
addr_list_echo_and_one_capsule_each(const env_t *e)
{
    xqc_h3_request_t *r = agreed_open(e, 1);
    int rc = check(hdr_count(&g_al, "mqvpn-addr-list: 1", 0) == 1 &&
                       hdr_count(&g_al, MQVPN_ADDR_LIST_HDR_NAME, 1) == 1,
                   "declared: the 200 echoes mqvpn-addr-list: 1");
    rc |= check(r != NULL, "body: one ASSIGN (IPv4 /32, IPv6 /128), one ROUTE (both)");
    if (r) al_close(e, r);
    return rc;
}

static int
addr_list_not_declared_is_legacy(const env_t *e)
{
    return legacy_case(e, 0, "no header: no echo, the four legacy capsules");
}

static int
addr_list_bad_declarations(const env_t *e)
{
    int rc = legacy_case(e, 2, "header twice (1, 1): no echo, legacy capsules");
    if (rc == 0) rc = legacy_case(e, 3, "value 2: no echo, legacy capsules");
    if (rc == 0) rc = legacy_case(e, 4, "header twice (1, 2): no echo, legacy capsules");
    return rc;
}

static int
addr_list_request_answered(const env_t *e)
{
    cap_t c[8];
    xqc_h3_request_t *r = agreed_open(e, 1);
    if (check(r != NULL, "agreed tunnel up")) return 1;
    int rc = check(cli_send_cap(e, &g_al, r, XQC_H3_CAPSULE_ADDRESS_REQUEST, REQ_V4_ANY,
                                sizeof(REQ_V4_ANY)) == 0,
                   "ADDRESS_REQUEST {1: IPv4 any} sent");
    int n = wait_caps(e, &g_al, 3, c, 8);
    rc |= check(n == 3 && answer_ok(&c[2]),
                "one more capsule: ID 1 = the IPv4 host, ID 0 = the IPv6 host");
    al_close(e, r);
    return rc;
}

static int
addr_list_request_right_after_200(const env_t *e)
{
    static const uint8_t cap[] = {0x02, 7, 1, 4, 0, 0, 0, 0, 32};
    cap_t c[8];
    g_on_200 = cap;
    g_on_200_len = sizeof(cap);
    xqc_h3_request_t *r = al_open(e, 1);
    if (check(r != NULL && g_on_200 == NULL, "request written with the 200 headers"))
        return 1;
    int n = wait_caps(e, &g_al, 3, c, 8);
    int rc = check(n == 3 && first_two_ok(c, 1) && answer_ok(&c[2]),
                   "first two capsules, then the answer: nothing lost");
    al_close(e, r);
    return rc;
}

static int
addr_list_request_split_delivery(const env_t *e)
{
    static const uint8_t cap[] = {0x02, 7, 1, 4, 0, 0, 0, 0, 32};
    cap_t c[8];
    xqc_h3_request_t *r = agreed_open(e, 1);
    if (check(r != NULL, "agreed tunnel up")) return 1;
    int rc = check(cli_send_all(e, &g_al, r, cap, 5) == 0, "first 5 bytes sent");
    settle(e);
    rc |= check(split_caps(&g_al, c, 8) == 2, "no answer to half a capsule");
    rc |= check(cli_send_all(e, &g_al, r, cap + 5, sizeof(cap) - 5) == 0, "rest sent");
    int n = wait_caps(e, &g_al, 3, c, 8);
    rc |= check(n == 3 && answer_ok(&c[2]), "one answer");
    al_close(e, r);
    return rc;
}

static int
addr_list_many_requests_answered(const env_t *e)
{
    enum { N6 = 2000, L6 = N6 * 26 };
    cap_t c[8];
    xqc_h3_request_t *r = agreed_open(e, 1);
    if (check(r != NULL, "agreed tunnel up")) return 1;
    uint8_t *pay = malloc(L6), *want = malloc(L6 + 16);
    if (!pay || !want) abort();

    /* 33 IPv4 requests, IDs 1..33: the first gets the host, the rest a denial. */
    size_t np = 0, nw = 0;
    for (int i = 0; i < 33; i++) {
        np += put_ent(pay + np, (uint8_t)(i + 1), 4, ZERO16, 32);
        nw +=
            put_ent(want + nw, (uint8_t)(i + 1), 4, i ? ZERO16 : g_last_assigned_ip, 32);
    }
    nw += put_ent(want + nw, 0, 6, g_last_assigned_ip6, 128);
    int rc =
        check(cli_send_cap(e, &g_al, r, XQC_H3_CAPSULE_ADDRESS_REQUEST, pay, np) == 0,
              "33 IPv4 requests sent");
    int n = wait_caps(e, &g_al, 3, c, 8);
    rc |= check(n == 3 && cap_is(&c[2], XQC_H3_CAPSULE_ADDRESS_ASSIGN, want, nw),
                "one ASSIGN: 33 answered entries, then the IPv6 host with ID 0");

    /* 2,000 IPv6 requests with 8-byte IDs (2^30 + i) in one 52,000-byte capsule. */
    for (int i = 0; i < N6; i++) {
        uint8_t *p = pay + i * 26;
        const uint8_t id[8] = {0xc0, 0, 0, 0, 0x40, 0, (uint8_t)(i >> 8), (uint8_t)i};
        memcpy(p, id, 8);
        p[8] = 6;
        memset(p + 9, 0, 16);
        p[25] = 128;
    }
    memcpy(want, pay, L6);
    memcpy(want + 9, g_last_assigned_ip6, 16);
    nw = L6 + put_ent(want + L6, 0, 4, g_last_assigned_ip, 32);
    rc |= check(cli_send_cap(e, &g_al, r, XQC_H3_CAPSULE_ADDRESS_REQUEST, pay, L6) == 0,
                "2,000 IPv6 requests sent");
    n = wait_caps(e, &g_al, 4, c, 8);
    rc |= check(n == 4 && cap_is(&c[3], XQC_H3_CAPSULE_ADDRESS_ASSIGN, want, nw),
                "one ASSIGN: 2,000 answered entries, then the IPv4 host with ID 0");
    rc |= check(mqvpn_server_get_n_clients(e->svr) == 1 && !g_al.closed,
                "the session stays established");
    free(pay);
    free(want);
    al_close(e, r);
    return rc;
}

/* The capsule makes the server end that request: the client sees the stream
 * close and the session is gone. The next al_open on the same connection
 * proves the connection survived. */
static int
ends_stream(const env_t *e, uint64_t type, const uint8_t *payload, size_t len,
            const char *what)
{
    xqc_h3_request_t *r = agreed_open(e, 1);
    if (check(r != NULL, "agreed tunnel up (same connection)")) return 1;
    const int ends = g_end_stream_logs;
    int rc = check(cli_send_cap(e, &g_al, r, type, payload, len) == 0, "capsule sent");
    WAIT(e, g_al.closed && mqvpn_server_get_n_clients(e->svr) == 0);
    rc |= check(g_al.closed && mqvpn_server_get_n_clients(e->svr) == 0, what);
    rc |= check(g_end_stream_logs == ends + 1, "one stream-end line");
    rc |= check(g_al.reset_code == H3_MESSAGE_ERROR, "reset with H3_MESSAGE_ERROR");
    return rc;
}

/* The client ends its half inside a capsule: malformed (RFC 9297 §3.3).
 * fin_alone sends the FIN after the bytes, in a frame of its own. */
static int
fin_inside_capsule(const env_t *e, int fin_alone, const char *what)
{
    uint8_t cap[16];
    const uint8_t pay[] = {1, 4, 0, 0, 0, 0, 32};
    size_t n = 0;
    xqc_h3_ext_capsule_encode(cap, sizeof(cap), &n, XQC_H3_CAPSULE_ADDRESS_REQUEST, pay,
                              sizeof(pay));
    xqc_h3_request_t *r = agreed_open(e, 1);
    if (check(r != NULL, "agreed tunnel up (same connection)")) return 1;
    const int ends = g_end_stream_logs;
    int rc =
        check(xqc_h3_request_send_body(r, cap, n - 3, !fin_alone) == (ssize_t)(n - 3),
              "part of a capsule sent");
    if (fin_alone) {
        settle(e);
        rc |= check(g_end_stream_logs == ends && mqvpn_server_get_n_clients(e->svr) == 1,
                    "half a capsule on an open stream is not an error");
        rc |= check(xqc_h3_request_send_body(r, NULL, 0, 1) == 0, "FIN alone sent");
    }
    WAIT(e, g_al.closed && mqvpn_server_get_n_clients(e->svr) == 0);
    rc |= check(g_al.closed && mqvpn_server_get_n_clients(e->svr) == 0 &&
                    g_end_stream_logs == ends + 1,
                what);
    rc |= check(g_al.reset_code == H3_MESSAGE_ERROR, "reset with H3_MESSAGE_ERROR");
    return rc;
}

static int
addr_list_fin_inside_capsule_ends_stream(const env_t *e)
{
    int rc =
        fin_inside_capsule(e, 0, "FIN with half a capsule: stream closed, 0 sessions");
    if (rc == 0)
        rc = fin_inside_capsule(e, 1,
                                "FIN after half a capsule: stream closed, 0 sessions");
    if (rc) return rc;

    /* at a capsule boundary the end is not an error */
    uint8_t cap[16];
    const uint8_t pay[] = {1, 4, 0, 0, 0, 0, 32};
    size_t n = 0;
    xqc_h3_ext_capsule_encode(cap, sizeof(cap), &n, XQC_H3_CAPSULE_ADDRESS_REQUEST, pay,
                              sizeof(pay));
    xqc_h3_request_t *r = agreed_open(e, 1);
    if (check(r != NULL, "agreed tunnel up (same connection)")) return 1;
    const int ends = g_end_stream_logs;
    rc = check(xqc_h3_request_send_body(r, cap, n, 1) == (ssize_t)n,
               "a whole capsule and FIN");
    settle(e);
    rc |= check(g_end_stream_logs == ends && mqvpn_server_get_n_clients(e->svr) == 1,
                "FIN at a capsule boundary: no stream-end line, session up");
    al_close(e, r);
    return rc;
}

static int
addr_list_bad_request_ends_stream_only(const env_t *e)
{
    const uint8_t id0[] = {0, 4, 0, 0, 0, 0, 32}, cut[] = {1, 4, 0, 0, 0};
    int rc = ends_stream(e, XQC_H3_CAPSULE_ADDRESS_REQUEST, NULL, 0,
                         "ADDRESS_REQUEST with no entry: stream closed, 0 sessions");
    if (rc == 0)
        rc = ends_stream(e, XQC_H3_CAPSULE_ADDRESS_REQUEST, id0, sizeof(id0),
                         "ADDRESS_REQUEST with ID 0: stream closed, 0 sessions");
    if (rc == 0)
        rc = ends_stream(e, XQC_H3_CAPSULE_ADDRESS_REQUEST, cut, sizeof(cut),
                         "truncated ADDRESS_REQUEST: stream closed, 0 sessions");
    if (rc) return rc;
    xqc_h3_request_t *r = al_open(e, 1);
    rc = check(r != NULL, "a following request on the same connection gets 200");
    if (r) al_close(e, r);
    return rc;
}

/* The session ends with the server's reset, not with the client's half of the
 * stream: the client reads no packet between its capsule and the check. */
static int
bad_request_releases_session_at_once(const env_t *e)
{
    static const uint8_t cap[] = {0x02, 0}; /* ADDRESS_REQUEST with no entry */
    uint8_t pkt[40] = {0x45, 0, 0, 40, [8] = 64, [9] = 17, [12] = 8, 8, 8, 8};
    xqc_h3_request_t *r = agreed_open(e, 1);
    if (check(r != NULL, "agreed tunnel up")) return 1;
    memcpy(pkt + 16, g_last_assigned_ip, 4);
    const int dgrams = g_cli_dgrams;
    int rc = check(xqc_h3_request_send_body(r, (unsigned char *)cap, sizeof(cap), 0) ==
                       (ssize_t)sizeof(cap),
                   "capsule written");
    xqc_engine_main_logic(g_cli_engine);
    for (int i = 0; i < 400 && mqvpn_server_get_n_clients(e->svr) > 0; i++) {
        struct pollfd p = {.fd = e->svr_fd, .events = POLLIN};
        poll(&p, 1, 5);
        mqvpn_bind_posix_server_drain(e->tctx, e->svr, 64);
        mqvpn_server_tick(e->svr);
    }
    rc |= check(mqvpn_server_get_n_clients(e->svr) == 0 && !g_al.closed,
                "0 sessions while the client's half of the stream is open");
    rc |= check(mqvpn_server_on_tun_packet(e->svr, pkt, sizeof(pkt)) == MQVPN_OK,
                "a packet for the address it had is taken");

    /* A tunnel set up before the old stream is gone must survive its close. */
    static cli_req_ctx_t next;
    const cli_opts_t o = {.addr_list = 1};
    xqc_h3_request_t *r2 = send_req(e, &next, &o);
    WAIT(e, g_al.closed);
    settle(e);
    rc |= check(g_al.closed && g_cli_dgrams == dgrams, "and not forwarded");
    rc |= check(r2 && next.status == 200 && !next.closed &&
                    mqvpn_server_get_n_clients(e->svr) == 1,
                "the next tunnel outlives the old stream's close");
    if (r2 && !next.closed) xqc_h3_request_close(r2);
    WAIT(e, next.closed && mqvpn_server_get_n_clients(e->svr) == 0);
    free(next.body);
    next.body = NULL;
    return rc;
}

static const uint8_t BAD_ASSIGN[] = {0, 4, 10, 0, 0, 9, 33}; /* prefix 33 */
/* 10.0.0.0-10.0.0.255 and 10.0.0.128-10.0.1.0 overlap */
static const uint8_t BAD_ROUTE[] = {4, 10, 0, 0, 0,   10, 0, 0, 255, 0,
                                    4, 10, 0, 0, 128, 10, 0, 1, 0,   0};

static int
addr_list_client_capsules_validated(const env_t *e)
{
    cap_t c[8];
    uint8_t route[16], want[8];
    size_t nr = mqvpn_route_adv_encode_all(0, route, sizeof(route));
    int rc = ends_stream(e, XQC_H3_CAPSULE_ADDRESS_ASSIGN, BAD_ASSIGN, sizeof(BAD_ASSIGN),
                         "agreed, ADDRESS_ASSIGN with prefix 33: stream closed");
    if (rc == 0)
        rc = ends_stream(e, XQC_H3_CAPSULE_ROUTE_ADVERTISEMENT, BAD_ROUTE,
                         sizeof(BAD_ROUTE),
                         "agreed, overlapping ROUTE_ADVERTISEMENT: stream closed");
    if (rc) return rc;

    /* The answer to the request behind it shows the capsule was read. */
    xqc_h3_request_t *r = agreed_open(e, 1);
    if (check(r != NULL, "agreed tunnel up (the connection is alive)")) return 1;
    rc |= check(
        cli_send_cap(e, &g_al, r, XQC_H3_CAPSULE_ROUTE_ADVERTISEMENT, route, nr) == 0 &&
            cli_send_cap(e, &g_al, r, XQC_H3_CAPSULE_ADDRESS_REQUEST, REQ_V4_ANY,
                         sizeof(REQ_V4_ANY)) == 0,
        "well-formed ROUTE_ADVERTISEMENT, then a request, sent");
    int n = wait_caps(e, &g_al, 3, c, 8);
    rc |= check(n == 3 && answer_ok(&c[2]) && !g_al.closed &&
                    mqvpn_server_get_n_clients(e->svr) == 1,
                "agreed, well-formed ROUTE_ADVERTISEMENT: tunnel stays up");
    al_close(e, r);

    r = al_open(e, 0);
    if (check(r != NULL, "tunnel without the header up")) return 1;
    rc |= check(cli_send_cap(e, &g_al, r, XQC_H3_CAPSULE_ADDRESS_ASSIGN, BAD_ASSIGN,
                             sizeof(BAD_ASSIGN)) == 0 &&
                    cli_send_cap(e, &g_al, r, XQC_H3_CAPSULE_ROUTE_ADVERTISEMENT,
                                 BAD_ROUTE, sizeof(BAD_ROUTE)) == 0 &&
                    cli_send_cap(e, &g_al, r, XQC_H3_CAPSULE_ADDRESS_REQUEST, REQ_V4_ANY,
                                 sizeof(REQ_V4_ANY)) == 0,
                "the same malformed capsules, then a request, sent");
    n = wait_caps(e, &g_al, 5, c, 8);
    size_t nw = put_ent(want, 1, 4, g_last_assigned_ip, 32);
    rc |= check(n == 5 && cap_is(&c[4], XQC_H3_CAPSULE_ADDRESS_ASSIGN, want, nw) &&
                    !g_al.closed && mqvpn_server_get_n_clients(e->svr) == 1,
                "no header: both ignored, legacy answer, tunnel stays up");
    al_close(e, r);
    return rc;
}

enum { OVERSIZED = 70000 };

static int
legacy_oversized_capsule_still_skipped(const env_t *e)
{
    cap_t c[8];
    uint8_t want[8];
    xqc_h3_request_t *r = al_open(e, 0);
    if (check(r != NULL, "tunnel without the header up")) return 1;
    uint8_t *big = calloc(1, OVERSIZED);
    if (!big) abort();
    int rc = check(
        cli_send_cap(e, &g_al, r, XQC_H3_CAPSULE_ADDRESS_ASSIGN, big, OVERSIZED) == 0 &&
            cli_send_cap(e, &g_al, r, XQC_H3_CAPSULE_ADDRESS_REQUEST, REQ_V4_ANY,
                         sizeof(REQ_V4_ANY)) == 0,
        "70,000-byte ADDRESS_ASSIGN, then a request, sent");
    int n = wait_caps(e, &g_al, 5, c, 8);
    size_t nw = put_ent(want, 1, 4, g_last_assigned_ip, 32);
    rc |= check(n == 5 && cap_is(&c[4], XQC_H3_CAPSULE_ADDRESS_ASSIGN, want, nw) &&
                    mqvpn_server_get_n_clients(e->svr) == 1 && g_overflow_logs == 0,
                "no header: skipped, the request behind it answered");
    free(big);
    al_close(e, r);
    return rc;
}

static int g_conn2_closed;

/* Runs on its own connection: the server closes it. */
static int
agreed_oversized_capsule_closes_connection(const env_t *e)
{
    xqc_h3_request_t *r = agreed_open(e, 1);
    if (check(r != NULL, "agreed tunnel up on the second connection")) return 1;
    uint8_t *big = calloc(1, OVERSIZED);
    if (!big) abort();
    /* The send is cut off when the connection goes. */
    cli_send_cap(e, &g_al, r, XQC_H3_CAPSULE_ADDRESS_ASSIGN, big, OVERSIZED);
    WAIT(e, g_conn2_closed);
    free(big);
    return check(g_conn2_closed && g_overflow_logs == 1 &&
                     mqvpn_server_get_n_clients(e->svr) == 0,
                 "agreed: connection closed, the overflow line logged once");
}

/* The server cannot send the answer: a failure of its own, so the connection
 * goes, not just the stream. Runs on its own connection. */
static int
answer_failure_closes_connection(const env_t *e, int addr_list)
{
    cap_t c[8];
    xqc_h3_request_t *r = al_open(e, addr_list);
    const int first = addr_list ? 2 : 4;
    if (check(r != NULL && wait_caps(e, &g_al, first, c, 8) == first,
              "tunnel up on a connection of its own"))
        return 1;
    const int ends = g_end_stream_logs, errs = g_answer_err_logs;
    mqvpn_server_test_cap_send_fail(e->svr, 1);
    /* The send may be cut off when the connection goes. */
    cli_send_cap(e, &g_al, r, XQC_H3_CAPSULE_ADDRESS_REQUEST, REQ_V4_ANY,
                 sizeof(REQ_V4_ANY));
    WAIT(e, g_conn2_closed);
    mqvpn_server_test_cap_send_fail(e->svr, 0);
    return check(g_conn2_closed && mqvpn_server_get_n_clients(e->svr) == 0 &&
                     g_answer_err_logs == errs + 1 && g_end_stream_logs == ends,
                 "connection closed, the send error logged once, no stream-end line");
}

static int
agreed_answer_failure_closes_connection(const env_t *e)
{
    return answer_failure_closes_connection(e, 1);
}

static int
legacy_answer_failure_closes_connection(const env_t *e)
{
    return answer_failure_closes_connection(e, 0);
}

/* A client that reads its answers through a small window writes requests
 * faster than the answers drain: the server stops reading requests while
 * answers wait, so every request is answered and the session stays. */
static int
pipelined_requests_all_answered(const env_t *e)
{
    enum { N6 = 2000, L6 = N6 * 26, K = 8 };
    static cap_t c[64];
    cli_req_ctx_t *ctx = &g_al;
    xqc_h3_request_t *r = al_open(e, 1);
    if (check(r != NULL, "tunnel up")) return 1;
    uint8_t *pay = malloc(L6), *all = malloc((size_t)K * (L6 + 16));
    size_t alen = 0;
    if (!pay || !all) abort();
    for (int i = 0; i < N6; i++) {
        const uint8_t ent[26] = {0xc0,       0, 0,         0, 0x40, 0, (uint8_t)(i >> 8),
                                 (uint8_t)i, 6, [25] = 128};
        memcpy(pay + i * 26, ent, 26);
    }
    for (int k = 0; k < K; k++) {
        size_t w = 0;
        if (xqc_h3_ext_capsule_encode(all + alen, (size_t)K * (L6 + 16) - alen, &w,
                                      XQC_H3_CAPSULE_ADDRESS_REQUEST, pay, L6) != XQC_OK)
            abort();
        alen += w;
    }
    settle(e);
    const int first = split_caps(ctx, c, 64); /* what the tunnel starts with */
    int rc = check(cli_send_all(e, ctx, r, all, alen) == 0, "8 requests of 52,000 bytes");
    WAIT(e, split_caps(ctx, c, 64) >= first + K || g_conn2_closed || ctx->closed);
    rc |= check(split_caps(ctx, c, 64) == first + K && !ctx->closed && !g_conn2_closed &&
                    mqvpn_server_get_n_clients(e->svr) == 1,
                "every request answered, the session stays up");
    free(pay);
    free(all);
    if (!ctx->closed && !g_conn2_closed) al_close(e, r);
    return rc;
}

/* Queued capsules fail on the write notification: it returns negative, which
 * is what makes xquic close the connection. The hook stands in for xquic's
 * notification, so the close itself is not observed. */
static int
flush_failure_fails_write_notification(const env_t *e)
{
    mqvpn_server_test_cap_send_again(e->svr, 2);
    xqc_h3_request_t *r = al_open(e, 1);
    if (check(r != NULL, "agreed request gets 200 while the stream takes nothing"))
        return 1;
    const uint32_t off = g_last_assigned_ip[3];
    settle(e);
    int rc = check(mqvpn_server_test_cap_tx_pending(e->svr, off) == 1, "capsules queued");
    const int ends = g_end_stream_logs, errs = g_flush_err_logs;
    mqvpn_server_test_cap_send_fail(e->svr, 1);
    rc |= check(mqvpn_server_test_tunnel_writable(e->svr, off) < 0,
                "the write notification reports the failure");
    mqvpn_server_test_cap_send_fail(e->svr, 0);
    rc |= check(mqvpn_server_test_cap_tx_pending(e->svr, off) == 0 &&
                    g_flush_err_logs == errs + 1 && g_end_stream_logs == ends,
                "queue freed, the send error logged once, no stream-end line");
    return rc;
}

static int
blocked_capsules_flush_in_order(const env_t *e)
{
    cap_t c[8];
    mqvpn_server_test_cap_send_again(e->svr, 2);
    xqc_h3_request_t *r = al_open(e, 1);
    if (check(r != NULL, "agreed request gets 200 while the stream takes nothing"))
        return 1;
    const uint32_t off = g_last_assigned_ip[3];
    settle(e);
    int rc =
        check(g_al.body_len == 0 && mqvpn_server_test_cap_tx_pending(e->svr, off) == 1,
              "no capsule received, both queued");
    rc |=
        check(mqvpn_server_test_tunnel_writable(e->svr, off) == 0, "write notification");
    int n = wait_caps(e, &g_al, 2, c, 8);
    rc |= check(n == 2 && first_two_ok(c, 1) &&
                    mqvpn_server_test_cap_tx_pending(e->svr, off) == 0,
                "exactly the two capsules, whole and in order; nothing queued");

    mqvpn_server_test_cap_send_again(e->svr, 1);
    rc |= check(cli_send_cap(e, &g_al, r, XQC_H3_CAPSULE_ADDRESS_REQUEST, REQ_V4_ANY,
                             sizeof(REQ_V4_ANY)) == 0,
                "ADDRESS_REQUEST sent");
    WAIT(e, mqvpn_server_test_cap_tx_pending(e->svr, off) == 1);
    settle(e);
    rc |= check(mqvpn_server_test_cap_tx_pending(e->svr, off) == 1 &&
                    split_caps(&g_al, c, 8) == 2,
                "the answer waits for the write notification");
    rc |=
        check(mqvpn_server_test_tunnel_writable(e->svr, off) == 0, "write notification");
    n = wait_caps(e, &g_al, 3, c, 8);
    rc |= check(n == 3 && answer_ok(&c[2]) &&
                    mqvpn_server_test_cap_tx_pending(e->svr, off) == 0,
                "the answer arrives once");
    al_close(e, r);
    return rc;
}

static int
close_while_pending(const env_t *e)
{
    mqvpn_server_test_cap_send_again(e->svr, 100);
    xqc_h3_request_t *r = al_open(e, 1);
    if (check(r != NULL, "agreed request gets 200 while the stream takes nothing"))
        return 1;
    int rc = check(mqvpn_server_test_cap_tx_pending(e->svr, g_last_assigned_ip[3]) == 1,
                   "capsules queued");
    al_close(e, r);
    rc |= check(mqvpn_server_get_n_clients(e->svr) == 0,
                "client closes the request: 0 sessions");
    mqvpn_server_test_cap_send_again(e->svr, 0);

    r = agreed_open(e, 1);
    rc |= check(r != NULL && g_al.body_len == 2 + 26 + 2 + 44 &&
                    mqvpn_server_test_cap_tx_pending(e->svr, g_last_assigned_ip[3]) == 0,
                "next request: 200 and its own two capsules, nothing of the old queue");
    if (r) al_close(e, r);
    return rc;
}

static int
headers_full(const env_t *e)
{
    const cli_opts_t o = {
        .sched = "minrtt", .dedup = 1, .reorder = 1, .auth = 1, .addr_list = 1};
    xqc_h3_request_t *r = send_req(e, &g_al, &o);
    int rc = check(r && g_al.status == 200 && g_al.n_hdrs == 6, "200 with 6 headers");
    rc |= check(
        hdr_count(&g_al, "capsule-protocol: ?1", 0) == 1 &&
            hdr_count(&g_al, MQVPN_REORDER_HDR_NAME ": " MQVPN_REORDER_HDR_VALUE, 0) ==
                1 &&
            hdr_count(&g_al, MQVPN_DEDUP_HDR_NAME ": " MQVPN_DEDUP_HDR_VALUE, 0) == 1 &&
            hdr_count(&g_al, "mqvpn-scheduler: minrtt", 0) == 1 &&
            hdr_count(&g_al, "mqvpn-addr-list: 1", 0) == 1,
        "reorder, dedup, scheduler and addr-list echoes");
    if (r) al_close(e, r);
    return rc;
}

/* A second server, with an IPv6 pool, reorder and dedup, and a fresh client. */
static int
addr_list_phases(void)
{
    int rc = 0;
    struct sockaddr_in svr_addr, cli_addr;
    int svr_fd = make_udp_loopback(&svr_addr);
    int cli_fd = make_udp_loopback(&cli_addr);
    if (svr_fd < 0 || cli_fd < 0) {
        printf("FAIL: socket setup\n");
        return 1;
    }
    g_cli_fd = cli_fd;

    static scope_rec_t rec;
    void *tctx = NULL;
    mqvpn_server_t *svr = svr_start(svr_fd, &svr_addr, 1, NULL, &rec, &tctx);
    if (!svr) return 1;

    g_handshake_finished = 0;
    if (cli_engine_new() != 0 || cli_connect(&svr_addr, NULL, &g_cli_cid) != 0) return 1;
    pump_wait(svr, tctx, svr_fd, &cli_addr, cli_fd, 2000, &g_handshake_finished);
    if (check(g_handshake_finished, "handshake with the dual-stack server")) return 1;

    env_t env = {svr,       tctx, svr_fd, &cli_addr, cli_fd, ntohs(svr_addr.sin_port),
                 &g_cli_cid};
    const env_t *e = &env;
    RUN_PHASE(e, addr_list_echo_and_one_capsule_each);
    RUN_PHASE(e, addr_list_not_declared_is_legacy);
    RUN_PHASE(e, addr_list_bad_declarations);
    RUN_PHASE(e, addr_list_request_answered);
    RUN_PHASE(e, addr_list_request_right_after_200);
    RUN_PHASE(e, addr_list_request_split_delivery);
    RUN_PHASE(e, addr_list_many_requests_answered);
    RUN_PHASE(e, addr_list_bad_request_ends_stream_only);
    RUN_PHASE(e, addr_list_fin_inside_capsule_ends_stream);
    RUN_PHASE(e, bad_request_releases_session_at_once);
    RUN_PHASE(e, addr_list_client_capsules_validated);
    RUN_PHASE(e, blocked_capsules_flush_in_order);
    RUN_PHASE(e, close_while_pending);
    RUN_PHASE(e, headers_full);
    RUN_PHASE(e, legacy_oversized_capsule_still_skipped);

    /* Last, each on a connection of its own: the server closes it. */
    static xqc_cid_t cid2;
    env.cid = &cid2;
#define RUN_ON_NEW_CONN(fn)                                                 \
    do {                                                                    \
        g_handshake_finished = 0;                                           \
        g_conn2_closed = 0;                                                 \
        if (rc == 0) {                                                      \
            if (cli_connect(&svr_addr, &g_conn2_closed, &cid2) == 0)        \
                pump_wait(svr, tctx, svr_fd, &cli_addr, cli_fd, 2000,       \
                          &g_handshake_finished);                           \
            rc = check(g_handshake_finished, #fn ": new connection is up"); \
        }                                                                   \
        RUN_PHASE(e, fn);                                                   \
    } while (0)
    RUN_ON_NEW_CONN(agreed_answer_failure_closes_connection);
    RUN_ON_NEW_CONN(legacy_answer_failure_closes_connection);
    RUN_ON_NEW_CONN(agreed_oversized_capsule_closes_connection);
    g_cli_small_window = 1;
    RUN_ON_NEW_CONN(pipelined_requests_all_answered);
    g_cli_small_window = 0;
    /* Last: its connection stays open. */
    RUN_ON_NEW_CONN(flush_failure_fails_write_notification);
#undef RUN_ON_NEW_CONN

    xqc_engine_destroy(g_cli_engine);
    mqvpn_server_destroy(svr);
    close(cli_fd);
    close(svr_fd);
    free(g_al.body);
    g_al.body = NULL;
    return rc;
}

/* ─── site users (UserRoutes) ─── */

/* Responses the server handed to xquic (linked with --wrap): a 403 whose
 * connection is closed in the same callback does not reach the client. */
static int g_svr_200s, g_svr_403s;

ssize_t __real_xqc_h3_request_send_headers(xqc_h3_request_t *h3_request,
                                           xqc_http_headers_t *headers, uint8_t fin);
ssize_t __wrap_xqc_h3_request_send_headers(xqc_h3_request_t *h3_request,
                                           xqc_http_headers_t *headers, uint8_t fin);

ssize_t
__wrap_xqc_h3_request_send_headers(xqc_h3_request_t *h3_request,
                                   xqc_http_headers_t *headers, uint8_t fin)
{
    const xqc_http_header_t *h = &headers->headers[0];
    if (h->name.iov_len == 7 && memcmp(h->name.iov_base, ":status", 7) == 0) {
        g_svr_200s += memcmp(h->value.iov_base, "200", 3) == 0;
        g_svr_403s += memcmp(h->value.iov_base, "403", 3) == 0;
    }
    return __real_xqc_h3_request_send_headers(h3_request, headers, fin);
}

static const mqvpn_lan_prefix_t TOKYO_LAN32 = {{172, 16, 5, 9}, 32};
static const mqvpn_lan_prefix_t TOKYO_LAN24 = {{192, 168, 10, 0}, 24};
enum { TOKYO_OFF = 10 };

/* tokyo and osaka are site users, bob is a normal one. */
static void
site_users(mqvpn_config_t *cfg)
{
    if (mqvpn_config_add_user_ip(cfg, "tokyo", "kt", "10.0.0.10") != MQVPN_OK ||
        mqvpn_config_add_user_ip(cfg, "osaka", "ko", "10.0.0.11") != MQVPN_OK ||
        mqvpn_config_add_user(cfg, "bob", "kb") != MQVPN_OK ||
        mqvpn_config_add_user_route(cfg, "tokyo", "172.16.5.9/32") != MQVPN_OK ||
        mqvpn_config_add_user_route(cfg, "tokyo", "192.168.10.0/24") != MQVPN_OK ||
        mqvpn_config_add_user_route(cfg, "osaka", "0.0.0.0/0") != MQVPN_OK)
        abort();
}

static void
site_users_max1(mqvpn_config_t *cfg)
{
    site_users(cfg);
    if (mqvpn_config_set_max_clients(cfg, 1) != MQVPN_OK) abort();
}

/* A connection of its own with one request on it. */
typedef struct {
    env_t e; /* the server's, with this connection's cid */
    xqc_cid_t cid;
    int conn_closed;
    cli_req_ctx_t ctx;
    xqc_h3_request_t *req;
} site_cli_t;

/* Connect and send one CONNECT-IP; waits for its response or its end. */
static int
site_login(const env_t *e, site_cli_t *c, const char *key, int addr_list)
{
    const struct sockaddr_in svr_addr = {.sin_family = AF_INET,
                                         .sin_port = htons((uint16_t)e->port),
                                         .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    memset(c, 0, sizeof(*c));
    c->e = *e;
    c->e.cid = &c->cid;
    c->ctx.status = -1;
    g_handshake_finished = 0;
    if (cli_connect(&svr_addr, &c->conn_closed, &c->cid) != 0) return -1;
    WAIT(e, g_handshake_finished);
    if (!g_handshake_finished) return -1;
    c->req = xqc_h3_request_create(g_cli_engine, &c->cid, NULL, &c->ctx);
    const cli_opts_t o = {.key = key, .addr_list = addr_list};
    if (!c->req || cli_send_connect_ip(c->req, e->port, &o) != 0) return -1;
    WAIT(e, c->ctx.status != -1 || c->ctx.closed || c->conn_closed);
    return 0;
}

/* End the client; its connection closes before the next step. */
static void
site_logout(site_cli_t *c)
{
    if (!c->conn_closed) xqc_h3_conn_close(g_cli_engine, &c->cid);
    WAIT(&c->e, c->conn_closed);
    settle(&c->e);
    free(c->ctx.body);
    c->ctx.body = NULL;
}

/* Logged in, with tokyo's fixed address and its whole list in one capsule. */
static int
tokyo_full_list(site_cli_t *c)
{
    cap_t caps[8];
    mqvpn_addr_list_t l;
    return c->ctx.status == 200 && wait_caps(&c->e, &c->ctx, 2, caps, 8) == 2 &&
           hdr_count(&c->ctx, "mqvpn-addr-list: 1", 0) == 1 &&
           caps[0].type == XQC_H3_CAPSULE_ADDRESS_ASSIGN &&
           caps[1].type == XQC_H3_CAPSULE_ROUTE_ADVERTISEMENT &&
           mqvpn_addr_list_decode(caps[0].payload, caps[0].len, &l) == 0 && l.has_v4 &&
           memcmp(l.v4, (const uint8_t[]){10, 0, 0, TOKYO_OFF}, 4) == 0 && l.has_v6 &&
           memcmp(l.v6, g_last_assigned_ip6, 16) == 0 && l.n_lan == 2 &&
           memcmp(&l.lan[0], &TOKYO_LAN32, sizeof(TOKYO_LAN32)) == 0 &&
           memcmp(&l.lan[1], &TOKYO_LAN24, sizeof(TOKYO_LAN24)) == 0;
}

static int
site_declared_gets_full_list(const env_t *e)
{
    static site_cli_t c;
    cap_t caps[8];
    uint8_t req[14], want[64];
    int rc = check(site_login(e, &c, "kt", 1) == 0 && tokyo_full_list(&c),
                   "one ADDRESS_ASSIGN: the fixed address and both LANs");
    if (rc) return rc;

    const uint8_t host[4] = {10, 0, 0, TOKYO_OFF};
    size_t nr = put_ent(req, 1, 4, TOKYO_LAN32.addr, 32);
    nr += put_ent(req + nr, 2, 4, host, 32);
    rc |= check(
        cli_send_cap(&c.e, &c.ctx, c.req, XQC_H3_CAPSULE_ADDRESS_REQUEST, req, nr) == 0,
        "ADDRESS_REQUEST {1: the /32 LAN, 2: the host} sent");
    size_t nw = put_ent(want, 2, 4, host, 32);
    nw += put_ent(want + nw, 1, 4, TOKYO_LAN32.addr, 32);
    nw += put_ent(want + nw, 0, 6, g_last_assigned_ip6, 128);
    nw += put_ent(want + nw, 0, 4, TOKYO_LAN24.addr, 24);
    rc |= check(wait_caps(&c.e, &c.ctx, 3, caps, 8) == 3 &&
                    cap_is(&caps[2], XQC_H3_CAPSULE_ADDRESS_ASSIGN, want, nw),
                "answer: the host first, the LAN asked for, the other LAN with ID 0");
    site_logout(&c);

    mqvpn_addr_list_t l;
    rc |= check(site_login(e, &c, "ko", 1) == 0 && c.ctx.status == 200 &&
                    wait_caps(&c.e, &c.ctx, 2, caps, 8) == 2 &&
                    mqvpn_addr_list_decode(caps[0].payload, caps[0].len, &l) == 0 &&
                    l.has_v4 && l.v4[3] == 11 && l.n_lan == 1 && l.lan[0].prefix == 0 &&
                    memcmp(l.lan[0].addr, ZERO16, 4) == 0,
                "a /0 row arrives as a LAN of length 0");
    site_logout(&c);
    return rc;
}

/* tokyo without a valid declaration: the server answers 403 and closes the
 * connection, with no 200, no capsule and no session of its own. */
static int
undeclared_refused(const env_t *e, int addr_list, const char *what)
{
    static site_cli_t c;
    const int logs = g_undeclared_logs, connected = g_client_connected_calls;
    const int n = mqvpn_server_get_n_clients(e->svr);
    const int s200 = g_svr_200s, s403 = g_svr_403s;
    int ok = site_login(e, &c, "kt", addr_list) == 0;
    WAIT(e, c.conn_closed);
    settle(e);
    ok = ok && g_svr_403s == s403 + 1 && g_svr_200s == s200 && c.ctx.status != 200 &&
         c.conn_closed && c.ctx.body_len == 0 && g_undeclared_logs == logs + 1 &&
         g_client_connected_calls == connected && mqvpn_server_get_n_clients(e->svr) == n;
    site_logout(&c);
    return check(ok, what);
}

static int
site_undeclared_refused(const env_t *e)
{
    int rc = undeclared_refused(e, 0, "no header: 403 queued, closed, nothing else");
    rc |= undeclared_refused(e, 3, "value 2: 403 queued, closed, nothing else");
    rc |= undeclared_refused(e, 2, "header twice: 403 queued, closed, nothing else");

    static site_cli_t bob;
    cap_t caps[8];
    rc |= check(site_login(e, &bob, "kb", 0) == 0 && bob.ctx.status == 200 &&
                    wait_caps(&bob.e, &bob.ctx, 4, caps, 8) == 4 &&
                    hdr_count(&bob.ctx, MQVPN_ADDR_LIST_HDR_NAME, 1) == 0 &&
                    legacy_body_ok(&bob.ctx, 1),
                "a normal user without the header: 200 and the legacy capsules");
    site_logout(&bob);
    return rc;
}

static int
site_undeclared_keeps_live_session(const env_t *e)
{
    static site_cli_t live;
    const int disconnected = g_client_disconnected_calls;
    int rc = check(site_login(e, &live, "kt", 1) == 0 && tokyo_full_list(&live),
                   "a declared client is up, MaxClients = 1");
    rc |=
        undeclared_refused(e, 0, "a second login without the header: 403 queued, closed");
    rc |= check(!live.conn_closed && !live.ctx.closed &&
                    g_client_disconnected_calls == disconnected &&
                    mqvpn_server_get_n_clients(e->svr) == 1,
                "the live session is untouched");

    uint8_t pkt[40] = {0x45, [3] = 40, [8] = 64, 17, [12] = 8, 8,
                       8,    8,        10,       0,  0,        TOKYO_OFF};
    const int got = g_cli_dgrams;
    rc |= check(mqvpn_server_on_tun_packet(e->svr, pkt, sizeof(pkt)) == MQVPN_OK,
                "a packet to its address is taken");
    WAIT(e, g_cli_dgrams > got);
    rc |= check(g_cli_dgrams == got + 1, "and arrives");
    site_logout(&live);
    return rc;
}

static int
open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    int n = 0;
    if (!d) abort();
    while (readdir(d))
        n++;
    closedir(d);
    return n;
}

typedef struct {
    int n_clients, fds;
    int used[256];
} site_state_t;

static site_state_t
site_state(const env_t *e)
{
    site_state_t st = {.n_clients = mqvpn_server_get_n_clients(e->svr),
                       .fds = open_fds()};
    for (uint32_t off = 0; off < 256; off++)
        st.used[off] = mqvpn_server_test_pool_used(e->svr, off);
    return st;
}

/* tokyo's login cannot complete: everything is as before it, and the next one
 * after the cause is gone succeeds. other: the normal client that fills the
 * server, NULL = capsules cannot be sent. */
static int
failed_establishment(const env_t *e, site_cli_t *other)
{
    static site_cli_t c;
    settle(e);
    const site_state_t before = site_state(e);
    const int connected = g_client_connected_calls, s403 = g_svr_403s;
    if (!other) mqvpn_server_test_cap_send_fail(e->svr, 1);
    int ok = site_login(e, &c, "kt", 1) == 0;
    WAIT(e, c.conn_closed);
    ok = ok && c.conn_closed && g_svr_403s == s403 + (other != NULL) &&
         c.ctx.body_len == 0;
    mqvpn_server_test_cap_send_fail(e->svr, 0);
    site_logout(&c);
    const site_state_t after = site_state(e);
    int rc = check(ok && g_client_connected_calls == connected,
                   "the login fails and its connection closes");
    rc |=
        check(before.used[TOKYO_OFF] == 0 && memcmp(&before, &after, sizeof(after)) == 0,
              "sessions, pool and open fds are as before");

    if (other) site_logout(other);
    rc |= check(site_login(e, &c, "kt", 1) == 0 && tokyo_full_list(&c) &&
                    mqvpn_server_test_pool_used(e->svr, TOKYO_OFF) == 1,
                "the next login gets the fixed address and the full list");
    site_logout(&c);
    return rc;
}

static int
site_failed_establishment_rolls_back(const env_t *e)
{
    return failed_establishment(e, NULL);
}

static int
site_failed_establishment_rolls_back_full(const env_t *e)
{
    static site_cli_t bob;
    if (check(site_login(e, &bob, "kb", 1) == 0 && bob.ctx.status == 200,
              "a normal client fills the server"))
        return 1;
    return failed_establishment(e, &bob);
}

/* A server with these users and a fresh client engine. */
static int
site_phases(void (*users)(mqvpn_config_t *cfg), int max1)
{
    int rc = 0;
    struct sockaddr_in svr_addr, cli_addr;
    int svr_fd = make_udp_loopback(&svr_addr);
    int cli_fd = make_udp_loopback(&cli_addr);
    if (svr_fd < 0 || cli_fd < 0) {
        printf("FAIL: socket setup\n");
        return 1;
    }
    g_cli_fd = cli_fd;
    scope_rec_t rec;
    void *tctx = NULL;
    mqvpn_server_t *svr = svr_start(svr_fd, &svr_addr, 1, users, &rec, &tctx);
    if (!svr || cli_engine_new() != 0) return 1;

    const env_t env = {svr, tctx, svr_fd, &cli_addr, cli_fd, ntohs(svr_addr.sin_port),
                       NULL};
    const env_t *e = &env;
    if (!max1) {
        RUN_PHASE(e, site_declared_gets_full_list);
        RUN_PHASE(e, site_undeclared_refused);
        RUN_PHASE(e, site_failed_establishment_rolls_back);
    } else {
        RUN_PHASE(e, site_undeclared_keeps_live_session);
        RUN_PHASE(e, site_failed_establishment_rolls_back_full);
    }

    xqc_engine_destroy(g_cli_engine);
    mqvpn_server_destroy(svr);
    close(cli_fd);
    close(svr_fd);
    return rc;
}

int
main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    printf("test_server_double_connectip: duplicate CONNECT-IP regression\n");

    int rc = 0;

    /* 1. Loopback UDP sockets for server and client. */
    struct sockaddr_in svr_addr, cli_addr;
    int svr_fd = make_udp_loopback(&svr_addr);
    int cli_fd = make_udp_loopback(&cli_addr);
    if (svr_fd < 0 || cli_fd < 0) {
        printf("FAIL: socket setup\n");
        return 1;
    }
    g_cli_fd = cli_fd;

    /* 2. mqvpn server bound to svr_fd; the core sends through the scope
     * recorder, which forwards to the bind. */
    static scope_rec_t g_rec;
    void *svr_tctx = NULL;
    mqvpn_server_t *svr = svr_start(svr_fd, &svr_addr, 0, NULL, &g_rec, &svr_tctx);
    if (!svr) return 1;

    /* 3. Raw xquic H3 client (full QUIC+TLS+H3 handshake). */
    if (cli_engine_new() != 0 || cli_connect(&svr_addr, NULL, &g_cli_cid) != 0) return 1;

    /* 4. Pump until the handshake finishes (PTO can exceed 1 s), then send
     * request #1. */
    pump_wait(svr, svr_tctx, svr_fd, &cli_addr, cli_fd, 2000, &g_handshake_finished);

    xqc_h3_request_t *req1 = NULL;
    /* Taken now: phase 10 needs it after req1 is closed. */
    uint64_t req1_stream_id = 0;
    if (!g_handshake_finished) {
        printf("FAIL: handshake never finished\n");
        rc = 1;
    } else {
        req1 = xqc_h3_request_create(g_cli_engine, &g_cli_cid, NULL, &g_req1);
        if (!req1 || cli_send_connect_ip(req1, ntohs(svr_addr.sin_port),
                                         &(cli_opts_t){.sched = "minrtt"}) != 0) {
            printf("FAIL: send request #1\n");
            rc = 1;
        } else {
            req1_stream_id = xqc_h3_stream_id(req1);
        }
    }

    /* 5. Wait for the first tunnel and request #1's response headers (both,
     * so phase 7's status check is not racy), then send the duplicate
     * request #2 on the same connection. */
    int n_after_first = 0;
    if (rc == 0) {
        pump_cond_ctx_t est1_cond = {
            .svr = svr,
            .min_clients = 1,
            .eq_clients = -1,
            .req = &g_req1,
            .counter = NULL,
            .counter_target = 0,
        };
        pump_until(svr, svr_tctx, svr_fd, &cli_addr, cli_fd, PUMP_BUDGET_ITERS,
                   &est1_cond);

        n_after_first = mqvpn_server_get_n_clients(svr);
        fprintf(stderr,
                "[phase1] n_clients=%d req1_status=%d assigned_ip=%d.%d.%d.%d "
                "on_client_connected_calls=%d\n",
                n_after_first, g_req1.status, g_assigned_ip[0], g_assigned_ip[1],
                g_assigned_ip[2], g_assigned_ip[3], g_client_connected_calls);
        if (n_after_first != 1) {
            printf("  first CONNECT-IP did not establish exactly one session   FAIL\n");
            rc = 1;
        }
        mqvpn_internal_client_row_t rows[2];
        int ncs = mqvpn_server_get_client_rows(svr, rows, 2);
        if (strcmp(g_req1.sched_echo, "minrtt") == 0 && ncs >= 1 &&
            strcmp(rows[0].scheduler, "minrtt") == 0) {
            printf("  client-requested scheduler: echo=minrtt, conn=minrtt     PASS\n");
            char want[16];
            snprintf(want, sizeof(want), "%d.%d.%d.%d", g_assigned_ip[0],
                     g_assigned_ip[1], g_assigned_ip[2], g_assigned_ip[3]);
            if (strcmp(rows[0].vpn_ip, want) != 0) {
                printf("  get_client_rows vpn_ip='%s' (expected %s)   FAIL\n",
                       rows[0].vpn_ip, want);
                rc = 1;
            }
        } else {
            printf("  client-requested scheduler: echo='%s' conn=%s (expected minrtt) "
                   "FAIL\n",
                   g_req1.sched_echo, ncs >= 1 ? rows[0].scheduler : "(none)");
            rc = 1;
        }
    }

    if (rc == 0) {
        xqc_h3_request_t *req2 =
            xqc_h3_request_create(g_cli_engine, &g_cli_cid, NULL, &g_req2);
        if (!req2 ||
            cli_send_connect_ip(req2, ntohs(svr_addr.sin_port), &(cli_opts_t){0}) != 0) {
            printf("FAIL: send request #2\n");
            rc = 1;
        }
    }

    /* 6. Pump until request #2's response headers arrive or it closes. */
    pump_cond_ctx_t req2_cond = {
        .svr = svr,
        .min_clients = -1,
        .eq_clients = -1,
        .req = &g_req2,
        .counter = NULL,
        .counter_target = 0,
    };
    pump_until(svr, svr_tctx, svr_fd, &cli_addr, cli_fd, PUMP_BUDGET_ITERS, &req2_cond);

    int n_clients = mqvpn_server_get_n_clients(svr);
    fprintf(stderr,
            "[phase2] n_clients=%d req1_status=%d req2_status=%d req2_closed=%d "
            "on_client_connected_calls=%d on_client_disconnected_calls=%d\n",
            n_clients, g_req1.status, g_req2.status, g_req2.closed,
            g_client_connected_calls, g_client_disconnected_calls);

    /* 7. One session survives the duplicate. Alone this does not tell
     * rejection from re-establishment; the status check below does. */
    if (n_clients == 1) {
        printf("  n_clients == 1 after duplicate CONNECT-IP                  PASS\n");
    } else {
        printf("  n_clients == %d (expected 1)                               FAIL\n",
               n_clients);
        rc = 1;
    }

    /* Only a rejected duplicate leaves req2 at 409; a missing status fails. */
    if (g_req1.status == 200 && g_req2.status == 409) {
        printf("  req1=200, req2=409                                         PASS\n");
    } else {
        printf("  req1=%d req2=%d (expected 200/409)                        FAIL\n",
               g_req1.status, g_req2.status);
        rc = 1;
    }

    /* The duplicate fired no second on_client_connected and no
     * on_client_disconnected: the existing tunnel is untouched. */
    if (g_client_connected_calls == 1 && g_client_disconnected_calls == 0 &&
        n_clients == 1) {
        printf("  callback counts: connected=1 disconnected=0 n_clients=1        PASS\n");
    } else {
        printf("  callback counts: connected=%d disconnected=%d n_clients=%d "
               "(expected 1/0/1)                                              FAIL\n",
               g_client_connected_calls, g_client_disconnected_calls, n_clients);
        rc = 1;
    }

    /* 8. Close request #1's stream. RFC 9484 §4.1 ties the tunnel to its
     * request stream, so cb_request_close must release the whole session
     * (sessions[] slot, address, on_client_disconnected) now, not at
     * connection close. */
    if (rc == 0) {
        xqc_h3_request_close(req1);

        pump_cond_ctx_t closed_cond = {
            .svr = svr,
            .min_clients = -1,
            .eq_clients = 0,
            .req = NULL,
            .counter = NULL,
            .counter_target = 0,
        };
        pump_until(svr, svr_tctx, svr_fd, &cli_addr, cli_fd, PUMP_BUDGET_ITERS,
                   &closed_cond);

        int n_after_close = mqvpn_server_get_n_clients(svr);
        fprintf(stderr, "[phase3a] n_clients=%d on_client_disconnected_calls=%d\n",
                n_after_close, g_client_disconnected_calls);
        if (n_after_close == 0 && g_client_disconnected_calls == 1) {
            printf(
                "  eager release on stream close: n_clients=0 disconnected=1    PASS\n");
        } else {
            printf("  eager release on stream close: n_clients=%d disconnected=%d "
                   "(expected 0/1)                                             FAIL\n",
                   n_after_close, g_client_disconnected_calls);
            rc = 1;
        }
    }

    /* 9. Request #3 on the same connection: with no tunnel left
     * (tunnel_established 0) svr_connect_ip_on_request re-establishes, so it
     * gets 200, a new address and a second on_client_connected. */
    xqc_h3_request_t *req3 = NULL;
    uint64_t req3_stream_id = 0;
    if (rc == 0) {
        req3 = xqc_h3_request_create(g_cli_engine, &g_cli_cid, NULL, &g_req3);
        if (!req3 || cli_send_connect_ip(req3, ntohs(svr_addr.sin_port),
                                         &(cli_opts_t){.sched = "wlb"}) != 0) {
            printf("FAIL: send request #3\n");
            rc = 1;
        } else {
            req3_stream_id = xqc_h3_stream_id(req3);
        }
    }

    if (rc == 0) {
        pump_cond_ctx_t reest_cond = {
            .svr = svr,
            .min_clients = 1,
            .eq_clients = -1,
            .req = &g_req3,
            .counter = NULL,
            .counter_target = 0,
        };
        pump_until(svr, svr_tctx, svr_fd, &cli_addr, cli_fd, PUMP_BUDGET_ITERS,
                   &reest_cond);

        int n_after_reest = mqvpn_server_get_n_clients(svr);
        fprintf(stderr,
                "[phase3b] n_clients=%d req3_status=%d on_client_connected_calls=%d "
                "assigned_ip2=%d.%d.%d.%d\n",
                n_after_reest, g_req3.status, g_client_connected_calls, g_assigned_ip2[0],
                g_assigned_ip2[1], g_assigned_ip2[2], g_assigned_ip2[3]);
        mqvpn_internal_client_row_t cs3[2];
        int ncs3 = mqvpn_server_get_client_rows(svr, cs3, 2);
        if (strcmp(g_req3.sched_echo, "minrtt") == 0 && ncs3 >= 1 &&
            strcmp(cs3[0].scheduler, "minrtt") == 0) {
            printf("  re-request wlb after swap: echo=minrtt (already_set)     PASS\n");
        } else {
            printf("  re-request wlb after swap: echo='%s' conn=%s (expected minrtt) "
                   "FAIL\n",
                   g_req3.sched_echo, ncs3 >= 1 ? cs3[0].scheduler : "(none)");
            rc = 1;
        }
        if (g_req3.status == 200 && n_after_reest == 1 && g_client_connected_calls == 2) {
            printf("  re-establishment: req3=200, n_clients=1, connected_calls=2     "
                   "PASS\n");
        } else {
            printf("  re-establishment: req3=%d n_clients=%d connected_calls=%d "
                   "(expected 200/1/2)                                          FAIL\n",
                   g_req3.status, n_after_reest, g_client_connected_calls);
            rc = 1;
        }
    }

    /* 10. qsid fence: the same inner packet (source g_assigned_ip2, to pass
     * forward_inner_ip's anti-spoof check) as an HTTP Datagram on req1's
     * closed stream id and on req3's live one. cb_dgram_read drops a
     * quarter-stream-id that is not the current tunnel stream's, so only the
     * live copy reaches tun_output. */
    if (rc == 0) {
        uint8_t inner_pkt[40];
        memset(inner_pkt, 0, sizeof(inner_pkt));
        inner_pkt[0] = 0x45;                       /* IPv4, IHL=5 */
        inner_pkt[3] = 40;                         /* total length */
        inner_pkt[8] = 64;                         /* TTL */
        inner_pkt[9] = 17;                         /* UDP */
        memcpy(inner_pkt + 12, g_assigned_ip2, 4); /* source: second tunnel's IP
                                                    * (anti-spoof) */
        /* Stale copy to 8.8.8.8, live copy to 8.8.8.9, so the check can tell
         * which one was delivered (forward_inner_ip keeps the destination). */
        inner_pkt[16] = 8; /* destination: 8.8.8.8 (stale marker) */
        inner_pkt[17] = 8;
        inner_pkt[18] = 8;
        inner_pkt[19] = 8;

        uint8_t inner_live[sizeof(inner_pkt)];
        memcpy(inner_live, inner_pkt, sizeof(inner_pkt));
        inner_live[19] = 9; /* destination: 8.8.8.9 (live marker) */

        uint8_t frame_stale[64], frame_live[64];
        size_t fw_stale = 0, fw_live = 0;
        xqc_int_t xr_stale = xqc_h3_ext_masque_frame_udp(
            frame_stale, sizeof(frame_stale), &fw_stale, req1_stream_id, MQVPN_CTX_IP,
            inner_pkt, sizeof(inner_pkt));
        xqc_int_t xr_live = xqc_h3_ext_masque_frame_udp(
            frame_live, sizeof(frame_live), &fw_live, req3_stream_id, MQVPN_CTX_IP,
            inner_live, sizeof(inner_live));

        /* A Context ID unknown to the server on the LIVE stream (4: one-byte, 64:
         * two-byte varint) carries a valid packet but must be dropped
         * (RFC 9484 §6), so the exactly-one-delivery assertion below also
         * covers it. */
        uint8_t frame_ctx4[64], frame_ctx64[64];
        size_t fw_ctx4 = 0, fw_ctx64 = 0;
        xqc_int_t xr_ctx4 = xqc_h3_ext_masque_frame_udp(frame_ctx4, sizeof(frame_ctx4),
                                                        &fw_ctx4, req3_stream_id, 4,
                                                        inner_live, sizeof(inner_live));
        xqc_int_t xr_ctx64 = xqc_h3_ext_masque_frame_udp(frame_ctx64, sizeof(frame_ctx64),
                                                         &fw_ctx64, req3_stream_id, 64,
                                                         inner_live, sizeof(inner_live));

        if (xr_stale != XQC_OK || xr_live != XQC_OK || xr_ctx4 != XQC_OK ||
            xr_ctx64 != XQC_OK || !g_cli_h3_conn) {
            printf("FAIL: qsid-fence datagram framing\n");
            rc = 1;
        } else {
            uint64_t dgram_id = 0;
            xqc_int_t sr_stale = xqc_h3_ext_datagram_send(
                g_cli_h3_conn, frame_stale, fw_stale, &dgram_id, XQC_DATA_QOS_LOW);
            xqc_int_t sr_live = xqc_h3_ext_datagram_send(
                g_cli_h3_conn, frame_live, fw_live, &dgram_id, XQC_DATA_QOS_LOW);
            xqc_int_t sr_ctx4 = xqc_h3_ext_datagram_send(
                g_cli_h3_conn, frame_ctx4, fw_ctx4, &dgram_id, XQC_DATA_QOS_LOW);
            xqc_int_t sr_ctx64 = xqc_h3_ext_datagram_send(
                g_cli_h3_conn, frame_ctx64, fw_ctx64, &dgram_id, XQC_DATA_QOS_LOW);
            fprintf(stderr, "[phase4] datagram_send stale=%d live=%d\n", sr_stale,
                    sr_live);

            if (sr_stale != XQC_OK || sr_live != XQC_OK || sr_ctx4 != XQC_OK ||
                sr_ctx64 != XQC_OK) {
                printf("FAIL: qsid-fence datagram send\n");
                rc = 1;
            } else {
                pump_cond_ctx_t tun_cond = {
                    .svr = svr,
                    .min_clients = -1,
                    .eq_clients = -1,
                    .req = NULL,
                    .counter = &g_tun_output_calls,
                    .counter_target = 1,
                };
                pump_until(svr, svr_tctx, svr_fd, &cli_addr, cli_fd, PUMP_BUDGET_ITERS,
                           &tun_cond);
                /* Extra drain, so a wrongly delivered stale datagram shows up
                 * before the count is checked. */
                for (int i = 0; i < 20; i++) {
                    pump_once(svr, svr_tctx, &cli_addr, cli_fd);
                }

                fprintf(stderr, "[phase4] tun_output_calls=%d last_dst=%u.%u.%u.%u\n",
                        g_tun_output_calls, g_tun_last_dst[0], g_tun_last_dst[1],
                        g_tun_last_dst[2], g_tun_last_dst[3]);
                if (g_tun_output_calls == 1 && g_tun_last_dst[3] == 9) {
                    printf("  qsid fence: exactly 1 tun_output call, live marker "
                           "(stale generation dropped)                       PASS\n");
                } else {
                    printf("  qsid fence: tun_output_calls == %d, last_dst end %u "
                           "(expected 1 call, live marker 9)                 FAIL\n",
                           g_tun_output_calls, g_tun_last_dst[3]);
                    rc = 1;
                }
            }
        }
    }


    /* 10b. mqvpn-dedup state does not outlive its tunnel on one connection. */
    env_t env = {svr,       svr_tctx, svr_fd, &cli_addr, cli_fd, ntohs(svr_addr.sin_port),
                 &g_cli_cid};
    if (rc == 0) rc |= dedup_same_connection_phases(&env, &req3);

    /* 10c. The address list on a server without an IPv6 pool. */
    if (rc == 0) {
        close_req_wait_empty(&env, req3);
        RUN_PHASE(&env, addr_list_request_v6_without_pool);
        RUN_PHASE(&env, legacy_body_without_v6_pool);
    }

    /* 11. Route a TUN packet to the first IP, released in phase 8 and not
     * reused (the pool's cursor moved past it): it must be a no-op, not a UAF.
     * Server destroy later walks every sessions[] slot under ASan. */
    if (g_client_connected_calls > 0) {
        uint8_t tun_pkt[40];
        memset(tun_pkt, 0, sizeof(tun_pkt));
        tun_pkt[0] = 0x45; /* IPv4, IHL=5 */
        tun_pkt[3] = 40;   /* total length */
        tun_pkt[8] = 64;   /* TTL */
        tun_pkt[9] = 17;   /* UDP */
        tun_pkt[12] = 8;   /* source: 8.8.8.8 (arbitrary) */
        tun_pkt[13] = 8;
        tun_pkt[14] = 8;
        tun_pkt[15] = 8;
        memcpy(tun_pkt + 16, g_assigned_ip, 4); /* destination: first assigned IP */

        int tret = mqvpn_server_on_tun_packet(svr, tun_pkt, sizeof(tun_pkt));
        fprintf(stderr, "[tun] on_tun_packet(first assigned ip) -> %d\n", tret);

        /* One more pump so a routed datagram (if any) reaches xquic's send
         * path before we tear the server down. */
        pump_once(svr, svr_tctx, &cli_addr, cli_fd);
    } else {
        printf("  no client ever connected — cannot exercise sessions[] via TUN "
               "routing                                                    FAIL\n");
        rc = 1;
    }

    /* 12. Unroutable short-header datagram (high bit clear so it is not
     * parsed as an Initial), 64 bytes > the 23-byte stateless-reset floor:
     * the engine finds no connection and answers with a stateless reset,
     * which is the server core's only scope-0 send in a test. */
    uint8_t junk[64];
    for (size_t i = 0; i < sizeof(junk); i++)
        junk[i] = (uint8_t)(0x40 + i);
    junk[0] = 0x40;
    mqvpn_server_on_socket_recv(svr, junk, sizeof(junk), (struct sockaddr *)&cli_addr,
                                sizeof(cli_addr));
    mqvpn_server_tick(svr);

    xqc_engine_destroy(g_cli_engine);
    mqvpn_server_destroy(svr);
    close(cli_fd);
    close(svr_fd);

    /* 13. Server tx-scope contract, observed on a real handshake: a unique
     * non-zero scope per accepted connection, release_scope exactly once per
     * close, scope 0 used (stateless reset) but never released, and every
     * scope released before the shared release. */
    if (g_rec.n_seen < 1) {
        printf("FAIL: no accepted scope observed\n");
        return 1;
    }
    for (int i = 0; i < g_rec.n_seen; i++)
        for (int j = i + 1; j < g_rec.n_seen; j++)
            if (g_rec.seen[i] == g_rec.seen[j]) {
                printf("FAIL: scope reused\n");
                return 1;
            }
    if (g_rec.n_released != g_rec.n_seen) {
        printf("FAIL: release_scope count %d != accepted scopes %d\n", g_rec.n_released,
               g_rec.n_seen);
        return 1;
    }
    for (int i = 0; i < g_rec.n_released; i++)
        if (g_rec.released[i] == 0) {
            printf("FAIL: release_scope(0) called\n");
            return 1;
        }
    if (!g_rec.inner_released || g_rec.released_after_inner) {
        printf("FAIL: shared release ordering\n");
        return 1;
    }
    if (g_rec.sends_after_release) {
        printf("FAIL: send after release\n");
        return 1;
    }
    if (g_rec.scope0_sends < 1) {
        printf("FAIL: no scope-0 send observed (stateless reset)\n");
        return 1;
    }
    printf("scope contract: OK (%d scopes)\n", g_rec.n_seen);
    printf("scope-0 sends (stateless reset): %d\n", g_rec.scope0_sends);

    /* 14. The address list procedure, on a server with an IPv6 pool. */
    if (rc == 0) rc |= addr_list_phases();

    /* 15. Site users, on servers with UserRoutes. */
    if (rc == 0) rc |= site_phases(site_users, 0);
    if (rc == 0) rc |= site_phases(site_users_max1, 1);

    printf(rc == 0 ? "test_server_double_connectip: PASS\n"
                   : "test_server_double_connectip: FAIL\n");
    return rc;
}
