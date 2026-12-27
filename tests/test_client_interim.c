// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * test_client_interim.c - after an interim (1xx) response to its CONNECT-IP
 * or connect-tcp request, the client waits for the final response
 *
 * A server sends zero or more interim responses before the final response
 * (RFC 9114 §4.1), and a client MUST be able to parse them (RFC 9110 §15.2).
 * xquic hands each response to the application with
 * XQC_REQ_NOTIFY_READ_HEADER, an interim one making room for the next once it
 * has been read, and the trailer section with XQC_REQ_NOTIFY_READ_TRAILER.
 *
 * An mqvpn client and a raw xquic HTTP/3 server in one process, joined by an
 * in-memory link of one fixed one-way delay and run on a virtual clock, as in
 * test_path_activation.c. The server answers each request with the header
 * sections the test scripts, so the client gets them as xquic delivers them.
 * A TCP-lane flow is opened from the TUN side with hand-built IPv4/TCP
 * segments, through the client's lwIP stack.
 */

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include <xquic/xquic.h>
#include <xquic/xqc_http3.h>

#include "dgram_ctx.h"
#include "libmqvpn.h"
#include "mqvpn_conn_settings.h"
#include "mqvpn_internal.h"
#include "mqvpn_sched_names.h"

#define SEC      1000000ULL
#define DELAY_US 10000ULL  /* one-way delay of the link */
#define START_US (1 * SEC) /* the virtual CLOCK_BOOTTIME at the start */
#define WAIT_US  (5 * SEC) /* how much virtual time one wait may take */
/* Long enough for whatever is in flight to arrive and be answered. */
#define SETTLE_US (20 * DELAY_US)

static int g_tests_run = 0;
static int g_tests_passed = 0;

#define TEST(name)                 \
    static void test_##name(void); \
    static void run_##name(void)   \
    {                              \
        g_tests_run++;             \
        printf("  %-50s ", #name); \
        test_##name();             \
        g_tests_passed++;          \
        printf("PASS\n");          \
    }                              \
    static void test_##name(void)

#define ASSERT_EQ(a, b)                                                                \
    do {                                                                               \
        if ((a) != (b)) {                                                              \
            printf("FAIL\n    %s:%d: %s == %lld, expected %lld\n", __FILE__, __LINE__, \
                   #a, (long long)(a), (long long)(b));                                \
            exit(1);                                                                   \
        }                                                                              \
    } while (0)

#define ASSERT_NOT_NULL(a)                                                   \
    do {                                                                     \
        if ((a) == NULL) {                                                   \
            printf("FAIL\n    %s:%d: %s is NULL\n", __FILE__, __LINE__, #a); \
            exit(1);                                                         \
        }                                                                    \
    } while (0)

#define ASSERT_MEM_EQ(p, n, s)                                                     \
    do {                                                                           \
        if ((n) != strlen(s) || memcmp((p), (s), (n)) != 0) {                      \
            printf("FAIL\n    %s:%d: %s is \"%.*s\", expected \"%s\"\n", __FILE__, \
                   __LINE__, #p, (int)(n), (const char *)(p), (s));                \
            exit(1);                                                               \
        }                                                                          \
    } while (0)

/* ── Virtual clock ── */

static uint64_t g_now; /* virtual CLOCK_BOOTTIME, us */

static uint64_t
boot_us(void)
{
    return g_now;
}

static uint64_t
wall_us(void)
{
    return UINT64_C(1767225600000000) + g_now; /* 2026-01-01 */
}

/* ── Link ──
 * Datagrams in flight, in delivery order (one delay for both directions). */

typedef struct pkt_s {
    struct pkt_s *next;
    uint64_t at;   /* delivery time */
    int to_server; /* 1: client to server, 0: server to client */
    size_t len;
    uint8_t data[];
} pkt_t;

static pkt_t *g_head, **g_tail = &g_head;
static struct sockaddr_in g_srv_addr, g_cli_addr;

static void
link_send(int to_server, const uint8_t *data, size_t len)
{
    pkt_t *p = malloc(sizeof(*p) + len);
    if (p == NULL) abort();
    p->next = NULL;
    p->at = g_now + DELAY_US;
    p->to_server = to_server;
    p->len = len;
    memcpy(p->data, data, len);
    *g_tail = p;
    g_tail = &p->next;
}

static void
links_free(void)
{
    while (g_head != NULL) {
        pkt_t *p = g_head;
        g_head = p->next;
        free(p);
    }
    g_tail = &g_head;
}

/* ── The raw xquic HTTP/3 server ──
 * It answers a request with what the test scripts for its kind: up to two
 * interim responses, then the final one. A 2xx keeps the stream open,
 * with the CONNECT-IP capsules or the bytes of the connect-tcp flow after
 * it, optionally followed by a trailer section; any other final status ends
 * the stream. */

#define MAX_INTERIM 2

typedef struct {
    const char *interim[MAX_INTERIM]; /* in order, NULL after the last one */
    const char *final;
    int trailer;
} answer_t;

typedef enum {
    REQ_OTHER = 0,
    REQ_CONNECT_IP,
    REQ_CONNECT_TCP,
} req_kind_t;

typedef struct {
    xqc_h3_request_t *h3r;
    req_kind_t kind;
    int final_2xx; /* the final response sent was a 2xx */
    int ponged;    /* connect-tcp: "pong" sent back */
} srv_req_t;

/* A static pool: the server frees no request, so none can leak. */
#define SRV_MAX_REQS 16
static srv_req_t g_reqs[SRV_MAX_REQS];
static int g_n_reqs;

static xqc_engine_t *g_srv_engine;
static uint64_t g_srv_at; /* when the server engine's timer is due */
static answer_t g_ip_answer, g_tcp_answer;

static int g_srv_dgrams;          /* IP packets received in datagrams */
static uint8_t g_srv_dgram[1500]; /* the last one */
static size_t g_srv_dgram_len;
static int g_srv_tcp_requests; /* connect-tcp requests received */
static uint8_t g_srv_up[64];   /* their uplink bytes */
static size_t g_srv_up_len;

/* The client's address in the tunnel: the ADDRESS_ASSIGN the server sends. */
static const uint8_t k_tun_ip[4] = {10, 0, 0, 2};

static ssize_t
srv_write_socket(const unsigned char *buf, size_t size, const struct sockaddr *peer,
                 socklen_t peer_len, void *conn_user_data)
{
    (void)peer;
    (void)peer_len;
    (void)conn_user_data;
    link_send(0, buf, size);
    return (ssize_t)size;
}

static ssize_t
srv_write_socket_ex(uint64_t path_id, const unsigned char *buf, size_t size,
                    const struct sockaddr *peer, socklen_t peer_len, void *conn_user_data)
{
    (void)path_id;
    return srv_write_socket(buf, size, peer, peer_len, conn_user_data);
}

static void
srv_set_event_timer(xqc_usec_t wake_after, void *engine_user_data)
{
    (void)engine_user_data;
    g_srv_at = g_now + (wake_after > 0 ? wake_after : 1);
}

static void
srv_log(xqc_log_level_t lvl, const void *buf, size_t size, void *engine_user_data)
{
    (void)lvl;
    (void)buf;
    (void)size;
    (void)engine_user_data;
}

static int
srv_accept(xqc_engine_t *engine, xqc_connection_t *conn, const xqc_cid_t *cid,
           void *user_data)
{
    (void)engine;
    (void)conn;
    (void)cid;
    (void)user_data;
    return 0;
}

static int
srv_h3_conn_create(xqc_h3_conn_t *h3_conn, const xqc_cid_t *cid, void *conn_user_data)
{
    (void)h3_conn;
    (void)cid;
    (void)conn_user_data;
    return 0;
}

static int
srv_request_create(xqc_h3_request_t *h3r, void *user_data)
{
    (void)user_data;
    ASSERT_EQ(g_n_reqs < SRV_MAX_REQS, 1);
    srv_req_t *r = &g_reqs[g_n_reqs++];
    memset(r, 0, sizeof(*r));
    r->h3r = h3r;
    xqc_h3_request_set_user_data(h3r, r);
    return 0;
}

static int
iov_is(const struct iovec *v, const char *s)
{
    return v->iov_len == strlen(s) && memcmp(v->iov_base, s, v->iov_len) == 0;
}

static xqc_http_header_t
field(const char *name, const char *value)
{
    xqc_http_header_t h = {
        .name = {.iov_base = (void *)name, .iov_len = strlen(name)},
        .value = {.iov_base = (void *)value, .iov_len = strlen(value)},
        .flags = 0,
    };
    return h;
}

static void
srv_send_section(xqc_h3_request_t *h3r, xqc_http_header_t *fields, size_t n, uint8_t fin)
{
    xqc_http_headers_t hs = {.headers = fields, .count = n, .capacity = n};
    ASSERT_EQ(xqc_h3_request_send_headers(h3r, &hs, fin) > 0, 1);
}

static void
srv_send_body(xqc_h3_request_t *h3r, const void *data, size_t len)
{
    ASSERT_EQ(xqc_h3_request_send_body(h3r, (unsigned char *)(uintptr_t)data, len, 0),
              (ssize_t)len);
}

static void
srv_send_capsule(xqc_h3_request_t *h3r, uint64_t type, const uint8_t *payload, size_t len)
{
    uint8_t buf[64];
    size_t n = 0;
    ASSERT_EQ(xqc_h3_ext_capsule_encode(buf, sizeof(buf), &n, type, payload, len),
              XQC_OK);
    srv_send_body(h3r, buf, n);
}

static int
status_is_2xx(const char *status)
{
    return status[0] == '2';
}

/* CONNECT-IP: the interim and the final response both carry a scheduler
 * echo; only the final 200's (wlb) may reach the tunnel info. */
static void
srv_answer_connect_ip(srv_req_t *r)
{
    const answer_t *a = &g_ip_answer;
    for (int i = 0; i < MAX_INTERIM && a->interim[i]; i++) {
        xqc_http_header_t h[] = {field(":status", a->interim[i]),
                                 field(MQVPN_SCHED_HDR_NAME, "minrtt")};
        srv_send_section(r->h3r, h, 2, 0);
    }
    if (!status_is_2xx(a->final)) {
        xqc_http_header_t h[] = {field(":status", a->final)};
        srv_send_section(r->h3r, h, 1, 1);
        return;
    }
    xqc_http_header_t h[] = {field(":status", a->final), field("capsule-protocol", "?1"),
                             field(MQVPN_SCHED_HDR_NAME, "wlb")};
    srv_send_section(r->h3r, h, 3, 0);

    /* RFC 9484 §4.7.1 / §4.7.3: this client's /32, and a route to every
     * IPv4 address */
    const uint8_t assign[] = {0,           4,           k_tun_ip[0], k_tun_ip[1],
                              k_tun_ip[2], k_tun_ip[3], 32};
    const uint8_t route[] = {4, 0, 0, 0, 0, 255, 255, 255, 255, 0};
    srv_send_capsule(r->h3r, XQC_H3_CAPSULE_ADDRESS_ASSIGN, assign, sizeof(assign));
    srv_send_capsule(r->h3r, XQC_H3_CAPSULE_ROUTE_ADVERTISEMENT, route, sizeof(route));

    if (a->trailer) {
        /* would change the scheduler and turn reorder on, were it taken for
         * a response */
        xqc_http_header_t t[] = {field(":status", "200"),
                                 field(MQVPN_REORDER_HDR_NAME, MQVPN_REORDER_HDR_VALUE),
                                 field(MQVPN_SCHED_HDR_NAME, "minrtt")};
        srv_send_section(r->h3r, t, 3, 0);
    }
}

static void
srv_answer_connect_tcp(srv_req_t *r)
{
    const answer_t *a = &g_tcp_answer;
    for (int i = 0; i < MAX_INTERIM && a->interim[i]; i++) {
        xqc_http_header_t h[] = {field(":status", a->interim[i])};
        srv_send_section(r->h3r, h, 1, 0);
    }
    xqc_http_header_t h[] = {field(":status", a->final)};
    r->final_2xx = status_is_2xx(a->final);
    srv_send_section(r->h3r, h, 1, r->final_2xx ? 0 : 1);
}

/* connect-tcp uplink: the bytes the lane relays from the TUN. The first
 * "ping" gets a "pong", and the trailer section if the test asks for it. */
static void
srv_connect_tcp_body(srv_req_t *r, const uint8_t *data, size_t len)
{
    ASSERT_EQ(g_srv_up_len + len <= sizeof(g_srv_up), 1);
    memcpy(g_srv_up + g_srv_up_len, data, len);
    g_srv_up_len += len;
    if (!r->final_2xx || r->ponged || g_srv_up_len < 4) return;
    r->ponged = 1;
    srv_send_body(r->h3r, "pong", 4);
    if (g_tcp_answer.trailer) {
        xqc_http_header_t t[] = {field("mqvpn-test-trailer", "1")};
        srv_send_section(r->h3r, t, 1, 0);
    }
}

static int
srv_request_read(xqc_h3_request_t *h3r, xqc_request_notify_flag_t flag, void *user_data)
{
    srv_req_t *r = (srv_req_t *)user_data;

    if (flag & XQC_REQ_NOTIFY_READ_HEADER) {
        uint8_t fin = 0;
        xqc_http_headers_t *hs = xqc_h3_request_recv_headers(h3r, &fin);
        if (hs == NULL) return -1;
        for (size_t i = 0; i < hs->count; i++) {
            const xqc_http_header_t *f = &hs->headers[i];
            if (!iov_is(&f->name, ":protocol")) continue;
            if (iov_is(&f->value, "connect-ip")) r->kind = REQ_CONNECT_IP;
            if (iov_is(&f->value, "mqvpn-tcp")) r->kind = REQ_CONNECT_TCP;
        }
        if (r->kind == REQ_CONNECT_IP) srv_answer_connect_ip(r);
        if (r->kind == REQ_CONNECT_TCP) {
            g_srv_tcp_requests++;
            srv_answer_connect_tcp(r);
        }
    }
    if (flag & XQC_REQ_NOTIFY_READ_BODY) {
        uint8_t buf[4096], fin = 0;
        ssize_t n;
        while ((n = xqc_h3_request_recv_body(h3r, buf, sizeof(buf), &fin)) > 0) {
            if (r->kind == REQ_CONNECT_TCP) srv_connect_tcp_body(r, buf, (size_t)n);
        }
    }
    return 0;
}

static void
srv_dgram_read(xqc_h3_conn_t *conn, const void *data, size_t len, void *user_data,
               uint64_t recv_time)
{
    (void)conn;
    (void)user_data;
    (void)recv_time;
    uint64_t qsid = 0, ctx = 0;
    const uint8_t *pkt = NULL;
    size_t n = 0;
    if (xqc_h3_ext_masque_unframe_udp(data, len, &qsid, &ctx, &pkt, &n) != XQC_OK ||
        ctx != MQVPN_CTX_IP || n > sizeof(g_srv_dgram))
        return;
    memcpy(g_srv_dgram, pkt, n);
    g_srv_dgram_len = n;
    g_srv_dgrams++;
}

static void
srv_start(void)
{
    xqc_engine_ssl_config_t ssl;
    memset(&ssl, 0, sizeof(ssl));
    ssl.private_key_file = (char *)TEST_KEY_FILE;
    ssl.cert_file = (char *)TEST_CERT_FILE;
    ssl.ciphers = XQC_TLS_CIPHERS;
    ssl.groups = XQC_TLS_GROUPS;

    xqc_engine_callback_t ecb = {
        .set_event_timer = srv_set_event_timer,
        .log_callbacks = {.xqc_log_write_err = srv_log, .xqc_log_write_stat = srv_log},
        /* the client's clock: xquic's clock is process-wide */
        .monotonic_ts = mqvpn_xqc_clock_now,
    };
    xqc_transport_callbacks_t tcb = {
        .server_accept = srv_accept,
        .write_socket = srv_write_socket,
        .write_socket_ex = srv_write_socket_ex,
        .conn_send_packet_before_accept = srv_write_socket,
    };
    xqc_config_t xc;
    ASSERT_EQ(xqc_engine_get_default_config(&xc, XQC_ENGINE_SERVER), XQC_OK);
    xc.cfg_log_level = XQC_LOG_ERROR;
    g_srv_at = UINT64_MAX;
    g_srv_engine = xqc_engine_create(XQC_ENGINE_SERVER, &xc, &ssl, &ecb, &tcb, NULL);
    ASSERT_NOT_NULL(g_srv_engine);

    /* the transport settings of an mqvpn server with the TCP lane on */
    mqvpn_conn_settings_input_t in = {
        .is_server = true,
        .enable_multipath = true,
        .scheduler = MQVPN_SCHED_MINRTT,
        .cc = MQVPN_CC_BBR2,
        .hybrid = true,
    };
    xqc_conn_settings_t cs;
    mqvpn_build_conn_settings(&in, &cs);
    xqc_server_set_conn_settings(g_srv_engine, &cs);

    xqc_h3_callbacks_t h3 = {
        .h3c_cbs = {.h3_conn_create_notify = srv_h3_conn_create},
        .h3r_cbs =
            {
                .h3_request_create_notify = srv_request_create,
                .h3_request_read_notify = srv_request_read,
            },
        .h3_ext_dgram_cbs = {.dgram_read_notify = srv_dgram_read},
    };
    ASSERT_EQ(xqc_h3_ctx_init(g_srv_engine, &h3), XQC_OK);
    xqc_h3_conn_settings_t h3s = {
        .max_field_section_size = 32 * 1024,
        .qpack_blocked_streams = 64,
        .qpack_enc_max_table_capacity = 16 * 1024,
        .qpack_dec_max_table_capacity = 16 * 1024,
        .enable_connect_protocol = 1,
        .h3_datagram = 1,
    };
    xqc_h3_engine_set_local_settings(g_srv_engine, &h3s);
}

/* ── The client ── */

static mqvpn_client_t *g_c;
static mqvpn_config_t *g_ccfg;
static mqvpn_path_handle_t g_handle;
static uint64_t g_cli_at; /* when the client's timer is due */

static int g_tunnel_ready;           /* tunnel_config_ready calls */
static mqvpn_tunnel_info_t g_info;   /* the last one's */
static int g_tunnel_closed;          /* tunnel_closed calls */
static mqvpn_error_t g_close_reason; /* the last one's */

#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
static void tcp_from_lane(const uint8_t *pkt, size_t len);
#endif

static void
cli_tun_output(const uint8_t *pkt, size_t len, void *ctx)
{
    (void)ctx;
#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
    tcp_from_lane(pkt, len);
#else
    (void)pkt;
    (void)len;
#endif
}

static void
cli_tunnel_ready(const mqvpn_tunnel_info_t *info, void *ctx)
{
    (void)ctx;
    g_info = *info;
    g_tunnel_ready++;
}

static void
cli_tunnel_closed(mqvpn_error_t reason, void *ctx)
{
    (void)ctx;
    g_close_reason = reason;
    g_tunnel_closed++;
}

static void
quiet_log(mqvpn_log_level_t level, const char *msg, void *ctx)
{
    (void)level;
    (void)msg;
    (void)ctx;
}

static int
cli_send(void *ctx, const mqvpn_datagram_t *bufs, unsigned n, const struct sockaddr *peer,
         socklen_t peer_len)
{
    (void)ctx;
    (void)peer;
    (void)peer_len;
    for (unsigned i = 0; i < n; i++)
        link_send(1, bufs[i].data, bufs[i].len);
    return (int)n;
}

static uint64_t
cli_timer(void)
{
    mqvpn_interest_t in = {.struct_size = sizeof(in)};
    mqvpn_client_get_interest(g_c, &in);
    return g_now + (uint64_t)(in.next_timer_ms > 0 ? in.next_timer_ms : 1) * 1000;
}

static void
cli_tick(void)
{
    mqvpn_client_tick(g_c);
    g_cli_at = cli_timer();
}

static void
set_addr(struct sockaddr_in *a, const char *ip, int port)
{
    memset(a, 0, sizeof(*a));
    a->sin_family = AF_INET;
    a->sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, ip, &a->sin_addr);
}

/* ── The run ── */

/* The server, and a client with one path and the TCP lane on, connecting to
 * it. */
static void
sim_start(void)
{
    g_now = START_US;
    mqvpn_clock_test_sources(boot_us, wall_us);
    g_n_reqs = 0;
    g_srv_dgrams = 0;
    g_srv_dgram_len = 0;
    g_srv_tcp_requests = 0;
    g_srv_up_len = 0;
    g_tunnel_ready = 0;
    memset(&g_info, 0, sizeof(g_info));
    g_tunnel_closed = 0;
    g_close_reason = MQVPN_OK;

    set_addr(&g_srv_addr, "10.255.0.1", 443);
    set_addr(&g_cli_addr, "10.1.0.2", 40000);
    srv_start();

    g_ccfg = mqvpn_config_new();
    ASSERT_NOT_NULL(g_ccfg);
    mqvpn_config_set_server(g_ccfg, "10.255.0.1", 443);
    mqvpn_config_set_insecure(g_ccfg, 1);
    mqvpn_config_set_auth_key(g_ccfg, "client-interim-psk-0123456789abcdef0123456789");
    mqvpn_config_set_reconnect(g_ccfg, 0, 5);
    mqvpn_config_set_log_level(g_ccfg, MQVPN_LOG_WARN);
    ASSERT_EQ(mqvpn_config_set_hybrid_enabled(g_ccfg, 1), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_set_hybrid_tcp_mode(g_ccfg, MQVPN_HYBRID_TCP_STREAM),
              MQVPN_OK);
    mqvpn_client_callbacks_t ccb = MQVPN_CLIENT_CALLBACKS_INIT;
    ccb.tun_output = cli_tun_output;
    ccb.tunnel_config_ready = cli_tunnel_ready;
    ccb.tunnel_closed = cli_tunnel_closed;
    ccb.log = quiet_log;
    g_c = mqvpn_client_new(g_ccfg, &ccb, NULL);
    ASSERT_NOT_NULL(g_c);
    static const mqvpn_path_ops_t pops = {.struct_size = sizeof(mqvpn_path_ops_t),
                                          .send = cli_send};
    mqvpn_path_desc_t d = {.struct_size = sizeof(d)};
    snprintf(d.iface, sizeof(d.iface), "wan0");
    memcpy(d.local_addr, &g_cli_addr, sizeof(g_cli_addr));
    d.local_addr_len = sizeof(g_cli_addr);
    g_handle = mqvpn_client_add_path(g_c, &d, &pops, NULL, NULL);
    ASSERT_EQ(g_handle >= 0, 1);
    ASSERT_EQ(mqvpn_client_set_server_addr(g_c, (const struct sockaddr *)&g_srv_addr,
                                           sizeof(g_srv_addr)),
              MQVPN_OK);
    ASSERT_EQ(mqvpn_client_connect(g_c), MQVPN_OK);
    g_cli_at = cli_timer();
}

/* Delivers what has arrived, then runs the timers that are due. */
static void
sim_step(void)
{
    uint64_t t = g_cli_at < g_srv_at ? g_cli_at : g_srv_at;
    if (g_head != NULL && g_head->at < t) t = g_head->at;
    if (t > g_now) g_now = t;

    int to_server = 0, to_client = 0;
    while (g_head != NULL && g_head->at <= g_now) {
        pkt_t *p = g_head;
        g_head = p->next;
        if (g_head == NULL) g_tail = &g_head;
        if (p->to_server) {
            xqc_engine_packet_process(
                g_srv_engine, p->data, p->len, (const struct sockaddr *)&g_srv_addr,
                sizeof(g_srv_addr), (const struct sockaddr *)&g_cli_addr,
                sizeof(g_cli_addr), mqvpn_xqc_clock_now(), NULL);
            to_server = 1;
        } else {
            mqvpn_client_on_socket_recv(g_c, g_handle, p->data, p->len,
                                        (const struct sockaddr *)&g_srv_addr,
                                        sizeof(g_srv_addr));
            to_client = 1;
        }
        free(p);
    }
    if (to_server || g_now >= g_srv_at) {
        /* xquic sets the timer again only while it needs one */
        g_srv_at = UINT64_MAX;
        xqc_engine_main_logic(g_srv_engine);
    }
    if (to_client || g_now >= g_cli_at) cli_tick();
}

/* Steps until cond() holds, for at most WAIT_US; returns cond(). */
static int
run_until(int (*cond)(void))
{
    uint64_t end = g_now + WAIT_US;
    while (!cond() && g_now < end)
        sim_step();
    return cond();
}

static void
run_for(uint64_t us)
{
    uint64_t end = g_now + us;
    while (g_now < end)
        sim_step();
}

static void
sim_stop(void)
{
    mqvpn_client_destroy(g_c);
    g_c = NULL;
    mqvpn_config_free(g_ccfg);
    g_ccfg = NULL;
    xqc_engine_destroy(g_srv_engine);
    g_srv_engine = NULL;
    links_free();
    mqvpn_clock_test_sources(NULL, NULL);
}

static int
tunnel_up(void)
{
    return g_tunnel_ready > 0;
}

static int
tunnel_closed(void)
{
    return g_tunnel_closed > 0;
}

static int
server_got_packet(void)
{
    return g_srv_dgrams > 0;
}

/* Waits for the tunnel and lets the client read the TUN. */
static void
tunnel_start(void)
{
    ASSERT_EQ(run_until(tunnel_up), 1);
    ASSERT_EQ(mqvpn_client_set_tun_active(g_c, 1, -1), MQVPN_OK);
}

/* ── CONNECT-IP ── */

/* An IPv4/UDP packet from the client's tunnel address: the client takes it,
 * and the server gets it in a datagram. */
static void
check_tunnel_carries_a_packet(void)
{
    uint8_t pkt[32] = {0x45, 0, 0, sizeof(pkt), 0, 0, 0, 0, 64, 17}; /* IPv4, UDP */
    memcpy(pkt + 12, k_tun_ip, 4);
    memcpy(pkt + 16, (const uint8_t[]){198, 51, 100, 9}, 4);
    pkt[21] = pkt[23] = 9;      /* the discard port, both ends */
    pkt[25] = sizeof(pkt) - 20; /* UDP length */
    memcpy(pkt + 28, "ping", 4);
    g_srv_dgrams = 0;
    ASSERT_EQ(mqvpn_client_on_tun_packet(g_c, pkt, sizeof(pkt)), MQVPN_OK);
    cli_tick();
    ASSERT_EQ(run_until(server_got_packet), 1);
    ASSERT_EQ(g_srv_dgram_len, sizeof(pkt));
    ASSERT_EQ(memcmp(g_srv_dgram, pkt, sizeof(pkt)), 0);
}

/* The tunnel comes up on the 200, with the 200's scheduler echo, and
 * carries packets. */
static void
check_tunnel_up_on_the_200(void)
{
    sim_start();
    tunnel_start();
    check_tunnel_carries_a_packet();

    ASSERT_EQ(g_tunnel_closed, 0);
    ASSERT_EQ(g_info.has_server_scheduler, 1);
    ASSERT_EQ(g_info.server_scheduler, MQVPN_SCHED_WLB);
    sim_stop();
}

/* 103 then 200 */
TEST(ip_interim_then_200_brings_the_tunnel_up)
{
    g_ip_answer = (answer_t){.interim = {"103"}, .final = "200"};
    check_tunnel_up_on_the_200();
}

/* 100, 103, then 200: each interim response makes room for the next. */
TEST(ip_two_interim_then_200_brings_the_tunnel_up)
{
    g_ip_answer = (answer_t){.interim = {"100", "103"}, .final = "200"};
    check_tunnel_up_on_the_200();
}

/* 103 then 403: the 403 fails the tunnel as a refused login. */
TEST(ip_interim_then_403_fails_the_tunnel)
{
    g_ip_answer = (answer_t){.interim = {"103"}, .final = "403"};
    sim_start();
    ASSERT_EQ(run_until(tunnel_closed), 1);
    run_for(SETTLE_US);

    ASSERT_EQ(g_close_reason, MQVPN_ERR_AUTH);
    ASSERT_EQ(g_tunnel_closed, 1);
    ASSERT_EQ(g_tunnel_ready, 0);
    sim_stop();
}

/* After the 200 and the capsules, a trailer section with a :status and
 * echoes: trailers are not a response, so what the 200 decided stays. */
static void
check_ip_trailer_changes_nothing(void)
{
    sim_start();
    tunnel_start();
    run_for(SETTLE_US);
    check_tunnel_carries_a_packet();

    int sched = -1;
    ASSERT_EQ(g_tunnel_closed, 0);
    ASSERT_EQ(mqvpn_client_test_conn_peer_sched(g_c, &sched), 1);
    ASSERT_EQ(sched, MQVPN_SCHED_WLB);
    ASSERT_EQ(mqvpn_client_test_conn_peer_reorder(g_c), 0);
    sim_stop();
}

/* 200, then the trailer section */
TEST(ip_trailer_after_200_changes_nothing)
{
    g_ip_answer = (answer_t){.final = "200", .trailer = 1};
    check_ip_trailer_changes_nothing();
}

/* 103, 200, then the trailer section: a third header section */
TEST(ip_trailer_after_interim_and_200_changes_nothing)
{
    g_ip_answer = (answer_t){.interim = {"103"}, .final = "200", .trailer = 1};
    check_ip_trailer_changes_nothing();
}

#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
/* ── The TUN side of one TCP connection through the lane ── */

#  define TCP_FIN 0x01
#  define TCP_SYN 0x02
#  define TCP_RST 0x04
#  define TCP_PSH 0x08
#  define TCP_ACK 0x10

#  define PEER_PORT 40100
#  define DST_PORT  80
static const uint8_t k_dst_ip[4] = {198, 51, 100, 7}; /* TEST-NET-2 */

static struct {
    uint32_t snd_nxt; /* our next sequence number */
    uint32_t rcv_nxt; /* lwIP's next sequence number */
    int syn_acked;    /* lwIP answered the SYN */
    int rst;          /* lwIP reset the connection */
    uint8_t rx[64];   /* the bytes lwIP sent, in order */
    size_t rx_len;
} g_tcp;

static void
put16(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void
put32(uint8_t *p, uint32_t v)
{
    put16(p, v >> 16);
    put16(p + 2, v);
}

static uint32_t
get32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

/* RFC 1071 sum of 16-bit words, not folded */
static uint32_t
csum_add(uint32_t sum, const uint8_t *p, size_t n)
{
    for (size_t i = 0; i + 1 < n; i += 2)
        sum += (uint32_t)p[i] << 8 | p[i + 1];
    if (n & 1) sum += (uint32_t)p[n - 1] << 8;
    return sum;
}

static uint16_t
csum_fold(uint32_t sum)
{
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

/* One segment from the TUN peer into the client, which hands it to lwIP. */
static void
tcp_send(uint8_t flags, const char *data)
{
    const size_t n = data ? strlen(data) : 0;
    uint8_t pkt[128] = {0};
    uint8_t *ip = pkt, *tcp = pkt + 20;
    ASSERT_EQ(40 + n <= sizeof(pkt), 1);

    ip[0] = 0x45;
    put16(ip + 2, (uint32_t)(40 + n));
    ip[8] = 64; /* TTL */
    ip[9] = 6;  /* TCP */
    memcpy(ip + 12, k_tun_ip, 4);
    memcpy(ip + 16, k_dst_ip, 4);
    put16(ip + 10, csum_fold(csum_add(0, ip, 20)));

    put16(tcp, PEER_PORT);
    put16(tcp + 2, DST_PORT);
    put32(tcp + 4, g_tcp.snd_nxt);
    put32(tcp + 8, (flags & TCP_ACK) ? g_tcp.rcv_nxt : 0);
    tcp[12] = 5 << 4; /* no options */
    tcp[13] = flags;
    put16(tcp + 14, 65535); /* window */
    if (n) memcpy(tcp + 20, data, n);
    uint8_t pseudo[12] = {0};
    memcpy(pseudo, ip + 12, 8);
    pseudo[9] = 6;
    put16(pseudo + 10, (uint32_t)(20 + n));
    put16(tcp + 16, csum_fold(csum_add(csum_add(0, pseudo, 12), tcp, 20 + n)));

    ASSERT_EQ(mqvpn_client_on_tun_packet(g_c, pkt, 40 + n), MQVPN_OK);
    g_tcp.snd_nxt += (uint32_t)n + ((flags & (TCP_SYN | TCP_FIN)) ? 1 : 0);
    cli_tick();
}

/* lwIP's segments to the TUN peer. */
static void
tcp_from_lane(const uint8_t *pkt, size_t len)
{
    if (len < 40 || (pkt[0] >> 4) != 4 || pkt[9] != 6) return;
    size_t ihl = (size_t)(pkt[0] & 0x0f) * 4, tot = (size_t)pkt[2] << 8 | pkt[3];
    if (ihl < 20 || tot > len || tot < ihl + 20) return;
    const uint8_t *tcp = pkt + ihl;
    size_t doff = (size_t)(tcp[12] >> 4) * 4;
    if (doff < 20 || ihl + doff > tot) return;
    uint8_t flags = tcp[13];
    uint32_t seq = get32(tcp + 4);
    size_t n = tot - ihl - doff;

    if (flags & TCP_RST) {
        g_tcp.rst = 1;
        return;
    }
    if ((flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK)) {
        g_tcp.syn_acked = 1;
        g_tcp.rcv_nxt = seq + 1;
        return;
    }
    /* in order and new only: a retransmission is not appended twice */
    if (n > 0 && seq == g_tcp.rcv_nxt && g_tcp.rx_len + n <= sizeof(g_tcp.rx)) {
        memcpy(g_tcp.rx + g_tcp.rx_len, tcp + doff, n);
        g_tcp.rx_len += n;
        g_tcp.rcv_nxt += (uint32_t)n;
    }
}

static int
tcp_syn_acked(void)
{
    return g_tcp.syn_acked;
}

static int
tcp_reset(void)
{
    return g_tcp.rst;
}

static int
tcp_ponged_or_reset(void)
{
    return g_tcp.rst || g_tcp.rx_len >= 4;
}

static int
server_got_pingmore_or_reset(void)
{
    return g_tcp.rst || g_srv_up_len >= 8;
}

/* Opens a TCP connection to k_dst_ip through the lane and sends "ping": the
 * handshake's last ACK makes lwIP accept it, and the lane opens its
 * connect-tcp request. */
static void
tcp_open_and_ping(void)
{
    memset(&g_tcp, 0, sizeof(g_tcp));
    g_tcp.snd_nxt = 1000;
    tcp_send(TCP_SYN, NULL);
    ASSERT_EQ(run_until(tcp_syn_acked), 1);
    tcp_send(TCP_ACK | TCP_PSH, "ping");
}

static uint64_t
tcp_flows_active(void)
{
    mqvpn_stats_t st = {.struct_size = sizeof(st)};
    ASSERT_EQ(mqvpn_client_get_stats(g_c, &st), MQVPN_OK);
    return st.tcp_flows_active;
}

static mqvpn_neg_t
hybrid_negotiated(void)
{
    mqvpn_negotiated_t neg;
    ASSERT_EQ(mqvpn_client_get_negotiated(g_c, &neg), 0);
    ASSERT_EQ(neg.valid, 1);
    return neg.hybrid;
}

/* ── connect-tcp ── */

/* The flow is ACTIVE, and bytes go both ways. */
static void
check_tcp_flow_established(void)
{
    sim_start();
    tunnel_start();
    tcp_open_and_ping();
    ASSERT_EQ(run_until(tcp_ponged_or_reset), 1);

    ASSERT_EQ(g_tcp.rst, 0);
    ASSERT_EQ(g_srv_tcp_requests, 1);
    ASSERT_MEM_EQ(g_srv_up, g_srv_up_len, "ping");
    ASSERT_MEM_EQ(g_tcp.rx, g_tcp.rx_len, "pong");
    ASSERT_EQ(tcp_flows_active(), 1);
    sim_stop();
}

/* 103 then 200 */
TEST(tcp_interim_then_200_establishes_the_flow)
{
    g_ip_answer = (answer_t){.final = "200"};
    g_tcp_answer = (answer_t){.interim = {"103"}, .final = "200"};
    check_tcp_flow_established();
}

/* 100, 103, then 200: each interim response makes room for the next. */
TEST(tcp_two_interim_then_200_establishes_the_flow)
{
    g_ip_answer = (answer_t){.final = "200"};
    g_tcp_answer = (answer_t){.interim = {"100", "103"}, .final = "200"};
    check_tcp_flow_established();
}

/* 103 then 501: the flow is rejected, and the 501 still tells the client that
 * the server does not serve the lane. */
TEST(tcp_interim_then_501_rejects_and_latches)
{
    g_ip_answer = (answer_t){.final = "200"};
    g_tcp_answer = (answer_t){.interim = {"103"}, .final = "501"};
    sim_start();
    tunnel_start();
    tcp_open_and_ping();
    ASSERT_EQ(run_until(tcp_reset), 1);
    run_for(SETTLE_US);

    ASSERT_EQ(g_srv_tcp_requests, 1);
    ASSERT_EQ(g_srv_up_len, 0);
    ASSERT_EQ(tcp_flows_active(), 0);
    ASSERT_EQ(hybrid_negotiated(), MQVPN_NEG_REFUSED);
    sim_stop();
}

/* 103 then 403: rejected, and a 403 does not mark the lane as refused. */
TEST(tcp_interim_then_403_rejects)
{
    g_ip_answer = (answer_t){.final = "200"};
    g_tcp_answer = (answer_t){.interim = {"103"}, .final = "403"};
    sim_start();
    tunnel_start();
    tcp_open_and_ping();
    ASSERT_EQ(run_until(tcp_reset), 1);
    run_for(SETTLE_US);

    ASSERT_EQ(g_srv_tcp_requests, 1);
    ASSERT_EQ(g_srv_up_len, 0);
    ASSERT_EQ(tcp_flows_active(), 0);
    ASSERT_EQ(hybrid_negotiated(), MQVPN_NEG_ON);
    sim_stop();
}

/* After the 200 and "pong", a trailer section: trailers are not a response,
 * so the flow stays ACTIVE. */
static void
check_tcp_trailer_changes_nothing(void)
{
    sim_start();
    tunnel_start();
    tcp_open_and_ping();
    ASSERT_EQ(run_until(tcp_ponged_or_reset), 1);
    run_for(SETTLE_US);
    ASSERT_EQ(g_tcp.rst, 0);
    ASSERT_MEM_EQ(g_tcp.rx, g_tcp.rx_len, "pong");

    tcp_send(TCP_ACK | TCP_PSH, "more");
    ASSERT_EQ(run_until(server_got_pingmore_or_reset), 1);
    ASSERT_EQ(g_tcp.rst, 0);
    ASSERT_MEM_EQ(g_srv_up, g_srv_up_len, "pingmore");
    ASSERT_EQ(tcp_flows_active(), 1);
    sim_stop();
}

/* 200, then the trailer section */
TEST(tcp_trailer_after_200_changes_nothing)
{
    g_ip_answer = (answer_t){.final = "200"};
    g_tcp_answer = (answer_t){.final = "200", .trailer = 1};
    check_tcp_trailer_changes_nothing();
}

/* 103, 200, then the trailer section: a third header section */
TEST(tcp_trailer_after_interim_and_200_changes_nothing)
{
    g_ip_answer = (answer_t){.final = "200"};
    g_tcp_answer = (answer_t){.interim = {"103"}, .final = "200", .trailer = 1};
    check_tcp_trailer_changes_nothing();
}
#endif

int
main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("test_client_interim: the final response after an interim one\n");

    run_ip_interim_then_200_brings_the_tunnel_up();
    run_ip_two_interim_then_200_brings_the_tunnel_up();
    run_ip_interim_then_403_fails_the_tunnel();
    run_ip_trailer_after_200_changes_nothing();
    run_ip_trailer_after_interim_and_200_changes_nothing();
#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
    run_tcp_interim_then_200_establishes_the_flow();
    run_tcp_two_interim_then_200_establishes_the_flow();
    run_tcp_interim_then_501_rejects_and_latches();
    run_tcp_interim_then_403_rejects();
    run_tcp_trailer_after_200_changes_nothing();
    run_tcp_trailer_after_interim_and_200_changes_nothing();
#endif

    printf("\n%d/%d tests passed\n", g_tests_passed, g_tests_run);
    return g_tests_passed == g_tests_run ? 0 : 1;
}
