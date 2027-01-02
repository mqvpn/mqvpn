// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* tests/test_client_addr_list.c — the client side of the CONNECT-IP address
 * list procedure (RFC 9484 §4.7), against the private copy of
 * src/mqvpn_client.c and the scripted fake xquic that
 * tests/test_path_table_seq.c uses. */
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <xquic/xquic.h>
#include <xquic/xqc_http3.h>

#include "addr_list.h"
#include "fake_transport.h"
#include "fake_xquic.h"
#include "mqvpn_internal.h"

#define T0 (1000ULL * 1000000ULL)

static const uint8_t HOST4[4] = {10, 0, 0, 2};
static const uint8_t HOST6[16] = {0xfd, [15] = 2};

static uint64_t g_now;
static fake_transport_t g_tr;
static int g_nready;       /* tunnel_config_ready calls */
static int g_nclosed;      /* tunnel_closed calls */
static int g_nassign_logs; /* "ADDRESS_ASSIGN: ..." lines the client logged */
static int g_nlan_logs;    /* the "carries LAN prefixes" line */
static int g_nlwip_fails;  /* the "lwIP ctx create failed" line */
static mqvpn_tunnel_info_t g_info;

static uint64_t
test_clock(void *ctx)
{
    (void)ctx;
    return g_now;
}

static void
on_tun_output(const uint8_t *pkt, size_t len, void *ctx)
{
    (void)pkt;
    (void)len;
    (void)ctx;
}

static void
on_tunnel_config_ready(const mqvpn_tunnel_info_t *info, void *ctx)
{
    (void)ctx;
    g_info = *info;
    g_nready++;
}

static void
on_tunnel_closed(mqvpn_error_t reason, void *ctx)
{
    (void)reason;
    (void)ctx;
    g_nclosed++;
}

static void
on_log(mqvpn_log_level_t level, const char *msg, void *ctx)
{
    (void)level;
    (void)ctx;
    /* msg starts with "[conn:N] " */
    if (strstr(msg, "] ADDRESS_ASSIGN:")) g_nassign_logs++;
    if (strstr(msg, "] this connection carries LAN prefixes; TCP is sent unterminated"))
        g_nlan_logs++;
    if (strstr(msg, "lwIP ctx create failed")) g_nlwip_fails++;
}

/* ─── Harness ─── */

/* A client with one path, connected, the handshake done: the CONNECT-IP
 * request is out and no response has come. tweak edits the config; dgram_mss
 * (0: the fake's 1200) must be 1400 for a list with an IPv6 host, whose
 * minimum MTU does not fit in 1200. */
static mqvpn_client_t *
start_client(void (*tweak)(mqvpn_config_t *mc), size_t dgram_mss)
{
    g_now = T0;
    g_nready = 0;
    g_nclosed = 0;
    g_nassign_logs = 0;
    g_nlan_logs = 0;
    g_nlwip_fails = 0;
    fake_xqc_reset(1);
    if (dgram_mss) fake_xqc_set_dgram_mss(dgram_mss);

    mqvpn_config_t *mc = mqvpn_config_new();
    assert(mc);
    mqvpn_config_set_server(mc, "1.2.3.4", 443);
    mqvpn_config_set_clock(mc, test_clock, NULL);
    mqvpn_config_set_log_level(mc, MQVPN_LOG_DEBUG);
    mqvpn_config_set_multipath(mc, 1);
    mqvpn_config_set_scheduler(mc, MQVPN_SCHED_WLB);
    mqvpn_config_set_reconnect(mc, 1, 1);
    if (tweak) tweak(mc);

    mqvpn_client_callbacks_t cbs = MQVPN_CLIENT_CALLBACKS_INIT;
    cbs.tun_output = on_tun_output;
    cbs.tunnel_config_ready = on_tunnel_config_ready;
    cbs.tunnel_closed = on_tunnel_closed;
    cbs.log = on_log;
    mqvpn_client_t *c = mqvpn_client_new(mc, &cbs, NULL);
    mqvpn_config_free(mc);
    assert(c);

    fake_transport_init(&g_tr);
    mqvpn_path_desc_t desc;
    memset(&desc, 0, sizeof(desc));
    desc.struct_size = sizeof(desc);
    assert(mqvpn_client_add_path(c, &desc, fake_path_ops(), &g_tr, NULL) >= 0);

    assert(mqvpn_client_connect(c) == MQVPN_OK);
    fake_xqc_fire_handshake_finished();
    return c;
}

/* One capsule into out + *len. */
static void
put_capsule(uint8_t *out, size_t cap, size_t *len, uint64_t type, const uint8_t *payload,
            size_t plen)
{
    size_t w = 0;
    assert(xqc_h3_ext_capsule_encode(out + *len, cap - *len, &w, type, payload, plen) ==
           XQC_OK);
    *len += w;
}

/* ADDRESS_ASSIGN for l (its host answering request id, 0 = none). */
static void
put_list(uint8_t *out, size_t cap, size_t *len, const mqvpn_addr_list_t *l, uint64_t id)
{
    const mqvpn_addr_req_t req = {.id = id, .ip_ver = 4, .prefix = 32};
    uint8_t p[MQVPN_ADDR_LIST_PAYLOAD_MAX];
    size_t n = mqvpn_addr_list_encode(l, &req, id ? 1 : 0, p, sizeof(p));
    assert(n > 0 || (!l->has_v4 && !l->has_v6 && !l->n_lan));
    put_capsule(out, cap, len, XQC_H3_CAPSULE_ADDRESS_ASSIGN, p, n);
}

static mqvpn_addr_list_t
list_v4(void)
{
    mqvpn_addr_list_t l = {.has_v4 = 1};
    memcpy(l.v4, HOST4, 4);
    return l;
}

static mqvpn_addr_list_t
list_dual(void)
{
    mqvpn_addr_list_t l = list_v4();
    l.has_v6 = 1;
    memcpy(l.v6, HOST6, 16);
    return l;
}

/* The response of a server that agreed: the echo, then body (no fin). */
static void
respond_agreed(const uint8_t *body, size_t len)
{
    fake_xqc_script_response_header(MQVPN_ADDR_LIST_HDR_NAME, MQVPN_ADDR_LIST_HDR_VALUE);
    fake_xqc_script_body(body, len, 0);
    fake_xqc_fire_tunnel_response();
}

/* Agreed and ESTABLISHED on the IPv4 host alone. */
static mqvpn_client_t *
established_agreed(void)
{
    mqvpn_client_t *c = start_client(NULL, 0);
    const mqvpn_addr_list_t l = list_v4();
    uint8_t body[64];
    size_t len = 0;
    put_list(body, sizeof(body), &len, &l, 0);
    respond_agreed(body, len);
    assert(g_nready == 1);
    assert(mqvpn_client_set_tun_active(c, 1, -1) == MQVPN_OK);
    assert(mqvpn_client_get_state(c) == MQVPN_STATE_ESTABLISHED);
    return c;
}

/* A 28-byte IPv4 UDP packet from src. */
static void
make_pkt(uint8_t p[28], const uint8_t src[4])
{
    memset(p, 0, 28);
    p[0] = 0x45;
    p[3] = 28;
    p[8] = 64;
    p[9] = 17;
    memcpy(p + 12, src, 4);
    memcpy(p + 16, (const uint8_t[]){8, 8, 8, 8}, 4);
}

/* The connection was failed: closed by the client, reported once, and the
 * tunnel refuses packets. */
static void
assert_conn_failed(mqvpn_client_t *c)
{
    assert(fake_xqc_cmds.conn_close >= 1);
    assert(g_nclosed == 1);
    assert(mqvpn_client_test_conn_tunnel_ok(c) == 0);
}

/* The client's ADDRESS_REQUEST as one capsule: id 1, IPv4, 0.0.0.0/32. */
static const uint8_t REQ_CAPSULE[] = {
    XQC_H3_CAPSULE_ADDRESS_REQUEST, 7, 1, 4, 0, 0, 0, 0, 32};

static void
assert_sent(const uint8_t *want, size_t want_len)
{
    size_t len;
    const uint8_t *sent = fake_xqc_sent_body(&len);
    assert(len == want_len);
    assert(want_len == 0 || memcmp(sent, want, want_len) == 0);
}

/* ─── Tests ─── */

static void
declares_capability(void)
{
    mqvpn_client_t *c = start_client(NULL, 0);
    char v[8] = "";
    assert(fake_xqc_sent_header(MQVPN_ADDR_LIST_HDR_NAME, v, sizeof(v)) == 1);
    assert(strcmp(v, "1") == 0);
    assert(fake_xqc_sent_header_count() == 7);
    mqvpn_client_destroy(c);
}

static void
tweak_every_header(mqvpn_config_t *mc)
{
    assert(mqvpn_config_set_auth_key(mc, "secret") == MQVPN_OK);
    assert(mqvpn_config_set_reorder_enabled(mc, MQVPN_REORDER_ON) == MQVPN_OK);
    assert(mqvpn_config_set_redundant(mc, 1, NULL, 0) == MQVPN_OK);
    assert(mqvpn_config_set_redundant_dedup(mc, 1) == MQVPN_OK);
    assert(mqvpn_config_set_request_server_scheduler(mc, 1) == MQVPN_OK);
}

static void
request_headers_full(void)
{
    mqvpn_client_t *c = start_client(tweak_every_header, 0);
    assert(fake_xqc_sent_header_count() == 11);
    static const char *const names[] = {"authorization", "mqvpn-reorder", "mqvpn-dedup",
                                        "mqvpn-scheduler", MQVPN_ADDR_LIST_HDR_NAME};
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++)
        assert(fake_xqc_sent_header(names[i], NULL, 0) == 1);
    mqvpn_client_destroy(c);
}

static void
agreed_on_echo(void)
{
    mqvpn_client_t *c = start_client(NULL, 0);
    assert(mqvpn_client_test_conn_addr_list_agreed(c) == 0);
    respond_agreed(NULL, 0);
    assert(mqvpn_client_test_conn_addr_list_agreed(c) == 1);
    assert_sent(REQ_CAPSULE, sizeof(REQ_CAPSULE));
    mqvpn_client_destroy(c);
}

/* The echo counts only in the section that carries the deciding 200. */
static void
echo_outside_deciding_section(void)
{
    mqvpn_client_t *c = start_client(NULL, 0);
    const char *interim_n[] = {":status", MQVPN_ADDR_LIST_HDR_NAME},
               *interim_v[] = {"100", "1"};
    assert(mqvpn_client_test_scan_headers(c, interim_n, interim_v, 2) == 0);
    assert(mqvpn_client_test_conn_addr_list_agreed(c) == 0);

    const char *final_n[] = {":status"}, *final_v[] = {"200"};
    assert(mqvpn_client_test_scan_headers(c, final_n, final_v, 1) == 0);
    assert(mqvpn_client_test_conn_tunnel_ok(c) == 1);
    assert(mqvpn_client_test_conn_addr_list_agreed(c) == 0);

    /* trailers, then a second 200 */
    assert(mqvpn_client_test_scan_headers(c, interim_n + 1, interim_v + 1, 1) == 0);
    const char *dup_n[] = {":status", MQVPN_ADDR_LIST_HDR_NAME}, *dup_v[] = {"200", "1"};
    assert(mqvpn_client_test_scan_headers(c, dup_n, dup_v, 2) == 0);
    assert(mqvpn_client_test_conn_addr_list_agreed(c) == 0);
    mqvpn_client_destroy(c);
}

/* Without the agreement the default legacy body establishes as before. */
static void
not_agreed_case(const char *v1, const char *v2)
{
    mqvpn_client_t *c = start_client(NULL, 0);
    if (v1) fake_xqc_script_response_header(MQVPN_ADDR_LIST_HDR_NAME, v1);
    if (v2) fake_xqc_script_response_header(MQVPN_ADDR_LIST_HDR_NAME, v2);
    fake_xqc_fire_tunnel_response();
    assert(mqvpn_client_test_conn_addr_list_agreed(c) == 0);
    assert_sent(NULL, 0);
    assert(g_nready == 1);
    assert(memcmp(g_info.assigned_ip, HOST4, 4) == 0);
    assert(mqvpn_client_set_tun_active(c, 1, -1) == MQVPN_OK);
    assert(mqvpn_client_get_state(c) == MQVPN_STATE_ESTABLISHED);
    mqvpn_addr_list_t l;
    assert(mqvpn_client_test_conn_addr_list(c, &l) == -1); /* no list without it */
    mqvpn_client_destroy(c);
}

static void
not_agreed(void)
{
    not_agreed_case(NULL, NULL);
    not_agreed_case("1", "1");
    not_agreed_case("2", NULL);
}

/* Agreed, the tunnel notified on both hosts and an all-routes advertisement. */
static mqvpn_client_t *
dual_notified(void)
{
    mqvpn_client_t *c = start_client(NULL, 1400);
    const mqvpn_addr_list_t l = list_dual();
    uint8_t body[128], ra[64];
    size_t len = 0;
    put_list(body, sizeof(body), &len, &l, 0);
    size_t n = mqvpn_route_adv_encode_all(1, ra, sizeof(ra));
    assert(n > 0);
    put_capsule(body, sizeof(body), &len, XQC_H3_CAPSULE_ROUTE_ADVERTISEMENT, ra, n);
    respond_agreed(body, len);
    return c;
}

static void
assert_dual_list(mqvpn_client_t *c)
{
    mqvpn_addr_list_t got;
    assert(mqvpn_client_test_conn_addr_list(c, &got) == 0);
    assert(got.has_v4 && memcmp(got.v4, HOST4, 4) == 0);
    assert(got.has_v6 && memcmp(got.v6, HOST6, 16) == 0);
    assert(got.n_lan == 0);
}

static void
first_list_establishes(void)
{
    mqvpn_client_t *c = dual_notified();
    assert(g_nready == 1 && g_nclosed == 0);
    assert(g_nassign_logs == 2);
    assert(memcmp(g_info.assigned_ip, HOST4, 4) == 0 && g_info.assigned_prefix == 32);
    assert(g_info.has_v6 && memcmp(g_info.assigned_ip6, HOST6, 16) == 0);
    assert_dual_list(c);
    mqvpn_client_destroy(c);
}

/* The answer to the client's request: the same list, the IPv4 host carrying
 * request ID 1, the entries in another order. */
static void
same_list_again_is_noop(void)
{
    mqvpn_client_t *c = dual_notified();
    assert(mqvpn_client_set_tun_active(c, 1, -1) == MQVPN_OK);
    const uint8_t p[] = {0, 6, 0xfd, 0, 0, 0,   0, 0, 0,  0, 0, 0, 0,
                         0, 0, 0,    0, 2, 128, 1, 4, 10, 0, 0, 2, 32};
    uint8_t body[64];
    size_t len = 0;
    put_capsule(body, sizeof(body), &len, XQC_H3_CAPSULE_ADDRESS_ASSIGN, p, sizeof(p));
    fake_xqc_fire_tunnel_body(body, len);
    assert(g_nready == 1 && g_nclosed == 0);
    assert(fake_xqc_cmds.conn_close == 0);
    assert(mqvpn_client_get_state(c) == MQVPN_STATE_ESTABLISHED);
    assert(mqvpn_client_test_conn_tunnel_ok(c) == 1);
    assert_dual_list(c);
    mqvpn_client_destroy(c);
}

static void
split_capsule(void)
{
    mqvpn_client_t *c = start_client(NULL, 1400);
    respond_agreed(NULL, 0);
    assert(g_nready == 0);

    const mqvpn_addr_list_t l = list_dual();
    uint8_t body[64];
    size_t len = 0;
    put_list(body, sizeof(body), &len, &l, 0);
    const size_t cut = 6; /* inside the first entry */
    assert(cut < len);
    fake_xqc_fire_tunnel_body(body, cut);
    assert(g_nready == 0);
    fake_xqc_fire_tunnel_body(body + cut, len - cut);
    assert(g_nready == 1 && g_nclosed == 0);
    assert_dual_list(c);
    mqvpn_client_destroy(c);
}

/* The stream ends inside a capsule: malformed (RFC 9297 §3.3). fin_alone
 * sends the FIN after the bytes, on a notification of its own. */
static void
fin_inside_capsule_case(int fin_alone)
{
    mqvpn_client_t *c = start_client(NULL, 1400);
    respond_agreed(NULL, 0);
    const mqvpn_addr_list_t l = list_dual();
    uint8_t body[64];
    size_t len = 0;
    put_list(body, sizeof(body), &len, &l, 0);
    if (fin_alone) {
        fake_xqc_fire_tunnel_body(body, 6);
        assert(fake_xqc_cmds.conn_close == 0);
        fake_xqc_fire_tunnel_end(NULL, 0);
    } else {
        fake_xqc_fire_tunnel_end(body, 6);
    }
    assert_conn_failed(c);
    assert(g_nready == 0);
    mqvpn_client_destroy(c);
}

static void
fin_inside_capsule_fails_conn(void)
{
    fin_inside_capsule_case(0);
    fin_inside_capsule_case(1);

    /* at a capsule boundary the end is not an error */
    mqvpn_client_t *c = start_client(NULL, 1400);
    respond_agreed(NULL, 0);
    const mqvpn_addr_list_t l = list_dual();
    uint8_t body[64];
    size_t len = 0;
    put_list(body, sizeof(body), &len, &l, 0);
    fake_xqc_fire_tunnel_end(body, len);
    assert(g_nready == 1 && fake_xqc_cmds.conn_close == 0);
    mqvpn_client_destroy(c);
}

/* A later list that differs ends the connection at once: packets from the
 * old host are refused before any tick, and the client reconnects. */
static void
changed_list_case(const mqvpn_addr_list_t *changed)
{
    mqvpn_client_t *c = established_agreed();
    uint8_t pkt[28];
    make_pkt(pkt, HOST4);
    assert(mqvpn_client_on_tun_packet(c, pkt, sizeof(pkt)) == MQVPN_OK);
    assert(fake_xqc_cmds.dgram_send == 1);

    uint8_t body[64];
    size_t len = 0;
    put_list(body, sizeof(body), &len, changed, 0);
    fake_xqc_fire_tunnel_body(body, len);
    assert_conn_failed(c);
    assert(mqvpn_client_on_tun_packet(c, pkt, sizeof(pkt)) == MQVPN_ERR_INVALID_ARG);
    assert(fake_xqc_cmds.dgram_send == 1);

    mqvpn_client_tick(c); /* the fake delivers the close */
    assert(mqvpn_client_get_state(c) != MQVPN_STATE_ESTABLISHED);
    assert(mqvpn_client_test_get_reconnect_scheduled_us(c) != 0);
    assert(g_nready == 1);
    mqvpn_client_destroy(c);
}

static void
changed_list_reconnects(void)
{
    mqvpn_addr_list_t other = list_v4();
    other.v4[3] = 3;
    changed_list_case(&other);

    mqvpn_addr_list_t with_lan = list_v4();
    with_lan.n_lan = 1;
    with_lan.lan[0] = (mqvpn_lan_prefix_t){.addr = {192, 168, 1, 0}, .prefix = 24};
    changed_list_case(&with_lan);

    const mqvpn_addr_list_t empty = {0};
    changed_list_case(&empty);
}

static void
bad_first_list_case(const uint8_t *payload, size_t plen)
{
    mqvpn_client_t *c = start_client(NULL, 1400);
    uint8_t body[64];
    size_t len = 0;
    put_capsule(body, sizeof(body), &len, XQC_H3_CAPSULE_ADDRESS_ASSIGN, payload, plen);
    respond_agreed(body, len);
    assert_conn_failed(c);
    assert(g_nready == 0);
    mqvpn_client_destroy(c);
}

static void
bad_first_list(void)
{
    const uint8_t no_v4[] = {0, 6, 0xfd, 0, 0, 0, 0, 0, 0,  0,
                             0, 0, 0,    0, 0, 0, 0, 2, 128};
    bad_first_list_case(no_v4, sizeof(no_v4));
    const uint8_t v6_64[] = {0, 4, 10, 0, 0, 2, 32, 0, 6, 0xfd, 0, 0, 0,
                             0, 0, 0,  0, 0, 0, 0,  0, 0, 0,    0, 0, 64};
    bad_first_list_case(v6_64, sizeof(v6_64));
    const uint8_t two_v4[] = {0, 4, 10, 0, 0, 2, 32, 0, 4, 10, 0, 0, 2, 32};
    bad_first_list_case(two_v4, sizeof(two_v4));
}

/* ADDRESS_REQUEST {id 7, IPv4, no preference} as one capsule. */
static const uint8_t PEER_REQ[] = {
    XQC_H3_CAPSULE_ADDRESS_REQUEST, 7, 7, 4, 0, 0, 0, 0, 32};

static void
answers_address_request(void)
{
    mqvpn_client_t *c = established_agreed();
    assert_sent(REQ_CAPSULE, sizeof(REQ_CAPSULE));

    fake_xqc_fire_tunnel_body(PEER_REQ, sizeof(PEER_REQ));
    /* the client assigns the server nothing: ID 7 is denied */
    uint8_t want[2 * sizeof(REQ_CAPSULE)];
    memcpy(want, REQ_CAPSULE, sizeof(REQ_CAPSULE));
    const uint8_t denial[] = {XQC_H3_CAPSULE_ADDRESS_ASSIGN, 7, 7, 4, 0, 0, 0, 0, 32};
    memcpy(want + sizeof(REQ_CAPSULE), denial, sizeof(denial));
    assert_sent(want, sizeof(want));
    assert(fake_xqc_cmds.conn_close == 0 && g_nclosed == 0);
    assert(mqvpn_client_get_state(c) == MQVPN_STATE_ESTABLISHED);

    const uint8_t empty_req[] = {XQC_H3_CAPSULE_ADDRESS_REQUEST, 0};
    fake_xqc_fire_tunnel_body(empty_req, sizeof(empty_req));
    assert_conn_failed(c);
    assert_sent(want, sizeof(want));
    mqvpn_client_destroy(c);
}

static void
legacy_ignores_address_request(void)
{
    mqvpn_client_t *c = start_client(NULL, 0);
    fake_xqc_fire_tunnel_response();
    assert(mqvpn_client_set_tun_active(c, 1, -1) == MQVPN_OK);
    assert(mqvpn_client_get_state(c) == MQVPN_STATE_ESTABLISHED);

    fake_xqc_fire_tunnel_body(PEER_REQ, sizeof(PEER_REQ));

    enum { BIG = 70000 }; /* 10,000 entries: over the capsule reader's limit */
    uint8_t *payload = malloc(BIG), *body = malloc(BIG + 16);
    assert(payload && body);
    for (size_t i = 0; i < BIG; i += 7)
        memcpy(payload + i, (const uint8_t[]){7, 4, 0, 0, 0, 0, 32}, 7);
    size_t len = 0;
    put_capsule(body, BIG + 16, &len, XQC_H3_CAPSULE_ADDRESS_REQUEST, payload, BIG);
    fake_xqc_fire_tunnel_body(body, len);
    free(payload);
    free(body);

    assert_sent(NULL, 0);
    assert(fake_xqc_cmds.conn_close == 0 && g_nclosed == 0);
    assert(mqvpn_client_get_state(c) == MQVPN_STATE_ESTABLISHED);
    assert(mqvpn_client_test_conn_tunnel_ok(c) == 1);
    mqvpn_client_destroy(c);
}

static void
request_write_blocked_then_sent(void)
{
    mqvpn_client_t *c = start_client(NULL, 0);
    fake_xqc_script_send_body((const ssize_t[]){3, -XQC_EAGAIN}, 2);
    respond_agreed(NULL, 0);
    assert_sent(REQ_CAPSULE, 3);
    fake_xqc_fire_tunnel_writable(); /* still blocked */
    assert_sent(REQ_CAPSULE, 3);
    fake_xqc_fire_tunnel_writable();
    assert_sent(REQ_CAPSULE, sizeof(REQ_CAPSULE));
    fake_xqc_fire_tunnel_writable(); /* nothing left: nothing twice */
    assert_sent(REQ_CAPSULE, sizeof(REQ_CAPSULE));
    assert(fake_xqc_cmds.conn_close == 0 && g_nclosed == 0);
    mqvpn_client_destroy(c);

    /* the stream refuses the request */
    c = start_client(NULL, 0);
    fake_xqc_script_send_body((const ssize_t[]){-1}, 1);
    respond_agreed(NULL, 0);
    assert_conn_failed(c);
    mqvpn_client_destroy(c);

    /* refused with the first list in the same read: the list is not applied */
    c = start_client(NULL, 0);
    const mqvpn_addr_list_t l = list_v4();
    uint8_t body[64];
    size_t len = 0;
    put_list(body, sizeof(body), &len, &l, 0);
    fake_xqc_script_send_body((const ssize_t[]){-1}, 1);
    respond_agreed(body, len);
    assert_conn_failed(c);
    assert(g_nready == 0);
    mqvpn_addr_list_t got;
    assert(mqvpn_client_test_conn_addr_list(c, &got) == -1);
    assert(g_nassign_logs == 0);
    mqvpn_client_destroy(c);

    /* the stream refuses the rest of it on the write notification */
    c = start_client(NULL, 0);
    fake_xqc_script_send_body((const ssize_t[]){3, -1}, 2);
    respond_agreed(NULL, 0);
    assert(fake_xqc_cmds.conn_close == 0);
    fake_xqc_fire_tunnel_writable();
    assert_conn_failed(c);
    mqvpn_client_destroy(c);
}

/* ─── A LAN in the list: the source check and the TCP lane ─── */

static const uint8_t LAN_SRC[4] = {192, 168, 100, 5};
static const uint8_t OFF_LAN_SRC[4] = {192, 168, 101, 5};

static void
tweak_hybrid(mqvpn_config_t *mc)
{
    assert(mqvpn_config_set_hybrid_enabled(mc, 1) == MQVPN_OK);
    assert(mqvpn_config_set_hybrid_tcp_mode(mc, MQVPN_HYBRID_TCP_STREAM) == MQVPN_OK);
}

static mqvpn_addr_list_t
list_lan(uint8_t a, uint8_t b, uint8_t c3, uint8_t prefix)
{
    mqvpn_addr_list_t l = list_v4();
    l.n_lan = 1;
    l.lan[0] = (mqvpn_lan_prefix_t){.addr = {a, b, c3, 0}, .prefix = prefix};
    return l;
}

/* The rest of an establishment after the handshake: the response (the agreed
 * list l, or the legacy body when l is NULL), then the TUN comes up. */
static void
establish(mqvpn_client_t *c, const mqvpn_addr_list_t *l, const uint8_t *legacy,
          size_t legacy_len)
{
    const int ready = g_nready;
    if (l) {
        uint8_t body[64];
        size_t len = 0;
        put_list(body, sizeof(body), &len, l, 0);
        respond_agreed(body, len);
    } else {
        fake_xqc_script_body(legacy, legacy_len, 1);
        fake_xqc_fire_tunnel_response();
    }
    assert(g_nready == ready + 1 && g_nclosed == 0);
    assert(mqvpn_client_test_conn_addr_list_agreed(c) == (l != NULL));
    assert(mqvpn_client_set_tun_active(c, 1, -1) == MQVPN_OK);
    assert(mqvpn_client_get_state(c) == MQVPN_STATE_ESTABLISHED);
}

static int
src_passes(mqvpn_client_t *c, const uint8_t src[4])
{
    uint8_t pkt[28];
    make_pkt(pkt, src);
    return mqvpn_client_test_validate_src(c, pkt, sizeof(pkt));
}

/* A TCP SYN from src to 8.8.8.8:80. */
static void
make_syn(uint8_t p[40], const uint8_t src[4])
{
    memcpy(p, (const uint8_t[40]){0x45, [3] = 40, [8] = 64, [9] = 6, [16] = 8, 8, 8, 8},
           40);
    memcpy(p + 12, src, 4);
    p[20] = 0x9c; /* source port 40000 */
    p[21] = 0x40;
    p[23] = 80;
    p[27] = 1;    /* ISN */
    p[32] = 0x50; /* data offset 5 */
    p[33] = 0x02; /* SYN */
    p[34] = 0xff; /* window */
}

/* 1 when a TCP SYN from src goes on to the datagram path (not to lwIP). */
static int
syn_goes_raw(mqvpn_client_t *c, const uint8_t src[4])
{
    uint8_t p[40];
    make_syn(p, src);
    int do_stamp, redundant;
    return mqvpn_client_test_decide_lane(c, p, sizeof(p), &do_stamp, &redundant) == 0;
}

/* The lane exists exactly when the build has one and want says so. */
static void
assert_lane(mqvpn_client_t *c, int want)
{
#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
    assert(mqvpn_client_test_conn_has_lane(c) == want);
    assert(syn_goes_raw(c, HOST4) == !want);
#else
    (void)want;
    assert(mqvpn_client_test_conn_has_lane(c) == 0);
    assert(syn_goes_raw(c, HOST4) == 1);
#endif
}

static void
assert_hybrid_config(mqvpn_client_t *c, int enabled)
{
    const mqvpn_hybrid_config_t *h = mqvpn_client_test_hybrid_policy(c);
    assert(h->enabled == enabled);
    if (enabled) assert(h->tcp_mode == MQVPN_HYBRID_TCP_STREAM);
}

static void
lan_sources_pass(void)
{
    mqvpn_client_t *c = start_client(tweak_hybrid, 0);
    const mqvpn_addr_list_t l = list_lan(192, 168, 100, 24);
    establish(c, &l, NULL, 0);
    assert(src_passes(c, LAN_SRC) == 1);
    assert(src_passes(c, OFF_LAN_SRC) == 0);
    assert(src_passes(c, HOST4) == 1);

    /* and through the whole TUN path */
    uint8_t pkt[28];
    make_pkt(pkt, LAN_SRC);
    assert(mqvpn_client_on_tun_packet(c, pkt, sizeof(pkt)) == MQVPN_OK);
    assert(fake_xqc_cmds.dgram_send == 1);
    make_pkt(pkt, OFF_LAN_SRC);
    assert(mqvpn_client_on_tun_packet(c, pkt, sizeof(pkt)) == MQVPN_OK);
    assert(fake_xqc_cmds.dgram_send == 1);
    mqvpn_client_destroy(c);
}

/* /32 LANs in the first list and in the answer to the client's request: the
 * client's own address stays the host. */
static void
lan32_keeps_host_address(void)
{
    const uint8_t lan_b[4] = {172, 16, 5, 9};
    mqvpn_addr_list_t l = list_v4();
    l.n_lan = 2;
    memcpy(l.lan[0].addr, LAN_SRC, 4);
    memcpy(l.lan[1].addr, lan_b, 4);
    l.lan[0].prefix = l.lan[1].prefix = 32;

    for (uint64_t id = 0; id < 2; id++) { /* 1 = the client's own request */
        mqvpn_client_t *c = start_client(tweak_hybrid, 0);
        uint8_t body[64];
        size_t len = 0;
        put_list(body, sizeof(body), &len, &l, id);
        respond_agreed(body, len);
        assert(g_nready == 1);
        assert(memcmp(g_info.assigned_ip, HOST4, 4) == 0);
        assert(g_info.assigned_prefix == 32);
        assert(mqvpn_client_set_tun_active(c, 1, -1) == MQVPN_OK);
        assert(src_passes(c, HOST4) == 1);
        assert(src_passes(c, LAN_SRC) == 1 && src_passes(c, lan_b) == 1);
        assert(src_passes(c, OFF_LAN_SRC) == 0);
        assert_lane(c, 0);

        /* the list and its answer both reach a client that asked */
        len = 0;
        put_list(body, sizeof(body), &len, &l, !id);
        fake_xqc_fire_tunnel_body(body, len);
        assert(g_nready == 1 && g_nclosed == 0 && fake_xqc_cmds.conn_close == 0);
        assert(mqvpn_client_get_state(c) == MQVPN_STATE_ESTABLISHED);
        mqvpn_client_destroy(c);
    }
}

static void
no_lane_case(const mqvpn_addr_list_t *l)
{
    mqvpn_client_t *c = start_client(tweak_hybrid, 0);
    establish(c, l, NULL, 0);
    assert(mqvpn_client_test_conn_has_lane(c) == 0);
    assert(syn_goes_raw(c, LAN_SRC) == 1);
    assert(syn_goes_raw(c, HOST4) == 1);
#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
    assert(g_nlan_logs == 1);
#endif

    mqvpn_stats_t before, after;
    assert(mqvpn_client_get_stats(c, &before) == MQVPN_OK);
    uint8_t udp[28];
    make_pkt(udp, LAN_SRC);
    int do_stamp, redundant;
    assert(mqvpn_client_test_decide_lane(c, udp, sizeof(udp), &do_stamp, &redundant) ==
           0);
    assert(mqvpn_client_get_stats(c, &after) == MQVPN_OK);
    assert(after.pkts_lane_dgram == before.pkts_lane_dgram + 1);
    assert(after.pkts_lane_tcp == 0);

    /* and through the whole TUN path: each SYN leaves as a datagram */
    const uint8_t *const srcs[] = {LAN_SRC, HOST4};
    for (int i = 0; i < 2; i++) {
        uint8_t syn[40];
        make_syn(syn, srcs[i]);
        const unsigned sent = fake_xqc_cmds.dgram_send;
        assert(mqvpn_client_on_tun_packet(c, syn, sizeof(syn)) == MQVPN_OK);
        assert(fake_xqc_cmds.dgram_send == sent + 1);
    }

    assert(fake_xqc_cmds.h3_request_create == 1); /* no mqvpn-tcp request */
    assert(g_nlwip_fails == 0);
    assert_hybrid_config(c, 1);
    mqvpn_client_destroy(c);
}

static void
lan_connection_has_no_lane(void)
{
    mqvpn_addr_list_t l = list_lan(192, 168, 100, 24);
    no_lane_case(&l);
    memcpy(l.lan[0].addr, LAN_SRC, 4);
    l.lan[0].prefix = 32;
    no_lane_case(&l);
}

static void
host_only_keeps_lane(void)
{
    mqvpn_client_t *c = start_client(tweak_hybrid, 0);
    const mqvpn_addr_list_t l = list_v4();
    establish(c, &l, NULL, 0);
    assert_lane(c, 1);
    assert(src_passes(c, HOST4) == 1);
    assert(src_passes(c, LAN_SRC) == 0);
    assert(g_nlan_logs == 0);
    mqvpn_client_destroy(c);
}

static void
slash0_passes_everything(void)
{
    mqvpn_client_t *c = start_client(tweak_hybrid, 0);
    const mqvpn_addr_list_t l = list_lan(0, 0, 0, 0);
    establish(c, &l, NULL, 0);
    assert(src_passes(c, (const uint8_t[]){203, 0, 113, 77}) == 1);
    assert(src_passes(c, LAN_SRC) == 1);
    assert_lane(c, 0);
    mqvpn_client_destroy(c);
}

/* Legacy ADDRESS_ASSIGN capsules, one entry each. */
static const uint8_t LEGACY_HOST[] = {
    XQC_H3_CAPSULE_ADDRESS_ASSIGN, 7, 0, 4, 10, 0, 0, 2, 32};
static const uint8_t LEGACY_LAN[] = {
    XQC_H3_CAPSULE_ADDRESS_ASSIGN, 7, 0, 4, 192, 168, 100, 0, 24};

/* Without the agreement a LAN after the host is ignored, as it always was. */
static void
legacy_lan_after_host(void)
{
    mqvpn_client_t *c = start_client(tweak_hybrid, 0);
    uint8_t body[sizeof(LEGACY_HOST) + sizeof(LEGACY_LAN)];
    memcpy(body, LEGACY_HOST, sizeof(LEGACY_HOST));
    memcpy(body + sizeof(LEGACY_HOST), LEGACY_LAN, sizeof(LEGACY_LAN));
    establish(c, NULL, body, sizeof(body));
    assert(memcmp(g_info.assigned_ip, HOST4, 4) == 0 && g_info.assigned_prefix == 32);
    assert(src_passes(c, HOST4) == 1);
    assert(src_passes(c, LAN_SRC) == 0);
    assert_lane(c, 1);
    assert(g_nlan_logs == 0);
    mqvpn_client_destroy(c);
}

/* Without the agreement a second /32 after the host is no LAN either. */
static void
legacy_two_v4_32(void)
{
    mqvpn_client_t *c = start_client(tweak_hybrid, 0);
    uint8_t body[2 * sizeof(LEGACY_HOST)];
    memcpy(body, LEGACY_HOST, sizeof(LEGACY_HOST));
    memcpy(body + sizeof(LEGACY_HOST), LEGACY_HOST, sizeof(LEGACY_HOST));
    memcpy(body + 2 * sizeof(LEGACY_HOST) - 5, LAN_SRC, 4);
    establish(c, NULL, body, sizeof(body));
    assert(memcmp(g_info.assigned_ip, HOST4, 4) == 0 && g_info.assigned_prefix == 32);
    assert(src_passes(c, HOST4) == 1);
    assert(src_passes(c, LAN_SRC) == 0);
    assert_lane(c, 1);
    assert(g_nlan_logs == 0);
    mqvpn_client_destroy(c);
}

/* Without the agreement the first IPv4 entry is the tunnel address, with its
 * prefix, and only that one address is a source. */
static void
legacy_lan_before_host(void)
{
    mqvpn_client_t *c = start_client(tweak_hybrid, 0);
    uint8_t body[sizeof(LEGACY_HOST) + sizeof(LEGACY_LAN)];
    memcpy(body, LEGACY_LAN, sizeof(LEGACY_LAN));
    memcpy(body + sizeof(LEGACY_LAN), LEGACY_HOST, sizeof(LEGACY_HOST));
    establish(c, NULL, body, sizeof(body));
    assert(memcmp(g_info.assigned_ip, (const uint8_t[]){192, 168, 100, 0}, 4) == 0);
    assert(g_info.assigned_prefix == 24);
    assert(src_passes(c, (const uint8_t[]){192, 168, 100, 0}) == 1);
    assert(src_passes(c, LAN_SRC) == 0);
    assert(src_passes(c, HOST4) == 0);
    assert(mqvpn_client_test_conn_has_lane(c) ==
#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
           1
#else
           0
#endif
    );
    assert(g_nlan_logs == 0);
    mqvpn_client_destroy(c);
}

/* The peer closes, the reconnect comes due and the handshake finishes. */
static void
reconnect(mqvpn_client_t *c)
{
    fake_xqc_fire_peer_close();
    assert(mqvpn_client_get_state(c) == MQVPN_STATE_RECONNECTING);
    const unsigned connects = fake_xqc_cmds.h3_connect;
    g_now = mqvpn_client_test_get_reconnect_scheduled_us(c) + 1;
    mqvpn_client_tick(c);
    assert(fake_xqc_cmds.h3_connect == connects + 1);
    g_nclosed = 0;
    fake_xqc_fire_handshake_finished();
}

/* Each establishment decides from its own list; nothing carries over. */
static void
normal_lan_normal(void)
{
    mqvpn_client_t *c = start_client(tweak_hybrid, 0);
    const mqvpn_addr_list_t host = list_v4(), lan = list_lan(192, 168, 100, 24);

    establish(c, &host, NULL, 0);
    assert_lane(c, 1);
    assert(src_passes(c, LAN_SRC) == 0);
    assert_hybrid_config(c, 1);

    reconnect(c);
    establish(c, &lan, NULL, 0);
    assert_lane(c, 0);
    assert(src_passes(c, LAN_SRC) == 1);
    assert_hybrid_config(c, 1);

    reconnect(c);
    establish(c, &host, NULL, 0);
    assert_lane(c, 1);
    assert(src_passes(c, LAN_SRC) == 0);
    assert_hybrid_config(c, 1);
#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
    assert(g_nlan_logs == 1);
#endif
    mqvpn_client_destroy(c);
}

static void
hybrid_disabled_lan(void)
{
    mqvpn_client_t *c = start_client(NULL, 0);
    const mqvpn_addr_list_t l = list_lan(192, 168, 100, 24);
    establish(c, &l, NULL, 0);
    assert(src_passes(c, LAN_SRC) == 1);
    assert(mqvpn_client_test_conn_has_lane(c) == 0);
    assert(g_nlan_logs == 0);
    assert_hybrid_config(c, 0);
    mqvpn_client_destroy(c);
}

#define RUN(t)                 \
    do {                       \
        printf("  %-36s", #t); \
        t();                   \
        printf("PASS\n");      \
    } while (0)

int
main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0); /* an abort must not lose the test's name */
    printf("test_client_addr_list\n");
    RUN(declares_capability);
    RUN(request_headers_full);
    RUN(agreed_on_echo);
    RUN(echo_outside_deciding_section);
    RUN(not_agreed);
    RUN(first_list_establishes);
    RUN(same_list_again_is_noop);
    RUN(split_capsule);
    RUN(fin_inside_capsule_fails_conn);
    RUN(changed_list_reconnects);
    RUN(bad_first_list);
    RUN(answers_address_request);
    RUN(legacy_ignores_address_request);
    RUN(request_write_blocked_then_sent);
    RUN(lan_sources_pass);
    RUN(lan32_keeps_host_address);
    RUN(lan_connection_has_no_lane);
    RUN(host_only_keeps_lane);
    RUN(slash0_passes_everything);
    RUN(legacy_lan_after_host);
    RUN(legacy_two_v4_32);
    RUN(legacy_lan_before_host);
    RUN(normal_lan_normal);
    RUN(hybrid_disabled_lan);
    printf("all passed\n");
    return 0;
}
