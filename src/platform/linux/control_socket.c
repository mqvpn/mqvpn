// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * control_socket.c — TCP control API for mqvpn server
 *
 * Supported JSON commands:
 *
 *   {"cmd":"add_user",    "name":"alice","key":"alice-secret"}
 *   {"cmd":"remove_user", "name":"alice"}
 *   {"cmd":"list_users"}
 *   {"cmd":"get_stats"}
 *   {"cmd":"get_status"}
 *   {"cmd":"get_build_info"}
 *   {"cmd":"get_fec_stats","user":"alice"}
 *   {"cmd":"get_all_fec_stats"}
 *   {"cmd":"get_reorder_stats"}
 *
 * Reply shapes: docs/control-api.md.
 */

#include "control_socket.h"
#include "addr_pool.h"
#include "json_stats.h"
#include "json_util.h"
#include "log.h"

#include <event2/event.h>
#include "mqvpn_internal.h" /* the server's internal stats getters and labels */

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <ctype.h>
#include <sys/time.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#define CTRL_MAX_REQ          4096 /* per-connection request buffer */
#define CTRL_MAX_CONNS        8    /* max concurrent control connections */
#define CTRL_READ_TIMEOUT_SEC 5    /* close idle connections after 5s */
/* ...and a reply the client stops reading (test_control_socket sets 1 s) */
#ifndef CTRL_WRITE_TIMEOUT_SEC
#  define CTRL_WRITE_TIMEOUT_SEC 5
#endif
/* CTRL_MAX_RESP_BYTES is in control_socket.h; test_control_socket checks that
 * the worst-case get_status fits. */

/* ── Per-connection state ────────────────────────────────────────────────── */

typedef struct ctrl_conn_s {
    int fd;
    struct event *ev; /* EV_READ for the request, then EV_WRITE for the reply */
    char req[CTRL_MAX_REQ + 1];
    size_t req_len;
    ctrl_socket_t *cs;
    /* The reply, sent as the socket takes it: one send() takes only what the
     * send buffer has room for, which a large get_status can exceed. */
    char *resp;
    size_t resp_len;
    size_t resp_off;                 /* bytes already sent */
    int writing;                     /* ev waits for EV_WRITE */
    struct ctrl_conn_s *prev, *next; /* cs->conns, for ctrl_socket_destroy */
} ctrl_conn_t;

/* ── Server handle ───────────────────────────────────────────────────────── */

struct ctrl_socket_s {
    int listen_fd;
    struct event *ev_accept;
    struct event_base *eb;
    mqvpn_server_t *server;
    /* RX offload counters getter (see ctrl_rx_stats_fn); NULL fn = report 0. */
    ctrl_rx_stats_fn rx_stats;
    void *rx_ctx;
    int n_conns;        /* active control connections */
    ctrl_conn_t *conns; /* the n_conns connections */
};

/* ── Response building ───────────────────────────────────────────────────── */

/* Writes doc into resp as compact JSON and frees it. A NULL doc (a handler's
 * malloc failure) or a response that does not fit resp_len gives the fixed
 * envelope, never a cut-off prefix. Invalid UTF-8 passes through byte for
 * byte: intake does not validate it, and name[64] can cut a character. */
static int
ctrl_reply(yyjson_mut_doc *doc, char *resp, size_t resp_len)
{
    size_t n = yyjson_mut_write_buf(resp, resp_len, doc,
                                    YYJSON_WRITE_ALLOW_INVALID_UNICODE, NULL);
    yyjson_mut_doc_free(doc);
    if (n == 0)
        return snprintf(resp, resp_len,
                        "{\"ok\":false,\"error\":\"response too large\"}");
    return (int)n;
}

/* {"ok":false,"error":msg} */
static int
ctrl_error(char *resp, size_t resp_len, const char *msg)
{
    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    bool ok = yyjson_mut_obj_add_bool(doc, root, "ok", false);
    ok &= yyjson_mut_obj_add_strcpy(doc, root, "error", msg);
    if (!ok) {
        yyjson_mut_doc_free(doc);
        return ctrl_reply(NULL, resp, resp_len);
    }
    return ctrl_reply(doc, resp, resp_len);
}

/* {"ok":true} */
static int
ctrl_ok(char *resp, size_t resp_len)
{
    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    if (!yyjson_mut_obj_add_bool(doc, root, "ok", true)) {
        yyjson_mut_doc_free(doc);
        return ctrl_reply(NULL, resp, resp_len);
    }
    return ctrl_reply(doc, resp, resp_len);
}

/* A latency in ms as a number with at most 3 decimals (the old "%.3f"). */
static bool
ctrl_add_ms(yyjson_mut_doc *doc, yyjson_mut_val *obj, const char *key, double ms)
{
    yyjson_mut_val *v = yyjson_mut_real(doc, ms);
    return yyjson_mut_set_fp_to_fixed(v, 3) && yyjson_mut_obj_add_val(doc, obj, key, v);
}

/* ── Command dispatch ────────────────────────────────────────────────────── */

/* Each handler creates a doc for its reply, adds the keys in wire order (keys,
 * order and JSON types are a compatibility surface), and hands the doc to
 * ctrl_reply, which frees it. Every add result is folded into `ok`; a failed
 * add (malloc) turns the reply into the envelope. */

static int
ctrl_cmd_add_user(yyjson_val *req, char *resp, size_t resp_len, ctrl_socket_t *cs)
{
    mqvpn_server_t *server = cs->server;
    char name[64] = {0}, key[256] = {0}, ip[16] = {0};
    yyjson_val *name_val = yyjson_obj_get(req, "name");
    yyjson_val *ip_val = yyjson_obj_get(req, "ip");
    if (json_copy_str(name_val, name, sizeof(name)) < 0 ||
        json_copy_str(yyjson_obj_get(req, "key"), key, sizeof(key)) < 0)
        return ctrl_error(resp, resp_len, "name and key required");
    if (yyjson_get_len(name_val) >= sizeof(name))
        return ctrl_error(resp, resp_len, "name exceeds 63 bytes");
    /* A 16+ byte value is never a dotted quad; refuse it rather than cut it. */
    if (ip_val && (yyjson_get_len(ip_val) >= sizeof(ip) ||
                   json_copy_str(ip_val, ip, sizeof(ip)) < 0))
        return ctrl_error(resp, resp_len, "ip must be an IPv4 address string");

    int rc = mqvpn_server_add_user_ip(server, name, key, ip_val ? ip : NULL);
    if (rc != MQVPN_OK) {
        char m[48];
        snprintf(m, sizeof(m), "add_user failed (%d)", rc);
        return ctrl_error(resp, resp_len, m);
    }
    return ctrl_ok(resp, resp_len);
}

static int
ctrl_cmd_remove_user(yyjson_val *req, char *resp, size_t resp_len, ctrl_socket_t *cs)
{
    mqvpn_server_t *server = cs->server;
    char name[64] = {0};
    yyjson_val *name_val = yyjson_obj_get(req, "name");
    if (json_copy_str(name_val, name, sizeof(name)) < 0)
        return ctrl_error(resp, resp_len, "name required");
    if (yyjson_get_len(name_val) >= sizeof(name))
        return ctrl_error(resp, resp_len, "name exceeds 63 bytes");

    int rc = mqvpn_server_remove_user(server, name);
    if (rc != MQVPN_OK) return ctrl_error(resp, resp_len, "user not found");
    return ctrl_ok(resp, resp_len);
}

static int
ctrl_cmd_list_users(yyjson_val *req, char *resp, size_t resp_len, ctrl_socket_t *cs)
{
    mqvpn_server_t *server = cs->server;
    (void)req;
    char unames[MQVPN_MAX_USERS][64];
    int n_users = mqvpn_server_list_users(server, unames, MQVPN_MAX_USERS);

    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    bool ok = yyjson_mut_obj_add_bool(doc, root, "ok", true);
    yyjson_mut_val *users = yyjson_mut_obj_add_arr(doc, root, "users");
    ok &= users != NULL;
    for (int i = 0; i < n_users; i++)
        ok &= yyjson_mut_arr_add_strcpy(doc, users, unames[i]);
    if (!ok) {
        yyjson_mut_doc_free(doc);
        return ctrl_reply(NULL, resp, resp_len);
    }
    return ctrl_reply(doc, resp, resp_len);
}

static int
ctrl_cmd_get_stats(yyjson_val *req, char *resp, size_t resp_len, ctrl_socket_t *cs)
{
    mqvpn_server_t *server = cs->server;
    (void)req;
    mqvpn_stats_t st = {0};
    st.struct_size = sizeof(st);
    mqvpn_server_get_stats(server, &st);
    int nc = mqvpn_server_get_n_clients(server);
    uint64_t uptime = mqvpn_server_uptime_seconds(server);
    uint64_t rx_receives = 0, rx_datagrams = 0, rx_drops = 0;
    if (cs->rx_stats) cs->rx_stats(cs->rx_ctx, &rx_receives, &rx_datagrams, &rx_drops);

    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    bool ok = yyjson_mut_obj_add_bool(doc, root, "ok", true);
    ok &= yyjson_mut_obj_add_int(doc, root, "n_clients", nc);
    ok &= yyjson_mut_obj_add_uint(doc, root, "bytes_tx", st.bytes_tx);
    ok &= yyjson_mut_obj_add_uint(doc, root, "bytes_rx", st.bytes_rx);
    ok &= yyjson_mut_obj_add_uint(doc, root, "dgram_sent", st.dgram_sent);
    ok &= yyjson_mut_obj_add_uint(doc, root, "dgram_recv", st.dgram_recv);
    ok &= yyjson_mut_obj_add_uint(doc, root, "dgram_lost", st.dgram_lost);
    ok &= yyjson_mut_obj_add_uint(doc, root, "dgram_acked", st.dgram_acked);
    ok &= json_stats_add_hybrid(doc, root, &st);
    /* udp_tx_* from the library, udp_rx_* from the transport getter.
     * datagrams/sends and datagrams/receives are the achieved batching and
     * coalescing factors (the startup markers only report the capability). */
    ok &= json_stats_add_udp_tx(doc, root, &st);
    ok &= yyjson_mut_obj_add_uint(doc, root, "udp_rx_receives", rx_receives);
    ok &= yyjson_mut_obj_add_uint(doc, root, "udp_rx_datagrams", rx_datagrams);
    /* Receive-queue drops on the listen socket (datagrams, or whole GRO
     * batches): they never reach QUIC, so no other counter here sees them. */
    ok &= yyjson_mut_obj_add_uint(doc, root, "udp_rx_drops", rx_drops);
    ok &= yyjson_mut_obj_add_uint(doc, root, "uptime_sec", uptime);
    if (!ok) {
        yyjson_mut_doc_free(doc);
        return ctrl_reply(NULL, resp, resp_len);
    }
    return ctrl_reply(doc, resp, resp_len);
}

static int
ctrl_cmd_get_status(yyjson_val *req, char *resp, size_t resp_len, ctrl_socket_t *cs)
{
    mqvpn_server_t *server = cs->server;
    (void)req;
    /* One entry per session the server can hold; MQVPN_MAX_USERS caps the
     * configured users, not the connected clients. */
    mqvpn_client_info_t clients[MQVPN_ADDR_POOL_MAX];
    int n_clients = 0;
    mqvpn_server_get_client_info(server, clients, MQVPN_ADDR_POOL_MAX, &n_clients);

    /* Index-aligned with clients[] (see mqvpn_server_get_client_reinject);
     * paths are still matched by path_id. */
    mqvpn_internal_client_reinject_t reinj[MQVPN_ADDR_POOL_MAX];
    int n_reinj = mqvpn_server_get_client_reinject(server, reinj, MQVPN_ADDR_POOL_MAX);
    if (n_reinj < 0) n_reinj = 0;

    /* Same index alignment, see mqvpn_server_get_client_sched(). */
    mqvpn_internal_client_sched_t sched[MQVPN_ADDR_POOL_MAX];
    int n_sched = mqvpn_server_get_client_sched(server, sched, MQVPN_ADDR_POOL_MAX);
    if (n_sched < 0) n_sched = 0;

    /* Same index alignment, see mqvpn_server_get_client_dedup(). */
    mqvpn_internal_client_dedup_t dedup[MQVPN_ADDR_POOL_MAX];
    int n_dedup = 0;
    if (mqvpn_server_get_client_dedup(server, dedup, MQVPN_ADDR_POOL_MAX, &n_dedup) != 0)
        n_dedup = 0;

    uint64_t now = 0;
    struct timeval tv;
    if (gettimeofday(&tv, NULL) == 0)
        now = (uint64_t)tv.tv_sec * 1000000 + (uint64_t)tv.tv_usec;

    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    bool ok = yyjson_mut_obj_add_bool(doc, root, "ok", true);
    ok &= yyjson_mut_obj_add_int(doc, root, "n_clients", n_clients);
    yyjson_mut_val *jclients = yyjson_mut_obj_add_arr(doc, root, "clients");
    ok &= jclients != NULL;

    for (int i = 0; i < n_clients; i++) {
        mqvpn_client_info_t *ci = &clients[i];
        uint64_t conn_sec = (ci->connected_at_us > 0 && now > ci->connected_at_us)
                                ? (now - ci->connected_at_us) / 1000000
                                : 0;

        yyjson_mut_val *jc = yyjson_mut_arr_add_obj(doc, jclients);
        ok &= yyjson_mut_obj_add_strcpy(doc, jc, "user", ci->username);
        ok &= yyjson_mut_obj_add_strcpy(doc, jc, "endpoint", ci->endpoint);
        ok &= yyjson_mut_obj_add_strcpy(doc, jc, "vpn_ip",
                                        i < n_sched ? sched[i].vpn_ip : "");
        ok &= yyjson_mut_obj_add_strcpy(doc, jc, "vpn_ip6",
                                        i < n_sched ? sched[i].vpn_ip6 : "");
        ok &= yyjson_mut_obj_add_strcpy(doc, jc, "scheduler",
                                        i < n_sched ? sched[i].scheduler : "unknown");
        ok &= yyjson_mut_obj_add_uint(doc, jc, "connected_sec", conn_sec);
        ok &= yyjson_mut_obj_add_uint(doc, jc, "bytes_tx", ci->bytes_tx);
        ok &= yyjson_mut_obj_add_uint(doc, jc, "bytes_rx", ci->bytes_rx);
        ok &= yyjson_mut_obj_add_uint(doc, jc, "dedup_dropped",
                                      i < n_dedup ? dedup[i].dedup_dropped : 0);
        ok &= yyjson_mut_obj_add_uint(doc, jc, "dedup_too_old",
                                      i < n_dedup ? dedup[i].dedup_too_old : 0);
        ok &= yyjson_mut_obj_add_int(doc, jc, "n_paths", ci->n_paths);
        yyjson_mut_val *jpaths = yyjson_mut_obj_add_arr(doc, jc, "paths");
        ok &= jpaths != NULL;

        for (int p = 0; p < ci->n_paths; p++) {
            mqvpn_path_stats_t *ps = &ci->paths[p];

            /* 0 when there is no match: every path object keeps one shape. */
            uint64_t reinject_tx_bytes = 0;
            if (i < n_reinj) {
                mqvpn_internal_client_reinject_t *re = &reinj[i];
                for (int rp = 0; rp < re->n_paths; rp++) {
                    if (re->paths[rp].path_id == ps->path_id) {
                        reinject_tx_bytes = re->paths[rp].reinject_tx_bytes;
                        break;
                    }
                }
            }

            yyjson_mut_val *jp = yyjson_mut_arr_add_obj(doc, jpaths);
            ok &= yyjson_mut_obj_add_uint(doc, jp, "path_id", ps->path_id);
            ok &= yyjson_mut_obj_add_uint(doc, jp, "srtt_ms", ps->srtt_us / 1000);
            ok &= yyjson_mut_obj_add_uint(doc, jp, "min_rtt_ms", ps->min_rtt_us / 1000);
            ok &= yyjson_mut_obj_add_uint(doc, jp, "cwnd", ps->cwnd);
            ok &= yyjson_mut_obj_add_uint(doc, jp, "in_flight", ps->bytes_in_flight);
            ok &= yyjson_mut_obj_add_uint(doc, jp, "bytes_tx", ps->bytes_tx);
            ok &= yyjson_mut_obj_add_uint(doc, jp, "bytes_rx", ps->bytes_rx);
            ok &= yyjson_mut_obj_add_uint(doc, jp, "pkt_sent", ps->pkt_sent);
            ok &= yyjson_mut_obj_add_uint(doc, jp, "pkt_recv", ps->pkt_recv);
            ok &= yyjson_mut_obj_add_uint(doc, jp, "pkt_lost", ps->pkt_lost);
            ok &= yyjson_mut_obj_add_uint(doc, jp, "state", ps->state);
            ok &= yyjson_mut_obj_add_strcpy(doc, jp, "state_label",
                                            mqvpn_path_state_label(ps->state));
            ok &=
                yyjson_mut_obj_add_uint(doc, jp, "reinject_tx_bytes", reinject_tx_bytes);
        }
    }
    if (!ok) {
        yyjson_mut_doc_free(doc);
        return ctrl_reply(NULL, resp, resp_len);
    }
    return ctrl_reply(doc, resp, resp_len);
}

static int
ctrl_cmd_get_build_info(yyjson_val *req, char *resp, size_t resp_len, ctrl_socket_t *cs)
{
    mqvpn_server_t *server = cs->server;
    (void)req;
    const char *ver = mqvpn_version_string();
    const char *sched = mqvpn_server_scheduler_label(server);
#ifdef XQC_ENABLE_FEC
    int fec_enabled = 1;
#else
    int fec_enabled = 0;
#endif
    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    bool ok = yyjson_mut_obj_add_bool(doc, root, "ok", true);
    ok &= yyjson_mut_obj_add_strcpy(doc, root, "version", ver ? ver : "unknown");
    ok &= yyjson_mut_obj_add_strcpy(doc, root, "scheduler", sched);
    ok &= yyjson_mut_obj_add_int(doc, root, "fec_enabled", fec_enabled);
    if (!ok) {
        yyjson_mut_doc_free(doc);
        return ctrl_reply(NULL, resp, resp_len);
    }
    return ctrl_reply(doc, resp, resp_len);
}

static int
ctrl_cmd_get_fec_stats(yyjson_val *req, char *resp, size_t resp_len, ctrl_socket_t *cs)
{
    mqvpn_server_t *server = cs->server;
    char user[64] = {0};
    yyjson_val *user_val = yyjson_obj_get(req, "user");
    if (json_copy_str(user_val, user, sizeof(user)) < 0)
        return ctrl_error(resp, resp_len, "user required");
    if (yyjson_get_len(user_val) >= sizeof(user))
        return ctrl_error(resp, resp_len, "name exceeds 63 bytes");

    mqvpn_internal_fec_stats_t fs;
    int rc = mqvpn_server_get_client_fec_stats(server, user, &fs);
    if (rc < 0) return ctrl_error(resp, resp_len, "fec not built");
    if (rc == 0) return ctrl_error(resp, resp_len, "user not found");

    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    bool ok = yyjson_mut_obj_add_bool(doc, root, "ok", true);
    ok &= yyjson_mut_obj_add_strcpy(doc, root, "user", user);
    ok &= yyjson_mut_obj_add_uint(doc, root, "enable_fec", fs.enable_fec);
    ok &= yyjson_mut_obj_add_uint(doc, root, "mp_state", fs.mp_state);
    ok &= yyjson_mut_obj_add_strcpy(doc, root, "mp_state_label",
                                    fs.mp_state_label ? fs.mp_state_label : "unknown");
    ok &= yyjson_mut_obj_add_uint(doc, root, "fec_send_cnt", fs.fec_send_cnt);
    ok &= yyjson_mut_obj_add_uint(doc, root, "fec_recover_cnt", fs.fec_recover_cnt);
    ok &= yyjson_mut_obj_add_uint(doc, root, "lost_dgram_cnt", fs.lost_dgram_cnt);
    ok &= yyjson_mut_obj_add_uint(doc, root, "total_app_bytes", fs.total_app_bytes);
    ok &= yyjson_mut_obj_add_uint(doc, root, "standby_app_bytes", fs.standby_app_bytes);
    if (!ok) {
        yyjson_mut_doc_free(doc);
        return ctrl_reply(NULL, resp, resp_len);
    }
    return ctrl_reply(doc, resp, resp_len);
}

static int
ctrl_cmd_get_all_fec_stats(yyjson_val *req, char *resp, size_t resp_len,
                           ctrl_socket_t *cs)
{
    mqvpn_server_t *server = cs->server;
    (void)req;
    /* get_fec_stats for every client in one call (for scrapers). */
    mqvpn_internal_fec_entry_t entries[MQVPN_ADDR_POOL_MAX];
    int n = mqvpn_server_get_all_fec_stats(server, entries, MQVPN_ADDR_POOL_MAX);
    if (n < 0) return ctrl_error(resp, resp_len, "fec not built");

    /* "n_clients" + "clients[]" as in get_status; "users" (list_users) means
     * the configured users. */
    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    bool ok = yyjson_mut_obj_add_bool(doc, root, "ok", true);
    ok &= yyjson_mut_obj_add_int(doc, root, "n_clients", n);
    yyjson_mut_val *jclients = yyjson_mut_obj_add_arr(doc, root, "clients");
    ok &= jclients != NULL;
    for (int i = 0; i < n; i++) {
        const mqvpn_internal_fec_stats_t *fs = &entries[i].stats;
        yyjson_mut_val *jc = yyjson_mut_arr_add_obj(doc, jclients);
        ok &= yyjson_mut_obj_add_strcpy(doc, jc, "user", entries[i].user);
        ok &= yyjson_mut_obj_add_uint(doc, jc, "enable_fec", fs->enable_fec);
        ok &= yyjson_mut_obj_add_uint(doc, jc, "mp_state", fs->mp_state);
        ok &= yyjson_mut_obj_add_strcpy(doc, jc, "mp_state_label",
                                        fs->mp_state_label ? fs->mp_state_label
                                                           : "unknown");
        ok &= yyjson_mut_obj_add_uint(doc, jc, "fec_send_cnt", fs->fec_send_cnt);
        ok &= yyjson_mut_obj_add_uint(doc, jc, "fec_recover_cnt", fs->fec_recover_cnt);
        ok &= yyjson_mut_obj_add_uint(doc, jc, "lost_dgram_cnt", fs->lost_dgram_cnt);
        ok &= yyjson_mut_obj_add_uint(doc, jc, "total_app_bytes", fs->total_app_bytes);
        ok &=
            yyjson_mut_obj_add_uint(doc, jc, "standby_app_bytes", fs->standby_app_bytes);
    }
    if (!ok) {
        yyjson_mut_doc_free(doc);
        return ctrl_reply(NULL, resp, resp_len);
    }
    return ctrl_reply(doc, resp, resp_len);
}

static int
ctrl_cmd_get_reorder_stats(yyjson_val *req, char *resp, size_t resp_len,
                           ctrl_socket_t *cs)
{
    mqvpn_server_t *server = cs->server;
    (void)req;
    /* Reorder RX counters summed over all connections; all zero when no
     * connection has reorder enabled. */
    mqvpn_reorder_stats_t rs;
    if (mqvpn_server_get_reorder_stats(server, &rs) < 0)
        return ctrl_error(resp, resp_len, "internal error");

    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    bool ok = yyjson_mut_obj_add_bool(doc, root, "ok", true);
    yyjson_mut_val *r = yyjson_mut_obj_add_obj(doc, root, "reorder");
    ok &= r != NULL;
    ok &= yyjson_mut_obj_add_uint(doc, r, "gap_count", rs.gap_count);
    ok &= yyjson_mut_obj_add_uint(doc, r, "gap_filled_count", rs.gap_filled_count);
    ok &= yyjson_mut_obj_add_uint(doc, r, "gap_timeout_count", rs.gap_timeout_count);
    ok &= yyjson_mut_obj_add_uint(doc, r, "gap_overflow_count", rs.gap_overflow_count);
    ok &= yyjson_mut_obj_add_uint(doc, r, "gap_demote_count", rs.gap_demote_count);
    ok &= yyjson_mut_obj_add_uint(doc, r, "gap_reset_count", rs.gap_reset_count);
    ok &= yyjson_mut_obj_add_uint(doc, r, "ack_demote_count", rs.ack_demote_count);
    ok &= yyjson_mut_obj_add_uint(doc, r, "too_late_drop_count", rs.too_late_drop_count);
    ok &= yyjson_mut_obj_add_uint(doc, r, "too_far_ahead_drop_count",
                                  rs.too_far_ahead_drop_count);
    ok &=
        yyjson_mut_obj_add_uint(doc, r, "duplicate_drop_count", rs.duplicate_drop_count);
    ok &= yyjson_mut_obj_add_uint(doc, r, "pool_drop_count", rs.pool_drop_count);
    ok &= yyjson_mut_obj_add_uint(doc, r, "per_flow_limit_drop_count",
                                  rs.per_flow_limit_drop_count);
    ok &= yyjson_mut_obj_add_uint(doc, r, "reset_discard_count", rs.reset_discard_count);
    ok &= yyjson_mut_obj_add_uint(doc, r, "delivered_count", rs.delivered_count);
    ok &= yyjson_mut_obj_add_uint(doc, r, "window_slide_count", rs.window_slide_count);
    ok &= ctrl_add_ms(doc, r, "added_latency_p99_ms",
                      mqvpn_reorder_latency_percentile(&rs, 0.99));
    ok &=
        ctrl_add_ms(doc, r, "added_latency_max_ms", (double)rs.residence_max_us / 1000.0);
    ok &= ctrl_add_ms(doc, r, "added_latency_buffered_p99_ms",
                      mqvpn_reorder_latency_buffered_percentile(&rs, 0.99));
    if (!ok) {
        yyjson_mut_doc_free(doc);
        return ctrl_reply(NULL, resp, resp_len);
    }
    return ctrl_reply(doc, resp, resp_len);
}

/* Handlers take the socket context, not just the server: get_stats' udp_rx_*
 * come from platform-owned state. */
typedef int (*ctrl_cmd_fn)(yyjson_val *req, char *resp, size_t resp_len,
                           ctrl_socket_t *cs);

/* Keep in sync (and in order) with the file-header command list. */
static const struct {
    const char *name;
    ctrl_cmd_fn fn;
} ctrl_cmds[] = {
    {"add_user", ctrl_cmd_add_user},
    {"remove_user", ctrl_cmd_remove_user},
    {"list_users", ctrl_cmd_list_users},
    {"get_stats", ctrl_cmd_get_stats},
    {"get_status", ctrl_cmd_get_status},
    {"get_build_info", ctrl_cmd_get_build_info},
    {"get_fec_stats", ctrl_cmd_get_fec_stats},
    {"get_all_fec_stats", ctrl_cmd_get_all_fec_stats},
    {"get_reorder_stats", ctrl_cmd_get_reorder_stats},
};

static int
dispatch(const char *req, char *resp, size_t resp_len, ctrl_socket_t *cs)
{
    /* STOP_WHEN_DONE: bytes after the first complete value (read together
     * with the request) are ignored, like the brace framing in ctrl_on_read.
     * Without INSITU yyjson only reads the buffer, hence the cast. */
    yyjson_doc *doc = yyjson_read_opts((char *)req, strlen(req),
                                       YYJSON_READ_STOP_WHEN_DONE, NULL, NULL);
    yyjson_val *root = yyjson_doc_get_root(doc);
    char cmd[32] = {0};
    int rc;

    /* NULL doc or non-object root: yyjson_obj_get returns NULL -> -1. */
    if (json_copy_str(yyjson_obj_get(root, "cmd"), cmd, sizeof(cmd)) < 0) {
        rc = ctrl_error(resp, resp_len, "missing cmd");
    } else {
        ctrl_cmd_fn fn = NULL;
        for (size_t i = 0; i < sizeof(ctrl_cmds) / sizeof(ctrl_cmds[0]); i++)
            if (strcmp(cmd, ctrl_cmds[i].name) == 0) {
                fn = ctrl_cmds[i].fn;
                break;
            }
        rc =
            fn ? fn(root, resp, resp_len, cs) : ctrl_error(resp, resp_len, "unknown cmd");
    }
    yyjson_doc_free(doc); /* handlers neither free nor keep the request doc */
    return rc;
}

/* ── Connection read handler ─────────────────────────────────────────────── */

/* The only connection teardown: event, fd, connection slot, reply, struct. */
static void
ctrl_conn_close(ctrl_conn_t *conn)
{
    event_del(conn->ev);
    event_free(conn->ev);
    close(conn->fd);
    if (conn->prev)
        conn->prev->next = conn->next;
    else
        conn->cs->conns = conn->next;
    if (conn->next) conn->next->prev = conn->prev;
    conn->cs->n_conns--;
    free(conn->resp);
    free(conn);
}

static void ctrl_on_write(evutil_socket_t fd, short what, void *arg);

/* Sends what is left of the reply and closes the connection once it is all
 * sent or the client is gone. On a full send buffer it waits for EV_WRITE;
 * a reply that makes no progress for CTRL_WRITE_TIMEOUT_SEC is dropped. */
static void
ctrl_conn_send(ctrl_conn_t *conn)
{
    while (conn->resp_off < conn->resp_len) {
        /* MSG_NOSIGNAL: a client that went away is EPIPE, not SIGPIPE. */
        ssize_t n = send(conn->fd, conn->resp + conn->resp_off,
                         conn->resp_len - conn->resp_off, MSG_NOSIGNAL);
        if (n > 0) {
            conn->resp_off += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (!conn->writing) {
                /* Not pending after event_del, so it can be reassigned; the
                 * timeout restarts on every write event (EV_PERSIST). */
                event_del(conn->ev);
                struct timeval tv = {.tv_sec = CTRL_WRITE_TIMEOUT_SEC};
                if (event_assign(conn->ev, conn->cs->eb, conn->fd, EV_WRITE | EV_PERSIST,
                                 ctrl_on_write, conn) != 0 ||
                    event_add(conn->ev, &tv) != 0)
                    break;
                conn->writing = 1;
            }
            return;
        }
        break; /* the client reset or closed the connection */
    }
    ctrl_conn_close(conn);
}

static void
ctrl_on_write(evutil_socket_t fd, short what, void *arg)
{
    (void)fd;
    ctrl_conn_t *conn = (ctrl_conn_t *)arg;
    if (what & EV_TIMEOUT) {
        LOG_WRN("control: client stopped reading, reply dropped after %zu of %zu bytes",
                conn->resp_off, conn->resp_len);
        ctrl_conn_close(conn);
        return;
    }
    ctrl_conn_send(conn);
}

static void
ctrl_on_read(evutil_socket_t fd, short what, void *arg)
{
    ctrl_conn_t *conn = (ctrl_conn_t *)arg;

    /* Idle timeout — close without processing */
    if (what & EV_TIMEOUT) {
        ctrl_conn_close(conn);
        return;
    }

    /* Accumulate data until we have a complete request */
    while (conn->req_len < CTRL_MAX_REQ) {
        ssize_t n = read(fd, conn->req + conn->req_len, CTRL_MAX_REQ - conn->req_len);
        if (n > 0) {
            conn->req_len += (size_t)n;

            /* Detect a complete JSON object by brace counting */
            const char *p = conn->req;
            while (*p && isspace((unsigned char)*p))
                p++;
            if (*p == '{') {
                int depth = 0, in_str = 0;
                int complete = 0;
                for (size_t i = (size_t)(p - conn->req); i < conn->req_len; i++) {
                    char c = conn->req[i];
                    if (in_str) {
                        if (c == '\\') {
                            i++;
                            continue;
                        }
                        if (c == '"') in_str = 0;
                    } else {
                        if (c == '"')
                            in_str = 1;
                        else if (c == '{')
                            depth++;
                        else if (c == '}' && --depth == 0) {
                            complete = 1;
                            break;
                        }
                    }
                }
                if (!complete) continue;
            } else if (!memchr(conn->req, '\n', conn->req_len)) {
                continue; /* newline-terminated form: wait for more */
            }
        } else if (n == 0) {
            break; /* EOF — process whatever we have */
        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return; /* wait for more data */
        } else {
            /* read error — close connection */
            ctrl_conn_close(conn);
            return;
        }
        break;
    }

    conn->req[conn->req_len] = '\0';

    /* On the heap: 1 MiB is too much for a stack the user has limited. */
    const size_t resp_cap = CTRL_MAX_RESP_BYTES;
    char *resp = malloc(resp_cap);
    int rlen = resp ? dispatch(conn->req, resp, resp_cap - 2, conn->cs) : 0;
    if (rlen <= 0) {
        /* no memory, or dispatch failed to format anything — close silently. */
        free(resp);
        ctrl_conn_close(conn);
        return;
    }
    if ((size_t)rlen >= resp_cap - 2) {
        /* Did not fit: send the fixed error rather than a cut body. */
        static const char too_large[] = "{\"ok\":false,\"error\":\"response too large\"}";
        LOG_WRN(
            "control: dispatch response truncated (would have been %d bytes, max %zu)",
            rlen, resp_cap - 2);
        memcpy(resp, too_large, sizeof(too_large) - 1);
        rlen = (int)sizeof(too_large) - 1;
    }
    resp[rlen] = '\n';
    conn->resp = resp;
    conn->resp_len = (size_t)rlen + 1;
    ctrl_conn_send(conn);
}

/* ── Accept handler ──────────────────────────────────────────────────────── */

static void
ctrl_on_accept(evutil_socket_t fd, short what, void *arg)
{
    (void)what;
    ctrl_socket_t *cs = (ctrl_socket_t *)arg;

    if (cs->n_conns >= CTRL_MAX_CONNS) {
        int cfd = accept(fd, NULL, NULL);
        if (cfd >= 0) {
            const char *msg = "{\"ok\":false,\"error\":\"too many connections\"}\n";
            (void)write(cfd, msg, strlen(msg));
            /* Closing with unread input sends a reset, and some clients
             * (OpenBSD nc) then never read the reply: send a FIN and drain
             * the request first. */
            (void)shutdown(cfd, SHUT_WR);
            char drain[CTRL_MAX_REQ];
            (void)recv(cfd, drain, sizeof(drain), MSG_DONTWAIT);
            close(cfd);
        }
        return;
    }

    int cfd = accept(fd, NULL, NULL);
    if (cfd < 0) return;

    int flags = fcntl(cfd, F_GETFL, 0);
    if (flags < 0 || fcntl(cfd, F_SETFL, flags | O_NONBLOCK) < 0) {
        close(cfd);
        return;
    }

    ctrl_conn_t *conn = calloc(1, sizeof(*conn));
    if (!conn) {
        close(cfd);
        return;
    }

    conn->fd = cfd;
    conn->cs = cs;
    conn->ev =
        event_new(cs->eb, cfd, EV_READ | EV_PERSIST | EV_TIMEOUT, ctrl_on_read, conn);
    if (!conn->ev) {
        free(conn);
        close(cfd);
        return;
    }
    struct timeval tv = {.tv_sec = CTRL_READ_TIMEOUT_SEC};
    if (event_add(conn->ev, &tv) != 0) {
        /* Never read nor timed out: it would hold a slot until destroy. */
        event_free(conn->ev);
        free(conn);
        close(cfd);
        return;
    }
    conn->next = cs->conns;
    if (cs->conns) cs->conns->prev = conn;
    cs->conns = conn;
    cs->n_conns++;
}

/* ── Public API ──────────────────────────────────────────────────────────── */

ctrl_socket_t *
ctrl_socket_create(struct event_base *eb, const char *addr, int port,
                   mqvpn_server_t *server, ctrl_rx_stats_fn rx_stats, void *rx_ctx)
{
    if (!eb || port <= 0 || port > 65535 || !server) return NULL;

    if (!addr || addr[0] == '\0') addr = "127.0.0.1";

    /* Warn if exposed beyond loopback — the control API has no auth */
    if (strcmp(addr, "127.0.0.1") != 0 && strcmp(addr, "::1") != 0)
        LOG_WRN("control API: binding to non-loopback address %s — "
                "the control API has no authentication",
                addr);

    ctrl_socket_t *cs = calloc(1, sizeof(*cs));
    if (!cs) return NULL;
    cs->eb = eb;
    cs->server = server;
    /* Borrowed getter — the platform ctx outlives this socket. */
    cs->rx_stats = rx_stats;
    cs->rx_ctx = rx_ctx;

    /* Determine address family */
    struct sockaddr_in sin4;
    struct sockaddr_in6 sin6;
    struct sockaddr *sa;
    socklen_t sa_len;

    memset(&sin4, 0, sizeof(sin4));
    memset(&sin6, 0, sizeof(sin6));

    if (inet_pton(AF_INET6, addr, &sin6.sin6_addr) == 1) {
        sin6.sin6_family = AF_INET6;
        sin6.sin6_port = htons((uint16_t)port);
        sa = (struct sockaddr *)&sin6;
        sa_len = sizeof(sin6);
        cs->listen_fd = socket(AF_INET6, SOCK_STREAM, 0);
    } else {
        if (inet_pton(AF_INET, addr, &sin4.sin_addr) != 1) {
            LOG_ERR("control API: invalid address '%s'", addr);
            free(cs);
            return NULL;
        }
        sin4.sin_family = AF_INET;
        sin4.sin_port = htons((uint16_t)port);
        sa = (struct sockaddr *)&sin4;
        sa_len = sizeof(sin4);
        cs->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    }

    if (cs->listen_fd < 0) {
        LOG_ERR("control API: socket(): %s", strerror(errno));
        free(cs);
        return NULL;
    }

    int opt = 1;
    setsockopt(cs->listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    if (bind(cs->listen_fd, sa, sa_len) < 0) {
        LOG_ERR("control API: bind(%s:%d): %s", addr, port, strerror(errno));
        close(cs->listen_fd);
        free(cs);
        return NULL;
    }

    if (listen(cs->listen_fd, 8) < 0) {
        LOG_ERR("control API: listen(): %s", strerror(errno));
        close(cs->listen_fd);
        free(cs);
        return NULL;
    }

    int flags = fcntl(cs->listen_fd, F_GETFL, 0);
    fcntl(cs->listen_fd, F_SETFL, flags | O_NONBLOCK);

    cs->ev_accept =
        event_new(eb, cs->listen_fd, EV_READ | EV_PERSIST, ctrl_on_accept, cs);
    if (!cs->ev_accept) {
        close(cs->listen_fd);
        free(cs);
        return NULL;
    }
    event_add(cs->ev_accept, NULL);

    LOG_INF("control API listening on %s:%d", addr, port);
    return cs;
}

void
ctrl_socket_destroy(ctrl_socket_t *cs)
{
    if (!cs) return;
    while (cs->conns) /* a request still being read, or a reply being sent */
        ctrl_conn_close(cs->conns);
    if (cs->ev_accept) {
        event_del(cs->ev_accept);
        event_free(cs->ev_accept);
    }
    if (cs->listen_fd >= 0) close(cs->listen_fd);
    free(cs);
}
