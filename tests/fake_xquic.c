// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* tests/fake_xquic.c — a scripted, state-based stand-in for the xquic calls
 * that src/mqvpn_client.c and src/dgram_tx.c make (list:
 * tests/fake_xquic_redirect.h). One engine, at most one connection.
 * Notifications reach the client only when the driver fires them
 * (fake_xquic.h) or, for a local close, at the next xqc_engine_main_logic.
 * Every fire reads the fake's state afresh after each callback, since the
 * client calls back into the fake from inside them. */
#undef NDEBUG
#include "fake_xquic_redirect.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <xquic/xquic.h>
#include <xquic/xqc_http3.h>

#include "fake_xquic.h"
#include "mqvpn_internal.h"

#define FAKE_MAX_PATHS 16
#define FAKE_MAX_REQS  16
#define FAKE_DGRAM_MSS 1200
#define FAKE_RESP_HDRS 4
#define FAKE_SENT_HDRS 16
#define FAKE_SEND_RETS 8

/* xquic's opaque handles; the client never looks inside them. */
struct xqc_engine_s {
    int unused;
};
struct xqc_connection_s {
    int unused;
};
struct xqc_h3_conn_s {
    int unused;
};
struct xqc_h3_request_s {
    int in_use;
    void *user_data; /* the client's cli_stream_t */
};

typedef struct {
    int in_use;
    uint64_t id;
    int state;   /* MQVPN_XQC_PATH_STATE_*, the xqc_path_state_t values */
    int standby; /* xquic's app path status: 1 STANDBY, 0 AVAILABLE */
} fake_path_t;

fake_xqc_cmds_t fake_xqc_cmds;

static struct {
    int engine_live;
    int mp_negotiated;
    xqc_engine_callback_t engine_cbs;
    xqc_transport_callbacks_t transport_cbs;
    xqc_h3_callbacks_t h3_cbs;

    int conn_open;
    int close_pending; /* local close: delivered by the next main_logic */
    void *conn_user_data;
    xqc_cid_t cid;
    fake_path_t paths[FAKE_MAX_PATHS];
    struct xqc_h3_request_s reqs[FAKE_MAX_REQS];
    uint64_t next_path_id;
    uint64_t decoy_id;  /* ~0: none */
    int path_id_budget; /* < 0: unlimited */
    int notify_armed;   /* xquic's XQC_CONN_FLAG_MP_WAIT_MP_READY */

    int script_connect; /* -1 unscripted, else ok */
    int script_create_set;
    int script_create_ret;
    uint64_t script_create_id;
    int script_close_path;   /* -1 unscripted, else ok */
    int script_mark_standby; /* -1 unscripted, else ok */

    unsigned char unknown_hdr[5]; /* of the scripted unknown capsule */
    uint64_t unknown_left;        /* its bytes still to read before the body */
    uint64_t unknown_sent;

    size_t dgram_mss;
    struct {
        char name[32], value[32];
    } resp_hdr[FAKE_RESP_HDRS]; /* extra headers of the next tunnel response */
    int n_resp_hdr;
    int body_scripted; /* the default capsule is off for good */
    int body_done;     /* the scripted body was read to its end */
    int body_fin;
    uint8_t *body; /* heap */
    size_t body_len, body_off;
    ssize_t send_rets[FAKE_SEND_RETS]; /* of the next tunnel send_body calls */
    int n_send_rets, send_ret_next;
    uint8_t *sent; /* heap: accepted tunnel request body bytes */
    size_t sent_len;
    struct {
        char name[32], value[400];
    } sent_hdr[FAKE_SENT_HDRS]; /* of the last send_headers */
    int n_sent_hdr;
} F;

static struct xqc_engine_s fake_engine;
static struct xqc_connection_s fake_conn;
static struct xqc_h3_conn_s fake_h3_conn;

static void
clear_state(int mp_negotiated)
{
    free(F.body);
    free(F.sent);
    memset(&F, 0, sizeof(F));
    F.mp_negotiated = mp_negotiated;
    F.dgram_mss = FAKE_DGRAM_MSS;
    F.decoy_id = UINT64_MAX;
    F.script_connect = -1;
    F.script_close_path = -1;
    F.script_mark_standby = -1;
    F.path_id_budget = -1;
}

static fake_path_t *
find_path(uint64_t id)
{
    for (int i = 0; i < FAKE_MAX_PATHS; i++)
        if (F.paths[i].in_use && F.paths[i].id == id) return &F.paths[i];
    return NULL;
}

static fake_path_t *
add_path(uint64_t id)
{
    for (int i = 0; i < FAKE_MAX_PATHS; i++) {
        if (F.paths[i].in_use) continue;
        F.paths[i] = (fake_path_t){
            .in_use = 1, .id = id, .state = MQVPN_XQC_PATH_STATE_VALIDATING};
        if (id >= F.next_path_id) F.next_path_id = id + 1;
        return &F.paths[i];
    }
    abort(); /* more live paths than any trace needs */
}

/* Stream close notifies, then the conn close notify, each exactly once (the
 * order of xqc_conn.c). The h3 conn object stays valid throughout: the
 * client reads its errno inside the conn close notify, which frees the
 * client's cli_conn_t, so nothing may be delivered after it. */
static void
deliver_conn_close(void)
{
    if (!F.conn_open) return;
    F.conn_open = 0;
    F.close_pending = 0;
    F.notify_armed = 0;
    for (int i = 0; i < FAKE_MAX_REQS; i++) {
        struct xqc_h3_request_s *r = &F.reqs[i];
        if (!r->in_use) continue;
        r->in_use = 0;
        if (F.h3_cbs.h3r_cbs.h3_request_close_notify)
            F.h3_cbs.h3r_cbs.h3_request_close_notify(r, r->user_data);
    }
    void *ud = F.conn_user_data;
    F.conn_user_data = NULL;
    memset(F.paths, 0, sizeof(F.paths));
    if (F.h3_cbs.h3c_cbs.h3_conn_close_notify)
        F.h3_cbs.h3c_cbs.h3_conn_close_notify(&fake_h3_conn, &F.cid, ud);
}

/* ─── driver controls ─── */

void
fake_xqc_reset(int multipath_negotiated)
{
    assert(!F.engine_live); /* destroy the previous client first */
    clear_state(multipath_negotiated);
    memset(&fake_xqc_cmds, 0, sizeof(fake_xqc_cmds));
}

void
fake_xqc_script_connect(int ok)
{
    F.script_connect = ok ? 1 : 0;
}

void
fake_xqc_script_create_path(int xqc_ret, uint64_t id)
{
    F.script_create_set = 1;
    F.script_create_ret = xqc_ret;
    F.script_create_id = id;
}

void
fake_xqc_script_close_path(int ok)
{
    F.script_close_path = ok ? 1 : 0;
}

void
fake_xqc_script_mark_standby(int ok)
{
    F.script_mark_standby = ok ? 1 : 0;
}

void
fake_xqc_set_path_id_budget(int n)
{
    F.path_id_budget = n;
}

/* xqc_engine_process_conn: the notification goes out once the wait flag is
 * set and a path ID is available, and the flag is cleared before the call,
 * so a refusal inside the callback arms it again. */
int
fake_xqc_grant_path_ids(int n)
{
    assert(F.conn_open && n >= 0);
    if (F.path_id_budget >= 0) F.path_id_budget += n;
    if (!F.notify_armed || !F.mp_negotiated || F.path_id_budget == 0) return 0;
    F.notify_armed = 0;
    if (F.transport_cbs.ready_to_create_path_notify)
        F.transport_cbs.ready_to_create_path_notify(&F.cid, F.conn_user_data);
    return 1;
}

int
fake_xqc_notify_armed(void)
{
    return F.notify_armed;
}

int
fake_xqc_path_standby(uint64_t id)
{
    fake_path_t *fake = find_path(id);
    assert(fake);
    return fake->standby;
}

void
fake_xqc_set_path_active(uint64_t id, int active)
{
    fake_path_t *fake = find_path(id);
    assert(fake);
    if (fake->state < MQVPN_XQC_PATH_STATE_CLOSING)
        fake->state =
            active ? MQVPN_XQC_PATH_STATE_ACTIVE : MQVPN_XQC_PATH_STATE_VALIDATING;
}

void
fake_xqc_set_decoy_active_path(uint64_t id)
{
    F.decoy_id = id;
}

void
fake_xqc_fire_handshake_finished(void)
{
    assert(F.conn_open);
    fake_path_t *fake = find_path(0);
    /* the handshake validated the initial path */
    if (fake && fake->state < MQVPN_XQC_PATH_STATE_ACTIVE)
        fake->state = MQVPN_XQC_PATH_STATE_ACTIVE;
    if (F.h3_cbs.h3c_cbs.h3_conn_handshake_finished)
        F.h3_cbs.h3c_cbs.h3_conn_handshake_finished(&fake_h3_conn, F.conn_user_data);
}

void
fake_xqc_fire_ready_to_create_path(void)
{
    assert(F.conn_open);
    if (!F.mp_negotiated) return; /* xquic never announces it then */
    F.notify_armed = 0;
    if (F.transport_cbs.ready_to_create_path_notify)
        F.transport_cbs.ready_to_create_path_notify(&F.cid, F.conn_user_data);
}

void
fake_xqc_fire_tunnel_response(void)
{
    assert(F.conn_open);
    struct xqc_h3_request_s *r = &F.reqs[0]; /* the CONNECT-IP request is first */
    assert(r->in_use);
    if (F.h3_cbs.h3r_cbs.h3_request_read_notify)
        F.h3_cbs.h3r_cbs.h3_request_read_notify(
            r, XQC_REQ_NOTIFY_READ_HEADER | XQC_REQ_NOTIFY_READ_BODY, r->user_data);
    F.n_resp_hdr = 0;
}

void
fake_xqc_script_response_header(const char *name, const char *value)
{
    assert(F.n_resp_hdr < FAKE_RESP_HDRS);
    snprintf(F.resp_hdr[F.n_resp_hdr].name, sizeof(F.resp_hdr[0].name), "%s", name);
    snprintf(F.resp_hdr[F.n_resp_hdr].value, sizeof(F.resp_hdr[0].value), "%s", value);
    F.n_resp_hdr++;
}

void
fake_xqc_script_body(const uint8_t *body, size_t len, int fin)
{
    free(F.body);
    F.body = malloc(len + 1); /* + 1: an empty body still needs a buffer */
    assert(F.body);
    if (len) memcpy(F.body, body, len);
    F.body_len = len;
    F.body_off = 0;
    F.body_fin = fin;
    F.body_done = 0;
    F.body_scripted = 1;
}

void
fake_xqc_fire_tunnel_body(const uint8_t *body, size_t len)
{
    assert(F.conn_open);
    struct xqc_h3_request_s *r = &F.reqs[0];
    assert(r->in_use);
    fake_xqc_script_body(body, len, 0);
    if (F.h3_cbs.h3r_cbs.h3_request_read_notify)
        F.h3_cbs.h3r_cbs.h3_request_read_notify(r, XQC_REQ_NOTIFY_READ_BODY,
                                                r->user_data);
}

void
fake_xqc_fire_tunnel_end(const uint8_t *body, size_t len)
{
    assert(F.conn_open);
    struct xqc_h3_request_s *r = &F.reqs[0];
    assert(r->in_use);
    fake_xqc_script_body(body, len, 1);
    if (F.h3_cbs.h3r_cbs.h3_request_read_notify)
        F.h3_cbs.h3r_cbs.h3_request_read_notify(
            r, len ? XQC_REQ_NOTIFY_READ_BODY : XQC_REQ_NOTIFY_READ_EMPTY_FIN,
            r->user_data);
}

void
fake_xqc_script_send_body(const ssize_t *rets, int n)
{
    assert(n >= 0 && n <= FAKE_SEND_RETS);
    memcpy(F.send_rets, rets, (size_t)n * sizeof(*rets));
    F.n_send_rets = n;
    F.send_ret_next = 0;
}

void
fake_xqc_fire_tunnel_writable(void)
{
    assert(F.conn_open);
    struct xqc_h3_request_s *r = &F.reqs[0];
    assert(r->in_use);
    if (F.h3_cbs.h3r_cbs.h3_request_write_notify)
        F.h3_cbs.h3r_cbs.h3_request_write_notify(r, r->user_data);
}

const uint8_t *
fake_xqc_sent_body(size_t *len)
{
    *len = F.sent_len;
    return F.sent;
}

int
fake_xqc_sent_header_count(void)
{
    return F.n_sent_hdr;
}

int
fake_xqc_sent_header(const char *name, char *value, size_t cap)
{
    int n = 0;
    for (int i = 0; i < F.n_sent_hdr; i++) {
        if (strcmp(F.sent_hdr[i].name, name) != 0) continue;
        n++;
        if (value) snprintf(value, cap, "%s", F.sent_hdr[i].value);
    }
    return n;
}

void
fake_xqc_set_dgram_mss(size_t mss)
{
    F.dgram_mss = mss;
}

void
fake_xqc_fire_peer_close(void)
{
    assert(F.conn_open);
    deliver_conn_close();
}

void
fake_xqc_fire_path_removed(uint64_t id)
{
    assert(F.conn_open);
    /* xqc_path_closed: the path stays known to xquic, CLOSED, until the
     * connection goes */
    fake_path_t *fake = find_path(id);
    if (fake) fake->state = MQVPN_XQC_PATH_STATE_CLOSED;
    if (F.transport_cbs.path_removed_notify)
        F.transport_cbs.path_removed_notify(&F.cid, id, F.conn_user_data);
}

void
fake_xqc_abandon_path(uint64_t id)
{
    assert(F.conn_open && F.mp_negotiated);
    fake_path_t *fake = find_path(id);
    /* the timeout abandons only a secondary still validating: xqc_path_init
     * arms no validation deadline on the initial path */
    assert(id != 0 && fake && fake->state == MQVPN_XQC_PATH_STATE_VALIDATING);
    fake->state = MQVPN_XQC_PATH_STATE_CLOSING;
}

/* ─── engine ─── */

xqc_engine_t *
xqc_engine_create(xqc_engine_type_t engine_type, const xqc_config_t *engine_config,
                  const xqc_engine_ssl_config_t *ssl_config,
                  const xqc_engine_callback_t *engine_callback,
                  const xqc_transport_callbacks_t *transport_cbs, void *user_data)
{
    (void)engine_type;
    (void)engine_config;
    (void)ssl_config;
    (void)user_data;
    assert(!F.engine_live);
    F.engine_live = 1;
    F.engine_cbs = *engine_callback; /* the caller's tables live on its stack */
    F.transport_cbs = *transport_cbs;
    return &fake_engine;
}

/* Like xquic: a still-open connection is torn down with its notifies. */
void
xqc_engine_destroy(xqc_engine_t *engine)
{
    assert(engine == &fake_engine && F.engine_live);
    deliver_conn_close();
    clear_state(F.mp_negotiated);
}

void
xqc_engine_main_logic(xqc_engine_t *engine)
{
    assert(engine == &fake_engine);
    if (F.close_pending) deliver_conn_close();
}

xqc_int_t
xqc_engine_packet_process(xqc_engine_t *engine, const unsigned char *packet_in_buf,
                          size_t packet_in_size, const struct sockaddr *local_addr,
                          socklen_t local_addrlen, const struct sockaddr *peer_addr,
                          socklen_t peer_addrlen, xqc_usec_t recv_time, void *user_data)
{
    (void)engine;
    (void)packet_in_buf;
    (void)packet_in_size;
    (void)local_addr;
    (void)local_addrlen;
    (void)peer_addr;
    (void)peer_addrlen;
    (void)recv_time;
    (void)user_data;
    return XQC_OK;
}

xqc_int_t
xqc_h3_ctx_init(xqc_engine_t *engine, xqc_h3_callbacks_t *h3_cbs)
{
    assert(engine == &fake_engine);
    F.h3_cbs = *h3_cbs;
    return XQC_OK;
}

void
xqc_h3_engine_set_local_settings(xqc_engine_t *engine,
                                 const xqc_h3_conn_settings_t *h3_conn_settings)
{
    (void)engine;
    (void)h3_conn_settings;
}

/* ─── connection ─── */

const xqc_cid_t *
xqc_h3_connect(xqc_engine_t *engine, const xqc_conn_settings_t *conn_settings,
               const unsigned char *token, unsigned token_len, const char *server_host,
               int no_crypto_flag, const xqc_conn_ssl_config_t *conn_ssl_config,
               const struct sockaddr *peer_addr, socklen_t peer_addrlen, void *user_data)
{
    (void)conn_settings;
    (void)token;
    (void)token_len;
    (void)server_host;
    (void)no_crypto_flag;
    (void)conn_ssl_config;
    (void)peer_addr;
    (void)peer_addrlen;
    assert(engine == &fake_engine && !F.conn_open);
    fake_xqc_cmds.h3_connect++;
    int ok = F.script_connect != 0;
    F.script_connect = -1;
    if (!ok) return NULL;

    F.conn_open = 1;
    F.close_pending = 0;
    F.conn_user_data = user_data;
    memset(F.reqs, 0, sizeof(F.reqs));
    memset(F.paths, 0, sizeof(F.paths));
    F.next_path_id = 0;
    /* xquic sets the wait flag once multipath is negotiated
     * (xqc_conn_try_to_enable_multipath); the handshake is folded in here */
    F.notify_armed = F.mp_negotiated;
    add_path(0); /* xquic creates the initial path with the connection */
    memset(&F.cid, 0, sizeof(F.cid));
    F.cid.cid_len = 8;
    F.cid.cid_buf[0] = (uint8_t)fake_xqc_cmds.h3_connect;
    /* xqc_client_connect: the create notify runs before connect returns */
    if (F.h3_cbs.h3c_cbs.h3_conn_create_notify)
        F.h3_cbs.h3c_cbs.h3_conn_create_notify(&fake_h3_conn, &F.cid, user_data);
    return &F.cid;
}

xqc_int_t
xqc_conn_close(xqc_engine_t *engine, const xqc_cid_t *cid)
{
    (void)engine;
    (void)cid;
    fake_xqc_cmds.conn_close++;
    if (!F.conn_open) return -XQC_ECONN_NFOUND;
    F.close_pending = 1;
    return XQC_OK;
}

xqc_int_t
xqc_h3_conn_close(xqc_engine_t *engine, const xqc_cid_t *cid)
{
    (void)engine;
    (void)cid;
    fake_xqc_cmds.h3_conn_close++;
    if (!F.conn_open) return -XQC_ECONN_NFOUND;
    F.close_pending = 1;
    return XQC_OK;
}

xqc_int_t
xqc_h3_conn_get_errno(xqc_h3_conn_t *h3c)
{
    assert(h3c == &fake_h3_conn);
    return 0;
}

xqc_connection_t *
xqc_h3_conn_get_xqc_conn(xqc_h3_conn_t *h3c)
{
    (void)h3c;
    return &fake_conn;
}

void
xqc_conn_set_dgram_flow_hash(xqc_connection_t *conn, uint32_t flow_hash)
{
    (void)conn;
    (void)flow_hash;
}

xqc_int_t
xqc_conn_create_path(xqc_engine_t *engine, const xqc_cid_t *cid, uint64_t *new_path_id,
                     int path_status)
{
    (void)engine;
    (void)cid;
    fake_xqc_cmds.create_path++;
    fake_xqc_cmds.last_path_status = path_status;
    int ret = F.script_create_set     ? F.script_create_ret
              : F.path_id_budget == 0 ? -XQC_EMP_NO_AVAIL_PATH_ID
                                      : 0;
    uint64_t id = F.script_create_set ? F.script_create_id : F.next_path_id;
    F.script_create_set = 0;
    if (!F.conn_open) return -XQC_ECONN_NFOUND;
    /* xqc_conn_create_path: every refusal for want of a path ID sets the
     * wait flag */
    if (ret == -XQC_EMP_NO_AVAIL_PATH_ID) F.notify_armed = 1;
    if (ret != 0) return ret;
    assert(!find_path(id));
    add_path(id)->standby = path_status == 1; /* anything else: AVAILABLE */
    if (F.path_id_budget > 0) F.path_id_budget--;
    *new_path_id = id;
    return XQC_OK;
}

xqc_int_t
xqc_conn_close_path(xqc_engine_t *engine, const xqc_cid_t *cid, uint64_t closed_path_id)
{
    (void)engine;
    (void)cid;
    fake_xqc_cmds.close_path++;
    fake_xqc_cmds.last_close_path_id = closed_path_id;
    int ok = F.script_close_path != 0;
    F.script_close_path = -1;
    if (!ok) return -XQC_ECONN_NFOUND;
    fake_path_t *fake = find_path(closed_path_id);
    if (fake && fake->state < MQVPN_XQC_PATH_STATE_CLOSING)
        fake->state = MQVPN_XQC_PATH_STATE_CLOSING;
    return XQC_OK;
}

/* Like xquic, for a live path only; the status a later validation reports
 * is not modelled. */
xqc_int_t
xqc_conn_mark_path_standby(xqc_engine_t *engine, const xqc_cid_t *cid, uint64_t path_id)
{
    (void)engine;
    (void)cid;
    fake_xqc_cmds.mark_standby++;
    int ok = F.script_mark_standby != 0;
    F.script_mark_standby = -1;
    if (!F.conn_open) return -XQC_ECONN_NFOUND;
    if (!F.mp_negotiated) return -XQC_EMP_NOT_SUPPORT_MP;
    fake_path_t *fake = find_path(path_id);
    if (!fake) return -XQC_EMP_PATH_NOT_FOUND;
    if (!ok) return -XQC_ECONN_NFOUND;
    fake->standby = 1;
    return XQC_OK;
}

/* paths_info is malloc'd on every call (the caller frees it): the decoy
 * first, then every path xquic lists. Consumes no script. */
xqc_conn_stats_t
xqc_conn_get_stats(xqc_engine_t *engine, const xqc_cid_t *cid)
{
    (void)engine;
    (void)cid;
    xqc_conn_stats_t st;
    memset(&st, 0, sizeof(st));
    st.paths_info = calloc(FAKE_MAX_PATHS + 1, sizeof(*st.paths_info));
    assert(st.paths_info);
    uint32_t n = 0;
    if (F.decoy_id != UINT64_MAX) {
        st.paths_info[n].path_id = F.decoy_id;
        st.paths_info[n++].path_state = MQVPN_XQC_PATH_STATE_ACTIVE;
    }
    for (int i = 0; i < FAKE_MAX_PATHS; i++) {
        /* xqc_conn_path_metrics_print lists a path once it reached ACTIVE,
         * closing and closed ones included */
        if (!F.paths[i].in_use || F.paths[i].state < MQVPN_XQC_PATH_STATE_ACTIVE)
            continue;
        st.paths_info[n].path_id = F.paths[i].id;
        st.paths_info[n++].path_state = F.paths[i].state;
    }
    st.paths_info_count = n;
    return st;
}

/* ─── datagram ─── */

size_t
xqc_h3_ext_datagram_get_mss(xqc_h3_conn_t *conn)
{
    (void)conn;
    return F.dgram_mss;
}

void
xqc_h3_ext_datagram_set_user_data(xqc_h3_conn_t *conn, void *user_data)
{
    (void)conn;
    (void)user_data;
}

xqc_int_t
xqc_h3_ext_datagram_send(xqc_h3_conn_t *conn, void *data, size_t data_len,
                         uint64_t *dgram_id, xqc_data_qos_level_t qos_level)
{
    (void)conn;
    (void)data;
    (void)data_len;
    (void)dgram_id;
    (void)qos_level;
    fake_xqc_cmds.dgram_send++;
    return XQC_OK;
}

xqc_int_t
xqc_h3_ext_datagram_send_on_path(xqc_h3_conn_t *conn, void *data, size_t data_len,
                                 uint64_t *dgram_id, xqc_data_qos_level_t qos_level,
                                 uint64_t path_id)
{
    (void)conn;
    (void)data;
    (void)data_len;
    (void)dgram_id;
    (void)qos_level;
    (void)path_id;
    fake_xqc_cmds.dgram_send++;
    return XQC_OK;
}

/* ─── requests ─── */

xqc_h3_request_t *
xqc_h3_request_create(xqc_engine_t *engine, const xqc_cid_t *cid,
                      xqc_stream_settings_t *settings, void *user_data)
{
    (void)engine;
    (void)cid;
    (void)settings;
    fake_xqc_cmds.h3_request_create++;
    if (!F.conn_open) return NULL;
    for (int i = 0; i < FAKE_MAX_REQS; i++) {
        if (F.reqs[i].in_use) continue;
        F.reqs[i] = (struct xqc_h3_request_s){.in_use = 1, .user_data = user_data};
        return &F.reqs[i];
    }
    return NULL;
}

/* The close notify (which frees the client's stream) comes with the
 * connection's teardown; a trace never needs it earlier. */
xqc_int_t
xqc_h3_request_close(xqc_h3_request_t *h3_request)
{
    (void)h3_request;
    return XQC_OK;
}

ssize_t
xqc_h3_request_send_headers(xqc_h3_request_t *h3_request, xqc_http_headers_t *headers,
                            uint8_t fin)
{
    (void)h3_request;
    (void)fin;
    assert(headers->count <= FAKE_SENT_HDRS);
    F.n_sent_hdr = (int)headers->count;
    for (int i = 0; i < F.n_sent_hdr; i++) {
        const xqc_http_header_t *h = &headers->headers[i];
        snprintf(F.sent_hdr[i].name, sizeof(F.sent_hdr[i].name), "%.*s",
                 (int)h->name.iov_len, (const char *)h->name.iov_base);
        snprintf(F.sent_hdr[i].value, sizeof(F.sent_hdr[i].value), "%.*s",
                 (int)h->value.iov_len, (const char *)h->value.iov_base);
    }
    return (ssize_t)headers->count;
}

ssize_t
xqc_h3_request_send_body(xqc_h3_request_t *h3_request, unsigned char *data,
                         size_t data_size, uint8_t fin)
{
    (void)fin;
    if (h3_request != &F.reqs[0]) return (ssize_t)data_size;
    ssize_t ret = (ssize_t)data_size;
    if (F.send_ret_next < F.n_send_rets) ret = F.send_rets[F.send_ret_next++];
    if (ret > (ssize_t)data_size) ret = (ssize_t)data_size;
    if (ret > 0) {
        F.sent = realloc(F.sent, F.sent_len + (size_t)ret);
        assert(F.sent);
        memcpy(F.sent + F.sent_len, data, (size_t)ret);
        F.sent_len += (size_t)ret;
    }
    return ret;
}

xqc_http_headers_t *
xqc_h3_request_recv_headers(xqc_h3_request_t *h3_request, uint8_t *fin)
{
    (void)h3_request;
    static xqc_http_header_t hdr[1 + FAKE_RESP_HDRS] = {{
        .name = {.iov_base = ":status", .iov_len = 7},
        .value = {.iov_base = "200", .iov_len = 3},
    }};
    static xqc_http_headers_t hdrs = {.headers = hdr, .capacity = 1 + FAKE_RESP_HDRS};
    for (int i = 0; i < F.n_resp_hdr; i++) {
        hdr[1 + i].name = (struct iovec){.iov_base = F.resp_hdr[i].name,
                                         .iov_len = strlen(F.resp_hdr[i].name)};
        hdr[1 + i].value = (struct iovec){.iov_base = F.resp_hdr[i].value,
                                          .iov_len = strlen(F.resp_hdr[i].value)};
    }
    hdrs.count = 1 + (size_t)F.n_resp_hdr;
    *fin = 0;
    return &hdrs;
}

void
fake_xqc_script_unknown_capsule(uint32_t payload_len)
{
    /* type 0x17 (reserved), 4-byte length varint, zero payload */
    const unsigned char hdr[5] = {0x17, 0x80 | (uint8_t)(payload_len >> 24),
                                  (uint8_t)(payload_len >> 16),
                                  (uint8_t)(payload_len >> 8), (uint8_t)payload_len};
    memcpy(F.unknown_hdr, hdr, sizeof(hdr));
    F.unknown_left = sizeof(hdr) + (uint64_t)payload_len;
    F.unknown_sent = 0;
}

/* Unscripted: one ADDRESS_ASSIGN capsule (RFC 9484 §4.7.1), request id 0,
 * IPv4 10.0.0.2/32 as the server sends it, with fin. */
ssize_t
xqc_h3_request_recv_body(xqc_h3_request_t *h3_request, unsigned char *recv_buf,
                         size_t recv_buf_size, uint8_t *fin)
{
    (void)h3_request;
    if (F.unknown_left > 0) {
        size_t n =
            F.unknown_left < recv_buf_size ? (size_t)F.unknown_left : recv_buf_size;
        for (size_t i = 0; i < n; i++, F.unknown_sent++)
            recv_buf[i] = F.unknown_sent < 5 ? F.unknown_hdr[F.unknown_sent] : 0;
        F.unknown_left -= n;
        *fin = 0;
        return (ssize_t)n;
    }
    if (F.body_scripted) {
        if (F.body_done) return -XQC_EAGAIN;
        size_t n = F.body_len - F.body_off;
        if (n > recv_buf_size) n = recv_buf_size;
        memcpy(recv_buf, F.body + F.body_off, n);
        F.body_off += n;
        F.body_done = F.body_off == F.body_len;
        *fin = F.body_done && F.body_fin;
        return n || *fin ? (ssize_t)n : -XQC_EAGAIN;
    }
    static const unsigned char body[] = {
        XQC_H3_CAPSULE_ADDRESS_ASSIGN, 7, 0, 4, 10, 0, 0, 2, 32};
    assert(recv_buf_size >= sizeof(body));
    memcpy(recv_buf, body, sizeof(body));
    *fin = 1;
    return (ssize_t)sizeof(body);
}

xqc_stream_id_t
xqc_h3_stream_id(xqc_h3_request_t *h3_request)
{
    return (xqc_stream_id_t)(h3_request - F.reqs) * 4; /* client-initiated bidi */
}

/* ─── link stub (not xquic) ─── */

/* Not part of the fake: src/bind/posix.c, linked because fake_transport.c's
 * recorder needs mqvpn_bind_posix_server_ops, calls this server entry point,
 * and this target leaves mqvpn_server.c out. The client never reaches it. */
int
mqvpn_server_on_socket_recv(mqvpn_server_t *server, const uint8_t *pkt, size_t len,
                            const struct sockaddr *peer, socklen_t peer_len)
{
    (void)server;
    (void)pkt;
    (void)len;
    (void)peer;
    (void)peer_len;
    abort();
}
