// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * test_config_bridge.c — parity test for the CLI→library config bridges
 * (mqvpn_platform_apply_client_config and mqvpn_platform_apply_server_config,
 * src/platform/{client,server}_config_bridge.c).
 *
 * Pins the forwarding of every common field, so a knob added to
 * mqvpn_client_cfg_t or mqvpn_server_cfg_t but not to its bridge fails here
 * instead of being dropped silently. Reads the built config through
 * mqvpn_internal.h.
 */
#include "libmqvpn.h"
#include "mqvpn_internal.h"
#include "vpn_client.h"
#include "vpn_server.h"
#include "log.h"
#include "mqvpn_config_rules.h"

#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define ASSERT_EQ_INT(a, b, msg)                                              \
    do {                                                                      \
        if ((long long)(a) == (long long)(b)) {                               \
            g_pass++;                                                         \
        } else {                                                              \
            g_fail++;                                                         \
            fprintf(stderr, "FAIL [%s]: %lld != %lld\n", msg, (long long)(a), \
                    (long long)(b));                                          \
        }                                                                     \
    } while (0)

#define ASSERT_EQ_STR(a, b, msg)                                             \
    do {                                                                     \
        if (strcmp((a), (b)) == 0) {                                         \
            g_pass++;                                                        \
        } else {                                                             \
            g_fail++;                                                        \
            fprintf(stderr, "FAIL [%s]: \"%s\" != \"%s\"\n", msg, (a), (b)); \
        }                                                                    \
    } while (0)

/* Every common field set to a distinctive non-default value. */
/* A zeroed cfg with the values main.c always fills: the bridge refuses a
 * cfg the library's setters reject, and 0 is not a valid deadline. */
static void
cfg_zero(mqvpn_client_cfg_t *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->reinj_srtt_factor_pct = MQVPN_REINJ_SRTT_FACTOR_PCT_DEFAULT;
    cfg->reinj_hard_deadline_ms = MQVPN_REINJ_HARD_DEADLINE_MS_DEFAULT;
    cfg->reinj_deadline_lower_bound_ms = MQVPN_REINJ_DEADLINE_LOWER_BOUND_MS_DEFAULT;
}

static void
test_all_fields_forwarded(void)
{
    mqvpn_client_cfg_t cfg;
    cfg_zero(&cfg);
    mqvpn_reorder_config_default(&cfg.reorder);
    mqvpn_hybrid_config_default(&cfg.hybrid);

    cfg.server_addr = "203.0.113.7";
    cfg.server_port = 4433;
    cfg.tls_server_name = "sni.example";
    cfg.auth_key = "k3y";
    cfg.insecure = 1;
    cfg.n_paths = 2;
    cfg.scheduler = 2; /* BACKUP_FEC */
    cfg.reconnect = 1;
    cfg.reconnect_interval = 7;
    cfg.kill_switch = 1;
    cfg.log_level = (int)MQVPN_LOG_WARN;
    cfg.cc = 1;
    cfg.reinjection = 1;
    cfg.reinj_srtt_factor_pct = 111;
    cfg.reinj_hard_deadline_ms = 502;
    cfg.reinj_deadline_lower_bound_ms = 21;
    cfg.redundant = 1;
    cfg.redundant_dedup = 0; /* library default is 1 */
    cfg.redundant_ports[0] = 4200;
    cfg.n_redundant_ports = 1;
    cfg.init_max_path_id = 17;
    cfg.bbr2_fast_convergence = 0;    /* library default is 1 */
    cfg.bbr2_rttvar_compensation = 0; /* library default is 1 */
    cfg.tun_mtu = 1400;
    cfg.path_mtu = 1492;
    cfg.pmtud = 1;
    cfg.reorder.max_wait_ms = 33; /* spot-check: apply_reorder ran */
    cfg.hybrid.enabled = 1;       /* spot-check: apply_hybrid ran */
    cfg.hybrid.tcp_max_flows = 77;
    cfg.recv_rate_limit = 123456;
    cfg.udp_gso = 0; /* platform-only knob: must NOT be bridged */

    mqvpn_config_t *lc = mqvpn_config_new();
    if (!lc) {
        g_fail++;
        fprintf(stderr, "FAIL: mqvpn_config_new\n");
        return;
    }
    ASSERT_EQ_INT(mqvpn_platform_apply_client_config(lc, &cfg), MQVPN_OK, "bridge rc");

    ASSERT_EQ_STR(lc->server_host, "203.0.113.7", "server_host");
    ASSERT_EQ_INT(lc->server_port, 4433, "server_port");
    ASSERT_EQ_STR(lc->tls_server_name, "sni.example", "tls_server_name");
    ASSERT_EQ_STR(lc->auth_key, "k3y", "auth_key");
    ASSERT_EQ_INT(lc->insecure, 1, "insecure");
    ASSERT_EQ_INT(lc->multipath, 1, "multipath (n_paths=2)");
    ASSERT_EQ_INT(lc->reconnect_enable, 1, "reconnect_enable");
    ASSERT_EQ_INT(lc->reconnect_interval_sec, 7, "reconnect_interval_sec");
    ASSERT_EQ_INT(lc->killswitch_hint, 1, "killswitch_hint");
    ASSERT_EQ_INT(lc->log_level, MQVPN_LOG_WARN, "log_level");
    ASSERT_EQ_INT(lc->scheduler, MQVPN_SCHED_BACKUP_FEC, "scheduler map 2");
    ASSERT_EQ_INT(lc->cc, 1, "cc");
    ASSERT_EQ_INT(lc->reinjection, 1, "reinjection");
    ASSERT_EQ_INT(lc->reinj_srtt_factor_pct, 111, "reinj_srtt_factor_pct");
    ASSERT_EQ_INT(lc->reinj_hard_deadline_ms, 502, "reinj_hard_deadline_ms");
    ASSERT_EQ_INT(lc->reinj_deadline_lower_bound_ms, 21, "reinj_deadline_lower_bound_ms");
    ASSERT_EQ_INT(lc->redundant, 1, "redundant");
    ASSERT_EQ_INT(lc->redundant_dedup, 0, "redundant_dedup");
    ASSERT_EQ_INT(lc->n_redundant_ports, 1, "n_redundant_ports");
    ASSERT_EQ_INT(lc->redundant_ports[0], 4200, "redundant_ports[0]");
    ASSERT_EQ_INT(lc->init_max_path_id, 17, "init_max_path_id");
    ASSERT_EQ_INT(lc->bbr2_fast_convergence, 0, "bbr2_fast_convergence");
    ASSERT_EQ_INT(lc->bbr2_rttvar_compensation, 0, "bbr2_rttvar_compensation");
    ASSERT_EQ_INT(lc->tun_mtu, 1400, "tun_mtu");
    ASSERT_EQ_INT(lc->path_mtu, 1492, "path_mtu");
    ASSERT_EQ_INT(lc->pmtud, 1, "pmtud");
    ASSERT_EQ_INT(lc->reorder.mode, cfg.reorder.mode, "reorder.mode bridged");
    ASSERT_EQ_INT(lc->reorder.max_wait_ms, 33, "reorder.max_wait_ms bridged");
    ASSERT_EQ_INT(lc->hybrid.enabled, 1, "hybrid.enabled bridged");
    ASSERT_EQ_INT(lc->hybrid.tcp_max_flows, 77, "hybrid.tcp_max_flows bridged");
    ASSERT_EQ_INT(lc->recv_rate_limit, 123456, "recv_rate_limit");
    /* udp_gso stays at the library default (1) — the bridge must not touch
     * it even though cfg.udp_gso is 0 (Linux-only knob, set at call site). */
    ASSERT_EQ_INT(lc->udp_gso, 1, "udp_gso NOT bridged");

    mqvpn_config_free(lc);
}

/* Default/edge mappings: single path, interval fallback, NULL strings,
 * unknown scheduler, recv_rate_limit=0 left untouched. */
static void
test_defaults_and_fallbacks(void)
{
    mqvpn_client_cfg_t cfg;
    cfg_zero(&cfg);
    mqvpn_reorder_config_default(&cfg.reorder);
    mqvpn_hybrid_config_default(&cfg.hybrid);

    cfg.server_addr = "198.51.100.9";
    cfg.server_port = 443;
    cfg.n_paths = 1;    /* → multipath 0 */
    cfg.scheduler = 99; /* unknown → the setter refuses it */
    cfg.reconnect = 1;
    cfg.reconnect_interval = 0; /* → default 5 */

    mqvpn_config_t *lc = mqvpn_config_new();
    if (!lc) {
        g_fail++;
        fprintf(stderr, "FAIL: mqvpn_config_new\n");
        return;
    }
    uint64_t rrl_default = lc->recv_rate_limit;
    ASSERT_EQ_INT(mqvpn_platform_apply_client_config(lc, &cfg), MQVPN_ERR_INVALID_ARG,
                  "unknown scheduler: the bridge reports it");

    ASSERT_EQ_INT(lc->multipath, 0, "multipath (n_paths=1)");
    ASSERT_EQ_INT(lc->scheduler, MQVPN_SCHED_WLB, "unknown scheduler keeps the default");
    ASSERT_EQ_INT(lc->reconnect_interval_sec, 5, "reconnect interval default 5");
    ASSERT_EQ_INT(lc->tls_server_name[0], '\0', "tls_server_name NULL → unset");
    ASSERT_EQ_INT(lc->auth_key[0], '\0', "auth_key NULL → unset");
    ASSERT_EQ_INT(lc->recv_rate_limit, rrl_default, "recv_rate_limit 0 → untouched");

    /* remaining scheduler codepoints */
    cfg.scheduler = 1;
    ASSERT_EQ_INT(mqvpn_platform_apply_client_config(lc, &cfg), MQVPN_OK, "bridge rc");
    ASSERT_EQ_INT(lc->scheduler, MQVPN_SCHED_WLB, "scheduler map 1");
    cfg.scheduler = 3;
    ASSERT_EQ_INT(mqvpn_platform_apply_client_config(lc, &cfg), MQVPN_OK, "bridge rc");
    ASSERT_EQ_INT(lc->scheduler, MQVPN_SCHED_WLB_UDP_PIN, "scheduler map 3");
    cfg.scheduler = 0;
    ASSERT_EQ_INT(mqvpn_platform_apply_client_config(lc, &cfg), MQVPN_OK, "bridge rc");
    ASSERT_EQ_INT(lc->scheduler, MQVPN_SCHED_MINRTT, "scheduler map 0");

    mqvpn_config_free(lc);
}

static void
test_pin(void)
{
    static const char good[] = "I7FvtHlDziB1xdZGyn_LS3mEDKTQoCGvgGp4_4HRzvM";
    mqvpn_client_cfg_t cfg;
    cfg_zero(&cfg);
    cfg.server_addr = "203.0.113.7";
    cfg.server_port = 4433;
    cfg.scheduler = 1;
    mqvpn_config_t *lc = mqvpn_config_new();
    if (!lc) {
        g_fail++;
        return;
    }
    ASSERT_EQ_INT(mqvpn_platform_apply_client_config(lc, &cfg), MQVPN_OK, "pin NULL rc");
    ASSERT_EQ_INT(lc->has_server_pin, 0, "pin NULL: unpinned");

    cfg.server_pin = good;
    ASSERT_EQ_INT(mqvpn_platform_apply_client_config(lc, &cfg), MQVPN_OK, "pin good rc");
    ASSERT_EQ_INT(lc->has_server_pin, 1, "pin good stored");
    mqvpn_config_free(lc);

    lc = mqvpn_config_new();
    cfg.server_pin = "abc";
    ASSERT_EQ_INT(mqvpn_platform_apply_client_config(lc, &cfg), MQVPN_ERR_INVALID_ARG,
                  "pin bad rc");
    ASSERT_EQ_INT(lc->has_server_pin, 0, "pin bad: not stored");
    mqvpn_config_free(lc);
}

/* Every checked setter: one value the library refuses must come back as an
 * error, so a setter dropped from the bridge's checks fails here. */
static void
test_each_refusal_reported(void)
{
    for (int i = 0;; i++) {
        mqvpn_client_cfg_t cfg;
        cfg_zero(&cfg);
        cfg.server_addr = "203.0.113.7";
        cfg.server_port = 4433;
        cfg.scheduler = 1;
        const char *what;
        switch (i) {
        case 0: what = "cc", cfg.cc = 99; break;
        case 1: what = "reinjection", cfg.reinjection = 99; break;
        case 2: what = "reinj deadline", cfg.reinj_hard_deadline_ms = 0; break;
        case 3: what = "init_max_path_id", cfg.init_max_path_id = 100000; break;
        case 4: what = "tun_mtu", cfg.tun_mtu = 100; break;
        case 5: what = "path_mtu", cfg.path_mtu = 100; break;
        case 6: what = "recv_rate_limit", cfg.recv_rate_limit = UINT64_MAX; break;
        case 7:
            what = "redundant ports", cfg.redundant = 1, cfg.n_redundant_ports = 1;
            break;
        default: return;
        }
        mqvpn_config_t *lc = mqvpn_config_new();
        ASSERT_EQ_INT(mqvpn_platform_apply_client_config(lc, &cfg) != MQVPN_OK, 1, what);
        mqvpn_config_free(lc);
    }
}

/* ---- server bridge ---- */

/* A zeroed server cfg with the values main.c always fills. */
static void
scfg_zero(mqvpn_server_cfg_t *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->listen_addr = "0.0.0.0";
    cfg->listen_port = 443;
    cfg->subnet = "10.0.0.0/24";
    cfg->scheduler = 1;
    cfg->max_clients = MQVPN_MAX_CLIENTS_DEFAULT;
    cfg->reinj_srtt_factor_pct = MQVPN_REINJ_SRTT_FACTOR_PCT_DEFAULT;
    cfg->reinj_hard_deadline_ms = MQVPN_REINJ_HARD_DEADLINE_MS_DEFAULT;
    cfg->reinj_deadline_lower_bound_ms = MQVPN_REINJ_DEADLINE_LOWER_BOUND_MS_DEFAULT;
    mqvpn_reorder_config_default(&cfg->reorder);
    mqvpn_hybrid_config_default(&cfg->hybrid);
}

static void
test_server_all_fields_forwarded(void)
{
    static const mqvpn_user_spec_t users[] = {
        {.name = "alice", .key = "ka", .ip = ""},
        {.name = "bob",
         .key = "kb",
         .ip = "10.0.0.9",
         .n_routes = 2,
         .routes = {"192.168.10.0/24", "172.16.5.9/32"}},
    };
    mqvpn_server_cfg_t cfg;
    scfg_zero(&cfg);
    cfg.listen_addr = "192.0.2.1";
    cfg.listen_port = 8443;
    cfg.subnet = "10.9.0.0/24";
    cfg.subnet6 = "fd00:9::/112";
    cfg.cert_file = "/c.pem";
    cfg.key_file = "/k.pem";
    cfg.auth_key = "psk";
    cfg.users = users;
    cfg.n_users = 2;
    cfg.max_clients = 7;
    cfg.scheduler = 0; /* minrtt */
    cfg.allow_client_scheduler = 1;
    cfg.cc = 1;
    cfg.reinjection = 1;
    cfg.reinj_srtt_factor_pct = 111;
    cfg.reinj_hard_deadline_ms = 502;
    cfg.reinj_deadline_lower_bound_ms = 21;
    cfg.redundant_dedup = 0; /* library default is 1 */
    cfg.init_max_path_id = 17;
    cfg.bbr2_fast_convergence = 0;    /* library default is 1 */
    cfg.bbr2_rttvar_compensation = 0; /* library default is 1 */
    cfg.tun_mtu = 1400;
    cfg.path_mtu = 1492;
    cfg.pmtud = 1;
    cfg.reorder.max_wait_ms = 33; /* spot-check: apply_reorder ran */
    cfg.hybrid.enabled = 1;       /* spot-check: apply_hybrid ran */
    cfg.hybrid.tcp_max_flows = 77;
    cfg.log_level = (int)MQVPN_LOG_WARN;
    cfg.udp_gso = 0; /* platform-only knob: must NOT be bridged */

    mqvpn_config_t *lc = mqvpn_config_new();
    if (!lc) {
        g_fail++;
        fprintf(stderr, "FAIL: mqvpn_config_new\n");
        return;
    }
    ASSERT_EQ_INT(mqvpn_platform_apply_server_config(lc, &cfg), MQVPN_OK,
                  "server bridge rc");

    ASSERT_EQ_STR(lc->listen_addr, "192.0.2.1", "listen_addr");
    ASSERT_EQ_INT(lc->listen_port, 8443, "listen_port");
    ASSERT_EQ_STR(lc->subnet, "10.9.0.0/24", "subnet");
    ASSERT_EQ_STR(lc->subnet6, "fd00:9::/112", "subnet6");
    ASSERT_EQ_STR(lc->tls_cert, "/c.pem", "tls_cert");
    ASSERT_EQ_STR(lc->tls_key, "/k.pem", "tls_key");
    ASSERT_EQ_STR(lc->auth_key, "psk", "server auth_key");
    ASSERT_EQ_INT(lc->n_users, 2, "n_users");
    ASSERT_EQ_STR(lc->users[0].name, "alice", "users[0].name");
    ASSERT_EQ_STR(lc->users[0].key, "ka", "users[0].key");
    ASSERT_EQ_INT(lc->users[0].ip4, 0, "users[0] from the pool");
    ASSERT_EQ_STR(lc->users[1].name, "bob", "users[1].name");
    ASSERT_EQ_INT(lc->users[1].ip4 != 0, 1, "users[1] fixed IP");
    static const uint8_t net0[4] = {192, 168, 10, 0}, net1[4] = {172, 16, 5, 9};
    ASSERT_EQ_INT(lc->users[0].n_routes, 0, "users[0] has no routes");
    ASSERT_EQ_INT(lc->users[1].n_routes, 2, "users[1].n_routes");
    ASSERT_EQ_INT(memcmp(lc->users[1].routes[0].addr, net0, 4), 0, "route 0 net");
    ASSERT_EQ_INT(lc->users[1].routes[0].prefix, 24, "route 0 length");
    ASSERT_EQ_INT(memcmp(lc->users[1].routes[1].addr, net1, 4), 0, "route 1 net");
    ASSERT_EQ_INT(lc->users[1].routes[1].prefix, 32, "route 1 length");
    ASSERT_EQ_INT(lc->max_clients, 7, "max_clients");
    ASSERT_EQ_INT(lc->scheduler, MQVPN_SCHED_MINRTT, "server scheduler");
    ASSERT_EQ_INT(lc->allow_client_scheduler, 1, "allow_client_scheduler");
    ASSERT_EQ_INT(lc->cc, 1, "server cc");
    ASSERT_EQ_INT(lc->reinjection, 1, "server reinjection");
    ASSERT_EQ_INT(lc->reinj_srtt_factor_pct, 111, "server reinj_srtt_factor_pct");
    ASSERT_EQ_INT(lc->reinj_hard_deadline_ms, 502, "server reinj_hard_deadline_ms");
    ASSERT_EQ_INT(lc->reinj_deadline_lower_bound_ms, 21,
                  "server reinj_deadline_lower_bound_ms");
    ASSERT_EQ_INT(lc->redundant_dedup, 0, "server redundant_dedup");
    ASSERT_EQ_INT(lc->init_max_path_id, 17, "server init_max_path_id");
    ASSERT_EQ_INT(lc->bbr2_fast_convergence, 0, "server bbr2_fast_convergence");
    ASSERT_EQ_INT(lc->bbr2_rttvar_compensation, 0, "server bbr2_rttvar_compensation");
    ASSERT_EQ_INT(lc->tun_mtu, 1400, "server tun_mtu");
    ASSERT_EQ_INT(lc->path_mtu, 1492, "server path_mtu");
    ASSERT_EQ_INT(lc->pmtud, 1, "server pmtud");
    ASSERT_EQ_INT(lc->reorder.max_wait_ms, 33, "server reorder bridged");
    ASSERT_EQ_INT(lc->hybrid.enabled, 1, "server hybrid.enabled bridged");
    ASSERT_EQ_INT(lc->hybrid.tcp_max_flows, 77, "server hybrid.tcp_max_flows bridged");
    ASSERT_EQ_INT(lc->log_level, MQVPN_LOG_WARN, "server log_level");
    ASSERT_EQ_INT(lc->udp_gso, 1, "server udp_gso NOT bridged");
    mqvpn_config_free(lc);

    /* NULL optional strings leave the library defaults. */
    scfg_zero(&cfg);
    lc = mqvpn_config_new();
    ASSERT_EQ_INT(mqvpn_platform_apply_server_config(lc, &cfg), MQVPN_OK,
                  "server bridge rc (NULLs)");
    ASSERT_EQ_INT(lc->subnet6[0], '\0', "subnet6 NULL → unset");
    ASSERT_EQ_INT(lc->tls_cert[0], '\0', "cert NULL → unset");
    ASSERT_EQ_INT(lc->auth_key[0], '\0', "server auth_key NULL → unset");
    ASSERT_EQ_INT(lc->n_users, 0, "no users");
    mqvpn_config_free(lc);
}

static char g_last_err[256];

static void
capture_sink(mqvpn_log_level_t level, const char *msg, void *ctx)
{
    (void)ctx;
    if (level == MQVPN_LOG_ERROR) snprintf(g_last_err, sizeof(g_last_err), "%s", msg);
}

/* One refused value per checked setter: the bridge fails and its error line
 * names the setting. */
static void
test_server_each_refusal_reported(void)
{
    static const mqvpn_user_spec_t bad_user[] = {{.name = "a\"b", .key = "k", .ip = ""}};
    static const mqvpn_user_spec_t bad_route[] = {
        {.name = "bob", .key = "k", .n_routes = 1, .routes = {"192.168.10.1/24"}}};
    mqvpn_log_fn old_fn;
    void *old_ctx;
    mqvpn_log_swap_sink(capture_sink, NULL, &old_fn, &old_ctx);
    for (int i = 0;; i++) {
        mqvpn_server_cfg_t cfg;
        scfg_zero(&cfg);
        const char *expect;
        switch (i) {
        case 0: expect = "invalid listen address;", cfg.listen_addr = NULL; break;
        case 1: expect = "invalid subnet;", cfg.subnet = NULL; break;
        case 2:
            expect = "invalid user 'a\"b'", cfg.users = bad_user, cfg.n_users = 1;
            break;
        case 3: expect = "invalid max_clients;", cfg.max_clients = 0; break;
        case 4: expect = "invalid scheduler;", cfg.scheduler = 99; break;
        case 5: expect = "invalid congestion control;", cfg.cc = 99; break;
        case 6: expect = "invalid reinjection;", cfg.reinjection = 99; break;
        case 7:
            expect = "invalid reinjection deadline settings;",
            cfg.reinj_hard_deadline_ms = 0;
            break;
        case 8:
            expect = "invalid init_max_path_id;", cfg.init_max_path_id = 100000;
            break;
        case 9: expect = "invalid TUN MTU;", cfg.tun_mtu = 100; break;
        case 10: expect = "invalid path MTU;", cfg.path_mtu = 100; break;
        case 11:
            expect = "invalid UserRoutes '192.168.10.1/24' for user 'bob' (IPv4 prefix "
                     "/0-/32 without host bits, not 0.0.0.0/32)",
            cfg.users = bad_route, cfg.n_users = 1;
            break;
        default: mqvpn_log_swap_sink(old_fn, old_ctx, NULL, NULL); return;
        }
        g_last_err[0] = '\0';
        mqvpn_config_t *lc = mqvpn_config_new();
        ASSERT_EQ_INT(mqvpn_platform_apply_server_config(lc, &cfg) != MQVPN_OK, 1,
                      expect);
        if (strstr(g_last_err, expect)) {
            g_pass++;
        } else {
            g_fail++;
            fprintf(stderr, "FAIL [error line names it]: want \"%s\", got \"%s\"\n",
                    expect, g_last_err);
        }
        mqvpn_config_free(lc);
    }
}

int
main(void)
{
    test_all_fields_forwarded();
    test_defaults_and_fallbacks();
    test_pin();
    test_each_refusal_reported();
    test_server_all_fields_forwarded();
    test_server_each_refusal_reported();
    printf("test_config_bridge: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
