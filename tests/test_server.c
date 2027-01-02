// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * test_server.c - libmqvpn server API tests: lifecycle, transport install,
 * and in-process client/server loopback sessions.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <limits.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <poll.h>
#include <time.h>

#include "fake_transport.h"
#include "libmqvpn.h"
#include "mqvpn_bind_posix.h"
#include "mqvpn_internal.h"
#include "mqvpn_server_internal.h"
#include "mqvpn_conn_settings.h"
#include "dgram_ctx.h"
#include <xquic/xquic.h>

/* Test infrastructure */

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

#define ASSERT_NE(a, b)                                                                \
    do {                                                                               \
        if ((a) == (b)) {                                                              \
            printf("FAIL\n    %s:%d: %s == %s (unexpected)\n", __FILE__, __LINE__, #a, \
                   #b);                                                                \
            exit(1);                                                                   \
        }                                                                              \
    } while (0)

#define ASSERT_NULL(a)                                                           \
    do {                                                                         \
        if ((a) != NULL) {                                                       \
            printf("FAIL\n    %s:%d: %s is not NULL\n", __FILE__, __LINE__, #a); \
            exit(1);                                                             \
        }                                                                        \
    } while (0)

#define ASSERT_NOT_NULL(a)                                                   \
    do {                                                                     \
        if ((a) == NULL) {                                                   \
            printf("FAIL\n    %s:%d: %s is NULL\n", __FILE__, __LINE__, #a); \
            exit(1);                                                         \
        }                                                                    \
    } while (0)

/* Mock callback state */

static int g_tun_output_called = 0;
static size_t g_tun_output_len;
static uint8_t g_tun_output_pkt[64]; /* start of the last packet */
static int g_tunnel_config_ready_called = 0;
static mqvpn_tunnel_info_t g_last_tunnel_info;
static int g_log_called = 0;
static int g_mtu_warning_called = 0;

static void
mock_tun_output(const uint8_t *pkt, size_t len, void *user_ctx)
{
    (void)user_ctx;
    g_tun_output_called++;
    g_tun_output_len = len;
    memcpy(g_tun_output_pkt, pkt,
           len < sizeof(g_tun_output_pkt) ? len : sizeof(g_tun_output_pkt));
}

static void
mock_tunnel_config_ready(const mqvpn_tunnel_info_t *info, void *user_ctx)
{
    (void)user_ctx;
    g_tunnel_config_ready_called++;
    if (info) memcpy(&g_last_tunnel_info, info, sizeof(g_last_tunnel_info));
}

static void
mock_log(mqvpn_log_level_t level, const char *msg, void *user_ctx)
{
    (void)user_ctx;
    if (level == MQVPN_LOG_WARN && strstr(msg, "exceeds available inner MTU"))
        g_mtu_warning_called++;
    g_log_called++;
}

static void
reset_mocks(void)
{
    g_tun_output_called = 0;
    g_tunnel_config_ready_called = 0;
    memset(&g_last_tunnel_info, 0, sizeof(g_last_tunnel_info));
    g_log_called = 0;
    g_mtu_warning_called = 0;
}

/* Helper: create a valid server config */

static mqvpn_config_t *
make_server_config(void)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    if (!cfg) return NULL;
    mqvpn_config_set_listen(cfg, "0.0.0.0", 443);
    mqvpn_config_set_subnet(cfg, "10.0.0.0/24");
    mqvpn_config_set_tls_cert(cfg, TEST_CERT_FILE, TEST_KEY_FILE);
    mqvpn_config_set_log_level(cfg, MQVPN_LOG_ERROR);
    return cfg;
}

/* server_new tests */

TEST(server_new_null_config)
{
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;
    mqvpn_server_t *s = mqvpn_server_new(NULL, &cbs, NULL);
    ASSERT_NULL(s);
}

TEST(server_new_null_callbacks)
{
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_server_t *s = mqvpn_server_new(cfg, NULL, NULL);
    ASSERT_NULL(s);
    mqvpn_config_free(cfg);
}

TEST(server_new_bad_abi)
{
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.abi_version = 999;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;
    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    ASSERT_NULL(s);
    mqvpn_config_free(cfg);
}

TEST(server_new_missing_tun_output)
{
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;
    /* tun_output = NULL */
    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    ASSERT_NULL(s);
    mqvpn_config_free(cfg);
}

TEST(server_new_missing_tunnel_config_ready)
{
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    /* tunnel_config_ready = NULL */
    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    ASSERT_NULL(s);
    mqvpn_config_free(cfg);
}

TEST(server_new_destroy)
{
    reset_mocks();
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;
    cbs.log = mock_log;

    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    ASSERT_NOT_NULL(s);
    mqvpn_config_free(cfg);

    mqvpn_server_destroy(s);
}

TEST(server_destroy_null)
{
    /* Must not crash */
    mqvpn_server_destroy(NULL);
}

TEST(server_user_name_length)
{
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;
    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    ASSERT_NOT_NULL(s);
    mqvpn_config_free(cfg);

    char name[65], names[2][64];
    memset(name, 'n', sizeof(name) - 1);
    name[63] = '\0';
    ASSERT_EQ(mqvpn_server_add_user(s, name, "original"), MQVPN_OK);
    ASSERT_EQ(mqvpn_server_add_user(s, name, "updated"), MQVPN_OK);
    ASSERT_EQ(mqvpn_server_list_users(s, names, 2), 1);
    ASSERT_EQ(strcmp(names[0], name), 0);

    name[63] = 'n';
    name[64] = '\0';
    ASSERT_EQ(mqvpn_server_add_user(s, name, "other"), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_server_list_users(s, names, 2), 1);
    name[63] = '\0';
    ASSERT_EQ(strcmp(names[0], name), 0);

    mqvpn_server_destroy(s);
}

/* The server announces the BBR2 flag set it handed xquic, read back from the
 * built settings, so the line proves the config -> conn-settings input
 * wiring on this endpoint. Same text as the client's line. */
static int g_bbr2_lines = 0;
static char g_bbr2_line[160];

static void
bbr2_flags_log(mqvpn_log_level_t level, const char *msg, void *user_ctx)
{
    (void)user_ctx;
    const char *p = strstr(msg, "bbr2 flags: ");
    if (!p || level != MQVPN_LOG_INFO) return;
    g_bbr2_lines++;
    snprintf(g_bbr2_line, sizeof(g_bbr2_line), "%s", p);
}

static int
server_bbr2_flags_logged_for(int fast_convergence, int rttvar_compensation,
                             const char *want)
{
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_config_set_log_level(cfg, MQVPN_LOG_INFO);
    if (fast_convergence >= 0)
        mqvpn_config_set_bbr2_fast_convergence(cfg, fast_convergence);
    if (rttvar_compensation >= 0)
        mqvpn_config_set_bbr2_rttvar_compensation(cfg, rttvar_compensation);
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;
    cbs.log = bbr2_flags_log;

    g_bbr2_lines = 0;
    g_bbr2_line[0] = '\0';
    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    if (!s) return 0;
    int ok = g_bbr2_lines == 1 && strcmp(g_bbr2_line, want) == 0;
    if (!ok)
        fprintf(stderr, "    bbr2 flags: lines=%d got='%s' want='%s'\n", g_bbr2_lines,
                g_bbr2_line, want);
    mqvpn_server_destroy(s);
    return ok;
}

TEST(server_logs_bbr2_flags)
{
    ASSERT_EQ(server_bbr2_flags_logged_for(
                  -1, -1, "bbr2 flags: fast_convergence=on rttvar_compensation=on"),
              1);
    ASSERT_EQ(server_bbr2_flags_logged_for(
                  0, -1, "bbr2 flags: fast_convergence=off rttvar_compensation=on"),
              1);
    ASSERT_EQ(server_bbr2_flags_logged_for(
                  -1, 0, "bbr2 flags: fast_convergence=on rttvar_compensation=off"),
              1);
    ASSERT_EQ(server_bbr2_flags_logged_for(
                  0, 0, "bbr2 flags: fast_convergence=off rttvar_compensation=off"),
              1);
}

TEST(server_egress_fd_budget)
{
    reset_mocks();
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;
    cbs.log = mock_log;

    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    ASSERT_NOT_NULL(s);
    mqvpn_config_free(cfg);

    int budget = mqvpn_server_egress_fd_budget(s);
    ASSERT_EQ(budget > 0, 1);
    ASSERT_EQ(budget <= MQVPN_TCP_MAX_GLOBAL_FLOWS_DEFAULT, 1);

    /* NULL server → <= 0 (treat as tcp_egress disabled) */
    ASSERT_EQ(mqvpn_server_egress_fd_budget(NULL) <= 0, 1);

    mqvpn_server_destroy(s);
}

/* Lifecycle tests */

TEST(server_lifecycle)
{
    reset_mocks();
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;
    cbs.log = mock_log;

    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    ASSERT_NOT_NULL(s);
    mqvpn_config_free(cfg);

    /* start() should trigger tunnel_config_ready */
    ASSERT_EQ(g_tunnel_config_ready_called, 0);
    ASSERT_EQ(mqvpn_server_start(s), MQVPN_OK);
    ASSERT_EQ(g_tunnel_config_ready_called, 1);

    /* Verify tunnel info: server gets .1 address in 10.0.0.0/24 */
    ASSERT_EQ(g_last_tunnel_info.assigned_ip[0], 10);
    ASSERT_EQ(g_last_tunnel_info.assigned_ip[1], 0);
    ASSERT_EQ(g_last_tunnel_info.assigned_ip[2], 0);
    ASSERT_EQ(g_last_tunnel_info.assigned_ip[3], 1);
    ASSERT_EQ(g_last_tunnel_info.mtu, 1382);

    /* tick() should succeed */
    ASSERT_EQ(mqvpn_server_tick(s), MQVPN_OK);

    /* get_interest() should return valid values */
    mqvpn_interest_t interest;
    ASSERT_EQ(mqvpn_server_get_interest(s, &interest), MQVPN_OK);
    ASSERT_EQ(interest.next_timer_ms, 1000); /* no connection, no 1 ms wake-ups */
    ASSERT_EQ(interest.tun_readable, 1);

    /* get_stats() should work */
    mqvpn_stats_t stats;
    ASSERT_EQ(mqvpn_server_get_stats(s, &stats), MQVPN_OK);
    ASSERT_EQ(stats.bytes_tx, 0);
    ASSERT_EQ(stats.bytes_rx, 0);

    /* stop and destroy */
    ASSERT_EQ(mqvpn_server_stop(s), MQVPN_OK);
    mqvpn_server_destroy(s);
}

TEST(server_lifecycle_with_tun_mtu)
{
    reset_mocks();
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_config_set_tun_mtu(cfg, 1350);

    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;
    cbs.log = mock_log;

    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    ASSERT_NOT_NULL(s);
    mqvpn_config_free(cfg);

    ASSERT_EQ(mqvpn_server_start(s), MQVPN_OK);
    ASSERT_EQ(g_last_tunnel_info.mtu, 1350);

    mqvpn_server_stop(s);
    mqvpn_server_destroy(s);
}

TEST(server_lifecycle_with_path_mtu)
{
    reset_mocks();
    mqvpn_config_t *cfg = make_server_config();
    ASSERT_EQ(mqvpn_config_set_path_mtu(cfg, 1500), MQVPN_OK);

    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;
    cbs.log = mock_log;

    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    ASSERT_NOT_NULL(s);
    mqvpn_config_free(cfg);

    ASSERT_EQ(mqvpn_server_start(s), MQVPN_OK);
    ASSERT_EQ(g_last_tunnel_info.mtu, 1418);

    mqvpn_server_stop(s);
    mqvpn_server_destroy(s);
}

TEST(server_path_mtu_warning)
{
    const int mtus[] = {0, 1300, 1418, 1500};
    for (size_t i = 0; i < sizeof(mtus) / sizeof(mtus[0]); i++) {
        reset_mocks();
        mqvpn_config_t *cfg = make_server_config();
        ASSERT_EQ(mqvpn_config_set_path_mtu(cfg, 1500), MQVPN_OK);
        ASSERT_EQ(mqvpn_config_set_tun_mtu(cfg, mtus[i]), MQVPN_OK);
        ASSERT_EQ(mqvpn_config_set_log_level(cfg, MQVPN_LOG_WARN), MQVPN_OK);
        mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
        cbs.tun_output = mock_tun_output;
        cbs.tunnel_config_ready = mock_tunnel_config_ready;
        cbs.log = mock_log;
        mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
        ASSERT_NOT_NULL(s);
        mqvpn_config_free(cfg);
        ASSERT_EQ(mqvpn_server_start(s), MQVPN_OK);
        ASSERT_EQ(g_mtu_warning_called, mtus[i] > 1418);
        ASSERT_EQ(g_last_tunnel_info.mtu, mtus[i] ? mtus[i] : 1418);
        mqvpn_server_destroy(s);
    }
}

TEST(server_lifecycle_path_mtu_v6_minimum)
{
    static const struct {
        int path_mtu, v6, tun_mtu, reorder, result;
    } cases[] = {
        {1280, 0, 0, 0, MQVPN_OK},
        {1280, 1, 0, 0, MQVPN_ERR_INVALID_ARG},
        {1280, 1, 1500, 0, MQVPN_ERR_INVALID_ARG},
        {1377, 1, 0, 0, MQVPN_ERR_INVALID_ARG},
        {1378, 1, 0, 0, MQVPN_OK},
        {1378 + MQVPN_REORDER_HDR_LEN - 1, 1, 0, 1, MQVPN_ERR_INVALID_ARG},
        {1378 + MQVPN_REORDER_HDR_LEN, 1, 0, 1, MQVPN_OK},
        {0, 1, 0, 0, MQVPN_OK},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        reset_mocks();
        mqvpn_config_t *cfg = make_server_config();
        ASSERT_EQ(mqvpn_config_set_path_mtu(cfg, cases[i].path_mtu), MQVPN_OK);
        ASSERT_EQ(mqvpn_config_set_tun_mtu(cfg, cases[i].tun_mtu), MQVPN_OK);
        if (cases[i].v6) ASSERT_EQ(mqvpn_config_set_subnet6(cfg, "fd00::/112"), MQVPN_OK);
        if (cases[i].reorder)
            ASSERT_EQ(mqvpn_config_set_reorder_enabled(cfg, MQVPN_REORDER_ON), MQVPN_OK);
        mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
        cbs.tun_output = mock_tun_output;
        cbs.tunnel_config_ready = mock_tunnel_config_ready;
        cbs.log = mock_log;
        mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
        ASSERT_NOT_NULL(s);
        mqvpn_config_free(cfg);
        ASSERT_EQ(mqvpn_server_start(s), cases[i].result);
        ASSERT_EQ(g_tunnel_config_ready_called, cases[i].result == MQVPN_OK);
        if (cases[i].result != MQVPN_OK) {
            ASSERT_EQ(mqvpn_server_start(s), MQVPN_ERR_INVALID_ARG);
            ASSERT_EQ(g_tunnel_config_ready_called, 0);
        } else if (!cases[i].v6) {
            ASSERT_EQ(g_last_tunnel_info.mtu, 1182);
        }
        mqvpn_server_destroy(s);
    }
}

TEST(server_lifecycle_with_v6)
{
    reset_mocks();
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_config_set_subnet6(cfg, "fd00::/112");

    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;
    cbs.log = mock_log;

    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    ASSERT_NOT_NULL(s);
    mqvpn_config_free(cfg);

    ASSERT_EQ(mqvpn_server_start(s), MQVPN_OK);
    ASSERT_EQ(g_tunnel_config_ready_called, 1);
    ASSERT_EQ(g_last_tunnel_info.has_v6, 1);

    mqvpn_server_destroy(s);
}

TEST(server_double_start)
{
    reset_mocks();
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;

    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);

    ASSERT_EQ(mqvpn_server_start(s), MQVPN_OK);
    /* Second start should fail */
    ASSERT_EQ(mqvpn_server_start(s), MQVPN_ERR_INVALID_ARG);

    mqvpn_server_destroy(s);
}

/* set_transport tests */

TEST(server_set_transport_args)
{
    reset_mocks();
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;

    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);

    struct sockaddr_in laddr = {.sin_family = AF_INET};
    static fake_transport_t t; /* ~130 KB: keep it off the ASan stack */
    fake_transport_init(&t);
    ASSERT_EQ(mqvpn_server_set_transport(s, fake_server_ops(), &t,
                                         (struct sockaddr *)&laddr, sizeof(laddr)),
              MQVPN_OK);
    /* Argument validation runs before the state check, so a bad argument is
     * INVALID_ARG even once a transport is installed. */
    ASSERT_EQ(mqvpn_server_set_transport(NULL, fake_server_ops(), &t, NULL, 0),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_server_set_transport(s, NULL, &t, NULL, 0), MQVPN_ERR_INVALID_ARG);
    /* An oversized local_addrlen is rejected, not clamped — but only when a
     * local_addr actually accompanies it (a length passed with a NULL
     * address is ignored, as it always was). */
    static fake_transport_t t2;
    fake_transport_init(&t2);
    const socklen_t too_long = (socklen_t)(sizeof(struct sockaddr_storage) + 1);
    /* A full-size object, not the 16-byte laddr above: were the length ever
     * clamped instead of rejected, the copy would then stay inside this object
     * and the test would still fail cleanly in a build without ASan. */
    struct sockaddr_storage big;
    memset(&big, 0, sizeof(big));
    big.ss_family = AF_INET;
    ASSERT_EQ(mqvpn_server_set_transport(s, fake_server_ops(), &t2,
                                         (struct sockaddr *)&big, too_long),
              MQVPN_ERR_INVALID_ARG);
    /* ...and the other half of that rule: the same length with a NULL address
     * is ignored, so this reaches the state check and is refused for being a
     * second install, not for its arguments. */
    ASSERT_EQ(mqvpn_server_set_transport(s, fake_server_ops(), &t2, NULL, too_long),
              MQVPN_ERR_INVALID_STATE);
    /* struct_size must cover `send`: a table declared shorter than that is
     * rejected before any field past the size is read. */
    mqvpn_server_transport_ops_t short_ops = *fake_server_ops();
    short_ops.struct_size = (uint32_t)offsetof(mqvpn_server_transport_ops_t, send);
    ASSERT_EQ(mqvpn_server_set_transport(s, &short_ops, &t2, NULL, 0),
              MQVPN_ERR_INVALID_ARG);

    mqvpn_server_destroy(s);
    /* Both refusals left the installed transport alone and never touched the
     * offered ctx: destroy finalises the first install and only that one. */
    ASSERT_EQ(t.release_calls, 1u);
    ASSERT_EQ(t2.release_calls, 0u);
}

/* The fake transport covers the install-time contract only. Per-connection
 * scopes need a real handshake: see tests/test_server_double_connectip.c and
 * server_reconnect_manual_connect. */

TEST(server_get_stats_failure_reports_zero)
{
    reset_mocks();
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;
    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    static fake_transport_t t;
    fake_transport_init(&t);
    t.sends_accepted = 9;
    t.datagrams_accepted = 7;
    ASSERT_EQ(mqvpn_server_set_transport(s, fake_server_ops(), &t, NULL, 0), MQVPN_OK);
    mqvpn_stats_t st;
    ASSERT_EQ(mqvpn_server_get_stats(s, &st), MQVPN_OK);
    ASSERT_EQ(st.udp_tx_sends, 9u);
    ASSERT_EQ(st.udp_tx_datagrams, 7u);
    /* The fake scribbles 12345 into BOTH fields before failing, so each one
     * has to be asserted: a core that dropped one field and consumed the
     * other would otherwise pass. */
    t.stats_rc = MQVPN_ERR_ENGINE;
    ASSERT_EQ(mqvpn_server_get_stats(s, &st), MQVPN_OK);
    ASSERT_EQ(st.udp_tx_sends, 0u); /* failure contributes zero, never the scribble */
    ASSERT_EQ(st.udp_tx_datagrams, 0u);
    mqvpn_server_destroy(s);
}

TEST(server_start_without_transport_is_legal)
{
    reset_mocks();
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;
    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    ASSERT_EQ(mqvpn_server_start(s), MQVPN_OK);
    static fake_transport_t t;
    fake_transport_init(&t);
    /* after start: refused */
    ASSERT_EQ(mqvpn_server_set_transport(s, fake_server_ops(), &t, NULL, 0),
              MQVPN_ERR_INVALID_STATE);
    /* A send with no transport installed must not crash: an unroutable
     * short-header datagram (>= 23 bytes) draws a stateless reset, the one
     * send that needs no connection, and svr_do_send must skip the NULL
     * ops.send. */
    struct sockaddr_in from;
    memset(&from, 0, sizeof(from));
    from.sin_family = AF_INET;
    from.sin_port = htons(12345);
    from.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    uint8_t junk[64];
    for (size_t i = 0; i < sizeof(junk); i++)
        junk[i] = (uint8_t)(0x40 + i);
    junk[0] = 0x40; /* short header: not parsed as an Initial */
    mqvpn_server_on_socket_recv(s, junk, sizeof(junk), (struct sockaddr *)&from,
                                sizeof(from));
    mqvpn_server_tick(s);
    mqvpn_server_destroy(s);
    ASSERT_EQ(t.release_calls, 0u);
}

/* Query function null-safety tests */

TEST(server_get_stats_null)
{
    mqvpn_stats_t stats;
    ASSERT_EQ(mqvpn_server_get_stats(NULL, &stats), MQVPN_ERR_INVALID_ARG);
}

TEST(server_get_interest_null)
{
    mqvpn_interest_t interest;
    ASSERT_EQ(mqvpn_server_get_interest(NULL, &interest), MQVPN_ERR_INVALID_ARG);
}

TEST(server_tick_null)
{
    ASSERT_EQ(mqvpn_server_tick(NULL), MQVPN_ERR_INVALID_ARG);
}

TEST(server_on_tun_packet_null)
{
    uint8_t pkt[20] = {0x45};
    ASSERT_EQ(mqvpn_server_on_tun_packet(NULL, pkt, 20), MQVPN_ERR_INVALID_ARG);
}

TEST(server_on_socket_recv_null)
{
    uint8_t pkt[20];
    struct sockaddr_in addr = {.sin_family = AF_INET};
    ASSERT_EQ(mqvpn_server_on_socket_recv(NULL, pkt, 20, (struct sockaddr *)&addr,
                                          sizeof(addr)),
              MQVPN_ERR_INVALID_ARG);
}

/* reorder stats getter */

TEST(server_get_reorder_stats_null)
{
    mqvpn_reorder_stats_t rs;
    /* NULL server and NULL out both map to the -1 caller-bug sentinel. */
    ASSERT_EQ(mqvpn_server_get_reorder_stats(NULL, &rs), -1);

    mqvpn_config_t *cfg = make_server_config();
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;
    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    ASSERT_NOT_NULL(s);
    ASSERT_EQ(mqvpn_server_get_reorder_stats(s, NULL), -1);
    mqvpn_server_destroy(s);
}

TEST(server_get_reorder_stats_no_conns)
{
    /* A live server with no connection (so no reorder_rx engine) sums to
     * all-zero and returns 0: the empty-sum contract the control API relies
     * on. Non-zero counts are covered by tests/test_reorder_rx.c and
     * tests/test_e2e_reorder.sh. */
    reset_mocks();
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;
    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    ASSERT_NOT_NULL(s);
    ASSERT_EQ(mqvpn_server_start(s), MQVPN_OK);

    /* Pre-dirty the struct to confirm the getter zero-inits before summing. */
    mqvpn_reorder_stats_t rs;
    memset(&rs, 0xAB, sizeof(rs));
    ASSERT_EQ(mqvpn_server_get_reorder_stats(s, &rs), 0);
    ASSERT_EQ((long long)rs.gap_count, 0);
    ASSERT_EQ((long long)rs.gap_filled_count, 0);
    ASSERT_EQ((long long)rs.gap_timeout_count, 0);
    ASSERT_EQ((long long)rs.ack_demote_count, 0);
    ASSERT_EQ((long long)rs.delivered_count, 0);
    ASSERT_EQ((long long)rs.too_late_drop_count, 0);
    ASSERT_EQ((long long)rs.duplicate_drop_count, 0);
    ASSERT_EQ((long long)rs.pool_drop_count, 0);
    /* residence histogram + max are part of the snapshot too: confirm the getter
     * zero-inits the tail fields (0xAB pre-dirty above must not survive). */
    ASSERT_EQ((long long)rs.residence_bucket[0], 0);
    ASSERT_EQ((long long)rs.residence_bucket[MQVPN_REORDER_LAT_BUCKETS - 1], 0);
    ASSERT_EQ((long long)rs.residence_max_us, 0);

    mqvpn_server_destroy(s);
}

/* on_tun_packet with no sessions */

TEST(server_on_tun_packet_no_sessions)
{
    reset_mocks();
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;

    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    mqvpn_server_start(s);

    /* With no sessions, on_tun_packet should return OK (early return, no ICMP) */
    uint8_t pkt[40];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = 0x45; /* IPv4 */
    ASSERT_EQ(mqvpn_server_on_tun_packet(s, pkt, 40), MQVPN_OK);

    mqvpn_server_destroy(s);
}

/* test_server_session: session lifecycle callbacks */

static int g_client_connected_called = 0;
static uint32_t g_last_session_id = 0;
static int g_client_disconnected_called = 0;
static uint32_t g_last_disconnected_session_id = 0;

/* Ordered record of server-side session events: 'C' connected, 'D' disconnected
 * (id = session id = pool offset), 'X' = the server's "H3 connection closed" log
 * line (only when the server logs at INFO). Reset by loopback_setup. */
typedef struct {
    char kind;
    uint32_t id;
} ev_t;
#define EV_MAX 64
static ev_t g_ev[EV_MAX];
static int g_ev_n = 0;

static void
ev_add(char kind, uint32_t id)
{
    if (g_ev_n < EV_MAX) g_ev[g_ev_n++] = (ev_t){kind, id};
}

static int
ev_count(char kind)
{
    int n = 0;
    for (int i = 0; i < g_ev_n; i++)
        if (g_ev[i].kind == kind) n++;
    return n;
}

static void
mock_on_client_connected(const mqvpn_tunnel_info_t *info, uint32_t session_id,
                         void *user_ctx)
{
    (void)user_ctx;
    ev_add('C', session_id);
    g_client_connected_called++;
    g_last_session_id = session_id;
    if (info) {
        memcpy(&g_last_tunnel_info, info, sizeof(g_last_tunnel_info));
    }
}

static void
mock_on_client_disconnected(uint32_t session_id, mqvpn_error_t reason, void *user_ctx)
{
    (void)reason;
    (void)user_ctx;
    ev_add('D', session_id);
    g_client_disconnected_called++;
    g_last_disconnected_session_id = session_id;
}

/* Client mock callbacks for loopback test */

static int g_cli_tun_output_called = 0;
static size_t g_cli_tun_output_len;
static uint8_t g_cli_tun_output_pkt[64]; /* start of the last packet */
static int g_cli_tunnel_ready_called = 0;
static mqvpn_tunnel_info_t g_cli_tunnel_info;

static void
mock_cli_tun_output(const uint8_t *pkt, size_t len, void *user_ctx)
{
    (void)user_ctx;
    g_cli_tun_output_called++;
    g_cli_tun_output_len = len;
    memcpy(g_cli_tun_output_pkt, pkt,
           len < sizeof(g_cli_tun_output_pkt) ? len : sizeof(g_cli_tun_output_pkt));
}

static void
mock_cli_tunnel_ready(const mqvpn_tunnel_info_t *info, void *user_ctx)
{
    (void)user_ctx;
    g_cli_tunnel_ready_called++;
    if (info) memcpy(&g_cli_tunnel_info, info, sizeof(g_cli_tunnel_info));
}

static int g_cli_tunnel_closed_count = 0;
static mqvpn_error_t g_cli_tunnel_closed_reason = MQVPN_OK;

static void
mock_cli_tunnel_closed(mqvpn_error_t reason, void *user_ctx)
{
    (void)user_ctx;
    g_cli_tunnel_closed_count++;
    g_cli_tunnel_closed_reason = reason;
}

/* Counts the verifier site's own ERROR line; the CONNECT-IP e2e marker is
 * deliberately silent for TLS, so this line is what an operator sees. */
static int g_cli_tls_fail_log_count = 0;

/* Lines of a client whose address list has LANs, and of a failed lane setup
 * (the first needs the client's log level at INFO). */
static int g_cli_lan_logs = 0;
static int g_cli_lwip_fail_logs = 0;

static void
mock_cli_log(mqvpn_log_level_t level, const char *msg, void *user_ctx)
{
    (void)user_ctx;
    if (level == MQVPN_LOG_ERROR && msg &&
        strstr(msg, "TLS certificate verification failed"))
        g_cli_tls_fail_log_count++;
    if (msg &&
        strstr(msg, "this connection carries LAN prefixes; TCP is sent unterminated"))
        g_cli_lan_logs++;
    if (msg && strstr(msg, "lwIP ctx create failed")) g_cli_lwip_fail_logs++;
}

/* Packet relay helper: drain sockets and tick both engines */

static void
drain_and_tick(mqvpn_server_t *svr, void *svr_tctx, mqvpn_client_t *cli, void *cli_tctx,
               mqvpn_path_handle_t path_h)
{
    /* Drain server socket (packets from client), then the client's */
    mqvpn_bind_posix_server_drain(svr_tctx, svr, 64);
    mqvpn_bind_posix_path_drain(cli_tctx, cli, path_h, 64);

    mqvpn_server_tick(svr);
    mqvpn_client_tick(cli);
}

/* ── Single-path loopback fixture (shared by the TLS verifier cases) ── */

typedef struct {
    int svr_fd, cli_fd;
    /* POSIX bind contexts over the two fds. Borrowed: the library finalises
     * them inside destroy, the fds stay the fixture's to close. */
    void *svr_tctx;
    void *cli_tctx;
    struct sockaddr_in svr_addr, cli_addr;
    mqvpn_server_t *svr;
    mqvpn_client_t *cli;
    mqvpn_path_handle_t path_h;
} loopback_t;

/* Server certificate for the next loopback_setup. NULL = test.crt (self-
 * signed). Tests that need the two-tier chain point these at the chain-*
 * fixture and reset them after teardown. */
static const char *g_lb_server_cert = NULL;
static const char *g_lb_server_key = NULL;
/* Edits the server config of the next loopback_setup; tests reset it. */
static void (*g_lb_server_tweak)(mqvpn_config_t *cfg) = NULL;
/* Server [Reorder] mode for the next loopback_setup; tests reset it. */
static mqvpn_reorder_mode_t g_lb_server_reorder = MQVPN_REORDER_OFF;
/* Server PathMTU for the next loopback_setup; tests reset it. */
static int g_lb_server_path_mtu = 0;
static int g_lb_server_v6 = 0;

/* "sent ICMP..." debug lines the server logged (with tweak_svr_log_debug). */
static int g_svr_icmp_sent_logs = 0;

/* Clients the server logged as refused (server full, or no address left). */
static int g_svr_refused_logs = 0;

/* "ADDRESS_REQUEST: ..." lines the server logged (with tweak_svr_log_info). */
static int g_svr_addr_request_logs = 0;

static void
lb_server_log(mqvpn_log_level_t level, const char *msg, void *user_ctx)
{
    (void)level;
    (void)user_ctx;
    if (msg && strncmp(msg, "ADDRESS_REQUEST:", 16) == 0) g_svr_addr_request_logs++;
    if (msg && strcmp(msg, "H3 connection closed") == 0) ev_add('X', 0);
    if (msg && strncmp(msg, "sent ICMP", 9) == 0) g_svr_icmp_sent_logs++;
    if (msg && (strncmp(msg, "max clients reached", 19) == 0 ||
                strcmp(msg, "IP pool exhausted") == 0))
        g_svr_refused_logs++;
}

static void
tweak_svr_log_debug(mqvpn_config_t *cfg)
{
    mqvpn_config_set_log_level(cfg, MQVPN_LOG_DEBUG);
}

/* Valid header checksum for a 20-byte IPv4 header. */
static void
ipv4_set_csum(uint8_t *p)
{
    uint32_t sum = 0;
    p[10] = p[11] = 0;
    for (int i = 0; i < 20; i += 2)
        sum += (uint32_t)p[i] << 8 | p[i + 1];
    while (sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);
    p[10] = (uint8_t)(~sum >> 8);
    p[11] = (uint8_t)~sum;
}

/* Sockets and a started server; lb->cli stays NULL. Resets the server and
 * client mock counters. ASSERT_* exits the process, so there is no
 * partial-setup cleanup path. */
static void
loopback_server_setup(loopback_t *lb)
{
    lb->cli = NULL;
    reset_mocks();
    g_client_connected_called = 0;
    g_client_disconnected_called = 0;
    g_cli_tun_output_called = 0;
    g_cli_tunnel_ready_called = 0;
    g_cli_tunnel_closed_count = 0;
    g_cli_tunnel_closed_reason = MQVPN_OK;
    g_cli_tls_fail_log_count = 0;
    g_cli_lan_logs = 0;
    g_cli_lwip_fail_logs = 0;
    g_ev_n = 0;
    memset(&g_cli_tunnel_info, 0, sizeof(g_cli_tunnel_info));

    lb->svr_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    ASSERT_NE(lb->svr_fd, -1);
    lb->cli_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    ASSERT_NE(lb->cli_fd, -1);

    memset(&lb->svr_addr, 0, sizeof(lb->svr_addr));
    lb->svr_addr.sin_family = AF_INET;
    lb->svr_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    lb->svr_addr.sin_port = htons(0); /* OS picks port */
    /* Do NOT use assert() for calls with side effects — NDEBUG removes them */
    ASSERT_EQ(bind(lb->svr_fd, (struct sockaddr *)&lb->svr_addr, sizeof(lb->svr_addr)),
              0);

    memset(&lb->cli_addr, 0, sizeof(lb->cli_addr));
    lb->cli_addr.sin_family = AF_INET;
    lb->cli_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    lb->cli_addr.sin_port = htons(0);
    ASSERT_EQ(bind(lb->cli_fd, (struct sockaddr *)&lb->cli_addr, sizeof(lb->cli_addr)),
              0);

    socklen_t alen = sizeof(lb->svr_addr);
    getsockname(lb->svr_fd, (struct sockaddr *)&lb->svr_addr, &alen);
    alen = sizeof(lb->cli_addr);
    getsockname(lb->cli_fd, (struct sockaddr *)&lb->cli_addr, &alen);

    /* Server */
    mqvpn_config_t *svr_cfg = make_server_config();
    if (g_lb_server_v6)
        ASSERT_EQ(mqvpn_config_set_subnet6(svr_cfg, "fd00::/112"), MQVPN_OK);
    if (g_lb_server_cert)
        ASSERT_EQ(mqvpn_config_set_tls_cert(svr_cfg, g_lb_server_cert, g_lb_server_key),
                  MQVPN_OK);
    if (g_lb_server_reorder != MQVPN_REORDER_OFF)
        ASSERT_EQ(mqvpn_config_set_reorder_enabled(svr_cfg, g_lb_server_reorder),
                  MQVPN_OK);
    if (g_lb_server_tweak) g_lb_server_tweak(svr_cfg);
    if (g_lb_server_path_mtu)
        ASSERT_EQ(mqvpn_config_set_path_mtu(svr_cfg, g_lb_server_path_mtu), MQVPN_OK);
    mqvpn_server_callbacks_t svr_cbs = MQVPN_SERVER_CALLBACKS_INIT;
    svr_cbs.tun_output = mock_tun_output;
    svr_cbs.tunnel_config_ready = mock_tunnel_config_ready;
    svr_cbs.on_client_connected = mock_on_client_connected;
    svr_cbs.on_client_disconnected = mock_on_client_disconnected;
    svr_cbs.log = lb_server_log;
    lb->svr = mqvpn_server_new(svr_cfg, &svr_cbs, NULL);
    ASSERT_NOT_NULL(lb->svr);
    mqvpn_config_free(svr_cfg);
    lb->svr_tctx = NULL;
    mqvpn_bind_posix_opts_t svr_bopts = {0};
    svr_bopts.struct_size = sizeof(svr_bopts);
    svr_bopts.udp_gso = 1;
    svr_bopts.socket_buf_bytes = -1;
    snprintf(svr_bopts.tag, sizeof(svr_bopts.tag), "server");
    ASSERT_EQ(mqvpn_bind_posix_server_new(lb->svr_fd, &svr_bopts, &lb->svr_tctx),
              MQVPN_OK);
    ASSERT_EQ(mqvpn_server_set_transport(lb->svr, mqvpn_bind_posix_server_ops(),
                                         lb->svr_tctx, (struct sockaddr *)&lb->svr_addr,
                                         sizeof(lb->svr_addr)),
              MQVPN_OK);
    ASSERT_EQ(mqvpn_server_start(lb->svr), MQVPN_OK);
}

/* loopback_server_setup, then a client (with every client mock registered,
 * tunnel_closed and log included), one path, connect. `tweak` edits the client
 * config before mqvpn_client_new; NULL keeps insecure=1. */
static void
loopback_setup(loopback_t *lb, void (*tweak)(mqvpn_config_t *cfg))
{
    loopback_server_setup(lb);

    mqvpn_config_t *cli_cfg = mqvpn_config_new();
    mqvpn_config_set_server(cli_cfg, "127.0.0.1", ntohs(lb->svr_addr.sin_port));
    mqvpn_config_set_insecure(cli_cfg, 1);
    mqvpn_config_set_log_level(cli_cfg, MQVPN_LOG_ERROR);
    if (tweak) tweak(cli_cfg);

    mqvpn_client_callbacks_t cli_cbs = MQVPN_CLIENT_CALLBACKS_INIT;
    cli_cbs.tun_output = mock_cli_tun_output;
    cli_cbs.tunnel_config_ready = mock_cli_tunnel_ready;
    cli_cbs.tunnel_closed = mock_cli_tunnel_closed;
    cli_cbs.log = mock_cli_log;
    lb->cli = mqvpn_client_new(cli_cfg, &cli_cbs, NULL);
    ASSERT_NOT_NULL(lb->cli);
    mqvpn_config_free(cli_cfg);

    mqvpn_path_desc_t desc;
    memset(&desc, 0, sizeof(desc));
    desc.struct_size = sizeof(desc);
    memcpy(desc.local_addr, &lb->cli_addr, sizeof(lb->cli_addr));
    desc.local_addr_len = sizeof(lb->cli_addr);
    lb->cli_tctx = NULL;
    mqvpn_bind_posix_opts_t cli_bopts = {0};
    cli_bopts.struct_size = sizeof(cli_bopts);
    cli_bopts.udp_gso = 1;
    cli_bopts.socket_buf_bytes = -1;
    ASSERT_EQ(mqvpn_bind_posix_path_new(lb->cli_fd, &cli_bopts, &lb->cli_tctx), MQVPN_OK);
    lb->path_h = mqvpn_client_add_path(lb->cli, &desc, mqvpn_bind_posix_path_ops(),
                                       lb->cli_tctx, NULL);
    ASSERT_NE(lb->path_h, (mqvpn_path_handle_t)-1);

    mqvpn_client_set_server_addr(lb->cli, (struct sockaddr *)&lb->svr_addr,
                                 sizeof(lb->svr_addr));
    ASSERT_EQ(mqvpn_client_connect(lb->cli), MQVPN_OK);
}

/* Poll-driven pump of both engines until done(lb) or max_ms. max_ms counts
 * requested poll waits, whether or not poll() blocked, so it bounds wall
 * time from above. QUIC PTO can exceed 1 s, hence the generous callers. */
static void
loopback_pump_until(loopback_t *lb, int (*done)(loopback_t *lb), int max_ms)
{
    for (int elapsed = 0; elapsed < max_ms;) {
        drain_and_tick(lb->svr, lb->svr_tctx, lb->cli, lb->cli_tctx, lb->path_h);
        if (done(lb)) return;

        mqvpn_interest_t svr_int = {0}, cli_int = {0};
        mqvpn_server_get_interest(lb->svr, &svr_int);
        mqvpn_client_get_interest(lb->cli, &cli_int);
        int wait_ms = 50;
        if (svr_int.next_timer_ms > 0 && svr_int.next_timer_ms < wait_ms)
            wait_ms = svr_int.next_timer_ms;
        if (cli_int.next_timer_ms > 0 && cli_int.next_timer_ms < wait_ms)
            wait_ms = cli_int.next_timer_ms;
        if (wait_ms < 1) wait_ms = 1;

        struct pollfd pfds[2] = {
            {.fd = lb->svr_fd, .events = POLLIN},
            {.fd = lb->cli_fd, .events = POLLIN},
        };
        poll(pfds, 2, wait_ms);
        elapsed += wait_ms;
    }
}

static void
loopback_teardown(loopback_t *lb)
{
    /* Destroy first: it finalises both transport ctxs (so no drain may run
     * past this point), then the fds — which the fixture, not the library,
     * owns — are closed. */
    mqvpn_client_destroy(lb->cli);
    mqvpn_server_destroy(lb->svr);
    lb->cli_tctx = NULL;
    lb->svr_tctx = NULL;
    close(lb->svr_fd);
    close(lb->cli_fd);
}

static int
done_established(loopback_t *lb)
{
    (void)lb;
    return g_client_connected_called > 0 && g_cli_tunnel_ready_called > 0;
}

/* ── TLS: platform verifier (mqvpn_config_set_cert_verifier) ── */

#define VREC_MAX_CERTS 2

typedef struct {
    int calls;
    size_t n_certs;
    uint8_t der[VREC_MAX_CERTS][4096]; /* certs[0..1] as presented (leaf first) */
    size_t der_len[VREC_MAX_CERTS];
    char hostname[256];
    void *ctx;
    int ret; /* what the verifier returns: 0 accept, nonzero reject */
} verifier_rec_t;

static verifier_rec_t g_vrec;
static int g_verifier_ctx_token; /* identity only: the ctx must round-trip untouched */

static int
recording_verifier(const uint8_t *const certs[], const size_t cert_len[], size_t n_certs,
                   const char *hostname, void *ctx)
{
    g_vrec.calls++;
    g_vrec.n_certs = n_certs;
    for (size_t i = 0; i < VREC_MAX_CERTS; i++) {
        g_vrec.der_len[i] = 0;
        if (i < n_certs && cert_len[i] <= sizeof(g_vrec.der[i])) {
            memcpy(g_vrec.der[i], certs[i], cert_len[i]);
            g_vrec.der_len[i] = cert_len[i];
        }
    }
    snprintf(g_vrec.hostname, sizeof(g_vrec.hostname), "%s",
             hostname ? hostname : "(null)");
    g_vrec.ctx = ctx;
    return g_vrec.ret;
}

static size_t
read_whole_file(const char *path, uint8_t *buf, size_t cap)
{
    FILE *fp = fopen(path, "rb");
    if (!fp) return 0;
    size_t n = fread(buf, 1, cap, fp);
    fclose(fp);
    if (n == cap) return 0; /* truncated read must not look like success */
    return n;
}

static void
tweak_accepting_verifier_with_sni(mqvpn_config_t *cfg)
{
    mqvpn_config_set_insecure(cfg, 0);
    mqvpn_config_set_tls_server_name(cfg, "mqvpn-test");
    mqvpn_config_set_cert_verifier(cfg, recording_verifier, &g_verifier_ctx_token);
}

static void
tweak_rejecting_verifier(mqvpn_config_t *cfg)
{
    mqvpn_config_set_insecure(cfg, 0);
    mqvpn_config_set_reconnect(cfg, 0, 0); /* settle in CLOSED instead of RECONNECTING */
    mqvpn_config_set_cert_verifier(cfg, recording_verifier, NULL);
}

static void
tweak_accepting_verifier_host_mismatch(mqvpn_config_t *cfg)
{
    /* no ServerName: hostname is the server host "127.0.0.1", which the
     * certificate's CN (mqvpn-test) does not match — only the verifier can
     * say yes */
    mqvpn_config_set_insecure(cfg, 0);
    mqvpn_config_set_cert_verifier(cfg, recording_verifier, NULL);
}

static int
done_client_closed(loopback_t *lb)
{
    return mqvpn_client_get_state(lb->cli) == MQVPN_STATE_CLOSED;
}

TEST(client_verifier_accepts_presented_chain)
{
    uint8_t der[4096];
    size_t der_len = read_whole_file(TEST_CERT_DER_FILE, der, sizeof(der));
    ASSERT_NE(der_len, 0);
    memset(&g_vrec, 0, sizeof(g_vrec));
    g_vrec.ret = 0;

    loopback_t lb;
    loopback_setup(&lb, tweak_accepting_verifier_with_sni);
    loopback_pump_until(&lb, done_established, 10000);

    /* The verifier is the sole judge: a self-signed cert the library would
     * reject gets through because the platform said yes. */
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    ASSERT_EQ(g_vrec.calls, 1);
    ASSERT_EQ(g_vrec.n_certs, 1);
    ASSERT_EQ(g_vrec.der_len[0], der_len);
    ASSERT_EQ(memcmp(g_vrec.der[0], der, der_len), 0);
    ASSERT_EQ(strcmp(g_vrec.hostname, "mqvpn-test"), 0); /* ServerName wins over host */
    ASSERT_EQ(g_vrec.ctx == &g_verifier_ctx_token, 1);
    ASSERT_EQ(g_cli_tunnel_closed_count, 0);
    ASSERT_EQ(g_cli_tls_fail_log_count, 0);
    loopback_teardown(&lb);
}

TEST(client_verifier_is_the_hostname_judge)
{
    memset(&g_vrec, 0, sizeof(g_vrec));
    g_vrec.ret = 0;

    loopback_t lb;
    loopback_setup(&lb, tweak_accepting_verifier_host_mismatch);
    loopback_pump_until(&lb, done_established, 10000);

    /* The library performs no hostname check under APP_VERIFY: the name the
     * verifier judged is the mismatching host, and the tunnel still came up. */
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    ASSERT_EQ(g_vrec.calls, 1);
    ASSERT_EQ(strcmp(g_vrec.hostname, "127.0.0.1"), 0);
    ASSERT_EQ(g_cli_tunnel_closed_count, 0);
    ASSERT_EQ(g_cli_tls_fail_log_count, 0);
    loopback_teardown(&lb);
}

TEST(client_verifier_reject_signals_tls_once)
{
    memset(&g_vrec, 0, sizeof(g_vrec));
    g_vrec.ret = -1;

    loopback_t lb;
    loopback_setup(&lb, tweak_rejecting_verifier);
    /* The rejection fails the handshake; xquic sends the alert, drains, and
     * closes. With reconnect off the client ends in CLOSED. */
    loopback_pump_until(&lb, done_client_closed, 10000);

    ASSERT_EQ(mqvpn_client_get_state(lb.cli), MQVPN_STATE_CLOSED);
    ASSERT_EQ(g_vrec.calls, 1);
    ASSERT_EQ(strcmp(g_vrec.hostname, "127.0.0.1"), 0); /* no ServerName: server host */
    ASSERT_EQ(g_cli_tunnel_ready_called, 0);
    /* tunnel_closed(TLS) fired from the verifier site, and the later
     * connection-close notify was suppressed by the once-gate. The e2e marker
     * is silent for TLS, so the verifier site's own ERROR line must be there. */
    ASSERT_EQ(g_cli_tunnel_closed_count, 1);
    ASSERT_EQ(g_cli_tunnel_closed_reason, MQVPN_ERR_TLS);
    ASSERT_EQ(g_cli_tls_fail_log_count, 1);
    loopback_teardown(&lb);
}

static void
tweak_secure_no_verifier(mqvpn_config_t *cfg)
{
    mqvpn_config_set_insecure(cfg, 0);
    mqvpn_config_set_reconnect(cfg, 0, 0);
}

static void
tweak_secure_no_verifier_sni(mqvpn_config_t *cfg)
{
    tweak_secure_no_verifier(cfg);
    mqvpn_config_set_tls_server_name(cfg, "mqvpn-test"); /* == SAN of test.crt */
}

/* Run body with the client's root store pinned to path. SSL_CERT_FILE is read
 * once, when the client engine's SSL_CTX is created (mqvpn_client_new →
 * SSL_CTX_set_default_verify_paths). The fixture's server engine reads it
 * too; harmless — it never verifies client certs. ASSERT_* exits the
 * process, so the restore only matters on the success path. */
static void
with_ssl_cert_file(const char *path, void (*body)(void))
{
    const char *prev = getenv("SSL_CERT_FILE");
    char saved[PATH_MAX];
    int had = 0;
    if (prev) {
        snprintf(saved, sizeof(saved), "%s", prev);
        had = 1;
    }
    ASSERT_EQ(setenv("SSL_CERT_FILE", path, 1), 0);
    body();
    if (had)
        setenv("SSL_CERT_FILE", saved, 1);
    else
        unsetenv("SSL_CERT_FILE");
}

/* No verifier: the library rejects the server certificate inside the
 * handshake, and the platform hears it once, as TLS — one ERROR line,
 * tunnel_closed(MQVPN_ERR_TLS), and the conn-close notify after the drain
 * suppressed by the once-gate. Every X509 error ends the same way. */
static void
expect_library_tls_rejection(void (*tweak)(mqvpn_config_t *cfg))
{
    loopback_t lb;
    loopback_setup(&lb, tweak);
    loopback_pump_until(&lb, done_client_closed, 10000);

    ASSERT_EQ(mqvpn_client_get_state(lb.cli), MQVPN_STATE_CLOSED);
    ASSERT_EQ(g_cli_tunnel_ready_called, 0);
    ASSERT_EQ(g_cli_tunnel_closed_count, 1);
    ASSERT_EQ(g_cli_tunnel_closed_reason, MQVPN_ERR_TLS);
    ASSERT_EQ(g_cli_tls_fail_log_count, 1);
    loopback_teardown(&lb);
}

TEST(client_secure_without_verifier_rejects_self_signed_as_tls)
{
    /* X509 error 18, rejected inside the library before any callback */
    expect_library_tls_rejection(tweak_secure_no_verifier);
}

static void
hostname_mismatch_body(void)
{
    /* test.crt is trusted, but with no ServerName the name checked is the
     * server host 127.0.0.1, which mqvpn-test does not match */
    expect_library_tls_rejection(tweak_secure_no_verifier);
}

TEST(client_secure_without_verifier_rejects_hostname_mismatch_as_tls)
{
    with_ssl_cert_file(TEST_CERT_FILE, hostname_mismatch_body);
}

static void
expired_body(void)
{
    /* expired.crt is its own trust anchor and matches the ServerName: the
     * only error left is X509 error 10 (expired) */
    g_lb_server_cert = TEST_EXPIRED_CERT_FILE;
    g_lb_server_key = TEST_EXPIRED_KEY_FILE;
    expect_library_tls_rejection(tweak_secure_no_verifier_sni);
    g_lb_server_cert = NULL;
    g_lb_server_key = NULL;
}

TEST(client_secure_without_verifier_rejects_expired_as_tls)
{
    with_ssl_cert_file(TEST_EXPIRED_CERT_FILE, expired_body);
}

static void
tweak_secure_no_verifier_reconnect(mqvpn_config_t *cfg)
{
    tweak_secure_no_verifier(cfg);
    mqvpn_config_set_reconnect(cfg, 1, 1);
}

static void
tweak_rejecting_verifier_reconnect(mqvpn_config_t *cfg)
{
    tweak_rejecting_verifier(cfg);
    mqvpn_config_set_reconnect(cfg, 1, 1);
}

/* Reconnect on: a rejected certificate still ends in CLOSED, not
 * RECONNECTING — the same server would present the same certificate. Both
 * rejection sites: the library's own check and the platform verifier. */
TEST(client_tls_rejection_does_not_reconnect)
{
    expect_library_tls_rejection(tweak_secure_no_verifier_reconnect);

    memset(&g_vrec, 0, sizeof(g_vrec));
    g_vrec.ret = -1;
    expect_library_tls_rejection(tweak_rejecting_verifier_reconnect);
    ASSERT_EQ(g_vrec.calls, 1);
}

TEST(client_unreachable_server_reports_closed)
{
    loopback_t lb;
    loopback_setup(&lb, tweak_secure_no_verifier);

    /* Pump the client alone: the server never reads its socket, so no
     * certificate is ever judged, and the handshake-stall close is a plain
     * MQVPN_ERR_CLOSED, not TLS. */
    for (int elapsed = 0; elapsed < 15000 && !done_client_closed(&lb); elapsed += 50) {
        mqvpn_bind_posix_path_drain(lb.cli_tctx, lb.cli, lb.path_h, 64);
        mqvpn_client_tick(lb.cli);
        poll(NULL, 0, 50);
    }

    ASSERT_EQ(mqvpn_client_get_state(lb.cli), MQVPN_STATE_CLOSED);
    ASSERT_EQ(g_cli_tunnel_closed_count, 1);
    ASSERT_EQ(g_cli_tunnel_closed_reason, MQVPN_ERR_CLOSED);
    ASSERT_EQ(g_cli_tls_fail_log_count, 0);
    loopback_teardown(&lb);
}

/* ── Two-tier chain: leaf ← intermediate ← committed, untrusted chain-root.der ── */

static void
use_chain_server_cert(void)
{
    g_lb_server_cert = TEST_CHAIN_CERT_FILE;
    g_lb_server_key = TEST_CHAIN_KEY_FILE;
}

static void
use_default_server_cert(void)
{
    g_lb_server_cert = NULL;
    g_lb_server_key = NULL;
}

TEST(client_verifier_receives_chain_leaf_first)
{
    uint8_t leaf[4096], inter[4096];
    size_t leaf_len = read_whole_file(TEST_CHAIN_LEAF_DER_FILE, leaf, sizeof(leaf));
    size_t inter_len =
        read_whole_file(TEST_CHAIN_INTERMEDIATE_DER_FILE, inter, sizeof(inter));
    ASSERT_NE(leaf_len, 0);
    ASSERT_NE(inter_len, 0);
    memset(&g_vrec, 0, sizeof(g_vrec));
    g_vrec.ret = 0;

    /* The server serves fullchain (leaf + intermediate). The API contract is
     * certs[0] = leaf, certs[1..] = intermediates as presented, nothing added
     * (the root is in no store and is not part of the file). */
    use_chain_server_cert();
    loopback_t lb;
    loopback_setup(&lb, tweak_accepting_verifier_with_sni);
    loopback_pump_until(&lb, done_established, 10000);

    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    ASSERT_EQ(g_vrec.calls, 1);
    ASSERT_EQ(g_vrec.n_certs, 2);
    ASSERT_EQ(g_vrec.der_len[0], leaf_len);
    ASSERT_EQ(memcmp(g_vrec.der[0], leaf, leaf_len), 0);
    ASSERT_EQ(g_vrec.der_len[1], inter_len);
    ASSERT_EQ(memcmp(g_vrec.der[1], inter, inter_len), 0);
    ASSERT_EQ(g_cli_tunnel_closed_count, 0);
    loopback_teardown(&lb);
    use_default_server_cert();
}

static void
unknown_issuer_body(void)
{
    /* A chain whose root is in no store: unknown issuer (X509 error 20),
     * which xquic's legacy path routes through cb_cert_verify before
     * rejecting. It must be reported once, like any other X509 error. */
    use_chain_server_cert();
    expect_library_tls_rejection(tweak_secure_no_verifier);
    use_default_server_cert();
}

TEST(client_secure_without_verifier_rejects_unknown_issuer_as_tls)
{
    /* Pin the client's store to test.crt so the chain's root is provably
     * absent whatever the host's /etc/ssl holds. */
    with_ssl_cert_file(TEST_CERT_FILE, unknown_issuer_body);
}

static void
tweak_insecure_with_rejecting_verifier(mqvpn_config_t *cfg)
{
    /* insecure stays 1 (fixture default); the verifier would reject */
    mqvpn_config_set_cert_verifier(cfg, recording_verifier, NULL);
}

static void
tweak_secure_sni_only(mqvpn_config_t *cfg)
{
    mqvpn_config_set_insecure(cfg, 0);
    mqvpn_config_set_tls_server_name(cfg, "mqvpn-test"); /* == SAN of test.crt */
}

static void
default_root_paths_body(void)
{
    loopback_t lb;
    loopback_setup(&lb, tweak_secure_sni_only);
    loopback_pump_until(&lb, done_established, 10000);

    /* No verifier, insecure=0: the library verifies against its default root
     * paths. With test.crt as the store, the self-signed cert is its own
     * trust anchor and the CN matches the ServerName. */
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    ASSERT_EQ(g_cli_tunnel_closed_count, 0);
    loopback_teardown(&lb);
}

TEST(client_secure_without_verifier_uses_default_root_paths)
{
    with_ssl_cert_file(TEST_CERT_FILE, default_root_paths_body);
}

/* Note: all pump loops below use poll() instead of usleep() for CI robustness.
 * This avoids timing issues on slow CI runners where QUIC PTO (1s+) can expire. */

/* test_server_session tests */

TEST(server_session_callbacks_registered)
{
    /* Verify that on_client_connected/disconnected callbacks are accepted */
    reset_mocks();
    g_client_connected_called = 0;
    g_client_disconnected_called = 0;

    mqvpn_config_t *cfg = make_server_config();
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;
    cbs.log = mock_log;
    cbs.on_client_connected = mock_on_client_connected;
    cbs.on_client_disconnected = mock_on_client_disconnected;

    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    ASSERT_NOT_NULL(s);
    mqvpn_config_free(cfg);

    ASSERT_EQ(mqvpn_server_start(s), MQVPN_OK);

    /* No clients connected yet */
    ASSERT_EQ(g_client_connected_called, 0);
    ASSERT_EQ(g_client_disconnected_called, 0);

    /* Stats should show zero */
    mqvpn_stats_t stats;
    ASSERT_EQ(mqvpn_server_get_stats(s, &stats), MQVPN_OK);
    ASSERT_EQ(stats.bytes_tx, 0);
    ASSERT_EQ(stats.bytes_rx, 0);

    mqvpn_server_destroy(s);
}

TEST(server_set_transport_once)
{
    /* Verify set_transport is accepted exactly once */
    reset_mocks();
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;

    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);

    struct sockaddr_in laddr;
    memset(&laddr, 0, sizeof(laddr));
    laddr.sin_family = AF_INET;
    laddr.sin_port = htons(443);
    laddr.sin_addr.s_addr = htonl(INADDR_ANY);

    static fake_transport_t t1, t2; /* ~130 KB each: keep off the ASan stack */
    fake_transport_init(&t1);
    fake_transport_init(&t2);
    ASSERT_EQ(mqvpn_server_set_transport(s, fake_server_ops(), &t1,
                                         (struct sockaddr *)&laddr, sizeof(laddr)),
              MQVPN_OK);
    /* Once only: the second install is refused and the offered ctx untouched. */
    ASSERT_EQ(mqvpn_server_set_transport(s, fake_server_ops(), &t2, NULL, 0),
              MQVPN_ERR_INVALID_STATE);
    /* Bad tables are rejected before anything is stored. */
    mqvpn_server_transport_ops_t bad = *fake_server_ops();
    bad.send = NULL;
    ASSERT_EQ(mqvpn_server_set_transport(s, &bad, &t2, NULL, 0), MQVPN_ERR_INVALID_ARG);

    mqvpn_server_destroy(s);
    ASSERT_EQ(t1.release_calls, 1u); /* installed ctx finalised by destroy */
    ASSERT_EQ(t2.release_calls, 0u); /* refused ctx stays caller-owned */
}

TEST(server_session_on_tun_v6_no_sessions)
{
    /* IPv6 packet with no sessions: early return, no ICMP */
    reset_mocks();
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_config_set_subnet6(cfg, "fd00::/112");

    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;

    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    mqvpn_server_start(s);

    int baseline = g_tun_output_called;

    /* IPv6 packet to unknown dest within pool */
    uint8_t pkt6[60];
    memset(pkt6, 0, sizeof(pkt6));
    pkt6[0] = 0x60; /* IPv6 */
    pkt6[4] = 0;
    pkt6[5] = 20; /* payload length */
    pkt6[6] = 59; /* next header: no next */
    pkt6[7] = 64; /* hop limit */
    /* src: fd00::100 */
    pkt6[8] = 0xfd;
    pkt6[23] = 0x01;
    /* dst: fd00::50 (no session) */
    pkt6[24] = 0xfd;
    pkt6[39] = 0x32;

    /* n_sessions == 0: early return, no ICMP generated */
    ASSERT_EQ(mqvpn_server_on_tun_packet(s, pkt6, 60), MQVPN_OK);
    ASSERT_EQ(g_tun_output_called, baseline);

    mqvpn_server_destroy(s);
}

/* ── Reorder shim: the MTU makes room for its header only when negotiated ── */

static void
tweak_reorder_on(mqvpn_config_t *cfg)
{
    ASSERT_EQ(mqvpn_config_set_reorder_enabled(cfg, MQVPN_REORDER_ON), MQVPN_OK);
}

/* One loopback tunnel with the given [Reorder] modes. *cli_mtu is the
 * client's tunnel MTU (tunnel_config_ready), *svr_mtu the one the server
 * reports for that client (on_client_connected, the last writer of
 * g_last_tunnel_info once the tunnel is up). */
static void
reorder_mtu_run(mqvpn_reorder_mode_t cli_mode, mqvpn_reorder_mode_t svr_mode,
                int *cli_mtu, int *svr_mtu)
{
    loopback_t lb;
    g_lb_server_reorder = svr_mode;
    loopback_setup(&lb, cli_mode == MQVPN_REORDER_ON ? tweak_reorder_on : NULL);
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_client_connected_called, 1);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    *cli_mtu = g_cli_tunnel_info.mtu;
    *svr_mtu = g_last_tunnel_info.mtu;
    loopback_teardown(&lb);
    g_lb_server_reorder = MQVPN_REORDER_OFF;
}

static void
tweak_path_mtu_1500(mqvpn_config_t *cfg)
{
    ASSERT_EQ(mqvpn_config_set_path_mtu(cfg, 1500), MQVPN_OK);
}

/* PathMTU on both ends raises the negotiated tunnel MTU from 1382 to 1418. */
TEST(server_path_mtu_negotiated)
{
    loopback_t lb;
    g_lb_server_path_mtu = 1500;
    loopback_setup(&lb, tweak_path_mtu_1500);
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    ASSERT_EQ(g_cli_tunnel_info.mtu, 1418);
    ASSERT_EQ(g_last_tunnel_info.mtu, 1418);
    loopback_teardown(&lb);
    g_lb_server_path_mtu = 0;
}

static int g_small_client_path_mtu;
static void
tweak_small_path_mtu(mqvpn_config_t *cfg)
{
    ASSERT_EQ(mqvpn_config_set_reconnect(cfg, 0, 0), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_set_path_mtu(cfg, g_small_client_path_mtu), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_set_reorder_enabled(cfg, g_lb_server_reorder), MQVPN_OK);
    if (g_lb_server_reorder != MQVPN_REORDER_OFF)
        ASSERT_EQ(mqvpn_config_set_tun_mtu(cfg, 1280), MQVPN_OK);
}

static int
done_v6_packet(loopback_t *lb)
{
    (void)lb;
    return g_cli_tun_output_called > 0 && g_tun_output_called > 0;
}

TEST(client_path_mtu_v6_minimum)
{
    static const struct {
        int path_mtu, reorder, v6, ok;
    } cases[] = {
        {1280, 0, 0, 1},
        {1280, 0, 1, 0},
        {1377, 0, 1, 0},
        {1378, 0, 1, 1},
        {1378 + MQVPN_REORDER_HDR_LEN - 1, 1, 1, 0},
        {1378 + MQVPN_REORDER_HDR_LEN, 1, 1, 1},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        loopback_t lb;
        g_small_client_path_mtu = cases[i].path_mtu;
        g_lb_server_v6 = cases[i].v6;
        g_lb_server_reorder = cases[i].reorder ? MQVPN_REORDER_ON : MQVPN_REORDER_OFF;
        /* Use a valid server MTU to isolate client-side rejection. */
        g_lb_server_path_mtu = cases[i].ok ? cases[i].path_mtu : 0;
        loopback_setup(&lb, tweak_small_path_mtu);
        loopback_pump_until(&lb, cases[i].ok ? done_established : done_client_closed,
                            10000);
        ASSERT_EQ(g_cli_tunnel_ready_called, cases[i].ok);
        if (!cases[i].ok) {
            ASSERT_EQ(g_cli_tunnel_closed_count, 1);
            ASSERT_EQ(g_cli_tunnel_closed_reason, MQVPN_ERR_INVALID_ARG);
        } else if (cases[i].v6) {
            ASSERT_EQ(g_cli_tunnel_info.mtu, 1280);
            ASSERT_EQ(mqvpn_client_set_tun_active(lb.cli, 1, -1), MQVPN_OK);
            uint8_t pkt[1280] = {0x60};
            pkt[4] = 4;
            pkt[5] = 216; /* 1240-byte IPv6 payload */
            pkt[6] = 59;  /* No Next Header */
            pkt[7] = 64;
            memcpy(pkt + 8, g_cli_tunnel_info.assigned_ip6, 16);
            ASSERT_EQ(inet_pton(AF_INET6, "2001:db8::1", pkt + 24), 1);
            ASSERT_EQ(mqvpn_client_on_tun_packet(lb.cli, pkt, sizeof(pkt)), MQVPN_OK);
            memcpy(pkt + 8, pkt + 24, 16);
            memcpy(pkt + 24, g_cli_tunnel_info.assigned_ip6, 16);
            ASSERT_EQ(mqvpn_server_on_tun_packet(lb.svr, pkt, sizeof(pkt)), MQVPN_OK);
            loopback_pump_until(&lb, done_v6_packet, 10000);
            ASSERT_EQ(g_tun_output_called, 1);
            ASSERT_EQ(g_cli_tun_output_called, 1);
            ASSERT_EQ(g_tun_output_len, sizeof(pkt));
            ASSERT_EQ(g_cli_tun_output_len, sizeof(pkt));
        } else {
            ASSERT_EQ(g_cli_tunnel_info.mtu, 1182);
        }
        loopback_teardown(&lb);
    }
    g_lb_server_v6 = 0;
    g_lb_server_path_mtu = 0;
    g_lb_server_reorder = MQVPN_REORDER_OFF;
}

/* ---- Reorder gap deadline reaches get_interest ---- */

static void
tweak_reorder_wait_30(mqvpn_config_t *cfg)
{
    ASSERT_EQ(mqvpn_config_set_reorder_enabled(cfg, MQVPN_REORDER_ON), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_set_reorder_wait(cfg, 30), MQVPN_OK);
}

static double
gap_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e3 + (double)ts.tv_nsec / 1e6;
}

/* Run both ends the way a platform loop does: each side ticks only when its
 * own socket is readable or its own next_timer_ms has expired. (The shared
 * loopback_pump_until ticks at least every 50 ms, which would hide a deadline
 * that get_interest does not report.) Stops early once *watch reaches target. */
static void
gap_run_honest_loop(loopback_t *lb, double dur_ms, const int *watch, int target)
{
    double start = gap_now_ms(), due_s = start, due_c = start;
    for (;;) {
        double now = gap_now_ms();
        if (now - start >= dur_ms || (watch && *watch >= target)) return;
        double next = due_s < due_c ? due_s : due_c;
        double left = dur_ms - (now - start);
        int to = next > now ? (int)(next - now) + 1 : 0;
        if (to > left) to = (int)left + 1;
        struct pollfd pf[2] = {
            {.fd = lb->svr_fd, .events = POLLIN},
            {.fd = lb->cli_fd, .events = POLLIN},
        };
        poll(pf, 2, to);
        now = gap_now_ms();
        mqvpn_interest_t in = {0};
        if ((pf[0].revents & POLLIN) || now >= due_s) {
            mqvpn_bind_posix_server_drain(lb->svr_tctx, lb->svr, 64);
            mqvpn_server_tick(lb->svr);
            mqvpn_server_get_interest(lb->svr, &in);
            due_s = gap_now_ms() + in.next_timer_ms;
        }
        if ((pf[1].revents & POLLIN) || now >= due_c) {
            mqvpn_bind_posix_path_drain(lb->cli_tctx, lb->cli, lb->path_h, 64);
            mqvpn_client_tick(lb->cli);
            mqvpn_client_get_interest(lb->cli, &in);
            due_c = gap_now_ms() + in.next_timer_ms;
        }
    }
}

static void
gap_discard_pending(int fd)
{
    uint8_t b[4096];
    while (recv(fd, b, sizeof(b), MSG_DONTWAIT) > 0) {}
}

/* to_server != 0: client -> server (the server's receiver reorders). One
 * tunnel datagram is lost, one more arrives, then the flow goes silent: the
 * buffered datagram must come out at the gap timeout, not at the next
 * unrelated wake. */
static void
gap_deadline_run(int to_server)
{
    loopback_t lb;
    g_lb_server_tweak = tweak_reorder_wait_30;
    loopback_setup(&lb, tweak_reorder_wait_30);
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    ASSERT_EQ(mqvpn_client_set_tun_active(lb.cli, 1, -1), MQVPN_OK);

    /* An inner IPv4/UDP packet, 5000 -> 443, between the client's tunnel
     * address and an outside host. */
    uint8_t pkt[200] = {0};
    const uint8_t far[4] = {8, 8, 8, 8};
    const uint8_t *cip = (const uint8_t *)g_cli_tunnel_info.assigned_ip;
    pkt[0] = 0x45;
    pkt[3] = (uint8_t)sizeof(pkt);
    pkt[8] = 64;
    pkt[9] = 17;
    memcpy(pkt + 12, to_server ? cip : far, 4);
    memcpy(pkt + 16, to_server ? far : cip, 4);
    pkt[20] = 0x13;
    pkt[21] = 0x88;
    pkt[22] = 0x01;
    pkt[23] = 0xbb;
    pkt[25] = (uint8_t)(sizeof(pkt) - 20);

    const int *delivered = to_server ? &g_tun_output_called : &g_cli_tun_output_called;
    int rx_fd = to_server ? lb.svr_fd : lb.cli_fd;
#define GAP_SEND()                                                                     \
    do {                                                                               \
        if (to_server) {                                                               \
            ASSERT_EQ(mqvpn_client_on_tun_packet(lb.cli, pkt, sizeof(pkt)), MQVPN_OK); \
            mqvpn_client_tick(lb.cli);                                                 \
        } else {                                                                       \
            ASSERT_EQ(mqvpn_server_on_tun_packet(lb.svr, pkt, sizeof(pkt)), MQVPN_OK); \
            mqvpn_server_tick(lb.svr);                                                 \
        }                                                                              \
    } while (0)

    /* Establish the reorder flow, then let both ends go quiet. */
    int base = *delivered;
    for (int i = 0; i < 10; i++) {
        GAP_SEND();
        gap_run_honest_loop(&lb, 5, NULL, 0);
    }
    gap_run_honest_loop(&lb, 300, NULL, 0);
    ASSERT_EQ(*delivered - base, 10);

    base = *delivered;
    gap_discard_pending(rx_fd);
    GAP_SEND();
    gap_discard_pending(rx_fd); /* this datagram is lost on the wire */
    GAP_SEND();
#undef GAP_SEND

    /* 30 ms wait; without the deadline in get_interest neither side wakes for
     * seconds. 2 s leaves room for slow sanitizer runners. */
    gap_run_honest_loop(&lb, 2000, delivered, base + 1);
    ASSERT_EQ(*delivered - base, 1);

    mqvpn_reorder_stats_t rs;
    memset(&rs, 0, sizeof(rs));
    if (to_server)
        ASSERT_EQ(mqvpn_server_get_reorder_stats(lb.svr, &rs), MQVPN_OK);
    else
        ASSERT_EQ(mqvpn_client_get_reorder_stats(lb.cli, &rs), MQVPN_OK);
    ASSERT_EQ(rs.gap_timeout_count, 1);

    loopback_teardown(&lb);
    g_lb_server_tweak = NULL;
}

TEST(server_get_interest_wakes_for_reorder_gap_deadline)
{
    gap_deadline_run(1);
}

TEST(client_get_interest_wakes_for_reorder_gap_deadline)
{
    gap_deadline_run(0);
}

TEST(server_reorder_mtu_only_when_negotiated)
{
    int cli_off, svr_off, cli, svr;

    reorder_mtu_run(MQVPN_REORDER_OFF, MQVPN_REORDER_OFF, &cli_off, &svr_off);
    ASSERT_NE(cli_off, 0);
    ASSERT_NE(svr_off, 0);

    /* Client on, server off: no echo, so nothing is ever stamped. */
    reorder_mtu_run(MQVPN_REORDER_ON, MQVPN_REORDER_OFF, &cli, &svr);
    ASSERT_EQ(cli, cli_off);
    ASSERT_EQ(svr, svr_off);

    /* Server on, client off: the client did not offer it, no echo either. */
    reorder_mtu_run(MQVPN_REORDER_OFF, MQVPN_REORDER_ON, &cli, &svr);
    ASSERT_EQ(cli, cli_off);
    ASSERT_EQ(svr, svr_off);

    /* Both on: negotiated, so every stamped packet carries the
     * reorder header (MQVPN_REORDER_HDR_LEN) and both ends make room for it. */
    reorder_mtu_run(MQVPN_REORDER_ON, MQVPN_REORDER_ON, &cli, &svr);
    ASSERT_EQ(cli, cli_off - MQVPN_REORDER_HDR_LEN);
    ASSERT_EQ(svr, svr_off - MQVPN_REORDER_HDR_LEN);
}

TEST(server_session_quic_loopback)
{
    loopback_t lb;
    memset(&g_vrec, 0, sizeof(g_vrec));
    g_vrec.ret = -1;
    g_lb_server_tweak = tweak_svr_log_debug; /* Phase 2b counts "sent ICMP" logs */
    loopback_setup(&lb, tweak_insecure_with_rejecting_verifier);
    g_lb_server_tweak = NULL;

    /* Phase 1: QUIC handshake + MASQUE tunnel setup (10 s ceiling for slow CI
     * runners). */
    loopback_pump_until(&lb, done_established, 10000);

    mqvpn_server_t *svr = lb.svr;
    mqvpn_client_t *cli = lb.cli;
    int svr_fd = lb.svr_fd, cli_fd = lb.cli_fd;
    void *svr_tctx = lb.svr_tctx, *cli_tctx = lb.cli_tctx;
    mqvpn_path_handle_t path_h = lb.path_h;

    /* Verify: on_socket_recv() accepts the client connection */
    ASSERT_EQ(g_client_connected_called, 1);
    /* Verify: tunnel_config_ready callback fires */
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    /* insecure=1: xquic never consults cb_cert_verify, so even a rejecting
     * verifier is never called (premise of cb_cert_verify's shape). */
    ASSERT_EQ(g_vrec.calls, 0);
    /* ...and the self-signed cert is not reported as a TLS failure either */
    ASSERT_EQ(g_cli_tls_fail_log_count, 0);
    ASSERT_EQ(g_cli_tunnel_closed_count, 0);
    /* Client assigned IP should be 10.0.0.2 (first allocation in /24) */
    ASSERT_EQ(g_cli_tunnel_info.assigned_ip[0], 10);
    ASSERT_EQ(g_cli_tunnel_info.assigned_ip[1], 0);
    ASSERT_EQ(g_cli_tunnel_info.assigned_ip[2], 0);
    ASSERT_EQ(g_cli_tunnel_info.assigned_ip[3], 2);

    /* Activate TUN: ESTABLISHED */
    mqvpn_client_set_tun_active(cli, 1, -1);
    ASSERT_EQ(mqvpn_client_get_state(cli), MQVPN_STATE_ESTABLISHED);

    /* Phase 2: set_tun_active sends packet output through tun_output */
    /* Build IPv4 packet destined for client's assigned IP */
    uint8_t tun_pkt[40];
    memset(tun_pkt, 0, sizeof(tun_pkt));
    tun_pkt[0] = 0x45; /* IPv4, IHL=5 */
    tun_pkt[2] = 0;
    tun_pkt[3] = 40; /* total length = 40 */
    tun_pkt[8] = 64; /* TTL */
    tun_pkt[9] = 17; /* UDP */
    /* Source: 8.8.8.8 */
    tun_pkt[12] = 8;
    tun_pkt[13] = 8;
    tun_pkt[14] = 8;
    tun_pkt[15] = 8;
    /* Destination: client's assigned IP */
    memcpy(tun_pkt + 16, g_cli_tunnel_info.assigned_ip, 4);

    int baseline = g_cli_tun_output_called;
    ASSERT_EQ(mqvpn_server_on_tun_packet(svr, tun_pkt, sizeof(tun_pkt)), MQVPN_OK);

    /* Pump to deliver the MASQUE DATAGRAM */
    for (int i = 0; i < 5000; i++) {
        drain_and_tick(svr, svr_tctx, cli, cli_tctx, path_h);
        if (g_cli_tun_output_called > baseline) break;
        struct pollfd pfds[2] = {
            {.fd = svr_fd, .events = POLLIN},
            {.fd = cli_fd, .events = POLLIN},
        };
        int w = poll(pfds, 2, 5);
        i += (w == 0) ? 5 : 1;
    }
    ASSERT_EQ(g_cli_tun_output_called, baseline + 1);

    /* Phase 2b: an ICMP error (Dest Unreachable) to an unused pool address
     * may draw no ICMP error: none sent or logged, and no token taken, so all
     * 10 of the server's rate limiter go to the next 10 packets that may. */
    uint8_t err_pkt[48];
    memset(err_pkt, 0, sizeof(err_pkt));
    memcpy(err_pkt, tun_pkt, 20);
    err_pkt[3] = sizeof(err_pkt);
    err_pkt[9] = 1;    /* ICMP */
    err_pkt[19] = 100; /* 10.0.0.100: no client */
    err_pkt[20] = 3;   /* Destination Unreachable */
    ipv4_set_csum(err_pkt);
    int tun_baseline = g_tun_output_called;
    g_svr_icmp_sent_logs = 0;
    for (int i = 0; i < 20; i++)
        ASSERT_EQ(mqvpn_server_on_tun_packet(svr, err_pkt, sizeof(err_pkt)), MQVPN_OK);
    ASSERT_EQ(g_tun_output_called, tun_baseline);
    tun_pkt[19] = 100;
    ipv4_set_csum(tun_pkt);
    for (int i = 0; i < 10; i++)
        ASSERT_EQ(mqvpn_server_on_tun_packet(svr, tun_pkt, sizeof(tun_pkt)), MQVPN_OK);
    ASSERT_EQ(g_tun_output_called, tun_baseline + 10);
    ASSERT_EQ(g_svr_icmp_sent_logs, 10);

    /* Phase 3: client disconnect releases the session */
    mqvpn_client_disconnect(cli);

    /* Pump to deliver CONNECTION_CLOSE to server */
    for (int i = 0; i < 5000; i++) {
        drain_and_tick(svr, svr_tctx, cli, cli_tctx, path_h);
        if (g_client_disconnected_called > 0) break;
        struct pollfd pfds[2] = {
            {.fd = svr_fd, .events = POLLIN},
            {.fd = cli_fd, .events = POLLIN},
        };
        int w = poll(pfds, 2, 5);
        i += (w == 0) ? 5 : 1;
    }
    ASSERT_EQ(g_client_disconnected_called, 1);
    ASSERT_EQ(g_last_disconnected_session_id, g_last_session_id);

    loopback_teardown(&lb);
}

static void
tweak_subnet_25(mqvpn_config_t *cfg)
{
    ASSERT_EQ(mqvpn_config_set_subnet(cfg, "10.0.0.0/25"), MQVPN_OK);
}

/* 1500-byte UDP datagram src -> dst with a valid header: over every tunnel's
 * size, so it draws a Packet Too Big / Fragmentation Needed. */
static void
oversize_v4(uint8_t *p, const uint8_t *src, const uint8_t *dst)
{
    memset(p, 0, 1500);
    p[0] = 0x45;
    p[2] = 1500 >> 8;
    p[3] = 1500 & 0xFF;
    p[6] = 0x40; /* DF */
    p[8] = 64;
    p[9] = 17;
    memcpy(p + 12, src, 4);
    memcpy(p + 16, dst, 4);
    ipv4_set_csum(p);
}

/* A /25 pool (broadcast 10.0.0.127) with IPv6, client connected, TUN up. */
static void
icmp_fixture(loopback_t *lb)
{
    g_lb_server_tweak = tweak_subnet_25;
    g_lb_server_v6 = 1;
    loopback_setup(lb, NULL);
    g_lb_server_tweak = NULL;
    g_lb_server_v6 = 0;
    loopback_pump_until(lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    ASSERT_EQ(g_cli_tunnel_info.has_v6, 1);
    ASSERT_EQ(mqvpn_client_set_tun_active(lb->cli, 1, -1), MQVPN_OK);
}

/* The server sends no Dest Unreachable for its pool's broadcast address
 * (RFC 1812 4.3.2.7). It rate-limits its Dest Unreachable (RFC 4443 2.4 (f))
 * apart from its Packet Too Big, so a flood of the first leaves every Packet
 * Too Big standing. A bucket is never asked for more than it holds where an
 * exact count is checked. */
TEST(server_client_icmp_pool_broadcast_and_rate_limit)
{
    loopback_t lb;
    icmp_fixture(&lb);

    uint8_t p4[40] = {0x45};
    p4[3] = sizeof(p4);
    p4[8] = 64;
    p4[9] = 17;
    memcpy(p4 + 12, (const uint8_t[]){8, 8, 8, 8}, 4);
    memcpy(p4 + 16, (const uint8_t[]){10, 0, 0, 127}, 4);
    ipv4_set_csum(p4);
    int base = g_tun_output_called;
    ASSERT_EQ(mqvpn_server_on_tun_packet(lb.svr, p4, sizeof(p4)), MQVPN_OK);
    ASSERT_EQ(g_tun_output_called, base);
    p4[19] = 100; /* an unused address of the pool does get one */
    ipv4_set_csum(p4);
    ASSERT_EQ(mqvpn_server_on_tun_packet(lb.svr, p4, sizeof(p4)), MQVPN_OK);
    ASSERT_EQ(g_tun_output_called, base + 1);

    /* Server: 9 more Dest Unreachable use the rest of their bucket; 10 Packet
     * Too Big to the client right after all go out. */
    for (int i = 0; i < 9; i++)
        ASSERT_EQ(mqvpn_server_on_tun_packet(lb.svr, p4, sizeof(p4)), MQVPN_OK);
    ASSERT_EQ(g_tun_output_called, base + 10);
    uint8_t big[1500];
    oversize_v4(big, (const uint8_t[]){8, 8, 8, 8}, g_cli_tunnel_info.assigned_ip);
    for (int i = 0; i < 10; i++)
        ASSERT_EQ(mqvpn_server_on_tun_packet(lb.svr, big, sizeof(big)), MQVPN_OK);
    ASSERT_EQ(g_tun_output_called, base + 20);

    /* Client: 10 oversize packets from the client's TUN all get their Packet
     * Too Big. */
    oversize_v4(big, g_cli_tunnel_info.assigned_ip, (const uint8_t[]){8, 8, 8, 8});
    int cli_base = g_cli_tun_output_called;
    for (int i = 0; i < 10; i++)
        ASSERT_EQ(mqvpn_client_on_tun_packet(lb.cli, big, sizeof(big)), MQVPN_OK);
    ASSERT_EQ(g_cli_tun_output_called, cli_base + 10);

    loopback_teardown(&lb);
}

/* A packet arriving on the server's TUN that draws an ICMP error: to an
 * unused pool address (Dest Unreachable), or oversize (Packet Too Big, to
 * the client). Returns its length. */
static size_t
svr_icmp_trigger(uint8_t *p, int v6, int oversize)
{
    size_t len = oversize ? 1500 : v6 ? 48 : 40;
    memset(p, 0, len);
    if (!v6) {
        p[0] = 0x45;
        p[2] = (uint8_t)(len >> 8);
        p[3] = (uint8_t)len;
        p[8] = 64;
        p[9] = 17;
        memcpy(p + 12, (const uint8_t[]){8, 8, 8, 8}, 4);
        if (!oversize)
            memcpy(p + 16, (const uint8_t[]){10, 0, 0, 100}, 4);
        else
            memcpy(p + 16, g_cli_tunnel_info.assigned_ip, 4);
        ipv4_set_csum(p);
    } else {
        p[0] = 0x60;
        p[4] = (uint8_t)((len - 40) >> 8);
        p[5] = (uint8_t)(len - 40);
        p[6] = 17;
        p[7] = 64;
        ASSERT_EQ(inet_pton(AF_INET6, "2001:db8::1", p + 8), 1);
        if (!oversize)
            ASSERT_EQ(inet_pton(AF_INET6, "fd00::64", p + 24), 1);
        else
            memcpy(p + 24, g_cli_tunnel_info.assigned_ip6, 16);
    }
    return len;
}

/* Each kind of server ICMP error has its own bucket, in both families: with
 * the Dest Unreachable bucket emptied all 10 Packet Too Big go out, and the
 * other way round. A fresh session each time and exactly 10 requests to the
 * untouched bucket, so the counts hold whatever the clock. */
TEST(server_icmp_bucket_per_kind)
{
    static uint8_t p[1500];
    for (int v6 = 0; v6 <= 1; v6++) {
        for (int ptb_first = 0; ptb_first <= 1; ptb_first++) {
            loopback_t lb;
            g_lb_server_v6 = 1;
            loopback_setup(&lb, NULL);
            g_lb_server_v6 = 0;
            loopback_pump_until(&lb, done_established, 10000);
            ASSERT_EQ(g_cli_tunnel_info.has_v6, 1);

            /* empty one bucket: 20 Dest Unreachable, or 10 Packet Too Big */
            int base = g_tun_output_called;
            for (int i = 0; i < (ptb_first ? 10 : 20); i++)
                ASSERT_EQ(mqvpn_server_on_tun_packet(lb.svr, p,
                                                     svr_icmp_trigger(p, v6, ptb_first)),
                          MQVPN_OK);
            ASSERT_EQ(g_tun_output_called >= base + 10, 1);

            /* the other kind still sends its full 10 */
            base = g_tun_output_called;
            for (int i = 0; i < 10; i++)
                ASSERT_EQ(mqvpn_server_on_tun_packet(lb.svr, p,
                                                     svr_icmp_trigger(p, v6, !ptb_first)),
                          MQVPN_OK);
            ASSERT_EQ(g_tun_output_called, base + 10);
            loopback_teardown(&lb);
        }
    }
}

/* Inner packet number n of the TTL test in *p: IPv4 or IPv6, TCP or UDP,
 * between the client's tunnel address and the server's (10.0.0.1, fd00::1).
 * Returns its length. */
static size_t
ttl_pkt(uint8_t *p, int v6, int to_server, uint8_t proto, uint8_t ttl, uint8_t n)
{
    size_t hl = v6 ? 40 : 20, len = hl + 20;
    uint8_t srv[16] = {0};
    memset(p, 0, len);
    if (!v6) {
        const uint8_t *cli = (const uint8_t *)g_cli_tunnel_info.assigned_ip;
        memcpy(srv, (const uint8_t[]){10, 0, 0, 1}, 4);
        p[0] = 0x45;
        p[3] = (uint8_t)len;
        p[8] = ttl;
        p[9] = proto;
        memcpy(p + 12, to_server ? cli : srv, 4);
        memcpy(p + 16, to_server ? srv : cli, 4);
        ipv4_set_csum(p);
    } else {
        const uint8_t *cli = (const uint8_t *)g_cli_tunnel_info.assigned_ip6;
        ASSERT_EQ(inet_pton(AF_INET6, "fd00::1", srv), 1);
        p[0] = 0x60;
        p[5] = 20;
        p[6] = proto;
        p[7] = ttl;
        memcpy(p + 8, to_server ? cli : srv, 16);
        memcpy(p + 24, to_server ? srv : cli, 16);
    }
    p[hl + 1] = 179; /* source port, destination port 179 */
    p[hl + 3] = 179;
    p[hl + 19] = n; /* tells the packets apart */
    return len;
}

static int g_ttl_want;

static int
done_ttl_delivered(loopback_t *lb)
{
    (void)lb;
    return g_tun_output_called + g_cli_tun_output_called >= g_ttl_want;
}

/* The tunnel is one link and each end's IP stack is the router (RFC 9484 7.2
 * leaves the packets an endpoint generates itself alone, and the stack has
 * already decremented the ones it forwards): every packet comes out of the
 * far TUN byte for byte, TTL / hop limit 1 and 0 included, and neither end
 * sends a Time Exceeded of its own. */
TEST(inner_ttl_kept_across_tunnel)
{
    static const uint8_t ttls[] = {0, 1, 2, 3, 4, 64, 255};
    loopback_t lb;
    icmp_fixture(&lb);
    uint8_t p[60], n = 0;

    for (int v6 = 0; v6 <= 1; v6++)
        for (int to_server = 0; to_server <= 1; to_server++)
            for (int tcp = 0; tcp <= 1; tcp++)
                for (size_t i = 0; i < sizeof(ttls); i++) {
                    size_t len = ttl_pkt(p, v6, to_server, tcp ? 6 : 17, ttls[i], ++n);
                    const uint8_t *got =
                        to_server ? g_tun_output_pkt : g_cli_tun_output_pkt;
                    g_ttl_want = g_tun_output_called + g_cli_tun_output_called + 1;
                    if (to_server)
                        ASSERT_EQ(mqvpn_client_on_tun_packet(lb.cli, p, len), MQVPN_OK);
                    else
                        ASSERT_EQ(mqvpn_server_on_tun_packet(lb.svr, p, len), MQVPN_OK);
                    loopback_pump_until(&lb, done_ttl_delivered, 5000);
                    /* one packet, at the far end, unchanged (an ICMP error
                     * would be longer and carry another TTL) */
                    ASSERT_EQ(g_tun_output_called + g_cli_tun_output_called, g_ttl_want);
                    ASSERT_EQ(to_server ? g_tun_output_len : g_cli_tun_output_len, len);
                    if (memcmp(got, p, len) != 0) {
                        printf(
                            "FAIL\n    %s:%d: IPv%d %s %s TTL %d arrived with TTL %d\n",
                            __FILE__, __LINE__, v6 ? 6 : 4, to_server ? "C->S" : "S->C",
                            tcp ? "TCP" : "UDP", ttls[i], got[v6 ? 7 : 8]);
                        exit(1);
                    }
                }
    loopback_teardown(&lb);
}

/* A client's bytes_tx in get_client_info (get_status) counts what the server
 * sent to it, not what it sent plus what it received. */
TEST(server_client_info_bytes_tx_is_sent_bytes)
{
    loopback_t lb;
    loopback_setup(&lb, NULL);
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    mqvpn_client_set_tun_active(lb.cli, 1, -1);

    /* Upload only: 20 packets of 1000 bytes from the client's address. */
    uint8_t pkt[1000];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = 0x45;
    pkt[2] = sizeof(pkt) >> 8;
    pkt[3] = sizeof(pkt) & 0xff;
    pkt[8] = 64;
    pkt[9] = 17;
    memcpy(pkt + 12, g_cli_tunnel_info.assigned_ip, 4);
    pkt[16] = 8;
    pkt[17] = 8;
    pkt[18] = 8;
    pkt[19] = 8;
    int baseline = g_tun_output_called;
    for (int k = 0; k < 20; k++)
        ASSERT_EQ(mqvpn_client_on_tun_packet(lb.cli, pkt, sizeof(pkt)), MQVPN_OK);
    for (int i = 0; i < 5000 && g_tun_output_called < baseline + 20;) {
        drain_and_tick(lb.svr, lb.svr_tctx, lb.cli, lb.cli_tctx, lb.path_h);
        struct pollfd pfds[2] = {
            {.fd = lb.svr_fd, .events = POLLIN},
            {.fd = lb.cli_fd, .events = POLLIN},
        };
        int w = poll(pfds, 2, 5);
        i += (w == 0) ? 5 : 1;
    }
    ASSERT_EQ(g_tun_output_called, baseline + 20);

    mqvpn_client_info_t ci[2];
    int n = 0;
    ASSERT_EQ(mqvpn_server_get_client_info(lb.svr, ci, 2, &n), MQVPN_OK);
    ASSERT_EQ(n, 1);
    ASSERT_EQ(ci[0].n_paths, 1);
    ASSERT_EQ(ci[0].bytes_rx >= 20 * sizeof(pkt), 1);
    ASSERT_EQ(ci[0].bytes_tx, ci[0].paths[0].bytes_tx);
    ASSERT_EQ(ci[0].bytes_rx, ci[0].paths[0].bytes_rx);
    ASSERT_EQ(ci[0].bytes_tx < ci[0].bytes_rx, 1);

    /* The control API's rows come from the same per-session fill. */
    mqvpn_internal_client_row_t rows[2];
    ASSERT_EQ(mqvpn_server_get_client_rows(lb.svr, rows, 2), 1);
    ASSERT_EQ(memcmp(&rows[0].info, &ci[0], sizeof(ci[0])), 0);

    loopback_teardown(&lb);
}

/* ── Manual reconnect helpers ── */

/* Two-path variant of drain_and_tick: attributes each client transport's
 * packets to its own path handle. svr may be NULL (dead-server phase — with
 * no server there is nothing to deliver into, so its socket is left alone).
 * A NULL cli_tctx[k] means that leg is not in use. */
static void
drain_and_tick2(mqvpn_server_t *svr, void *svr_tctx, mqvpn_client_t *cli,
                void *const cli_tctx[2], const mqvpn_path_handle_t ph[2])
{
    if (svr) mqvpn_bind_posix_server_drain(svr_tctx, svr, 64);
    for (int k = 0; k < 2; k++) {
        if (!cli_tctx[k]) continue; /* single-path callers pass NULL */
        mqvpn_bind_posix_path_drain(cli_tctx[k], cli, ph[k], 64);
    }
    if (svr) mqvpn_server_tick(svr);
    mqvpn_client_tick(cli);
}


/* Re-entrancy probe: when armed, the first path_event fired inside
 * mqvpn_client_connect()'s pre-start reset re-enters connect() and
 * disconnect(). The fence must reject both with MQVPN_ERR_INVALID_ARG;
 * otherwise the inner connect() double-starts and the inner disconnect()
 * moves CLOSED back to CONNECTING. */
static mqvpn_client_t *g_reentry_cli = NULL;
static int g_reentry_armed = 0;
static int g_reentry_fired = 0;
static int g_reentry_connect_rc = 12345;
static int g_reentry_disconnect_rc = 12345;

/* Cancellation probe: when armed, reconnect_scheduled (fired after a failed
 * start commits its outcome) calls disconnect(), as an embedder giving up
 * after its retry limit does. Must return MQVPN_OK. */
static mqvpn_client_t *g_cancel_cli = NULL;
static int g_cancel_armed = 0;
static int g_cancel_fired = 0;
static int g_cancel_rc = 12345;

static void
cancel_probe_reconnect_scheduled(int delay_sec, void *user_ctx)
{
    (void)delay_sec;
    (void)user_ctx;
    if (!g_cancel_armed || g_cancel_fired || !g_cancel_cli) return;
    g_cancel_fired = 1;
    g_cancel_rc = mqvpn_client_disconnect(g_cancel_cli);
}

static void
reentry_probe_path_event(mqvpn_path_handle_t path, mqvpn_path_status_t status,
                         void *user_ctx)
{
    (void)path;
    (void)status;
    (void)user_ctx;
    if (!g_reentry_armed || g_reentry_fired || !g_reentry_cli) return;
    g_reentry_fired = 1;
    g_reentry_connect_rc = mqvpn_client_connect(g_reentry_cli);
    g_reentry_disconnect_rc = mqvpn_client_disconnect(g_reentry_cli);
}

static int
count_active_paths(mqvpn_client_t *cli)
{
    mqvpn_path_info_t pi[MQVPN_MAX_PATHS];
    int n = 0;
    if (mqvpn_client_get_paths(cli, pi, MQVPN_MAX_PATHS, &n) != MQVPN_OK) return -1;
    int active = 0;
    for (int i = 0; i < n; i++)
        if (pi[i].status == MQVPN_PATH_ACTIVE) active++;
    return active;
}

/* mqvpn_client_connect() from RECONNECTING must run the same pre-start slot
 * reset (client_reset_paths_for_reconnect) as tick_reconnect. Without it a
 * secondary left ACTIVE by the dead connection is never re-activated
 * (activate_pending_paths takes PENDING only), so two paths are needed:
 *   (a) right after connect() no slot reports ACTIVE, and
 *   (b) once the connection settles both paths are ACTIVE again.
 * The reconnect interval is very long so only the manual connect() runs. */
TEST(server_reconnect_manual_connect)
{
    reset_mocks();
    g_client_connected_called = 0;
    g_client_disconnected_called = 0;
    g_cli_tunnel_ready_called = 0;

    int svr_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    ASSERT_NE(svr_fd, -1);
    int cli_fd[2];
    cli_fd[0] = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    cli_fd[1] = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    ASSERT_NE(cli_fd[0], -1);
    ASSERT_NE(cli_fd[1], -1);

    struct sockaddr_in svr_addr, cli_addr[2];
    memset(&svr_addr, 0, sizeof(svr_addr));
    svr_addr.sin_family = AF_INET;
    svr_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ASSERT_EQ(bind(svr_fd, (struct sockaddr *)&svr_addr, sizeof(svr_addr)), 0);
    socklen_t alen = sizeof(svr_addr);
    getsockname(svr_fd, (struct sockaddr *)&svr_addr, &alen);

    for (int k = 0; k < 2; k++) {
        memset(&cli_addr[k], 0, sizeof(cli_addr[k]));
        cli_addr[k].sin_family = AF_INET;
        cli_addr[k].sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ASSERT_EQ(bind(cli_fd[k], (struct sockaddr *)&cli_addr[k], sizeof(cli_addr[k])),
                  0);
        alen = sizeof(cli_addr[k]);
        getsockname(cli_fd[k], (struct sockaddr *)&cli_addr[k], &alen);
    }

    /* Server #1 */
    mqvpn_config_t *svr_cfg = make_server_config();
    mqvpn_config_set_multipath(svr_cfg, 1);
    mqvpn_server_callbacks_t svr_cbs = MQVPN_SERVER_CALLBACKS_INIT;
    svr_cbs.tun_output = mock_tun_output;
    svr_cbs.tunnel_config_ready = mock_tunnel_config_ready;
    svr_cbs.on_client_connected = mock_on_client_connected;
    svr_cbs.on_client_disconnected = mock_on_client_disconnected;
    mqvpn_server_t *svr = mqvpn_server_new(svr_cfg, &svr_cbs, NULL);
    ASSERT_NOT_NULL(svr);
    mqvpn_config_free(svr_cfg);
    void *svr_tctx = NULL;
    mqvpn_bind_posix_opts_t svr_bopts = {0};
    svr_bopts.struct_size = sizeof(svr_bopts);
    svr_bopts.udp_gso = 1;
    svr_bopts.socket_buf_bytes = -1;
    snprintf(svr_bopts.tag, sizeof(svr_bopts.tag), "server");
    ASSERT_EQ(mqvpn_bind_posix_server_new(svr_fd, &svr_bopts, &svr_tctx), MQVPN_OK);
    /* The core talks to the recorder, which forwards to the bind; the pump
     * still drains RX through the bind ctx directly. This connection is
     * killed and re-established below, so it is the only in-process fixture
     * that sees TWO accepts — i.e. the only place the "unique scope per
     * accepted connection" half of the contract is observable. */
    static scope_rec_t g_rec;
    scope_rec_init(&g_rec, svr_tctx);
    ASSERT_EQ(mqvpn_server_set_transport(svr, scope_rec_ops(), &g_rec,
                                         (struct sockaddr *)&svr_addr, sizeof(svr_addr)),
              MQVPN_OK);
    ASSERT_EQ(mqvpn_server_start(svr), MQVPN_OK);

    /* Client: two loopback paths, reconnect armed with a huge interval so
     * only the MANUAL connect() can ever restart the connection. */
    mqvpn_config_t *cli_cfg = mqvpn_config_new();
    mqvpn_config_set_server(cli_cfg, "127.0.0.1", ntohs(svr_addr.sin_port));
    mqvpn_config_set_insecure(cli_cfg, 1);
    mqvpn_config_set_multipath(cli_cfg, 1);
    mqvpn_config_set_reconnect(cli_cfg, 1, 3600);
    mqvpn_config_set_log_level(cli_cfg, MQVPN_LOG_ERROR);
    mqvpn_client_callbacks_t cli_cbs = MQVPN_CLIENT_CALLBACKS_INIT;
    cli_cbs.tun_output = mock_cli_tun_output;
    cli_cbs.tunnel_config_ready = mock_cli_tunnel_ready;
    cli_cbs.path_event = reentry_probe_path_event;
    mqvpn_client_t *cli = mqvpn_client_new(cli_cfg, &cli_cbs, NULL);
    ASSERT_NOT_NULL(cli);
    mqvpn_config_free(cli_cfg);
    g_reentry_cli = cli;
    g_reentry_armed = 0;
    g_reentry_fired = 0;
    g_reentry_connect_rc = g_reentry_disconnect_rc = 12345;

    mqvpn_path_handle_t ph[2];
    void *cli_tctx[2] = {NULL, NULL};
    for (int k = 0; k < 2; k++) {
        mqvpn_path_desc_t desc;
        memset(&desc, 0, sizeof(desc));
        desc.struct_size = sizeof(desc);
        memcpy(desc.local_addr, &cli_addr[k], sizeof(cli_addr[k]));
        desc.local_addr_len = sizeof(cli_addr[k]);
        mqvpn_bind_posix_opts_t cli_bopts = {0};
        cli_bopts.struct_size = sizeof(cli_bopts);
        cli_bopts.udp_gso = 1;
        cli_bopts.socket_buf_bytes = -1;
        ASSERT_EQ(mqvpn_bind_posix_path_new(cli_fd[k], &cli_bopts, &cli_tctx[k]),
                  MQVPN_OK);
        ph[k] = mqvpn_client_add_path(cli, &desc, mqvpn_bind_posix_path_ops(),
                                      cli_tctx[k], NULL);
        ASSERT_NE(ph[k], (mqvpn_path_handle_t)-1);
    }
    mqvpn_client_set_server_addr(cli, (struct sockaddr *)&svr_addr, sizeof(svr_addr));
    ASSERT_EQ(mqvpn_client_connect(cli), MQVPN_OK);

    /* Phase 1a: establish (tunnel_ready fires). */
    for (int elapsed = 0; elapsed < 15000;) {
        drain_and_tick2(svr, svr_tctx, cli, cli_tctx, ph);
        if (g_cli_tunnel_ready_called > 0) break;
        struct pollfd pfds[3] = {
            {.fd = svr_fd, .events = POLLIN},
            {.fd = cli_fd[0], .events = POLLIN},
            {.fd = cli_fd[1], .events = POLLIN},
        };
        int w = poll(pfds, 3, 20);
        elapsed += (w == 0) ? 20 : 1;
    }
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);

    /* TUN up -> ESTABLISHED. Path-validation confirmation only runs in
     * ESTABLISHED (tick_path_recovery gates on it), so without this the
     * secondary parks in VALIDATING forever. */
    mqvpn_client_set_tun_active(cli, 1, -1);

    /* Phase 1b: both paths reach ACTIVE. */
    for (int elapsed = 0; elapsed < 15000;) {
        drain_and_tick2(svr, svr_tctx, cli, cli_tctx, ph);
        if (count_active_paths(cli) == 2) break;
        struct pollfd pfds[3] = {
            {.fd = svr_fd, .events = POLLIN},
            {.fd = cli_fd[0], .events = POLLIN},
            {.fd = cli_fd[1], .events = POLLIN},
        };
        int w = poll(pfds, 3, 20);
        elapsed += (w == 0) ? 20 : 1;
    }
    ASSERT_EQ(count_active_paths(cli), 2);

    /* Phase 2: kill the connection with the test hook, which reaches
     * cb_h3_conn_close like a peer close and arms the reconnect (the idle
     * timeout is 120 s, too long for a unit test). The server stays up. */
    ASSERT_EQ(mqvpn_client_test_kill_conn(cli), 0);
    for (int elapsed = 0; elapsed < 15000;) {
        drain_and_tick2(svr, svr_tctx, cli, cli_tctx, ph);
        if (mqvpn_client_get_state(cli) == MQVPN_STATE_RECONNECTING) break;
        struct pollfd pfds[3] = {
            {.fd = svr_fd, .events = POLLIN},
            {.fd = cli_fd[0], .events = POLLIN},
            {.fd = cli_fd[1], .events = POLLIN},
        };
        int w = poll(pfds, 3, 20);
        elapsed += (w == 0) ? 20 : 1;
    }
    ASSERT_EQ(mqvpn_client_get_state(cli), MQVPN_STATE_RECONNECTING);
    /* Platform contract: TUN goes down on RECONNECTING (mirrors the
     * cb_state_changed handlers in the real platform layers). */
    mqvpn_client_set_tun_active(cli, 0, -1);

    /* Precondition: the dead connection's slots still report ACTIVE until a
     * reconnect starts; otherwise (a) below would pass vacuously. */
    ASSERT_EQ(count_active_paths(cli), 2);

    /* Phase 3: manual reconnect to the same server, with the re-entrancy
     * probe armed; the outer connect() must complete untouched. */
    g_reentry_armed = 1;
    ASSERT_EQ(mqvpn_client_connect(cli), MQVPN_OK);
    g_reentry_armed = 0;
    ASSERT_EQ(g_reentry_fired, 1);
    ASSERT_EQ(g_reentry_connect_rc, MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(g_reentry_disconnect_rc, MQVPN_ERR_INVALID_ARG);
    /* The pending internal retry must be disarmed by the successful manual
     * start (no second connection on top of this one). */
    ASSERT_EQ(mqvpn_client_test_get_reconnect_scheduled_us(cli), 0);
    /* (a): the reset ran before the start. VALIDATING maps to public
     * PENDING, so a fresh bootstrap shows no ACTIVE yet. */
    ASSERT_EQ(count_active_paths(cli), 0);

    /* Phase 4, (b): both paths ACTIVE on the new connection. */
    for (int elapsed = 0; elapsed < 20000;) {
        drain_and_tick2(svr, svr_tctx, cli, cli_tctx, ph);
        if (g_cli_tunnel_ready_called >= 2) break;
        struct pollfd pfds[3] = {
            {.fd = svr_fd, .events = POLLIN},
            {.fd = cli_fd[0], .events = POLLIN},
            {.fd = cli_fd[1], .events = POLLIN},
        };
        int w = poll(pfds, 3, 20);
        elapsed += (w == 0) ? 20 : 1;
    }
    ASSERT_EQ(g_cli_tunnel_ready_called, 2);

    /* TUN up again on the new tunnel (same reason as phase 1a). */
    mqvpn_client_set_tun_active(cli, 1, -1);

    for (int elapsed = 0; elapsed < 20000;) {
        drain_and_tick2(svr, svr_tctx, cli, cli_tctx, ph);
        if (count_active_paths(cli) == 2) break;
        struct pollfd pfds[3] = {
            {.fd = svr_fd, .events = POLLIN},
            {.fd = cli_fd[0], .events = POLLIN},
            {.fd = cli_fd[1], .events = POLLIN},
        };
        int w = poll(pfds, 3, 20);
        elapsed += (w == 0) ? 20 : 1;
    }
    ASSERT_EQ(count_active_paths(cli), 2);

    /* Cleanup: destroy finalises every transport ctx (including the
     * recorder's inner bind ctx, via the recorder's own release), so the
     * scope assertions below read the final state and the fds close after. */
    g_reentry_cli = NULL;
    mqvpn_client_destroy(cli);
    mqvpn_server_destroy(svr);
    close(svr_fd);
    close(cli_fd[0]);
    close(cli_fd[1]);

    /* Scope contract across TWO accepts: the kill/reconnect above makes the
     * server accept a second connection, so a core that handed out one
     * sticky scope for the whole server (or reused the dead connection's)
     * fails here and nowhere else. */
    ASSERT_EQ(g_rec.n_seen, 2);
    ASSERT_NE(g_rec.seen[0], g_rec.seen[1]);
    ASSERT_EQ(g_rec.n_released, 2);
    for (int i = 0; i < g_rec.n_released; i++)
        ASSERT_NE(g_rec.released[i], 0u);     /* release_scope(0) is never called */
    ASSERT_EQ(g_rec.inner_released, 1);       /* the shared release ran ... */
    ASSERT_EQ(g_rec.released_after_inner, 0); /* ... after every scope */
    ASSERT_EQ(g_rec.sends_after_release, 0);
}

/* test_server_reconnect_manual_failure_rearm: a manual connect() from
 * RECONNECTING that FAILS to start (here: the only path was removed, so the
 * primary-readiness guard in cli_start_connection trips) must re-arm the
 * automatic retry it disarmed on entry. Without the re-arm the client is
 * stranded: state stays RECONNECTING with a zero timer, tick_reconnect never
 * fires again, and no later event restarts the connection. */
TEST(server_reconnect_manual_failure_rearm)
{
    reset_mocks();
    g_client_connected_called = 0;
    g_client_disconnected_called = 0;
    g_cli_tunnel_ready_called = 0;

    int svr_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    /* Single-path variant. Only cli_fd[0] is bound, polled and closed;
     * drain_and_tick2 skips the second leg on a NULL ctx, not on an fd. */
    int cli_fd[2] = {socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0), -1};
    ASSERT_NE(svr_fd, -1);
    ASSERT_NE(cli_fd[0], -1);

    struct sockaddr_in svr_addr, cli_addr;
    memset(&svr_addr, 0, sizeof(svr_addr));
    svr_addr.sin_family = AF_INET;
    svr_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ASSERT_EQ(bind(svr_fd, (struct sockaddr *)&svr_addr, sizeof(svr_addr)), 0);
    socklen_t alen = sizeof(svr_addr);
    getsockname(svr_fd, (struct sockaddr *)&svr_addr, &alen);
    memset(&cli_addr, 0, sizeof(cli_addr));
    cli_addr.sin_family = AF_INET;
    cli_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ASSERT_EQ(bind(cli_fd[0], (struct sockaddr *)&cli_addr, sizeof(cli_addr)), 0);
    alen = sizeof(cli_addr);
    getsockname(cli_fd[0], (struct sockaddr *)&cli_addr, &alen);

    mqvpn_config_t *svr_cfg = make_server_config();
    mqvpn_server_callbacks_t svr_cbs = MQVPN_SERVER_CALLBACKS_INIT;
    svr_cbs.tun_output = mock_tun_output;
    svr_cbs.tunnel_config_ready = mock_tunnel_config_ready;
    svr_cbs.on_client_connected = mock_on_client_connected;
    svr_cbs.on_client_disconnected = mock_on_client_disconnected;
    mqvpn_server_t *svr = mqvpn_server_new(svr_cfg, &svr_cbs, NULL);
    ASSERT_NOT_NULL(svr);
    mqvpn_config_free(svr_cfg);
    void *svr_tctx = NULL;
    mqvpn_bind_posix_opts_t svr_bopts = {0};
    svr_bopts.struct_size = sizeof(svr_bopts);
    svr_bopts.udp_gso = 1;
    svr_bopts.socket_buf_bytes = -1;
    snprintf(svr_bopts.tag, sizeof(svr_bopts.tag), "server");
    ASSERT_EQ(mqvpn_bind_posix_server_new(svr_fd, &svr_bopts, &svr_tctx), MQVPN_OK);
    ASSERT_EQ(mqvpn_server_set_transport(svr, mqvpn_bind_posix_server_ops(), svr_tctx,
                                         (struct sockaddr *)&svr_addr, sizeof(svr_addr)),
              MQVPN_OK);
    ASSERT_EQ(mqvpn_server_start(svr), MQVPN_OK);

    mqvpn_config_t *cli_cfg = mqvpn_config_new();
    mqvpn_config_set_server(cli_cfg, "127.0.0.1", ntohs(svr_addr.sin_port));
    mqvpn_config_set_insecure(cli_cfg, 1);
    mqvpn_config_set_reconnect(cli_cfg, 1, 3600);
    mqvpn_config_set_log_level(cli_cfg, MQVPN_LOG_ERROR);
    mqvpn_client_callbacks_t cli_cbs = MQVPN_CLIENT_CALLBACKS_INIT;
    cli_cbs.tun_output = mock_cli_tun_output;
    cli_cbs.tunnel_config_ready = mock_cli_tunnel_ready;
    cli_cbs.reconnect_scheduled = cancel_probe_reconnect_scheduled;
    mqvpn_client_t *cli = mqvpn_client_new(cli_cfg, &cli_cbs, NULL);
    ASSERT_NOT_NULL(cli);
    mqvpn_config_free(cli_cfg);
    g_cancel_cli = cli;
    g_cancel_armed = 0;
    g_cancel_fired = 0;
    g_cancel_rc = 12345;

    mqvpn_path_handle_t ph[2];
    mqvpn_path_desc_t desc;
    memset(&desc, 0, sizeof(desc));
    desc.struct_size = sizeof(desc);
    memcpy(desc.local_addr, &cli_addr, sizeof(cli_addr));
    desc.local_addr_len = sizeof(cli_addr);
    void *cli_tctx[2] = {NULL, NULL};
    mqvpn_bind_posix_opts_t cli_bopts = {0};
    cli_bopts.struct_size = sizeof(cli_bopts);
    cli_bopts.udp_gso = 1;
    cli_bopts.socket_buf_bytes = -1;
    ASSERT_EQ(mqvpn_bind_posix_path_new(cli_fd[0], &cli_bopts, &cli_tctx[0]), MQVPN_OK);
    ph[0] =
        mqvpn_client_add_path(cli, &desc, mqvpn_bind_posix_path_ops(), cli_tctx[0], NULL);
    ph[1] = -1;
    ASSERT_NE(ph[0], (mqvpn_path_handle_t)-1);
    mqvpn_client_set_server_addr(cli, (struct sockaddr *)&svr_addr, sizeof(svr_addr));
    ASSERT_EQ(mqvpn_client_connect(cli), MQVPN_OK);

    for (int elapsed = 0; elapsed < 15000;) {
        drain_and_tick2(svr, svr_tctx, cli, cli_tctx, ph);
        if (g_cli_tunnel_ready_called > 0) break;
        struct pollfd pfds[2] = {
            {.fd = svr_fd, .events = POLLIN},
            {.fd = cli_fd[0], .events = POLLIN},
        };
        int w = poll(pfds, 2, 20);
        elapsed += (w == 0) ? 20 : 1;
    }
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    /* TUN up -> ESTABLISHED: the RECONNECTING transition is only valid from
     * ESTABLISHED (a TUNNEL_READY conn death takes the CLOSED edge). */
    mqvpn_client_set_tun_active(cli, 1, -1);

    ASSERT_EQ(mqvpn_client_test_kill_conn(cli), 0);
    for (int elapsed = 0; elapsed < 15000;) {
        drain_and_tick2(svr, svr_tctx, cli, cli_tctx, ph);
        if (mqvpn_client_get_state(cli) == MQVPN_STATE_RECONNECTING) break;
        struct pollfd pfds[2] = {
            {.fd = svr_fd, .events = POLLIN},
            {.fd = cli_fd[0], .events = POLLIN},
        };
        int w = poll(pfds, 2, 20);
        elapsed += (w == 0) ? 20 : 1;
    }
    ASSERT_EQ(mqvpn_client_get_state(cli), MQVPN_STATE_RECONNECTING);
    ASSERT_NE(mqvpn_client_test_get_reconnect_scheduled_us(cli), 0);

    /* Remove the only path — the manual connect below cannot start (primary
     * readiness guard) and must re-arm the retry it disarmed. */
    ASSERT_EQ(mqvpn_client_remove_path(cli, ph[0]), MQVPN_OK);
    ASSERT_EQ(mqvpn_client_connect(cli), MQVPN_ERR_ENGINE);
    ASSERT_EQ(mqvpn_client_get_state(cli), MQVPN_STATE_RECONNECTING);
    ASSERT_NE(mqvpn_client_test_get_reconnect_scheduled_us(cli), 0);

    /* reconnect_scheduled fires after the failed outcome is committed and
     * the fence is lowered, so disconnect() there must return MQVPN_OK and
     * land in CLOSED. */
    g_cancel_armed = 1;
    ASSERT_EQ(mqvpn_client_connect(cli), MQVPN_ERR_ENGINE);
    g_cancel_armed = 0;
    ASSERT_EQ(g_cancel_fired, 1);
    ASSERT_EQ(g_cancel_rc, MQVPN_OK);
    ASSERT_EQ(mqvpn_client_get_state(cli), MQVPN_STATE_CLOSED);

    g_cancel_cli = NULL;
    mqvpn_client_destroy(cli);
    mqvpn_server_destroy(svr);
    close(svr_fd);
    close(cli_fd[0]);
}

static void
tweak_reconnect_hourly(mqvpn_config_t *cfg)
{
    mqvpn_config_set_reconnect(cfg, 1, 3600);
}

static int
done_client_reconnecting(loopback_t *lb)
{
    return mqvpn_client_get_state(lb->cli) == MQVPN_STATE_RECONNECTING;
}

/* The connection can end while the client is TUNNEL_READY, before its
 * platform calls mqvpn_client_set_tun_active(): an embedder may activate the
 * TUN after tunnel_config_ready returns, as this harness does, and Android
 * stays there when it fails to create the TUN until its queued disconnect
 * runs. The client reconnects, as it does from AUTHENTICATING or
 * ESTABLISHED. */
TEST(client_conn_lost_in_tunnel_ready_reconnects)
{
    loopback_t lb;
    loopback_setup(&lb, tweak_reconnect_hourly);
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    ASSERT_EQ(mqvpn_client_get_state(lb.cli), MQVPN_STATE_TUNNEL_READY);

    ASSERT_EQ(mqvpn_client_test_kill_conn(lb.cli), 0);
    loopback_pump_until(&lb, done_client_reconnecting, 5000);
    ASSERT_EQ(mqvpn_client_get_state(lb.cli), MQVPN_STATE_RECONNECTING);

    loopback_teardown(&lb);
}

/* A 1000-byte IPv4/UDP packet from the client's current tunnel address. */
static void
uplink_pkt(uint8_t pkt[1000])
{
    memset(pkt, 0, 1000);
    pkt[0] = 0x45;
    pkt[2] = 1000 >> 8;
    pkt[3] = 1000 & 0xff;
    pkt[8] = 64;
    pkt[9] = 17;
    memcpy(pkt + 12, g_cli_tunnel_info.assigned_ip, 4);
    memset(pkt + 16, 8, 4);
}

static int
done_never(loopback_t *lb)
{
    (void)lb;
    return 0;
}

static int
done_second_tunnel(loopback_t *lb)
{
    (void)lb;
    return g_cli_tunnel_ready_called >= 2;
}

static int g_tun_output_want;

static int
done_server_tun_output(loopback_t *lb)
{
    (void)lb;
    return g_tun_output_called >= g_tun_output_want;
}

/* A connection can die while its send queue is full and the client has
 * stopped taking TUN packets (all paths dead under load). xquic announces
 * free send space only on a connection whose own send failed, so the next
 * connection must not inherit that stop: the uplink resumes once its tunnel
 * is up. */
TEST(client_reconnect_clears_backpressure)
{
    loopback_t lb;
    loopback_setup(&lb, tweak_reconnect_hourly);
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    mqvpn_client_set_tun_active(lb.cli, 1, -1);
    /* Without the datagram queue, which takes what xquic refuses (tested in
     * client_reconnect_drops_dgram_queue). */
    ASSERT_EQ(mqvpn_client_test_set_dgram_fq(lb.cli, 0), 0);

    /* No pump: nothing leaves xquic's send queue, so it fills. */
    uint8_t pkt[1000];
    uplink_pkt(pkt);
    int rc = MQVPN_OK;
    for (int k = 0; k < 100000 && rc == MQVPN_OK; k++)
        rc = mqvpn_client_on_tun_packet(lb.cli, pkt, sizeof(pkt));
    ASSERT_EQ(rc, MQVPN_ERR_AGAIN);
    mqvpn_interest_t in;
    ASSERT_EQ(mqvpn_client_get_interest(lb.cli, &in), MQVPN_OK);
    ASSERT_EQ(in.tun_readable, 0);

    /* The connection dies before the queue drains. */
    ASSERT_EQ(mqvpn_client_test_kill_conn(lb.cli), 0);
    loopback_pump_until(&lb, done_client_reconnecting, 5000);
    ASSERT_EQ(mqvpn_client_get_state(lb.cli), MQVPN_STATE_RECONNECTING);
    mqvpn_client_set_tun_active(lb.cli, 0, -1); /* the platforms drop the TUN here */

    ASSERT_EQ(mqvpn_client_connect(lb.cli), MQVPN_OK);
    loopback_pump_until(&lb, done_second_tunnel, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 2);
    mqvpn_client_set_tun_active(lb.cli, 1, -1);
    ASSERT_EQ(mqvpn_client_get_state(lb.cli), MQVPN_STATE_ESTABLISHED);
    loopback_pump_until(&lb, done_never, 500); /* any write notify xquic sends */

    ASSERT_EQ(mqvpn_client_get_interest(lb.cli, &in), MQVPN_OK);
    ASSERT_EQ(in.tun_readable, 1);
    uplink_pkt(pkt);
    g_tun_output_want = g_tun_output_called + 1;
    ASSERT_EQ(mqvpn_client_on_tun_packet(lb.cli, pkt, sizeof(pkt)), MQVPN_OK);
    loopback_pump_until(&lb, done_server_tun_output, 5000);
    ASSERT_EQ(g_tun_output_called, g_tun_output_want);

    loopback_teardown(&lb);
}

/* With the datagram queue the client keeps reading the TUN when xquic's send
 * queue is full: the queue takes the packets and drops from the largest flow
 * once full. A connection that dies then must not hand its queued packets to
 * the next one: the new connection starts with an empty queue and its uplink
 * works. */
TEST(client_reconnect_drops_dgram_queue)
{
    loopback_t lb;
    loopback_setup(&lb, tweak_reconnect_hourly);
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    mqvpn_client_set_tun_active(lb.cli, 1, -1);

    /* No pump: xquic's send queue fills, then the datagram queue (past its
     * 4 MiB). */
    uint8_t pkt[1000];
    uplink_pkt(pkt);
    for (int k = 0; k < 5000; k++)
        ASSERT_EQ(mqvpn_client_on_tun_packet(lb.cli, pkt, sizeof(pkt)), MQVPN_OK);
    ASSERT_EQ(mqvpn_client_test_dgram_fq_dropped(lb.cli) > 0, 1);
    mqvpn_interest_t in;
    ASSERT_EQ(mqvpn_client_get_interest(lb.cli, &in), MQVPN_OK);
    ASSERT_EQ(in.tun_readable, 1);

    ASSERT_EQ(mqvpn_client_test_kill_conn(lb.cli), 0);
    loopback_pump_until(&lb, done_client_reconnecting, 5000);
    ASSERT_EQ(mqvpn_client_get_state(lb.cli), MQVPN_STATE_RECONNECTING);
    mqvpn_client_set_tun_active(lb.cli, 0, -1);

    ASSERT_EQ(mqvpn_client_connect(lb.cli), MQVPN_OK);
    loopback_pump_until(&lb, done_second_tunnel, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 2);
    mqvpn_client_set_tun_active(lb.cli, 1, -1);
    ASSERT_EQ(mqvpn_client_test_dgram_fq_dropped(lb.cli), 0);

    uplink_pkt(pkt);
    g_tun_output_want = g_tun_output_called + 1;
    ASSERT_EQ(mqvpn_client_on_tun_packet(lb.cli, pkt, sizeof(pkt)), MQVPN_OK);
    loopback_pump_until(&lb, done_server_tun_output, 5000);
    ASSERT_EQ(g_tun_output_called, g_tun_output_want);

    loopback_teardown(&lb);
}

/* The packets the server's datagram queue drops count in the session's
 * dropped figure, as the ones xquic refused did before the queue. */
TEST(server_dgram_queue_drops_counted)
{
    loopback_t lb;
    loopback_setup(&lb, NULL);
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    uint32_t off = g_cli_tunnel_info.assigned_ip[3]; /* pool 10.0.0.0/24 */
    ASSERT_EQ(mqvpn_server_test_dgram_dropped(lb.svr, off), 0);

    /* No pump: xquic's send queue fills, then the datagram queue. */
    uint8_t pkt[1000];
    uplink_pkt(pkt);
    memcpy(pkt + 16, pkt + 12, 4);
    memset(pkt + 12, 8, 4);
    for (int k = 0; k < 5000; k++)
        ASSERT_EQ(mqvpn_server_on_tun_packet(lb.svr, pkt, sizeof(pkt)), MQVPN_OK);
    int64_t dropped = mqvpn_server_test_dgram_dropped(lb.svr, off);
    /* 5000 sent, at most 256 in xquic and 4194 (4 MiB) in the queue; more go
     * if the loop takes longer than the queue's 40 ms */
    ASSERT_EQ(dropped >= 5000 - 256 - 4194 && dropped < 5000, 1);

    loopback_teardown(&lb);
}

/* ── Datagram dispatch on the Context ID ── */

/* One loopback tunnel; then one HTTP Datagram of the given Context ID goes to
 * the server's receive callback. ip_off is where the inner IPv4 packet starts
 * in payload (SIZE_MAX: none); its source is set to the client's tunnel
 * address, known once the tunnel is up. Returns how many packets reached the
 * TUN. */
static int
ctx_dgram_run(mqvpn_reorder_mode_t cli_mode, mqvpn_reorder_mode_t svr_mode,
              uint64_t ctx_id, uint8_t *payload, size_t len, size_t ip_off,
              mqvpn_reorder_stats_t *before, mqvpn_reorder_stats_t *after)
{
    loopback_t lb;
    g_lb_server_reorder = svr_mode;
    loopback_setup(&lb, cli_mode == MQVPN_REORDER_ON ? tweak_reorder_on : NULL);
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    uint32_t off = g_cli_tunnel_info.assigned_ip[3]; /* pool 10.0.0.0/24 */
    if (ip_off != SIZE_MAX)
        memcpy(payload + ip_off + 12, g_cli_tunnel_info.assigned_ip, 4);
    ASSERT_EQ(mqvpn_server_get_reorder_stats(lb.svr, before), 0);
    int calls = g_tun_output_called;
    ASSERT_EQ(mqvpn_server_test_dgram_read(lb.svr, off, ctx_id, payload, len), 0);
    int n = g_tun_output_called - calls;
    ASSERT_EQ(mqvpn_server_get_reorder_stats(lb.svr, after), 0);
    loopback_teardown(&lb);
    g_lb_server_reorder = MQVPN_REORDER_OFF;
    return n;
}

/* [flags][seq48][1000-byte IPv4/UDP packet] for Context ID 2 */
static size_t
ctx2_payload(uint8_t *buf, uint64_t seq)
{
    uint8_t pkt[1000];
    uplink_pkt(pkt);
    mqvpn_reorder_wire_encode(buf, 0, seq);
    memcpy(buf + MQVPN_REORDER_HDR_LEN, pkt, sizeof(pkt));
    return MQVPN_REORDER_HDR_LEN + sizeof(pkt);
}

TEST(server_ctx2_registered_delivered)
{
    mqvpn_reorder_stats_t b, a;
    uint8_t buf[MQVPN_REORDER_HDR_LEN + 1000];
    size_t n = ctx2_payload(buf, 0);
    ASSERT_EQ(ctx_dgram_run(MQVPN_REORDER_ON, MQVPN_REORDER_ON, MQVPN_CTX_REORDER, buf, n,
                            MQVPN_REORDER_HDR_LEN, &b, &a),
              1);
    ASSERT_EQ(a.delivered_count, b.delivered_count + 1);
}

TEST(server_ctx2_unregistered_dropped)
{
    /* server Reorder on, the client did not advertise it */
    mqvpn_reorder_stats_t b, a;
    uint8_t buf[MQVPN_REORDER_HDR_LEN + 1000];
    size_t n = ctx2_payload(buf, 0);
    ASSERT_EQ(ctx_dgram_run(MQVPN_REORDER_OFF, MQVPN_REORDER_ON, MQVPN_CTX_REORDER, buf,
                            n, MQVPN_REORDER_HDR_LEN, &b, &a),
              0);
    ASSERT_EQ(memcmp(&a, &b, sizeof(a)), 0);
}

TEST(server_ctx0_non_ip_dropped)
{
    /* an old v1 frame: type 0x01, flags, seq48, then the packet */
    mqvpn_reorder_stats_t b, a;
    uint8_t buf[8 + 1000] = {0x01};
    uint8_t pkt[1000];
    uplink_pkt(pkt);
    memcpy(buf + 8, pkt, sizeof(pkt));
    ASSERT_EQ(ctx_dgram_run(MQVPN_REORDER_ON, MQVPN_REORDER_ON, MQVPN_CTX_IP, buf,
                            sizeof(buf), 8, &b, &a),
              0);
    ASSERT_EQ(memcmp(&a, &b, sizeof(a)), 0);
}

TEST(server_ctx2_short_dropped)
{
    mqvpn_reorder_stats_t b, a;
    uint8_t buf[MQVPN_REORDER_HDR_LEN - 1] = {0};
    ASSERT_EQ(ctx_dgram_run(MQVPN_REORDER_ON, MQVPN_REORDER_ON, MQVPN_CTX_REORDER, buf,
                            sizeof(buf), SIZE_MAX, &b, &a),
              0);
    ASSERT_EQ(memcmp(&a, &b, sizeof(a)), 0);
}

/* ── Context ID 4: redundant-copy dedup ── */

static void
tweak_redundant_dedup(mqvpn_config_t *cfg)
{
    ASSERT_EQ(mqvpn_config_set_redundant(cfg, 1, NULL, 0), MQVPN_OK);
}

static void
tweak_redundant_dedup_reconnect(mqvpn_config_t *cfg)
{
    tweak_redundant_dedup(cfg);
    mqvpn_config_set_reconnect(cfg, 1, 3600);
}

static void
tweak_redundant_no_dedup(mqvpn_config_t *cfg)
{
    tweak_redundant_dedup(cfg);
    ASSERT_EQ(mqvpn_config_set_redundant_dedup(cfg, 0), MQVPN_OK);
}

static void
tweak_server_dedup_off(mqvpn_config_t *cfg)
{
    ASSERT_EQ(mqvpn_config_set_redundant_dedup(cfg, 0), MQVPN_OK);
}

/* [seq32][1000-byte IPv4/UDP packet from the client's tunnel address] */
static size_t
ctx4_payload(uint8_t *buf, uint32_t seq)
{
    uint8_t pkt[1000];
    uplink_pkt(pkt);
    buf[0] = (uint8_t)(seq >> 24);
    buf[1] = (uint8_t)(seq >> 16);
    buf[2] = (uint8_t)(seq >> 8);
    buf[3] = (uint8_t)seq;
    memcpy(buf + MQVPN_DEDUP_HDR_LEN, pkt, sizeof(pkt));
    return MQVPN_DEDUP_HDR_LEN + sizeof(pkt);
}

/* The one client's dedup counters, as get_status reports them. */
static void
dedup_counters(loopback_t *lb, uint64_t *dropped, uint64_t *too_old)
{
    mqvpn_internal_client_row_t r[2];
    ASSERT_EQ(mqvpn_server_get_client_rows(lb->svr, r, 2), 1);
    *dropped = r[0].dedup_dropped;
    *too_old = r[0].dedup_too_old;
}

/* Feeds Context ID 4 payload `seq` to the server; returns what reached the TUN. */
static int
ctx4_feed(loopback_t *lb, uint32_t seq)
{
    uint8_t buf[MQVPN_DEDUP_HDR_LEN + 1000];
    size_t n = ctx4_payload(buf, seq);
    int calls = g_tun_output_called;
    ASSERT_EQ(mqvpn_server_test_dgram_read(lb->svr, g_cli_tunnel_info.assigned_ip[3],
                                           MQVPN_CTX_DEDUP, buf, n),
              0);
    return g_tun_output_called - calls;
}

TEST(server_ctx4_first_passes_copy_dropped)
{
    loopback_t lb;
    loopback_setup(&lb, tweak_redundant_dedup);
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    ASSERT_EQ(mqvpn_client_test_conn_peer_dedup(lb.cli), 1);
    uint64_t dr, old;
    ASSERT_EQ(ctx4_feed(&lb, 7), 1);
    ASSERT_EQ(ctx4_feed(&lb, 7), 0);
    dedup_counters(&lb, &dr, &old);
    ASSERT_EQ(dr, 1);
    ASSERT_EQ(old, 0);
    loopback_teardown(&lb);
}

TEST(server_ctx4_too_old_counted)
{
    loopback_t lb;
    loopback_setup(&lb, tweak_redundant_dedup);
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    uint64_t dr, old;
    ASSERT_EQ(ctx4_feed(&lb, 1000000), 1);
    ASSERT_EQ(ctx4_feed(&lb, 0), 0);
    dedup_counters(&lb, &dr, &old);
    ASSERT_EQ(dr, 0);
    ASSERT_EQ(old, 1);
    loopback_teardown(&lb);
}

TEST(server_ctx4_unregistered_dropped)
{
    /* the client is not redundant, so it did not advertise */
    loopback_t lb;
    loopback_setup(&lb, NULL);
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    uint64_t dr, old;
    ASSERT_EQ(ctx4_feed(&lb, 0), 0);
    ASSERT_EQ(ctx4_feed(&lb, 0), 0);
    dedup_counters(&lb, &dr, &old);
    ASSERT_EQ(dr, 0);
    ASSERT_EQ(old, 0);
    loopback_teardown(&lb);
}

TEST(server_ctx4_short_dropped)
{
    loopback_t lb;
    loopback_setup(&lb, tweak_redundant_dedup);
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    uint8_t buf[MQVPN_DEDUP_HDR_LEN] = {0};
    int calls = g_tun_output_called;
    ASSERT_EQ(mqvpn_server_test_dgram_read(lb.svr, g_cli_tunnel_info.assigned_ip[3],
                                           MQVPN_CTX_DEDUP, buf, sizeof(buf)),
              0);
    ASSERT_EQ(g_tun_output_called - calls, 0);
    uint64_t dr, old;
    dedup_counters(&lb, &dr, &old);
    ASSERT_EQ(dr, 0);
    ASSERT_EQ(old, 0);
    /* a short frame did not use up the window: seq 0 still passes */
    ASSERT_EQ(ctx4_feed(&lb, 0), 1);
    loopback_teardown(&lb);
}

TEST(server_dedup_off_no_echo)
{
    loopback_t lb;
    g_lb_server_tweak = tweak_server_dedup_off;
    loopback_setup(&lb, tweak_redundant_dedup);
    g_lb_server_tweak = NULL;
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    ASSERT_EQ(mqvpn_client_test_conn_peer_dedup(lb.cli), 0);
    ASSERT_EQ(ctx4_feed(&lb, 0), 0);
    loopback_teardown(&lb);
}

TEST(server_client_dedup_off_no_advertise)
{
    loopback_t lb;
    loopback_setup(&lb, tweak_redundant_no_dedup);
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    ASSERT_EQ(mqvpn_client_test_conn_peer_dedup(lb.cli), 0);
    ASSERT_EQ(ctx4_feed(&lb, 0), 0);
    loopback_teardown(&lb);
}

TEST(server_new_connection_starts_empty_window)
{
    loopback_t lb;
    loopback_setup(&lb, tweak_redundant_dedup_reconnect);
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    uint64_t dr, old;
    ASSERT_EQ(ctx4_feed(&lb, 0), 1);
    ASSERT_EQ(ctx4_feed(&lb, 0), 0);
    dedup_counters(&lb, &dr, &old);
    ASSERT_EQ(dr, 1);

    ASSERT_EQ(mqvpn_client_test_kill_conn(lb.cli), 0);
    loopback_pump_until(&lb, done_client_reconnecting, 5000);
    ASSERT_EQ(mqvpn_client_connect(lb.cli), MQVPN_OK);
    loopback_pump_until(&lb, done_second_tunnel, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 2);
    ASSERT_EQ(mqvpn_client_test_conn_peer_dedup(lb.cli), 1);

    dedup_counters(&lb, &dr, &old);
    ASSERT_EQ(dr, 0);
    ASSERT_EQ(old, 0);
    ASSERT_EQ(ctx4_feed(&lb, 0), 1);
    loopback_teardown(&lb);
}

/* UDP 5000 -> 443 from outside to the client's tunnel address. */
static void
downlink_udp_pkt(uint8_t pkt[1000])
{
    uplink_pkt(pkt);
    memcpy(pkt + 16, pkt + 12, 4);
    memset(pkt + 12, 8, 4);
    pkt[20] = 0x13;
    pkt[21] = 0x88;
    pkt[22] = 0x01;
    pkt[23] = 0xbb;
    pkt[24] = 980 >> 8;
    pkt[25] = 980 & 0xff;
}

/* A send of the server's queue drain can run the connection logic (UdpGso
 * off: the send is not deferred), which ends the session when the client has
 * closed its CONNECT-IP stream. The drain must not touch the queue the
 * release freed (ASan), nor the reorder state it took before the send. */
static void
tweak_no_gso(mqvpn_config_t *cfg)
{
    ASSERT_EQ(mqvpn_config_set_udp_gso(cfg, 0), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_set_reorder_enabled(cfg, MQVPN_REORDER_ON), MQVPN_OK);
}

TEST(server_tunnel_stream_closed_while_queued)
{
    for (int round = 0; round < 8; round++) {
        loopback_t lb;
        g_lb_server_tweak = tweak_no_gso;
        loopback_setup(&lb, tweak_reorder_on);
        g_lb_server_tweak = NULL;
        loopback_pump_until(&lb, done_established, 10000);
        ASSERT_EQ(g_cli_tunnel_ready_called, 1);

        uint8_t pkt[1000];
        downlink_udp_pkt(pkt);
        ASSERT_EQ(mqvpn_client_test_close_tunnel_stream(lb.cli), 0);
        /* xquic ends the stream from a timer, 3 PTOs after its last packet.
         * Once that packet is out, let the timer come due while packets are
         * queued and xquic, after some ACKs, has room again: the next engine
         * run is then in a send of the queue's drain. */
        for (int k = 0; k < 100 && !g_client_disconnected_called; k++) {
            mqvpn_bind_posix_server_drain(lb.svr_tctx, lb.svr, 64);
            struct timespec ts = {.tv_nsec = 200000000};
            if (k >= 20) nanosleep(&ts, NULL);
            for (int n = 0; n < 600 && !g_client_disconnected_called; n++)
                mqvpn_server_on_tun_packet(lb.svr, pkt, sizeof(pkt));
            if (!g_client_disconnected_called) mqvpn_server_tick(lb.svr);
            mqvpn_bind_posix_path_drain(lb.cli_tctx, lb.cli, lb.path_h, 64);
            mqvpn_client_tick(lb.cli);
        }
        ASSERT_EQ(g_client_disconnected_called, 1);
        loopback_teardown(&lb);
    }
}

/* The server takes the reorder sequence when a packet leaves the queue: the
 * ones the full queue dropped use none, so the next one is always the number
 * of packets sent. */
TEST(server_queue_drops_leave_no_reorder_gap)
{
    loopback_t lb;
    g_lb_server_tweak = tweak_reorder_on;
    loopback_setup(&lb, tweak_reorder_on);
    g_lb_server_tweak = NULL;
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    uint32_t off = g_cli_tunnel_info.assigned_ip[3]; /* pool 10.0.0.0/24 */
    ASSERT_EQ(mqvpn_client_set_tun_active(lb.cli, 1, -1), MQVPN_OK);

    uint8_t pkt[1000];
    downlink_udp_pkt(pkt);
    for (int k = 0; k < 5000; k++)
        ASSERT_EQ(mqvpn_server_on_tun_packet(lb.svr, pkt, sizeof(pkt)), MQVPN_OK);
    int64_t dropped = mqvpn_server_test_dgram_dropped(lb.svr, off);
    ASSERT_EQ(dropped > 0, 1);
    mqvpn_stats_t st = {.struct_size = sizeof(st)};
    ASSERT_EQ(mqvpn_server_get_stats(lb.svr, &st), MQVPN_OK);
    ASSERT_EQ((int64_t)st.dgram_sent < 5000 - dropped, 1); /* some wait */
    ASSERT_EQ(mqvpn_server_test_reorder_next_seq(lb.svr, off, pkt, sizeof(pkt)),
              (int64_t)st.dgram_sent);

    /* until all are sent or dropped: on a slow machine the drain also drops
     * packets that waited out twice the wait limit */
    for (int k = 0; k < 20 && (int64_t)st.dgram_sent < 5000 - dropped; k++) {
        loopback_pump_until(&lb, done_never, 500);
        ASSERT_EQ(mqvpn_server_get_stats(lb.svr, &st), MQVPN_OK);
        dropped = mqvpn_server_test_dgram_dropped(lb.svr, off);
    }
    ASSERT_EQ((int64_t)st.dgram_sent, 5000 - dropped);
    ASSERT_EQ(mqvpn_server_test_reorder_next_seq(lb.svr, off, pkt, sizeof(pkt)),
              (int64_t)st.dgram_sent);
    /* the stamped packets travelled on Context ID 2 and the client's engine
     * took them */
    mqvpn_reorder_stats_t rs;
    ASSERT_EQ(mqvpn_client_get_reorder_stats(lb.cli, &rs), 0);
    ASSERT_EQ(rs.delivered_count > 0, 1);
    loopback_teardown(&lb);
}

/* max_clients config boundary */

/* ── A client's status lists its live paths, however many it closed ──
 *
 * xquic keeps a closed path in the connection's path list, and so in
 * xqc_conn_get_stats()'s paths_info, until the connection ends, and a
 * network that comes back takes a new path ID. The status has room for
 * MQVPN_MAX_PATHS paths, so the paths still open come first. */

typedef struct {
    int svr_fd;
    void *svr_tctx;
    mqvpn_server_t *svr;
    mqvpn_client_t *cli;
    int cli_fd[2];
    void *cli_tctx[2];
    mqvpn_path_handle_t ph[2];
} status_churn_t;

static void
status_churn_pump(status_churn_t *f, int ms)
{
    for (int elapsed = 0; elapsed < ms;) {
        drain_and_tick2(f->svr, f->svr_tctx, f->cli, f->cli_tctx, f->ph);
        struct pollfd pfds[3] = {
            {.fd = f->svr_fd, .events = POLLIN},
            {.fd = f->cli_fd[0], .events = POLLIN},
            {.fd = f->cli_fd[1], .events = POLLIN},
        };
        int w = poll(pfds, 3, 10);
        elapsed += (w == 0) ? 10 : 1;
    }
}

static int
status_churn_pump_until_active(status_churn_t *f, int want, int max_ms)
{
    for (int elapsed = 0; elapsed < max_ms; elapsed += 20) {
        status_churn_pump(f, 20);
        if (count_active_paths(f->cli) == want) return 1;
    }
    return 0;
}

static void
status_churn_open_path(status_churn_t *f, int k)
{
    f->cli_fd[k] = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    ASSERT_NE(f->cli_fd[k], -1);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ASSERT_EQ(bind(f->cli_fd[k], (struct sockaddr *)&a, sizeof(a)), 0);
    socklen_t alen = sizeof(a);
    getsockname(f->cli_fd[k], (struct sockaddr *)&a, &alen);
    mqvpn_path_desc_t desc;
    memset(&desc, 0, sizeof(desc));
    desc.struct_size = sizeof(desc);
    memcpy(desc.local_addr, &a, sizeof(a));
    desc.local_addr_len = sizeof(a);
    mqvpn_bind_posix_opts_t bopts = {0};
    bopts.struct_size = sizeof(bopts);
    bopts.socket_buf_bytes = -1;
    void *tctx = NULL;
    ASSERT_EQ(mqvpn_bind_posix_path_new(f->cli_fd[k], &bopts, &tctx), MQVPN_OK);
    /* A removed slot is reused once xquic has closed its path too. */
    f->ph[k] = (mqvpn_path_handle_t)-1;
    for (int elapsed = 0; elapsed < 5000; elapsed += 10) {
        f->ph[k] =
            mqvpn_client_add_path(f->cli, &desc, mqvpn_bind_posix_path_ops(), tctx, NULL);
        if (f->ph[k] != (mqvpn_path_handle_t)-1) break;
        status_churn_pump(f, 10);
    }
    ASSERT_NE(f->ph[k], (mqvpn_path_handle_t)-1);
    f->cli_tctx[k] = tctx;
}

TEST(server_status_lists_live_paths_after_path_churn)
{
    status_churn_t f;
    reset_mocks();
    g_cli_tunnel_ready_called = 0;
    memset(&f, 0, sizeof(f));
    f.cli_fd[0] = f.cli_fd[1] = -1;

    f.svr_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    ASSERT_NE(f.svr_fd, -1);
    struct sockaddr_in svr_addr;
    memset(&svr_addr, 0, sizeof(svr_addr));
    svr_addr.sin_family = AF_INET;
    svr_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ASSERT_EQ(bind(f.svr_fd, (struct sockaddr *)&svr_addr, sizeof(svr_addr)), 0);
    socklen_t alen = sizeof(svr_addr);
    getsockname(f.svr_fd, (struct sockaddr *)&svr_addr, &alen);

    /* 16 path IDs up front on both ends, so no re-creation below waits for
     * a MAX_PATH_ID grant. */
    mqvpn_config_t *svr_cfg = make_server_config();
    mqvpn_config_set_multipath(svr_cfg, 1);
    ASSERT_EQ(mqvpn_config_set_init_max_path_id(svr_cfg, 16), MQVPN_OK);
    mqvpn_server_callbacks_t svr_cbs = MQVPN_SERVER_CALLBACKS_INIT;
    svr_cbs.tun_output = mock_tun_output;
    svr_cbs.tunnel_config_ready = mock_tunnel_config_ready;
    f.svr = mqvpn_server_new(svr_cfg, &svr_cbs, NULL);
    ASSERT_NOT_NULL(f.svr);
    mqvpn_config_free(svr_cfg);
    mqvpn_bind_posix_opts_t svr_bopts = {0};
    svr_bopts.struct_size = sizeof(svr_bopts);
    svr_bopts.socket_buf_bytes = -1;
    ASSERT_EQ(mqvpn_bind_posix_server_new(f.svr_fd, &svr_bopts, &f.svr_tctx), MQVPN_OK);
    ASSERT_EQ(mqvpn_server_set_transport(f.svr, mqvpn_bind_posix_server_ops(), f.svr_tctx,
                                         (struct sockaddr *)&svr_addr, sizeof(svr_addr)),
              MQVPN_OK);
    ASSERT_EQ(mqvpn_server_start(f.svr), MQVPN_OK);

    mqvpn_config_t *cli_cfg = mqvpn_config_new();
    mqvpn_config_set_server(cli_cfg, "127.0.0.1", ntohs(svr_addr.sin_port));
    mqvpn_config_set_insecure(cli_cfg, 1);
    mqvpn_config_set_multipath(cli_cfg, 1);
    ASSERT_EQ(mqvpn_config_set_init_max_path_id(cli_cfg, 16), MQVPN_OK);
    mqvpn_config_set_log_level(cli_cfg, MQVPN_LOG_ERROR);
    mqvpn_client_callbacks_t cli_cbs = MQVPN_CLIENT_CALLBACKS_INIT;
    cli_cbs.tun_output = mock_cli_tun_output;
    cli_cbs.tunnel_config_ready = mock_cli_tunnel_ready;
    f.cli = mqvpn_client_new(cli_cfg, &cli_cbs, NULL);
    ASSERT_NOT_NULL(f.cli);
    mqvpn_config_free(cli_cfg);

    status_churn_open_path(&f, 0);
    status_churn_open_path(&f, 1);
    mqvpn_client_set_server_addr(f.cli, (struct sockaddr *)&svr_addr, sizeof(svr_addr));
    ASSERT_EQ(mqvpn_client_connect(f.cli), MQVPN_OK);
    for (int elapsed = 0; elapsed < 15000 && g_cli_tunnel_ready_called == 0;
         elapsed += 20)
        status_churn_pump(&f, 20);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    mqvpn_client_set_tun_active(f.cli, 1, -1);
    ASSERT_EQ(status_churn_pump_until_active(&f, 2, 15000), 1);

    /* Eight times, the second path's network goes away and comes back. */
    for (int cycle = 0; cycle < 8; cycle++) {
        ASSERT_EQ(mqvpn_client_remove_path(f.cli, f.ph[1]), MQVPN_OK);
        close(f.cli_fd[1]);
        ASSERT_EQ(mqvpn_client_on_platform_path_released(f.cli, f.ph[1]), MQVPN_OK);
        f.cli_tctx[1] = NULL;
        f.cli_fd[1] = -1;
        status_churn_open_path(&f, 1);
        ASSERT_EQ(status_churn_pump_until_active(&f, 2, 5000), 1);
    }

    /* Both live paths are in the server's status of this client, ACTIVE. */
    int active = 0;
    for (int elapsed = 0; elapsed < 5000 && active != 2; elapsed += 100) {
        status_churn_pump(&f, 100);
        mqvpn_client_info_t ci[2];
        int n = 0;
        ASSERT_EQ(mqvpn_server_get_client_info(f.svr, ci, 2, &n), MQVPN_OK);
        ASSERT_EQ(n, 1);
        ASSERT_EQ(ci[0].n_paths <= MQVPN_MAX_PATHS, 1);
        active = 0;
        for (int p = 0; p < ci[0].n_paths; p++)
            if (ci[0].paths[p].state == MQVPN_XQC_PATH_STATE_ACTIVE) active++;
    }
    ASSERT_EQ(active, 2);

    mqvpn_client_destroy(f.cli);
    mqvpn_server_destroy(f.svr);
    close(f.svr_fd);
    for (int k = 0; k < 2; k++)
        if (f.cli_fd[k] >= 0) close(f.cli_fd[k]);
}

/* ── Path IDs: the client reconnects only once the server stops granting ──
 *
 * Every remove/add of a path (a WAN that failed and came back) takes a new
 * path ID, closed paths keep theirs until the connection ends, and the
 * server grants more on PATHS_BLOCKED (8 at a time) only up to its lifetime
 * cap (MQVPN_MAX_PATH_ID_GRANT, 255). Past the cap the re-added path can
 * never be created on this connection, so the client must reconnect for it
 * to join a new one; while a grant is merely on its way it must not. */

static int g_path_ids_left_log = 0;

static void
path_ids_log(mqvpn_log_level_t level, const char *msg, void *user_ctx)
{
    (void)level;
    (void)user_ctx;
    if (msg && strstr(msg, "no path ID left on this connection")) g_path_ids_left_log++;
}

/* Remove the second path as a platform does when its network goes away:
 * PATH_ABANDON, close the socket, report the release. */
static void
status_churn_remove_path(status_churn_t *f)
{
    ASSERT_EQ(mqvpn_client_remove_path(f->cli, f->ph[1]), MQVPN_OK);
    close(f->cli_fd[1]);
    ASSERT_EQ(mqvpn_client_on_platform_path_released(f->cli, f->ph[1]), MQVPN_OK);
    f->cli_tctx[1] = NULL;
    f->cli_fd[1] = -1;
}

/* Server and client (reconnect after 1 s) with the given initial maximum
 * path ID on both ends, two loopback paths, tunnel up, both paths ACTIVE. */
static void
status_churn_setup(status_churn_t *f, uint64_t init_max_path_id)
{
    reset_mocks();
    g_client_connected_called = 0;
    g_client_disconnected_called = 0;
    g_cli_tunnel_ready_called = 0;
    g_path_ids_left_log = 0;
    memset(f, 0, sizeof(*f));
    f->cli_fd[0] = f->cli_fd[1] = -1;

    f->svr_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    ASSERT_NE(f->svr_fd, -1);
    struct sockaddr_in svr_addr;
    memset(&svr_addr, 0, sizeof(svr_addr));
    svr_addr.sin_family = AF_INET;
    svr_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ASSERT_EQ(bind(f->svr_fd, (struct sockaddr *)&svr_addr, sizeof(svr_addr)), 0);
    socklen_t alen = sizeof(svr_addr);
    getsockname(f->svr_fd, (struct sockaddr *)&svr_addr, &alen);

    mqvpn_config_t *svr_cfg = make_server_config();
    mqvpn_config_set_multipath(svr_cfg, 1);
    ASSERT_EQ(mqvpn_config_set_init_max_path_id(svr_cfg, init_max_path_id), MQVPN_OK);
    mqvpn_server_callbacks_t svr_cbs = MQVPN_SERVER_CALLBACKS_INIT;
    svr_cbs.tun_output = mock_tun_output;
    svr_cbs.tunnel_config_ready = mock_tunnel_config_ready;
    svr_cbs.on_client_connected = mock_on_client_connected;
    svr_cbs.on_client_disconnected = mock_on_client_disconnected;
    f->svr = mqvpn_server_new(svr_cfg, &svr_cbs, NULL);
    ASSERT_NOT_NULL(f->svr);
    mqvpn_config_free(svr_cfg);
    mqvpn_bind_posix_opts_t svr_bopts = {0};
    svr_bopts.struct_size = sizeof(svr_bopts);
    svr_bopts.socket_buf_bytes = -1;
    ASSERT_EQ(mqvpn_bind_posix_server_new(f->svr_fd, &svr_bopts, &f->svr_tctx), MQVPN_OK);
    ASSERT_EQ(mqvpn_server_set_transport(f->svr, mqvpn_bind_posix_server_ops(),
                                         f->svr_tctx, (struct sockaddr *)&svr_addr,
                                         sizeof(svr_addr)),
              MQVPN_OK);
    ASSERT_EQ(mqvpn_server_start(f->svr), MQVPN_OK);

    mqvpn_config_t *cli_cfg = mqvpn_config_new();
    mqvpn_config_set_server(cli_cfg, "127.0.0.1", ntohs(svr_addr.sin_port));
    mqvpn_config_set_insecure(cli_cfg, 1);
    mqvpn_config_set_multipath(cli_cfg, 1);
    ASSERT_EQ(mqvpn_config_set_init_max_path_id(cli_cfg, init_max_path_id), MQVPN_OK);
    mqvpn_config_set_reconnect(cli_cfg, 1, 1);
    mqvpn_config_set_log_level(cli_cfg, MQVPN_LOG_WARN);
    mqvpn_client_callbacks_t cli_cbs = MQVPN_CLIENT_CALLBACKS_INIT;
    cli_cbs.tun_output = mock_cli_tun_output;
    cli_cbs.tunnel_config_ready = mock_cli_tunnel_ready;
    cli_cbs.log = path_ids_log;
    f->cli = mqvpn_client_new(cli_cfg, &cli_cbs, NULL);
    ASSERT_NOT_NULL(f->cli);
    mqvpn_config_free(cli_cfg);

    status_churn_open_path(f, 0);
    status_churn_open_path(f, 1);
    mqvpn_client_set_server_addr(f->cli, (struct sockaddr *)&svr_addr, sizeof(svr_addr));
    ASSERT_EQ(mqvpn_client_connect(f->cli), MQVPN_OK);
    for (int elapsed = 0; elapsed < 15000 && g_cli_tunnel_ready_called == 0;
         elapsed += 20)
        status_churn_pump(f, 20);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    mqvpn_client_set_tun_active(f->cli, 1, -1);
    ASSERT_EQ(status_churn_pump_until_active(f, 2, 15000), 1);
}

static void
status_churn_teardown(status_churn_t *f)
{
    mqvpn_client_destroy(f->cli);
    mqvpn_server_destroy(f->svr);
    close(f->svr_fd);
    for (int k = 0; k < 2; k++)
        if (f->cli_fd[k] >= 0) close(f->cli_fd[k]);
}

/* Past the server's cap: the path, tried once more 15 s after the first
 * refusal, is refused again, the client reconnects, and the path joins the
 * new connection. Both ends start at 128 path IDs, the most InitMaxPathId
 * allows; grants take the rest up to the cap. The cap must end the grant
 * below xquic's own path limit, or the last path is refused as a failed
 * creation and the client never reconnects. */
TEST(client_reconnects_when_path_ids_run_out)
{
    status_churn_t f;
    status_churn_setup(&f, 128);

    int cycles = 0;
    for (; cycles < 400; cycles++) {
        status_churn_remove_path(&f);
        status_churn_open_path(&f, 1);
        /* No path ID left: the path stays out (it would be up within ms). */
        if (!status_churn_pump_until_active(&f, 2, 2000)) break;
    }
    /* Paths 0 and 1 plus one ID per cycle: the cycle that found none. */
    ASSERT_EQ(cycles, MQVPN_MAX_PATH_ID_GRANT - 1);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);

    /* No grant comes: the path is refused again 15 s later, the client
     * reconnects, and the tunnel comes up again; the platform then brings
     * the TUN up as after any connect. */
    for (int elapsed = 0; elapsed < 30000 && g_cli_tunnel_ready_called < 2; elapsed += 20)
        status_churn_pump(&f, 20);
    ASSERT_EQ(g_path_ids_left_log, 1);
    ASSERT_EQ(g_cli_tunnel_ready_called, 2);
    mqvpn_client_set_tun_active(f.cli, 1, -1);
    ASSERT_EQ(status_churn_pump_until_active(&f, 2, 15000), 1);

    status_churn_teardown(&f);
}

/* Not at the cap: a refusal only asks for a grant, the path is created as
 * soon as the grant makes a path ID usable, and the connection stays. Both
 * ends start at the default 8 IDs, so from the 8th re-creation on the cycles
 * below run on granted IDs. */
TEST(client_keeps_connection_while_path_ids_are_granted)
{
    status_churn_t f;
    status_churn_setup(&f, 0);

    for (int cycle = 0; cycle < 20; cycle++) {
        status_churn_remove_path(&f);
        status_churn_open_path(&f, 1);
        ASSERT_EQ(status_churn_pump_until_active(&f, 2, 2000), 1);
    }
    ASSERT_EQ(g_path_ids_left_log, 0);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);

    status_churn_teardown(&f);
}

/* A grant that loss or an outage holds up for seconds, but less than 15 s:
 * the path is created when it comes, and the connection stays. */
TEST(client_keeps_connection_while_a_grant_is_late)
{
    status_churn_t f;
    status_churn_setup(&f, 0);

    /* IDs 2..8 go to the first seven re-creations; the eighth finds none. */
    for (int cycle = 0; cycle < 7; cycle++) {
        status_churn_remove_path(&f);
        status_churn_open_path(&f, 1);
        ASSERT_EQ(status_churn_pump_until_active(&f, 2, 2000), 1);
    }
    status_churn_remove_path(&f);
    status_churn_open_path(&f, 1);

    /* The server does not run for 9 s: the PATHS_BLOCKED waits in its
     * socket. */
    uint64_t refused_us = mqvpn_clock_us();
    while (mqvpn_clock_us() - refused_us < 9000000) {
        drain_and_tick2(NULL, NULL, f.cli, f.cli_tctx, f.ph);
        struct pollfd pfds[2] = {
            {.fd = f.cli_fd[0], .events = POLLIN},
            {.fd = f.cli_fd[1], .events = POLLIN},
        };
        poll(pfds, 2, 10);
    }
    ASSERT_EQ(g_path_ids_left_log, 0);
    ASSERT_EQ(count_active_paths(f.cli), 1);

    /* It runs again and grants; the path is created. */
    ASSERT_EQ(status_churn_pump_until_active(&f, 2, 15000), 1);
    ASSERT_EQ(g_path_ids_left_log, 0);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);

    status_churn_teardown(&f);
}

/* Past the cap, a refused path that goes away before the 15 s are up: no
 * path waits for a path ID, so the connection stays, and when the network
 * comes back its refusal starts a new wait instead of reconnecting at once. */
TEST(client_forgets_a_refusal_when_no_path_waits)
{
    status_churn_t f;
    status_churn_setup(&f, 128);

    int cycles = 0;
    for (; cycles < 400; cycles++) {
        status_churn_remove_path(&f);
        status_churn_open_path(&f, 1);
        if (!status_churn_pump_until_active(&f, 2, 2000)) break;
    }
    ASSERT_EQ(cycles, MQVPN_MAX_PATH_ID_GRANT - 1);
    status_churn_remove_path(&f);

    uint64_t removed_us = mqvpn_clock_us();
    while (mqvpn_clock_us() - removed_us < 16000000)
        status_churn_pump(&f, 100);
    ASSERT_EQ(g_path_ids_left_log, 0);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);

    status_churn_open_path(&f, 1);
    uint64_t readded_us = mqvpn_clock_us();
    while (mqvpn_clock_us() - readded_us < 3000000)
        status_churn_pump(&f, 100);
    ASSERT_EQ(g_path_ids_left_log, 0);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    ASSERT_EQ(count_active_paths(f.cli), 1);

    status_churn_teardown(&f);
}

/* Past the cap, a refused path on its retry timer, as a path whose creation
 * failed otherwise would be: its retries are refused too, and the one 15 s
 * after the first refusal makes the client reconnect. */
TEST(client_reconnects_when_a_retrying_path_runs_out_of_path_ids)
{
    status_churn_t f;
    status_churn_setup(&f, 128);

    int cycles = 0;
    for (; cycles < 400; cycles++) {
        status_churn_remove_path(&f);
        status_churn_open_path(&f, 1);
        if (!status_churn_pump_until_active(&f, 2, 2000)) break;
    }
    ASSERT_EQ(cycles, MQVPN_MAX_PATH_ID_GRANT - 1);
    ASSERT_EQ(
        mqvpn_client_apply_path_activation_failure(f.cli, f.ph[1], mqvpn_clock_us()), 0);

    for (int elapsed = 0; elapsed < 30000 && g_cli_tunnel_ready_called < 2; elapsed += 20)
        status_churn_pump(&f, 20);
    ASSERT_EQ(g_path_ids_left_log, 1);
    ASSERT_EQ(g_cli_tunnel_ready_called, 2);
    mqvpn_client_set_tun_active(f.cli, 1, -1);
    ASSERT_EQ(status_churn_pump_until_active(&f, 2, 15000), 1);

    status_churn_teardown(&f);
}

/* Past the cap, with the live path's network gone too (its sends fail), the
 * CONNECTION_CLOSE the watchdog asks for cannot be sent: the connection ends
 * at once instead of waiting for its idle timeout, and the client reconnects. */
TEST(client_reconnects_when_path_ids_run_out_and_its_close_cannot_be_sent)
{
    status_churn_t f;
    status_churn_setup(&f, 128);

    int cycles = 0;
    for (; cycles < 400; cycles++) {
        status_churn_remove_path(&f);
        status_churn_open_path(&f, 1);
        if (!status_churn_pump_until_active(&f, 2, 2000)) break;
    }
    ASSERT_EQ(cycles, MQVPN_MAX_PATH_ID_GRANT - 1);

    /* Path 0's socket now fails every send to the IPv4 server (ENETUNREACH). */
    int dead = socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    ASSERT_NE(dead, -1);
    int v6only = 1;
    ASSERT_EQ(setsockopt(dead, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only)), 0);
    ASSERT_EQ(dup2(dead, f.cli_fd[0]), f.cli_fd[0]);
    close(dead);

    for (int elapsed = 0; elapsed < 30000 && g_path_ids_left_log == 0; elapsed += 20)
        status_churn_pump(&f, 20);
    ASSERT_EQ(g_path_ids_left_log, 1);
    for (int elapsed = 0;
         elapsed < 1000 && mqvpn_client_get_state(f.cli) != MQVPN_STATE_RECONNECTING;
         elapsed += 20)
        status_churn_pump(&f, 20);
    ASSERT_EQ(mqvpn_client_get_state(f.cli), MQVPN_STATE_RECONNECTING);

    status_churn_teardown(&f);
}

/* Past the cap, a refusal 15 s after the first one marks the connection, and
 * the path is removed before the client ticks again: no refused path waits
 * any more, so the watchdog closes nothing. */
TEST(client_keeps_connection_when_the_refused_path_goes_before_the_watchdog)
{
    status_churn_t f;
    status_churn_setup(&f, 128);

    int cycles = 0;
    for (; cycles < 400; cycles++) {
        status_churn_remove_path(&f);
        status_churn_open_path(&f, 1);
        if (!status_churn_pump_until_active(&f, 2, 2000)) break;
    }
    ASSERT_EQ(cycles, MQVPN_MAX_PATH_ID_GRANT - 1);
    /* The refused path waits on its retry timer, its first retry pushed a
     * minute out, so nothing tries it before the reactivation below. */
    uint64_t refused_us = mqvpn_clock_us();
    ASSERT_EQ(
        mqvpn_client_apply_path_activation_failure(f.cli, f.ph[1], refused_us + 60000000),
        0);
    while (mqvpn_clock_us() - refused_us < 16000000)
        status_churn_pump(&f, 100);
    ASSERT_EQ(g_path_ids_left_log, 0);

    ASSERT_EQ(mqvpn_client_reactivate_path(f.cli, f.ph[1]), MQVPN_ERR_ENGINE);
    status_churn_remove_path(&f);

    uint64_t removed_us = mqvpn_clock_us();
    while (mqvpn_clock_us() - removed_us < 3000000)
        status_churn_pump(&f, 100);
    ASSERT_EQ(g_path_ids_left_log, 0);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    ASSERT_EQ(count_active_paths(f.cli), 1);

    status_churn_teardown(&f);
}

/* Past the cap, a refused path removed and added back before the client ticks
 * again, as a platform does when a network flaps: the refusal of the path
 * added back starts a wait of its own, so the connection is not closed when
 * the old wait would have run out a few seconds later. */
TEST(client_gives_a_path_added_back_before_the_next_tick_its_own_wait)
{
    status_churn_t f;
    status_churn_setup(&f, 128);

    int cycles = 0;
    for (; cycles < 400; cycles++) {
        status_churn_remove_path(&f);
        status_churn_open_path(&f, 1);
        if (!status_churn_pump_until_active(&f, 2, 2000)) break;
    }
    ASSERT_EQ(cycles, MQVPN_MAX_PATH_ID_GRANT - 1);
    /* The refusal came about 2 s ago; stay clear of its 15 s. */
    uint64_t start_us = mqvpn_clock_us();
    while (mqvpn_clock_us() - start_us < 11000000)
        status_churn_pump(&f, 100);
    ASSERT_EQ(g_path_ids_left_log, 0);

    status_churn_remove_path(&f);
    status_churn_open_path(&f, 1);

    uint64_t readded_us = mqvpn_clock_us();
    while (mqvpn_clock_us() - readded_us < 6000000)
        status_churn_pump(&f, 100);
    ASSERT_EQ(g_path_ids_left_log, 0);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    ASSERT_EQ(count_active_paths(f.cli), 1);

    status_churn_teardown(&f);
}

/* Past the cap, a refusal 15 s after the first one marks the connection, and
 * xquic reports a usable path ID before the client ticks again: the server
 * has granted after all, the wait ends, and the connection stays. */
TEST(client_keeps_connection_when_a_path_id_turns_usable_before_the_watchdog)
{
    status_churn_t f;
    status_churn_setup(&f, 128);

    int cycles = 0;
    for (; cycles < 400; cycles++) {
        status_churn_remove_path(&f);
        status_churn_open_path(&f, 1);
        if (!status_churn_pump_until_active(&f, 2, 2000)) break;
    }
    ASSERT_EQ(cycles, MQVPN_MAX_PATH_ID_GRANT - 1);
    /* As in client_keeps_connection_when_the_refused_path_goes_before_the_watchdog:
     * the path waits on its retry timer, nothing tries it before the call
     * below. */
    uint64_t refused_us = mqvpn_clock_us();
    ASSERT_EQ(
        mqvpn_client_apply_path_activation_failure(f.cli, f.ph[1], refused_us + 60000000),
        0);
    while (mqvpn_clock_us() - refused_us < 16000000)
        status_churn_pump(&f, 100);
    ASSERT_EQ(g_path_ids_left_log, 0);

    ASSERT_EQ(mqvpn_client_reactivate_path(f.cli, f.ph[1]), MQVPN_ERR_ENGINE);
    mqvpn_client_test_ready_to_create_path(f.cli);

    uint64_t ready_us = mqvpn_clock_us();
    while (mqvpn_clock_us() - ready_us < 3000000)
        status_churn_pump(&f, 100);
    ASSERT_EQ(g_path_ids_left_log, 0);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);

    status_churn_teardown(&f);
}

TEST(server_max_clients_config)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    mqvpn_config_set_listen(cfg, "0.0.0.0", 4433);
    mqvpn_config_set_max_clients(cfg, 1);
    ASSERT_EQ(cfg->max_clients, 1);

    /* Out of range is refused and the value is kept */
    ASSERT_EQ(mqvpn_config_set_max_clients(cfg, 0), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(cfg->max_clients, 1);

    mqvpn_config_free(cfg);
}

/* ── Fixed per-user tunnel addresses ── */

static void
srv_alice50_bob(mqvpn_config_t *cfg)
{
    mqvpn_config_set_log_level(cfg, MQVPN_LOG_INFO);
    ASSERT_EQ(mqvpn_config_add_user_ip(cfg, "alice", "ka", "10.0.0.50"), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_add_user(cfg, "bob", "kb"), MQVPN_OK);
}

static void
srv_alice50_bob_max1(mqvpn_config_t *cfg)
{
    srv_alice50_bob(cfg);
    mqvpn_config_set_max_clients(cfg, 1);
}

static void
cli_key_ka(mqvpn_config_t *cfg)
{
    mqvpn_config_set_auth_key(cfg, "ka");
    mqvpn_config_set_reconnect(cfg, 0, 0); /* an evicted client must stay gone */
}

static void
cli_key_kb(mqvpn_config_t *cfg)
{
    mqvpn_config_set_auth_key(cfg, "kb");
    mqvpn_config_set_reconnect(cfg, 0, 0);
}

/* A further client of the loopback server: own socket and key. */
typedef struct {
    int fd;
    void *tctx;
    mqvpn_client_t *cli;
    mqvpn_path_handle_t path_h;
    int ready;
    int tun_out;
    mqvpn_tunnel_info_t info;
} fx_cli_t;

static void
fx_cli_tun_output(const uint8_t *pkt, size_t len, void *user_ctx)
{
    (void)pkt;
    (void)len;
    ((fx_cli_t *)user_ctx)->tun_out++;
}

static void
fx_cli_ready(const mqvpn_tunnel_info_t *info, void *user_ctx)
{
    fx_cli_t *c = user_ctx;
    c->ready = 1;
    c->info = *info;
}

static void
fx_cli_start(loopback_t *lb, fx_cli_t *c, const char *key)
{
    memset(c, 0, sizeof(*c));
    c->fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    ASSERT_NE(c->fd, -1);
    struct sockaddr_in a = {.sin_family = AF_INET,
                            .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    ASSERT_EQ(bind(c->fd, (struct sockaddr *)&a, sizeof(a)), 0);
    socklen_t alen = sizeof(a);
    getsockname(c->fd, (struct sockaddr *)&a, &alen);

    mqvpn_config_t *cfg = mqvpn_config_new();
    mqvpn_config_set_server(cfg, "127.0.0.1", ntohs(lb->svr_addr.sin_port));
    mqvpn_config_set_insecure(cfg, 1);
    mqvpn_config_set_log_level(cfg, MQVPN_LOG_ERROR);
    mqvpn_config_set_auth_key(cfg, key);
    mqvpn_config_set_reconnect(cfg, 0, 0);
    mqvpn_client_callbacks_t cbs = MQVPN_CLIENT_CALLBACKS_INIT;
    cbs.tun_output = fx_cli_tun_output;
    cbs.tunnel_config_ready = fx_cli_ready;
    c->cli = mqvpn_client_new(cfg, &cbs, c);
    ASSERT_NOT_NULL(c->cli);
    mqvpn_config_free(cfg);

    mqvpn_path_desc_t desc;
    memset(&desc, 0, sizeof(desc));
    desc.struct_size = sizeof(desc);
    memcpy(desc.local_addr, &a, sizeof(a));
    desc.local_addr_len = sizeof(a);
    mqvpn_bind_posix_opts_t bo = {0};
    bo.struct_size = sizeof(bo);
    bo.udp_gso = 1;
    bo.socket_buf_bytes = -1;
    ASSERT_EQ(mqvpn_bind_posix_path_new(c->fd, &bo, &c->tctx), MQVPN_OK);
    c->path_h =
        mqvpn_client_add_path(c->cli, &desc, mqvpn_bind_posix_path_ops(), c->tctx, NULL);
    ASSERT_NE(c->path_h, (mqvpn_path_handle_t)-1);
    mqvpn_client_set_server_addr(c->cli, (struct sockaddr *)&lb->svr_addr,
                                 sizeof(lb->svr_addr));
    ASSERT_EQ(mqvpn_client_connect(c->cli), MQVPN_OK);
}

static void
fx_cli_stop(fx_cli_t *c)
{
    mqvpn_client_destroy(c->cli);
    close(c->fd);
}

/* The fixture's own client viewed as a pump participant (counters stay global). */
static fx_cli_t
fx_lb_view(const loopback_t *lb)
{
    fx_cli_t v = {
        .fd = lb->cli_fd, .tctx = lb->cli_tctx, .cli = lb->cli, .path_h = lb->path_h};
    return v;
}

/* Drive the server and the chosen clients until done(arg) or max_ms (wall clock);
 * done == NULL runs the whole budget. Unlisted clients are left unpumped. */
static void
fx_pump(loopback_t *lb, fx_cli_t **cl, int n, int (*done)(void *), void *arg, int max_ms)
{
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (;;) {
        mqvpn_bind_posix_server_drain(lb->svr_tctx, lb->svr, 64);
        for (int i = 0; i < n; i++)
            mqvpn_bind_posix_path_drain(cl[i]->tctx, cl[i]->cli, cl[i]->path_h, 64);
        mqvpn_server_tick(lb->svr);
        for (int i = 0; i < n; i++)
            mqvpn_client_tick(cl[i]->cli);
        if (done && done(arg)) return;
        clock_gettime(CLOCK_MONOTONIC, &t1);
        if ((t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000 >=
            max_ms)
            return;
        struct pollfd pf[1 + 8];
        pf[0] = (struct pollfd){.fd = lb->svr_fd, .events = POLLIN};
        for (int i = 0; i < n; i++)
            pf[1 + i] = (struct pollfd){.fd = cl[i]->fd, .events = POLLIN};
        poll(pf, 1 + n, 5);
    }
}

typedef struct {
    char kind;
    int n;
} ev_want_t;

static int
done_ev(void *arg)
{
    const ev_want_t *w = arg;
    return ev_count(w->kind) >= w->n;
}

static int
done_ready(void *arg)
{
    return ((fx_cli_t *)arg)->ready;
}

/* Start `c`, pump it (plus `others`) until its tunnel is up, then activate it. */
static void
fx_connect(loopback_t *lb, fx_cli_t *c, const char *key, fx_cli_t **others, int n_others)
{
    fx_cli_start(lb, c, key);
    fx_cli_t *cl[8];
    int n = 0;
    cl[n++] = c;
    for (int i = 0; i < n_others; i++)
        cl[n++] = others[i];
    fx_pump(lb, cl, n, done_ready, c, 10000);
    ASSERT_EQ(c->ready, 1);
    ASSERT_EQ(mqvpn_client_set_tun_active(c->cli, 1, -1), MQVPN_OK);
}

static void
fx_inner_pkt(uint8_t pkt[40], const uint8_t src[4], const uint8_t dst[4])
{
    memset(pkt, 0, 40);
    pkt[0] = 0x45;
    pkt[3] = 40;
    pkt[8] = 64;
    pkt[9] = 17;
    memcpy(pkt + 12, src, 4);
    memcpy(pkt + 16, dst, 4);
}

static void
lb_connect(loopback_t *lb, void (*svr_tweak)(mqvpn_config_t *),
           void (*cli_tweak)(mqvpn_config_t *))
{
    g_lb_server_tweak = svr_tweak;
    loopback_setup(lb, cli_tweak);
    g_lb_server_tweak = NULL;
    loopback_pump_until(lb, done_established, 10000);
    ASSERT_EQ(g_client_connected_called, 1);
    ASSERT_EQ(mqvpn_client_set_tun_active(lb->cli, 1, -1), MQVPN_OK);
}

/* What the last fx_plain_server() logged, one "<level>:<text>\n" per line. */
static char g_fx_log[1 << 16];

static void
fx_keep_log(mqvpn_log_level_t level, const char *msg, void *user_ctx)
{
    (void)user_ctx;
    size_t len = strlen(g_fx_log);
    snprintf(g_fx_log + len, sizeof(g_fx_log) - len, "%d:%s\n", (int)level, msg);
}

static int
fx_log_count(const char *needle)
{
    int n = 0;
    for (const char *p = g_fx_log; (p = strstr(p, needle)) != NULL; p++)
        n++;
    return n;
}

/* Whether the whole line was logged exactly once at this level. */
static int
fx_logged_once(mqvpn_log_level_t level, const char *text)
{
    char line[512];
    snprintf(line, sizeof(line), "%d:%s\n", (int)level, text);
    return fx_log_count(line) == 1;
}

static mqvpn_server_t *
fx_plain_server(void (*tweak)(mqvpn_config_t *))
{
    g_fx_log[0] = '\0';
    mqvpn_config_t *cfg = make_server_config();
    if (tweak) tweak(cfg);
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;
    cbs.log = fx_keep_log;
    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    return s;
}

static void
srv_alice_outside(mqvpn_config_t *cfg)
{
    ASSERT_EQ(mqvpn_config_add_user_ip(cfg, "alice", "ka", "10.0.1.5"), MQVPN_OK);
}

static void
srv_alice_server_addr(mqvpn_config_t *cfg)
{
    ASSERT_EQ(mqvpn_config_add_user_ip(cfg, "alice", "ka", "10.0.0.1"), MQVPN_OK);
}

static void
srv_alice_broadcast(mqvpn_config_t *cfg)
{
    ASSERT_EQ(mqvpn_config_add_user_ip(cfg, "alice", "ka", "255.255.255.255"), MQVPN_OK);
}

TEST(server_new_rejects_fixed_ip_outside_pool)
{
    ASSERT_NULL(fx_plain_server(srv_alice_outside));
    ASSERT_NULL(fx_plain_server(srv_alice_server_addr));
    ASSERT_NULL(fx_plain_server(srv_alice_broadcast));
}

TEST(fixed_ip_assigned)
{
    loopback_t lb;
    lb_connect(&lb, srv_alice50_bob, cli_key_ka);
    ASSERT_EQ(g_cli_tunnel_info.assigned_ip[3], 50);
    ASSERT_EQ(g_ev_n, 1);
    ASSERT_EQ(g_ev[0].kind, 'C');
    ASSERT_EQ(g_ev[0].id, 50);
    loopback_teardown(&lb);
}

static void
run_takeover(void (*svr_tweak)(mqvpn_config_t *))
{
    loopback_t lb;
    lb_connect(&lb, svr_tweak, cli_key_ka);
    ASSERT_EQ(g_cli_tunnel_info.assigned_ip[3], 50);
    fx_cli_t old1 = fx_lb_view(&lb);

    /* alice #2 connects while alice #1 is not pumped. */
    fx_cli_t a2;
    fx_connect(&lb, &a2, "ka", NULL, 0);
    ASSERT_EQ(a2.info.assigned_ip[3], 50);
    ASSERT_EQ(mqvpn_server_get_n_clients(lb.svr), 1);

    /* The evicted connection sends one packet before anything else happens. */
    int tun0 = g_tun_output_called;
    uint8_t pkt[40];
    fx_inner_pkt(pkt, g_cli_tunnel_info.assigned_ip, (const uint8_t[]){8, 8, 8, 8});
    ASSERT_EQ(mqvpn_client_on_tun_packet(lb.cli, pkt, sizeof(pkt)), MQVPN_OK);
    fx_cli_t *all[] = {&old1, &a2};
    ev_want_t x1 = {'X', 1};
    fx_pump(&lb, all, 2, done_ev, &x1, 5000);
    ASSERT_EQ(ev_count('X'), 1);
    ASSERT_EQ(g_tun_output_called, tun0);

    /* C50, D50, C50, X: one disconnect, teardown after the replacement. */
    ASSERT_EQ(g_ev_n, 4);
    const char want[] = "CDCX";
    for (int i = 0; i < 4; i++)
        ASSERT_EQ(g_ev[i].kind, want[i]);
    ASSERT_EQ(g_ev[1].id, 50);
    ASSERT_EQ(g_ev[2].id, 50);
    ASSERT_EQ(mqvpn_server_get_n_clients(lb.svr), 1);
    ASSERT_EQ(mqvpn_server_test_pool_used(lb.svr, 50), 1);

    /* alice #2 owns the address in both directions. */
    fx_inner_pkt(pkt, a2.info.assigned_ip, (const uint8_t[]){8, 8, 8, 8});
    ASSERT_EQ(mqvpn_client_on_tun_packet(a2.cli, pkt, sizeof(pkt)), MQVPN_OK);
    fx_cli_t *only2[] = {&a2};
    for (int i = 0; i < 400 && g_tun_output_called == tun0; i++)
        fx_pump(&lb, only2, 1, NULL, NULL, 5);
    ASSERT_EQ(g_tun_output_called, tun0 + 1);

    fx_inner_pkt(pkt, (const uint8_t[]){8, 8, 8, 8}, a2.info.assigned_ip);
    ASSERT_EQ(mqvpn_server_on_tun_packet(lb.svr, pkt, sizeof(pkt)), MQVPN_OK);
    for (int i = 0; i < 400 && a2.tun_out == 0; i++)
        fx_pump(&lb, only2, 1, NULL, NULL, 5);
    ASSERT_EQ(a2.tun_out, 1);

    fx_cli_stop(&a2);
    loopback_teardown(&lb);
}

TEST(fixed_ip_takeover)
{
    run_takeover(srv_alice50_bob);
}

TEST(fixed_ip_full_server_still_takes_over)
{
    run_takeover(srv_alice50_bob_max1);
}

static void
srv_users_subnet_30(mqvpn_config_t *cfg)
{
    mqvpn_config_set_log_level(cfg, MQVPN_LOG_INFO);
    ASSERT_EQ(mqvpn_config_add_user(cfg, "alice", "ka"), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_add_user(cfg, "bob", "kb"), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_set_subnet(cfg, "10.0.0.0/30"), MQVPN_OK); /* one address */
}

static int
done_refused(void *arg)
{
    (void)arg;
    return g_svr_refused_logs > 0;
}

/* bob is refused while alice holds the only slot or address: no tunnel, no
 * session, and no address of his stays taken. */
static void
run_second_client_refused(void (*svr_tweak)(mqvpn_config_t *), int alice_off)
{
    loopback_t lb;
    lb_connect(&lb, svr_tweak, cli_key_ka);
    ASSERT_EQ(g_cli_tunnel_info.assigned_ip[3], alice_off);

    fx_cli_t v = fx_lb_view(&lb);
    fx_cli_t bob;
    fx_cli_start(&lb, &bob, "kb");
    fx_cli_t *cl[] = {&bob, &v};
    g_svr_refused_logs = 0;
    fx_pump(&lb, cl, 2, done_refused, NULL, 5000);
    ASSERT_EQ(g_svr_refused_logs, 1);
    fx_pump(&lb, cl, 2, done_ready, &bob, 300);
    ASSERT_EQ(bob.ready, 0);
    ASSERT_EQ(ev_count('C'), 1);
    ASSERT_EQ(mqvpn_server_get_n_clients(lb.svr), 1);
    for (uint32_t off = 2; off <= 60; off++)
        ASSERT_EQ(mqvpn_server_test_pool_used(lb.svr, off), off == (uint32_t)alice_off);

    fx_cli_stop(&bob);
    loopback_teardown(&lb);
}

TEST(full_server_refuses_second_client)
{
    run_second_client_refused(srv_alice50_bob_max1, 50);
}

TEST(exhausted_pool_refuses_second_client)
{
    run_second_client_refused(srv_users_subnet_30, 2);
}

TEST(fixed_ip_key_update_keeps_reservation)
{
    loopback_t lb;
    lb_connect(&lb, srv_alice50_bob, cli_key_ka);
    ASSERT_EQ(mqvpn_server_add_user_ip(lb.svr, "alice", "ka2", NULL), MQVPN_OK);
    ASSERT_EQ(mqvpn_server_get_n_clients(lb.svr), 1);
    fx_cli_t v = fx_lb_view(&lb);
    fx_cli_t *cl[] = {&v};
    fx_pump(&lb, cl, 1, NULL, NULL, 300);
    ASSERT_EQ(g_client_disconnected_called, 0);
    ASSERT_EQ(mqvpn_server_get_n_clients(lb.svr), 1);
    ASSERT_EQ(mqvpn_server_add_user_ip(lb.svr, "x", "kx", "10.0.0.50"),
              MQVPN_ERR_INVALID_ARG);
    loopback_teardown(&lb);
}

/* Removing the last credential must not open the server: with no global key
 * and no user left, every client is refused until a user is added again. */
TEST(remove_last_user_keeps_auth_required)
{
    loopback_t lb;
    lb_connect(&lb, srv_alice50_bob, cli_key_ka);
    ASSERT_EQ(mqvpn_server_remove_user(lb.svr, "alice"), MQVPN_OK);
    /* The removed user's session ends at once; its connection closes later. */
    ASSERT_EQ(ev_count('D'), 1);
    ASSERT_EQ(mqvpn_server_get_n_clients(lb.svr), 0);
    ASSERT_EQ(mqvpn_server_remove_user(lb.svr, "bob"), MQVPN_OK);

    fx_cli_t v = fx_lb_view(&lb);
    fx_cli_t stranger;
    fx_cli_start(&lb, &stranger, "ka");
    fx_cli_t *cl[] = {&stranger, &v};
    fx_pump(&lb, cl, 2, done_ready, &stranger, 1500);
    ASSERT_EQ(stranger.ready, 0);
    ASSERT_EQ(mqvpn_server_get_n_clients(lb.svr), 0);

    ASSERT_EQ(mqvpn_server_add_user(lb.svr, "carol", "kc"), MQVPN_OK);
    fx_cli_t carol;
    fx_cli_t *others[] = {&stranger, &v};
    fx_connect(&lb, &carol, "kc", others, 2);
    ASSERT_EQ(mqvpn_server_get_n_clients(lb.svr), 1);

    fx_cli_stop(&carol);
    fx_cli_stop(&stranger);
    loopback_teardown(&lb);
}

TEST(runtime_reserve_evicts_occupant)
{
    loopback_t lb;
    lb_connect(&lb, srv_alice50_bob, cli_key_kb);
    ASSERT_EQ(g_cli_tunnel_info.assigned_ip[3], 2);
    ASSERT_EQ(mqvpn_server_add_user_ip(lb.svr, "carol", "kc", "10.0.0.2"), MQVPN_OK);
    ASSERT_EQ(mqvpn_server_get_n_clients(lb.svr), 0);
    ASSERT_EQ(g_ev[g_ev_n - 1].kind, 'D');
    ASSERT_EQ(g_ev[g_ev_n - 1].id, 2);
    ASSERT_EQ(mqvpn_server_test_pool_used(lb.svr, 2), 0);

    fx_cli_t v = fx_lb_view(&lb);
    fx_cli_t *cl[] = {&v};
    ev_want_t x1 = {'X', 1};
    fx_pump(&lb, cl, 1, done_ev, &x1, 5000);
    ASSERT_EQ(ev_count('X'), 1);
    ASSERT_EQ(ev_count('D'), 1);
    ASSERT_EQ(mqvpn_server_test_pool_used(lb.svr, 2), 0);
    loopback_teardown(&lb);
}

TEST(runtime_reserve_change_two_sessions)
{
    loopback_t lb;
    lb_connect(&lb, srv_alice50_bob, cli_key_ka);
    fx_cli_t old_alice = fx_lb_view(&lb);
    fx_cli_t old_bob;
    fx_connect(&lb, &old_bob, "kb", NULL, 0);
    ASSERT_EQ(old_bob.info.assigned_ip[3], 2);
    ASSERT_EQ(mqvpn_server_get_n_clients(lb.svr), 2);

    ASSERT_EQ(mqvpn_server_add_user_ip(lb.svr, "alice", "ka", "10.0.0.2"), MQVPN_OK);
    ASSERT_EQ(mqvpn_server_get_n_clients(lb.svr), 0);
    ASSERT_EQ(ev_count('D'), 2);
    ASSERT_EQ(mqvpn_server_test_pool_used(lb.svr, 2), 0);
    ASSERT_EQ(mqvpn_server_test_pool_used(lb.svr, 50), 0);

    fx_cli_t new_alice, new_bob;
    fx_cli_t *fresh[] = {&new_alice, &new_bob};
    fx_cli_start(&lb, &new_alice, "ka");
    fx_cli_start(&lb, &new_bob, "kb");
    fx_pump(&lb, fresh, 2, done_ready, &new_alice, 10000);
    fx_pump(&lb, fresh, 2, done_ready, &new_bob, 10000);
    ASSERT_EQ(new_alice.ready, 1);
    ASSERT_EQ(new_bob.ready, 1);
    ASSERT_EQ(mqvpn_client_set_tun_active(new_alice.cli, 1, -1), MQVPN_OK);
    ASSERT_EQ(mqvpn_client_set_tun_active(new_bob.cli, 1, -1), MQVPN_OK);
    ASSERT_EQ(new_alice.info.assigned_ip[3], 2);
    ASSERT_NE(new_bob.info.assigned_ip[3], 2);
    ASSERT_EQ(ev_count('C'), 4);

    fx_cli_t *all[] = {&old_alice, &old_bob, &new_alice, &new_bob};
    ev_want_t x2 = {'X', 2};
    fx_pump(&lb, all, 4, done_ev, &x2, 8000);
    ASSERT_EQ(ev_count('X'), 2);
    /* The old sessions' teardown runs on xquic's real-time close timer, so it
     * may land before or after the replacements: either way no D follows. */
    ASSERT_EQ(ev_count('D'), 2);
    ASSERT_EQ(g_ev_n, 8);
    ASSERT_EQ(mqvpn_server_get_n_clients(lb.svr), 2);
    ASSERT_EQ(mqvpn_server_test_pool_used(lb.svr, 2), 1);
    ASSERT_EQ(mqvpn_server_test_pool_used(lb.svr, new_bob.info.assigned_ip[3]), 1);

    fx_cli_stop(&old_bob);
    fx_cli_stop(&new_alice);
    fx_cli_stop(&new_bob);
    loopback_teardown(&lb);
}

TEST(remove_then_reassign_while_old_conn_lingers)
{
    loopback_t lb;
    lb_connect(&lb, srv_alice50_bob, cli_key_ka);
    fx_cli_t v = fx_lb_view(&lb);
    ASSERT_EQ(mqvpn_server_remove_user(lb.svr, "alice"), MQVPN_OK);
    ASSERT_EQ(mqvpn_server_add_user_ip(lb.svr, "carol", "kc", "10.0.0.50"), MQVPN_OK);
    ASSERT_EQ(mqvpn_server_get_n_clients(lb.svr), 0);
    ASSERT_EQ(g_ev[g_ev_n - 1].kind, 'D');
    ASSERT_EQ(g_ev[g_ev_n - 1].id, 50);

    fx_cli_t carol;
    fx_connect(&lb, &carol, "kc", NULL, 0);
    ASSERT_EQ(carol.info.assigned_ip[3], 50);
    fx_cli_t *cl[] = {&v, &carol};
    ev_want_t x1 = {'X', 1};
    fx_pump(&lb, cl, 2, done_ev, &x1, 5000);
    ASSERT_EQ(ev_count('X'), 1);
    ASSERT_EQ(g_ev[g_ev_n - 2].kind, 'C');
    ASSERT_EQ(g_ev[g_ev_n - 1].kind, 'X');
    ASSERT_EQ(mqvpn_server_get_n_clients(lb.svr), 1);
    ASSERT_EQ(mqvpn_server_test_pool_used(lb.svr, 50), 1);

    fx_cli_stop(&carol);
    loopback_teardown(&lb);
}

/* xquic keeps a closed connection for 3×PTO; the session must not wait for it. */
TEST(client_close_ends_session_before_teardown)
{
    loopback_t lb;
    lb_connect(&lb, srv_alice50_bob, cli_key_ka);
    fx_cli_t v = fx_lb_view(&lb);
    fx_cli_t *cl[] = {&v};
    mqvpn_client_disconnect(lb.cli);
    ev_want_t gone = {'D', 1};
    fx_pump(&lb, cl, 1, done_ev, &gone, 5000);
    ASSERT_EQ(ev_count('D'), 1);
    ASSERT_EQ(ev_count('X'), 0);
    ASSERT_EQ(mqvpn_server_get_n_clients(lb.svr), 0);

    ev_want_t x1 = {'X', 1};
    fx_pump(&lb, cl, 1, done_ev, &x1, 5000);
    ASSERT_EQ(ev_count('X'), 1);
    ASSERT_EQ(ev_count('D'), 1);
    loopback_teardown(&lb);
}

static uint8_t g_tun_pkt[40];
static int g_tun_rc;

/* Feeds the client one TUN packet per round, until it refuses one. */
static int
done_tun_refused(loopback_t *lb)
{
    g_tun_rc = mqvpn_client_on_tun_packet(lb->cli, g_tun_pkt, sizeof(g_tun_pkt));
    return g_tun_rc != MQVPN_OK;
}

/* Closed by the server: the client stops sending while xquic drains it.
 * shortcut: a 3×PTO stall inside one pump round ends the drain unseen and fails
 * the count check; hold the clock (mqvpn_clock_test_sources) if it ever flakes. */
TEST(server_close_stops_client_sends)
{
    loopback_t lb;
    lb_connect(&lb, srv_alice50_bob, cli_key_ka);
    fx_inner_pkt(g_tun_pkt, g_cli_tunnel_info.assigned_ip, (const uint8_t[]){8, 8, 8, 8});
    ASSERT_EQ(mqvpn_client_on_tun_packet(lb.cli, g_tun_pkt, sizeof(g_tun_pkt)), MQVPN_OK);

    ASSERT_EQ(mqvpn_server_remove_user(lb.svr, "alice"), MQVPN_OK);
    loopback_pump_until(&lb, done_tun_refused, 5000);
    ASSERT_EQ(g_tun_rc, MQVPN_ERR_INVALID_ARG); /* MQVPN_ERR_ENGINE if xquic saw it */
    ASSERT_EQ(g_cli_tunnel_closed_count, 0);    /* while closing, not after teardown */

    loopback_pump_until(&lb, done_client_closed, 5000);
    /* not PROTOCOL: tunnel_ok stays set while closing */
    ASSERT_EQ(g_cli_tunnel_closed_reason, MQVPN_ERR_CLOSED);
    loopback_teardown(&lb);
}

TEST(add_user_ip_rejects_without_side_effects)
{
    mqvpn_server_t *s = fx_plain_server(srv_alice50_bob);
    ASSERT_NOT_NULL(s);
    char names[8][64];
    int n = mqvpn_server_list_users(s, names, 8);
    char long_name[65];
    memset(long_name, 'n', 64);
    long_name[64] = '\0';
    ASSERT_EQ(mqvpn_server_add_user_ip(s, "y", "ky", "10.0.1.5"), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_server_add_user_ip(s, "y", "ky", "10.0.0.1"), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_server_add_user_ip(s, "y", "ky", "0.0.0.0"), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_server_add_user_ip(s, "y", "ky", "bad"), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_server_add_user_ip(s, long_name, "ky", "10.0.0.60"),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_server_list_users(s, names, 8), n);
    ASSERT_EQ(mqvpn_server_add_user_ip(s, "y", "ky", "10.0.0.50"), MQVPN_ERR_INVALID_ARG);
    mqvpn_server_destroy(s);
}

TEST(remove_user_frees_reservation)
{
    mqvpn_server_t *s = fx_plain_server(srv_alice50_bob);
    ASSERT_NOT_NULL(s);
    ASSERT_EQ(mqvpn_server_remove_user(s, "alice"), MQVPN_OK);
    ASSERT_EQ(mqvpn_server_add_user_ip(s, "y", "ky", "10.0.0.50"), MQVPN_OK);
    mqvpn_server_destroy(s);
}

/* ── UserRoutes: startup checks and run-time reservation ── */

typedef struct {
    const char *subnet;     /* NULL = 10.0.0.0/24 */
    const char *global_key; /* NULL = none */
    struct {
        const char *name, *key, *ip;
    } users[4];
    struct {
        const char *name, *cidr;
    } routes[8];
    const char *error; /* for a config that is refused */
} routes_case_t;

static const routes_case_t *g_routes_case;

static void
srv_routes_case(mqvpn_config_t *cfg)
{
    const routes_case_t *c = g_routes_case;
    mqvpn_config_set_log_level(cfg, MQVPN_LOG_INFO);
    if (c->subnet) ASSERT_EQ(mqvpn_config_set_subnet(cfg, c->subnet), MQVPN_OK);
    if (c->global_key) ASSERT_EQ(mqvpn_config_set_auth_key(cfg, c->global_key), MQVPN_OK);
    for (int i = 0; i < 4 && c->users[i].name; i++)
        ASSERT_EQ(mqvpn_config_add_user_ip(cfg, c->users[i].name, c->users[i].key,
                                           c->users[i].ip),
                  MQVPN_OK);
    for (int i = 0; i < 8 && c->routes[i].name; i++)
        ASSERT_EQ(mqvpn_config_add_user_route(cfg, c->routes[i].name, c->routes[i].cidr),
                  MQVPN_OK);
}

static mqvpn_server_t *
fx_routes_server(const routes_case_t *c)
{
    g_routes_case = c;
    return fx_plain_server(srv_routes_case);
}

#define TOKYO                      \
    {                              \
        "tokyo", "kt", "10.0.0.10" \
    }
#define OSAKA                      \
    {                              \
        "osaka", "ko", "10.0.0.11" \
    }
#define TOKYO_LAN                  \
    {                              \
        "tokyo", "192.168.10.0/24" \
    }

TEST(user_routes_refused_configs)
{
    static const routes_case_t cases[] = {
        {.users = {{"tokyo", "kt", NULL}},
         .routes = {TOKYO_LAN},
         .error = "user tokyo has UserRoutes but no fixed IP (User = name:key:ip)"},
        {.subnet = "10.0.0.0/16",
         .users = {TOKYO},
         .routes = {TOKYO_LAN},
         .error = "UserRoutes needs a /24 Subnet (got 10.0.0.0/16)"},
        {.subnet = "10.0.0.0/25",
         .users = {TOKYO},
         .routes = {TOKYO_LAN},
         .error = "UserRoutes needs a /24 Subnet (got 10.0.0.0/25)"},
        {.subnet = "10.0.0.5/24",
         .users = {TOKYO},
         .routes = {TOKYO_LAN},
         .error = "UserRoutes needs a Subnet without host bits (got 10.0.0.5/24)"},
        {.global_key = "kt",
         .users = {TOKYO},
         .routes = {TOKYO_LAN},
         .error = "user tokyo has UserRoutes: its key must differ from the global key"},
        {.users = {{"bob", "kt", NULL}, TOKYO},
         .routes = {TOKYO_LAN},
         .error = "user tokyo has UserRoutes: its key must differ from user bob's"},
        {.users = {TOKYO, {"bob", "kt", NULL}},
         .routes = {TOKYO_LAN},
         .error = "user tokyo has UserRoutes: its key must differ from user bob's"},
        {.users = {TOKYO},
         .routes = {{"tokyo", "10.0.0.0/24"}},
         .error = "UserRoutes 10.0.0.0/24 of user tokyo is inside Subnet 10.0.0.0/24"},
        {.users = {TOKYO},
         .routes = {{"tokyo", "10.0.0.128/25"}},
         .error = "UserRoutes 10.0.0.128/25 of user tokyo is inside Subnet 10.0.0.0/24"},
        {.users = {TOKYO},
         .routes = {TOKYO_LAN, {"tokyo", "10.0.0.9/32"}},
         .error = "UserRoutes 10.0.0.9/32 of user tokyo is inside Subnet 10.0.0.0/24"},
        {.users = {TOKYO},
         .routes = {TOKYO_LAN, {"tokyo", "10.1.0.0/16"}, TOKYO_LAN},
         .error = "UserRoutes 192.168.10.0/24 is given twice (users tokyo and tokyo)"},
        {.users = {TOKYO, OSAKA},
         .routes = {{"osaka", "0.0.0.0/0"}, {"tokyo", "0.0.0.0/0"}},
         .error = "UserRoutes 0.0.0.0/0 is given twice (users tokyo and osaka)"},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char want[256]; /* the error, and no other line */
        snprintf(want, sizeof(want), "%d:%s\n", (int)MQVPN_LOG_ERROR, cases[i].error);
        ASSERT_NULL(fx_routes_server(&cases[i]));
        if (strcmp(g_fx_log, want) != 0) {
            printf("FAIL\n    want %s    got %s", want, g_fx_log);
            exit(1);
        }
    }
}

static void
srv_64_sites(mqvpn_config_t *cfg)
{
    char name[16], ip[32];
    for (int u = 0; u < 64; u++) {
        snprintf(name, sizeof(name), "site%d", u);
        snprintf(ip, sizeof(ip), "10.0.0.%d", 2 + u);
        ASSERT_EQ(mqvpn_config_add_user_ip(cfg, name, name, ip), MQVPN_OK);
        for (int r = 0; r < 16; r++) {
            snprintf(ip, sizeof(ip), "172.16.%d.%d/32", u, r);
            ASSERT_EQ(mqvpn_config_add_user_route(cfg, name, ip), MQVPN_OK);
        }
    }
}

TEST(user_routes_accepted_configs)
{
    /* Around the pool, and /0; bob is a normal user without a fixed address. */
    static const routes_case_t around_pool = {
        .global_key = "kg",
        .users = {{"bob", "kb", NULL}, TOKYO, OSAKA},
        .routes = {{"tokyo", "10.0.0.0/8"}, {"osaka", "0.0.0.0/0"}},
    };
    char names[64][64];
    mqvpn_server_t *s = fx_routes_server(&around_pool);
    ASSERT_NOT_NULL(s);
    ASSERT_EQ(fx_log_count("the finer one wins"), 1);
    ASSERT_EQ(fx_logged_once(MQVPN_LOG_INFO,
                             "UserRoutes 10.0.0.0/8 of user tokyo is inside 0.0.0.0/0 of "
                             "user osaka: the finer one wins"),
              1);
    ASSERT_EQ(fx_log_count("it may send from any address"), 1);
    ASSERT_EQ(fx_logged_once(MQVPN_LOG_INFO,
                             "user osaka has UserRoutes 0.0.0.0/0: it may send from any "
                             "address outside the pool and other users' routes"),
              1);
    ASSERT_EQ(svr_user_has_routes(s, "tokyo", 1), 1);
    ASSERT_EQ(svr_user_has_routes(s, "tokyo", 0), 0);
    ASSERT_EQ(svr_user_has_routes(s, "bob", 1), 0);
    ASSERT_EQ(mqvpn_server_list_users(s, names, 64), 3);
    mqvpn_server_destroy(s);

    /* Nesting: a row inside another row of the same user alone is not logged,
     * and the closest row of another user is the one named. */
    static const routes_case_t nested = {
        .users = {TOKYO, OSAKA},
        .routes = {{"tokyo", "10.0.0.0/8"},
                   {"tokyo", "10.9.0.0/16"},
                   {"osaka", "10.1.0.0/16"},
                   {"osaka", "10.1.3.0/24"},
                   {"tokyo", "10.1.2.0/24"},
                   {"osaka", "192.168.11.0/24"}},
    };
    s = fx_routes_server(&nested);
    ASSERT_NOT_NULL(s);
    ASSERT_EQ(fx_log_count("the finer one wins"), 3);
    ASSERT_EQ(fx_logged_once(MQVPN_LOG_INFO,
                             "UserRoutes 10.1.0.0/16 of user osaka is inside 10.0.0.0/8 "
                             "of user tokyo: the finer one wins"),
              1);
    ASSERT_EQ(fx_logged_once(MQVPN_LOG_INFO,
                             "UserRoutes 10.1.3.0/24 of user osaka is inside 10.0.0.0/8 "
                             "of user tokyo: the finer one wins"),
              1);
    ASSERT_EQ(fx_logged_once(MQVPN_LOG_INFO,
                             "UserRoutes 10.1.2.0/24 of user tokyo is inside 10.1.0.0/16 "
                             "of user osaka: the finer one wins"),
              1);
    ASSERT_EQ(fx_log_count("it may send from any address"), 0);
    mqvpn_server_destroy(s);

    s = fx_plain_server(srv_64_sites);
    ASSERT_NOT_NULL(s);
    ASSERT_EQ(mqvpn_server_list_users(s, names, 64), 64);
    ASSERT_EQ(mqvpn_server_remove_user(s, "site63"), MQVPN_ERR_INVALID_STATE);
    mqvpn_server_destroy(s);
}

TEST(site_user_is_reserved_at_runtime)
{
    static const routes_case_t site = {
        .users = {{"bob", "kb", NULL}, {"tokyo", "ka", "10.0.0.10"}},
        .routes = {TOKYO_LAN},
    };
    g_routes_case = &site;
    loopback_t lb;
    lb_connect(&lb, srv_routes_case, cli_key_kb);
    char names[8][64];

    ASSERT_EQ(mqvpn_server_add_user_ip(lb.svr, "tokyo", "new", NULL),
              MQVPN_ERR_INVALID_STATE);
    ASSERT_EQ(mqvpn_server_add_user_ip(lb.svr, "eve", "ka", NULL),
              MQVPN_ERR_INVALID_STATE);
    ASSERT_EQ(mqvpn_server_add_user_ip(lb.svr, "eve", "ke", "10.0.0.10"),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_server_remove_user(lb.svr, "tokyo"), MQVPN_ERR_INVALID_STATE);
    ASSERT_EQ(mqvpn_server_list_users(lb.svr, names, 8), 2);

    fx_cli_t bob = fx_lb_view(&lb);
    fx_cli_t *others[] = {&bob};
    fx_cli_t tokyo;
    fx_connect(&lb, &tokyo, "ka", others, 1);
    ASSERT_EQ(tokyo.info.assigned_ip[3], 10);
    ASSERT_EQ(mqvpn_server_remove_user(lb.svr, "tokyo"), MQVPN_ERR_INVALID_STATE);
    ASSERT_EQ(mqvpn_server_get_n_clients(lb.svr), 2);
    ASSERT_EQ(ev_count('D'), 0);

    ASSERT_EQ(mqvpn_server_add_user_ip(lb.svr, "carol", "kc", "10.0.0.20"), MQVPN_OK);
    ASSERT_EQ(mqvpn_server_add_user_ip(lb.svr, "carol", "kc2", NULL), MQVPN_OK);
    ASSERT_EQ(mqvpn_server_remove_user(lb.svr, "carol"), MQVPN_OK);
    ASSERT_EQ(mqvpn_server_list_users(lb.svr, names, 8), 2);

    fx_cli_stop(&tokyo);
    loopback_teardown(&lb);
}

TEST(site_key_compared_as_stored)
{
    char site_key[256], longer[257], other[256];
    memset(site_key, 'k', 255);
    site_key[255] = '\0';
    snprintf(longer, sizeof(longer), "%sx", site_key);
    memcpy(other, site_key, sizeof(other));
    other[254] = 'z';

    routes_case_t c = {
        .users = {{"bob", "kb", NULL},
                  {"tokyo", site_key, "10.0.0.10"},
                  {"carol", "kc", NULL}},
        .routes = {TOKYO_LAN},
    };
    mqvpn_server_t *s = fx_routes_server(&c);
    ASSERT_NOT_NULL(s);
    ASSERT_EQ(mqvpn_server_add_user(s, "eve", longer), MQVPN_ERR_INVALID_STATE);
    ASSERT_EQ(mqvpn_server_add_user(s, "bob", longer), MQVPN_ERR_INVALID_STATE);
    ASSERT_EQ(mqvpn_server_add_user(s, "carol", longer), MQVPN_ERR_INVALID_STATE);
    ASSERT_EQ(mqvpn_server_add_user(s, "eve", other), MQVPN_OK);
    mqvpn_server_destroy(s);

    c.routes[0].name = NULL;
    s = fx_routes_server(&c);
    ASSERT_NOT_NULL(s);
    ASSERT_EQ(mqvpn_server_add_user(s, "eve", longer), MQVPN_OK);
    mqvpn_server_destroy(s);
}

TEST(sched_refusal_reason)
{
    ASSERT_EQ(strcmp(mqvpn_server_test_sched_refusal_reason(-XQC_ESTATE), "paths"), 0);
    ASSERT_EQ(strcmp(mqvpn_server_test_sched_refusal_reason(-XQC_EMALLOC), "engine"), 0);
}

/* Main */

static void
tweak_svr_log_info(mqvpn_config_t *cfg)
{
    mqvpn_config_set_log_level(cfg, MQVPN_LOG_INFO);
}

static int
done_addr_request_logged(loopback_t *lb)
{
    (void)lb;
    return g_svr_addr_request_logs > 0;
}

/* A real client and a real server agree on the address list: the client asks
 * once, and the server's answer (the list again) changes nothing. */
static void
addr_list_real_pair(int v6)
{
    g_svr_addr_request_logs = 0;
    g_lb_server_tweak = tweak_svr_log_info;
    g_lb_server_v6 = v6;
    loopback_t lb;
    loopback_setup(&lb, NULL);
    g_lb_server_tweak = NULL;
    g_lb_server_v6 = 0;
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(mqvpn_client_set_tun_active(lb.cli, 1, -1), MQVPN_OK);
    loopback_pump_until(&lb, done_addr_request_logged, 10000);
    ASSERT_EQ(g_svr_addr_request_logs, 1);
    loopback_pump_until(&lb, done_never, 100); /* a second request would show */

    ASSERT_EQ(mqvpn_client_get_state(lb.cli), MQVPN_STATE_ESTABLISHED);
    ASSERT_EQ(mqvpn_client_test_conn_addr_list_agreed(lb.cli), 1);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    ASSERT_EQ(g_cli_tunnel_closed_count, 0);
    ASSERT_EQ(g_svr_addr_request_logs, 1);
    ASSERT_EQ(memcmp(g_cli_tunnel_info.assigned_ip, (const uint8_t[]){10, 0, 0, 2}, 4),
              0);
    ASSERT_EQ(g_cli_tunnel_info.assigned_prefix, 32);
    ASSERT_EQ(g_cli_tunnel_info.has_v6, v6);
    mqvpn_addr_list_t l;
    ASSERT_EQ(mqvpn_client_test_conn_addr_list(lb.cli, &l), 0);
    ASSERT_EQ(l.has_v4, 1);
    ASSERT_EQ(memcmp(l.v4, g_cli_tunnel_info.assigned_ip, 4), 0);
    ASSERT_EQ(l.has_v6, v6);
    if (v6) ASSERT_EQ(memcmp(l.v6, g_cli_tunnel_info.assigned_ip6, 16), 0);
    ASSERT_EQ(l.n_lan, 0);

    loopback_teardown(&lb);
}

TEST(addr_list_real_pair_v4)
{
    addr_list_real_pair(0);
}

TEST(addr_list_real_pair_dual)
{
    addr_list_real_pair(1);
}

/* ── Site users (UserRoutes) with a real client ── */

static void
cli_ka_log_info(mqvpn_config_t *cfg)
{
    cli_key_ka(cfg);
    mqvpn_config_set_log_level(cfg, MQVPN_LOG_INFO);
}

static void
cli_ka_hybrid_raw(mqvpn_config_t *cfg)
{
    cli_ka_log_info(cfg);
    ASSERT_EQ(mqvpn_config_set_hybrid_enabled(cfg, 1), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_set_hybrid_tcp_mode(cfg, MQVPN_HYBRID_TCP_RAW), MQVPN_OK);
}

static void
cli_ka_hybrid_stream(mqvpn_config_t *cfg)
{
    cli_ka_hybrid_raw(cfg);
    ASSERT_EQ(mqvpn_config_set_hybrid_tcp_mode(cfg, MQVPN_HYBRID_TCP_STREAM), MQVPN_OK);
}

static void
cli_kb_hybrid_stream(mqvpn_config_t *cfg)
{
    cli_ka_hybrid_stream(cfg);
    cli_key_kb(cfg);
}

#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
#  define LANE_BUILD 1
#else
#  define LANE_BUILD 0
#endif

/* One login, with the answer to the client's ADDRESS_REQUEST received too. */
static void
site_pair(const routes_case_t *site, void (*cli_tweak)(mqvpn_config_t *),
          const uint8_t host[4], int lan_logs, int lane)
{
    loopback_t lb;
    g_routes_case = site;
    g_svr_addr_request_logs = 0;
    lb_connect(&lb, srv_routes_case, cli_tweak);
    loopback_pump_until(&lb, done_addr_request_logged, 10000);
    ASSERT_EQ(g_svr_addr_request_logs, 1);
    loopback_pump_until(&lb, done_never, 100);
    ASSERT_EQ(mqvpn_client_get_state(lb.cli), MQVPN_STATE_ESTABLISHED);
    ASSERT_EQ(g_cli_tunnel_closed_count, 0);

    int n_routes = 0;
    while (site->routes[n_routes].name)
        n_routes++;
    mqvpn_addr_list_t l;
    ASSERT_EQ(mqvpn_client_test_conn_addr_list(lb.cli, &l), 0);
    ASSERT_EQ(l.n_lan, host[3] == 10 ? n_routes : 0);
    ASSERT_EQ(l.has_v4, 1);
    ASSERT_EQ(memcmp(l.v4, host, 4), 0);
    ASSERT_EQ(memcmp(g_cli_tunnel_info.assigned_ip, host, 4), 0);
    ASSERT_EQ(mqvpn_client_test_conn_has_lane(lb.cli), lane);
    ASSERT_EQ(g_cli_lan_logs, lan_logs);
    ASSERT_EQ(g_cli_lwip_fail_logs, 0);
    loopback_teardown(&lb);
}

TEST(site_real_pair)
{
    static const routes_case_t two = {
        .users = {{"tokyo", "ka", "10.0.0.10"}, {"bob", "kb", "10.0.0.20"}},
        .routes = {TOKYO_LAN, {"tokyo", "172.16.5.9/32"}},
    };
    static const routes_case_t one32 = {
        .users = {{"tokyo", "ka", "10.0.0.10"}},
        .routes = {{"tokyo", "172.16.5.9/32"}},
    };
    const uint8_t tokyo[4] = {10, 0, 0, 10}, bob[4] = {10, 0, 0, 20};
    site_pair(&two, cli_ka_hybrid_stream, tokyo, LANE_BUILD, 0);
    site_pair(&one32, cli_ka_hybrid_stream, tokyo, LANE_BUILD, 0);
    site_pair(&two, cli_ka_log_info, tokyo, 0, 0);
    site_pair(&two, cli_ka_hybrid_raw, tokyo, 0, 0);
    /* control: a normal user with the same client settings has its lane */
    site_pair(&two, cli_kb_hybrid_stream, bob, 0, LANE_BUILD);
}

/* One packet to dst arrives at c, and one from c arrives at the server's TUN. */
static void
site_passes_both_ways(loopback_t *lb, fx_cli_t *c, fx_cli_t **cl, int n)
{
    uint8_t pkt[40];
    const int up = g_tun_output_called, down = c->tun_out;
    fx_inner_pkt(pkt, c->info.assigned_ip, (const uint8_t[]){8, 8, 8, 8});
    ASSERT_EQ(mqvpn_client_on_tun_packet(c->cli, pkt, sizeof(pkt)), MQVPN_OK);
    fx_inner_pkt(pkt, (const uint8_t[]){8, 8, 8, 8}, c->info.assigned_ip);
    ASSERT_EQ(mqvpn_server_on_tun_packet(lb->svr, pkt, sizeof(pkt)), MQVPN_OK);
    for (int i = 0; i < 400 && (g_tun_output_called == up || c->tun_out == down); i++)
        fx_pump(lb, cl, n, NULL, NULL, 5);
    ASSERT_EQ(g_tun_output_called, up + 1);
    ASSERT_EQ(c->tun_out, down + 1);
}

/* A second login of a site user takes its address over; the other site and
 * the late close of the old connection change nothing. */
TEST(site_takeover)
{
    static const routes_case_t sites = {
        .users = {{"tokyo", "ka", "10.0.0.10"}, OSAKA},
        .routes = {TOKYO_LAN, {"osaka", "192.168.11.0/24"}},
    };
    loopback_t lb;
    g_routes_case = &sites;
    lb_connect(&lb, srv_routes_case, cli_key_ka);
    fx_cli_t old = fx_lb_view(&lb), osaka, tokyo;
    fx_cli_t *old_only[] = {&old}, *osaka_only[] = {&osaka};
    fx_connect(&lb, &osaka, "ko", old_only, 1);
    ASSERT_EQ(mqvpn_server_get_n_clients(lb.svr), 2);

    /* tokyo logs in again while its old client is not pumped */
    fx_connect(&lb, &tokyo, "ka", osaka_only, 1);
    ASSERT_EQ(tokyo.info.assigned_ip[3], 10);
    mqvpn_addr_list_t l;
    ASSERT_EQ(mqvpn_client_test_conn_addr_list(tokyo.cli, &l), 0);
    ASSERT_EQ(l.n_lan, 1);

    for (int late = 0; late < 2; late++) {
        ASSERT_EQ(ev_count('X'), late);
        ASSERT_EQ(ev_count('C'), 3);
        ASSERT_EQ(ev_count('D'), 1);
        ASSERT_EQ(mqvpn_server_get_n_clients(lb.svr), 2);
        ASSERT_EQ(mqvpn_server_test_pool_used(lb.svr, 10), 1);
        ASSERT_EQ(mqvpn_server_test_pool_used(lb.svr, 11), 1);
        fx_cli_t *live[] = {&tokyo, &osaka};
        site_passes_both_ways(&lb, &tokyo, live, 2);
        site_passes_both_ways(&lb, &osaka, live, 2);
        if (late) break;

        fx_cli_t *all[] = {&old, &tokyo, &osaka};
        ev_want_t closed = {'X', 1};
        fx_pump(&lb, all, 3, done_ev, &closed, 5000);
    }

    fx_cli_stop(&tokyo);
    fx_cli_stop(&osaka);
    loopback_teardown(&lb);
}

static void
tweak_max_clients_1(mqvpn_config_t *cfg)
{
    ASSERT_EQ(mqvpn_config_set_max_clients(cfg, 1), MQVPN_OK);
}

static void
tweak_max_clients_8(mqvpn_config_t *cfg)
{
    ASSERT_EQ(mqvpn_config_set_max_clients(cfg, 8), MQVPN_OK);
}

static int g_cli_tun_output_want;

static int
done_client_tun_output(loopback_t *lb)
{
    (void)lb;
    return g_cli_tun_output_called >= g_cli_tun_output_want;
}

/* One client: a packet for an address outside the pool goes nowhere, and one
 * for the client's address arrives, whatever the client limit is. */
static void
outside_pool_dropped(void (*svr_tweak)(mqvpn_config_t *cfg))
{
    loopback_t lb;
    g_lb_server_tweak = svr_tweak;
    loopback_setup(&lb, NULL);
    g_lb_server_tweak = NULL;
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    ASSERT_EQ(mqvpn_client_set_tun_active(lb.cli, 1, -1), MQVPN_OK);

    uint8_t pkt[1000];
    downlink_udp_pkt(pkt);
    const int base = g_cli_tun_output_called;
    mqvpn_stats_t before = {.struct_size = sizeof(before)}, after = before;
    ASSERT_EQ(mqvpn_server_get_stats(lb.svr, &before), MQVPN_OK);

    memcpy(pkt + 16, (const uint8_t[]){192, 168, 50, 7}, 4);
    ASSERT_EQ(mqvpn_server_on_tun_packet(lb.svr, pkt, sizeof(pkt)), MQVPN_OK);
    loopback_pump_until(&lb, done_never, 200);
    ASSERT_EQ(mqvpn_server_get_stats(lb.svr, &after), MQVPN_OK);
    ASSERT_EQ(g_cli_tun_output_called, base);
    ASSERT_EQ(after.dgram_sent, before.dgram_sent);

    /* positive control: the same packet to the client's own address */
    memcpy(pkt + 16, g_cli_tunnel_info.assigned_ip, 4);
    ASSERT_EQ(mqvpn_server_on_tun_packet(lb.svr, pkt, sizeof(pkt)), MQVPN_OK);
    g_cli_tun_output_want = base + 1;
    loopback_pump_until(&lb, done_client_tun_output, 5000);
    ASSERT_EQ(mqvpn_server_get_stats(lb.svr, &after), MQVPN_OK);
    ASSERT_EQ(g_cli_tun_output_called, base + 1);
    ASSERT_EQ(g_cli_tun_output_len, sizeof(pkt));
    ASSERT_EQ(after.dgram_sent, before.dgram_sent + 1);

    loopback_teardown(&lb);
}

TEST(outside_pool_dropped_whatever_max_clients)
{
    outside_pool_dropped(tweak_max_clients_1);
    outside_pool_dropped(tweak_max_clients_8);
}

/* ── UserRoutes: forwarding ── */

static void
srv_routes_max1(mqvpn_config_t *cfg)
{
    srv_routes_case(cfg);
    tweak_max_clients_1(cfg);
}

static void
srv_routes_max8(mqvpn_config_t *cfg)
{
    srv_routes_case(cfg);
    tweak_max_clients_8(cfg);
}

/* A server with an IPv6 pool too, and its connected clients. */
typedef struct {
    loopback_t lb;
    fx_cli_t *live[8];
    int n;
} rfx_t;

static void
rfx_start(rfx_t *f, const routes_case_t *c, void (*svr_tweak)(mqvpn_config_t *))
{
    f->n = 0;
    g_routes_case = c;
    g_lb_server_tweak = svr_tweak;
    g_lb_server_v6 = 1;
    loopback_server_setup(&f->lb);
    g_lb_server_tweak = NULL;
    g_lb_server_v6 = 0;
}

static void
rfx_connect(rfx_t *f, fx_cli_t *c, const char *key)
{
    fx_connect(&f->lb, c, key, f->live, f->n);
    ASSERT_EQ(c->info.has_v6, 1);
    f->live[f->n++] = c;
}

static void
rfx_disconnect(rfx_t *f, fx_cli_t *c)
{
    ev_want_t gone = {'D', ev_count('D') + 1};
    mqvpn_client_disconnect(c->cli);
    fx_pump(&f->lb, f->live, f->n, done_ev, &gone, 5000);
    ASSERT_EQ(ev_count('D'), gone.n);
    fx_cli_stop(c);
    int i = 0;
    while (f->live[i] != c)
        i++;
    f->live[i] = f->live[--f->n];
}

static void
rfx_stop(rfx_t *f)
{
    for (int i = 0; i < f->n; i++)
        fx_cli_stop(f->live[i]);
    loopback_teardown(&f->lb);
}

/* A well-formed UDP packet between two addresses of one family. */
static size_t
rfx_pkt(uint8_t p[48], const char *src, const char *dst)
{
    memset(p, 0, 48);
    if (strchr(dst, ':')) {
        p[0] = 0x60;
        p[5] = 8;
        p[6] = 17;
        p[7] = 64;
        ASSERT_EQ(inet_pton(AF_INET6, src, p + 8), 1);
        ASSERT_EQ(inet_pton(AF_INET6, dst, p + 24), 1);
        return 48;
    }
    uint8_t s[4], d[4];
    ASSERT_EQ(inet_pton(AF_INET, src, s), 1);
    ASSERT_EQ(inet_pton(AF_INET, dst, d), 1);
    fx_inner_pkt(p, s, d);
    ipv4_set_csum(p);
    return 40;
}

typedef struct {
    rfx_t *f;
    int want[8]; /* tun_out of each live client */
} rfx_want_t;

static int
done_rfx_want(void *arg)
{
    const rfx_want_t *w = arg;
    for (int i = 0; i < w->f->n; i++)
        if (w->f->live[i]->tun_out < w->want[i]) return 0;
    return 1;
}

#define RFX_CHECK(line, what, got, expected)                                           \
    do {                                                                               \
        if ((got) != (expected)) {                                                     \
            printf("FAIL\n    %s:%d: %s: %s == %lld, expected %lld\n", __FILE__, line, \
                   what, #got, (long long)(got), (long long)(expected));               \
            exit(1);                                                                   \
        }                                                                              \
    } while (0)

/* The packet, read from the server's TUN, reaches `who` (NULL: nobody) and no
 * other client, and draws `icmp` Dest Unreachable. A later packet to every
 * client's own address tells that a wrong copy would have arrived. */
static void
rfx_down_pkt(rfx_t *f, const uint8_t *pkt, size_t len, const fx_cli_t *who, int icmp,
             const char *what, int line)
{
    mqvpn_stats_t before = {.struct_size = sizeof(before)}, after = before;
    ASSERT_EQ(mqvpn_server_get_stats(f->lb.svr, &before), MQVPN_OK);
    const int tun = g_tun_output_called;
    const int v6 = pkt[0] >> 4 == 6;

    uint8_t *exact = malloc(len); /* ASan sees a read past the packet */
    ASSERT_NOT_NULL(exact);
    memcpy(exact, pkt, len);
    ASSERT_EQ(mqvpn_server_on_tun_packet(f->lb.svr, exact, len), MQVPN_OK);
    free(exact);
    RFX_CHECK(line, what, g_tun_output_called - tun, icmp);
    if (icmp) {
        RFX_CHECK(line, what, g_tun_output_pkt[v6 ? 6 : 9], v6 ? 58 : 1);
        RFX_CHECK(line, what, g_tun_output_pkt[v6 ? 40 : 20], v6 ? 1 : 3);
    }

    rfx_want_t w = {.f = f};
    for (int i = 0; i < f->n; i++) {
        uint8_t last[40];
        w.want[i] = f->live[i]->tun_out + 1 + (f->live[i] == who);
        fx_inner_pkt(last, (const uint8_t[]){8, 8, 8, 8}, f->live[i]->info.assigned_ip);
        ASSERT_EQ(mqvpn_server_on_tun_packet(f->lb.svr, last, sizeof(last)), MQVPN_OK);
    }
    fx_pump(&f->lb, f->live, f->n, done_rfx_want, &w, 5000);
    for (int i = 0; i < f->n; i++)
        RFX_CHECK(line, what, f->live[i]->tun_out, w.want[i]);
    ASSERT_EQ(mqvpn_server_get_stats(f->lb.svr, &after), MQVPN_OK);
    RFX_CHECK(line, what, after.dgram_sent - before.dgram_sent,
              (uint64_t)f->n + (who != NULL));
}

static void
rfx_down(rfx_t *f, const char *dst, const fx_cli_t *who, int icmp, int line)
{
    uint8_t p[48];
    size_t len = rfx_pkt(p, strchr(dst, ':') ? "2001:db8::1" : "8.8.8.8", dst);
    rfx_down_pkt(f, p, len, who, icmp, dst, line);
}

#define DOWN_TO(f, dst, who) rfx_down(f, dst, who, 0, __LINE__)
#define DOWN_NOBODY(f, dst)  rfx_down(f, dst, NULL, 0, __LINE__)
#define DOWN_UNREACH(f, dst) rfx_down(f, dst, NULL, 1, __LINE__)

/* The client's tunnel delivers a packet from src to the server, past the
 * client's own source check. */
static void
rfx_up(rfx_t *f, const fx_cli_t *c, const char *src, int pass, int line)
{
    uint8_t p[48];
    size_t len = rfx_pkt(p, src, strchr(src, ':') ? "2001:db8::1" : "9.9.9.9");
    mqvpn_stats_t before = {.struct_size = sizeof(before)}, after = before;
    ASSERT_EQ(mqvpn_server_get_stats(f->lb.svr, &before), MQVPN_OK);
    const int tun = g_tun_output_called;
    ASSERT_EQ(mqvpn_server_test_dgram_read(f->lb.svr, c->info.assigned_ip[3],
                                           MQVPN_CTX_IP, p, len),
              0);
    ASSERT_EQ(mqvpn_server_get_stats(f->lb.svr, &after), MQVPN_OK);
    RFX_CHECK(line, src, g_tun_output_called - tun, pass);
    RFX_CHECK(line, src, after.dgram_recv - before.dgram_recv, (uint64_t)pass);
    if (!pass) return;
    RFX_CHECK(line, src, g_tun_output_len, len);
    RFX_CHECK(line, src, memcmp(g_tun_output_pkt, p, len), 0);
}

#define UP_PASS(f, c, src) rfx_up(f, c, src, 1, __LINE__)
#define UP_DROP(f, c, src) rfx_up(f, c, src, 0, __LINE__)

/* up_lan is in the LAN of the connected site, down_lan in the other's. */
static void
one_site_up(rfx_t *f, const fx_cli_t *up, const char *up_host, const char *up_host6,
            const char *up_lan, const char *down_lan)
{
    DOWN_TO(f, up_lan, up);
    DOWN_TO(f, up_host, up);
    DOWN_TO(f, up_host6, up);
    DOWN_NOBODY(f, down_lan);
    DOWN_NOBODY(f, "172.16.0.1"); /* in no row */
    DOWN_UNREACH(f, "10.0.0.100");
    DOWN_NOBODY(f, "10.0.0.0");
    DOWN_NOBODY(f, "10.0.0.255");
    DOWN_UNREACH(f, "fd00::64");
}

TEST(routes_downlink_goes_to_owner)
{
    static const routes_case_t sites = {
        .users = {TOKYO, OSAKA},
        .routes = {TOKYO_LAN, {"osaka", "192.168.11.0/24"}},
    };
    for (int max = 1; max <= 8; max += 7) {
        rfx_t f;
        fx_cli_t a, b;
        rfx_start(&f, &sites, max == 1 ? srv_routes_max1 : srv_routes_max8);
        rfx_connect(&f, &a, "kt");
        one_site_up(&f, &a, "10.0.0.10", "fd00::a", "192.168.10.7", "192.168.11.7");
        rfx_disconnect(&f, &a);
        rfx_connect(&f, &b, "ko");
        one_site_up(&f, &b, "10.0.0.11", "fd00::b", "192.168.11.7", "192.168.10.7");
        if (max == 8) {
            rfx_connect(&f, &a, "kt");
            DOWN_TO(&f, "192.168.10.7", &a);
            DOWN_TO(&f, "10.0.0.10", &a);
            DOWN_TO(&f, "192.168.11.7", &b);
            DOWN_TO(&f, "10.0.0.11", &b);
            DOWN_NOBODY(&f, "172.16.0.1");
        }
        rfx_stop(&f);
    }
}

TEST(routes_slash0_downlink)
{
    static const routes_case_t sites = {
        .users = {TOKYO, OSAKA},
        .routes = {{"tokyo", "0.0.0.0/0"}, {"osaka", "192.168.200.0/24"}},
    };
    rfx_t f;
    fx_cli_t a, b;
    rfx_start(&f, &sites, srv_routes_case);
    rfx_connect(&f, &a, "kt");
    rfx_connect(&f, &b, "ko");
    DOWN_TO(&f, "8.8.8.8", &a);
    DOWN_TO(&f, "192.168.200.7", &b);
    DOWN_UNREACH(&f, "10.0.0.100");
    DOWN_NOBODY(&f, "10.0.0.0");
    DOWN_NOBODY(&f, "10.0.0.255");
    rfx_disconnect(&f, &a);
    DOWN_NOBODY(&f, "8.8.8.8");
    DOWN_TO(&f, "192.168.200.7", &b);
    rfx_stop(&f);
}

TEST(routes_offline_owner_never_falls_back)
{
    static const routes_case_t sites = {
        .users = {{"a", "ka", "10.0.0.10"},
                  {"b", "kb", "10.0.0.11"},
                  {"c", "kc", "10.0.0.12"},
                  {"d", "kd", "10.0.0.13"}},
        .routes = {{"a", "0.0.0.0/0"},
                   {"b", "10.1.0.0/16"},
                   {"c", "10.1.2.0/24"},
                   {"d", "10.1.2.5/32"}},
    };
    rfx_t f;
    fx_cli_t a, b, c, d;
    rfx_start(&f, &sites, srv_routes_case);
    rfx_connect(&f, &a, "ka");
    rfx_connect(&f, &b, "kb");
    rfx_connect(&f, &c, "kc");
    rfx_connect(&f, &d, "kd");
    DOWN_TO(&f, "10.1.2.5", &d);

    rfx_disconnect(&f, &d);
    DOWN_NOBODY(&f, "10.1.2.5");
    DOWN_TO(&f, "10.1.2.4", &c);
    DOWN_TO(&f, "10.1.2.6", &c);

    rfx_disconnect(&f, &c);
    DOWN_NOBODY(&f, "10.1.2.9");
    DOWN_TO(&f, "10.1.3.9", &b);
    DOWN_TO(&f, "8.8.8.8", &a);
    UP_DROP(&f, &a, "10.1.2.9");
    UP_DROP(&f, &b, "10.1.2.9");

    rfx_connect(&f, &c, "kc");
    DOWN_TO(&f, "10.1.2.9", &c);
    rfx_stop(&f);
}

TEST(routes_uplink_source_matrix)
{
    routes_case_t sites = {
        .global_key = "kg",
        .users = {TOKYO, OSAKA, {"bob", "kb", "10.0.0.20"}},
        .routes = {{"tokyo", "192.168.0.0/16"},
                   {"osaka", "192.168.200.0/24"},
                   {"osaka", "192.168.1.7/32"}},
    };
    rfx_t f;
    fx_cli_t a, b, bob, psk;
    rfx_start(&f, &sites, srv_routes_case);
    rfx_connect(&f, &a, "kt");
    rfx_connect(&f, &b, "ko");
    rfx_connect(&f, &bob, "kb");
    rfx_connect(&f, &psk, "kg");

    UP_PASS(&f, &a, "10.0.0.10");
    UP_PASS(&f, &a, "192.168.1.6");
    UP_PASS(&f, &a, "192.168.1.8");
    UP_PASS(&f, &a, "192.168.199.255");
    UP_PASS(&f, &a, "192.168.201.0");
    UP_DROP(&f, &a, "192.168.200.0");
    UP_DROP(&f, &a, "192.168.200.255");
    UP_DROP(&f, &a, "192.168.1.7");
    UP_DROP(&f, &a, "10.0.0.11");
    UP_DROP(&f, &a, "10.0.0.1");
    UP_DROP(&f, &a, "172.16.0.1");

    UP_PASS(&f, &b, "10.0.0.11");
    UP_PASS(&f, &b, "192.168.200.7");
    UP_PASS(&f, &b, "192.168.1.7");
    UP_DROP(&f, &b, "192.168.1.8");

    const fx_cli_t *const normal[] = {&bob, &psk};
    for (int i = 0; i < 2; i++) {
        char host[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, normal[i]->info.assigned_ip, host, sizeof(host));
        UP_PASS(&f, normal[i], host);
        UP_DROP(&f, normal[i], "192.168.1.6");
        UP_DROP(&f, normal[i], "192.168.200.7");
        UP_DROP(&f, normal[i], "10.0.0.10");
        UP_DROP(&f, normal[i], "172.16.0.1");
    }
    rfx_stop(&f);

    sites.routes[0].cidr = "0.0.0.0/0";
    rfx_start(&f, &sites, srv_routes_case);
    rfx_connect(&f, &a, "kt");
    rfx_connect(&f, &b, "ko");
    UP_PASS(&f, &a, "10.0.0.10");
    UP_PASS(&f, &a, "8.8.8.8");
    UP_PASS(&f, &a, "172.20.50.1");
    UP_DROP(&f, &a, "10.0.0.1");
    UP_DROP(&f, &a, "10.0.0.100");
    UP_DROP(&f, &a, "10.0.0.0");
    UP_DROP(&f, &a, "10.0.0.255");
    UP_DROP(&f, &a, "10.0.0.11");
    UP_DROP(&f, &a, "192.168.200.7");
    UP_PASS(&f, &a, "fd00::a");
    UP_DROP(&f, &a, "fd00::b"); /* the routes are IPv4 */
    UP_DROP(&f, &a, "2001:db8::7");
    rfx_stop(&f);
}

TEST(routes_malformed_downlink_dropped)
{
    static const routes_case_t site = {.users = {TOKYO}, .routes = {TOKYO_LAN}};
    static const routes_case_t plain = {.users = {TOKYO}};
    static const char *const dst4[] = {"10.0.0.10", "192.168.10.7"};
    static const struct {
        const char *what;
        uint8_t ver_ihl, total;
        size_t len;
    } bad4[] = {
        {"header length 4 words", 0x44, 40, 40},
        {"header length over total length", 0x4f, 40, 40},
        {"total length one under", 0x45, 39, 40},
        {"total length one over", 0x45, 41, 40},
        {"19 bytes", 0x45, 19, 19},
    };
    static const struct {
        const char *what;
        uint8_t payload;
        size_t len;
    } bad6[] = {
        {"payload length one under", 7, 48},
        {"payload length one over", 9, 48},
        {"39 bytes", 0, 39},
    };
    rfx_t f;
    fx_cli_t a;
    uint8_t p[48];
    rfx_start(&f, &site, srv_routes_case);
    rfx_connect(&f, &a, "kt");
    for (size_t d = 0; d < 2; d++) {
        for (size_t i = 0; i < sizeof(bad4) / sizeof(bad4[0]); i++) {
            rfx_pkt(p, "8.8.8.8", dst4[d]);
            p[0] = bad4[i].ver_ihl;
            p[3] = bad4[i].total;
            ipv4_set_csum(p);
            rfx_down_pkt(&f, p, bad4[i].len, NULL, 0, bad4[i].what, __LINE__);
        }
        DOWN_TO(&f, dst4[d], &a);
    }
    for (size_t i = 0; i < sizeof(bad6) / sizeof(bad6[0]); i++) {
        rfx_pkt(p, "2001:db8::1", "fd00::a");
        p[5] = bad6[i].payload;
        rfx_down_pkt(&f, p, bad6[i].len, NULL, 0, bad6[i].what, __LINE__);
    }
    DOWN_TO(&f, "fd00::a", &a);
    rfx_stop(&f);

    /* a server without routes checks nothing new */
    rfx_start(&f, &plain, srv_routes_case);
    rfx_connect(&f, &a, "kt");
    rfx_pkt(p, "8.8.8.8", "10.0.0.10");
    p[3] = 39;
    ipv4_set_csum(p);
    rfx_down_pkt(&f, p, 40, &a, 0, "no routes, total length one under", __LINE__);
    rfx_stop(&f);
}

/* A TCP packet without payload for the client's TUN. */
static void
site_tcp_pkt(uint8_t p[40], const uint8_t src[4], uint8_t tcp_flags)
{
    fx_inner_pkt(p, src, (const uint8_t[]){9, 9, 9, 9});
    p[9] = 6;
    p[20] = 0x9c; /* source port 40000 */
    p[21] = 0x40;
    p[23] = 80;
    p[32] = 0x50;
    p[33] = tcp_flags;
    ipv4_set_csum(p);
}

/* Through both TUNs, unchanged. */
static void
up_same_bytes(loopback_t *lb, const uint8_t *p, size_t len)
{
    g_tun_output_want = g_tun_output_called + 1;
    ASSERT_EQ(mqvpn_client_on_tun_packet(lb->cli, p, len), MQVPN_OK);
    loopback_pump_until(lb, done_server_tun_output, 5000);
    ASSERT_EQ(g_tun_output_called, g_tun_output_want);
    ASSERT_EQ(g_tun_output_len, len);
    ASSERT_EQ(memcmp(g_tun_output_pkt, p, len), 0);
}

TEST(site_tcp_is_plain_packets)
{
    static const routes_case_t users = {
        .users = {{"tokyo", "ka", "10.0.0.10"}, {"bob", "kb", "10.0.0.20"}},
        .routes = {TOKYO_LAN},
    };
    static const uint8_t srcs[][4] = {{192, 168, 10, 7}, {10, 0, 0, 10}};
    const uint8_t bob[4] = {10, 0, 0, 20};
    loopback_t lb;
    uint8_t p[52];

    g_routes_case = &users;
    lb_connect(&lb, srv_routes_case, cli_ka_hybrid_stream);
    for (int i = 0; i < 2; i++) {
        site_tcp_pkt(p, srcs[i], 0x02); /* SYN */
        up_same_bytes(&lb, p, 40);
        site_tcp_pkt(p, srcs[i], 0x18); /* PSH, ACK */
        p[3] = sizeof(p);
        memcpy(p + 40, "twelve bytes", 12);
        ipv4_set_csum(p);
        up_same_bytes(&lb, p, sizeof(p));
    }
    loopback_teardown(&lb);

    if (!LANE_BUILD) return;
    /* control: a normal client's SYN ends in its TCP lane; the later UDP packet
     * is the only one at the server's TUN */
    lb_connect(&lb, srv_routes_case, cli_kb_hybrid_stream);
    site_tcp_pkt(p, bob, 0x02);
    ASSERT_EQ(mqvpn_client_on_tun_packet(lb.cli, p, 40), MQVPN_OK);
    fx_inner_pkt(p, bob, (const uint8_t[]){9, 9, 9, 9});
    up_same_bytes(&lb, p, 40);
    loopback_teardown(&lb);
}

TEST(routes_none_allocates_nothing)
{
    static const routes_case_t none = {.users = {TOKYO}};
    static const routes_case_t one = {.users = {TOKYO}, .routes = {TOKYO_LAN}};
    mqvpn_server_t *s = fx_routes_server(&none);
    ASSERT_NOT_NULL(s);
    ASSERT_EQ(mqvpn_server_test_has_route_table(s), 0);
    mqvpn_server_destroy(s);
    s = fx_routes_server(&one);
    ASSERT_NOT_NULL(s);
    ASSERT_EQ(mqvpn_server_test_has_route_table(s), 1);
    mqvpn_server_destroy(s);
}

int
main(void)
{
    printf("test_server: libmqvpn server API tests\n");

    /* server_new validation */
    run_server_new_null_config();
    run_server_new_null_callbacks();
    run_server_new_bad_abi();
    run_server_new_missing_tun_output();
    run_server_new_missing_tunnel_config_ready();
    run_server_new_destroy();
    run_server_destroy_null();
    run_server_user_name_length();
    run_server_logs_bbr2_flags();
    run_server_egress_fd_budget();
    run_sched_refusal_reason();

    /* Lifecycle */
    run_server_lifecycle();
    run_server_lifecycle_with_tun_mtu();
    run_server_lifecycle_with_path_mtu();
    run_server_path_mtu_warning();
    run_server_lifecycle_path_mtu_v6_minimum();
    run_server_lifecycle_with_v6();
    run_server_double_start();

    /* set_transport */
    run_server_set_transport_args();
    run_server_get_stats_failure_reports_zero();
    run_server_start_without_transport_is_legal();

    /* Null safety */
    run_server_get_stats_null();
    run_server_get_interest_null();
    run_server_tick_null();
    run_server_on_tun_packet_null();
    run_server_on_socket_recv_null();

    /* reorder stats getter (aggregate; empty-sum contract) */
    run_server_get_reorder_stats_null();
    run_server_get_reorder_stats_no_conns();

    /* TUN packet with no sessions */
    run_server_on_tun_packet_no_sessions();

    /* Session lifecycle */
    run_server_session_callbacks_registered();
    run_server_set_transport_once();
    run_server_session_on_tun_v6_no_sessions();

    /* QUIC loopback integration */
    run_server_session_quic_loopback();
    run_addr_list_real_pair_v4();
    run_addr_list_real_pair_dual();
    run_outside_pool_dropped_whatever_max_clients();
    run_server_client_icmp_pool_broadcast_and_rate_limit();
    run_server_icmp_bucket_per_kind();
    run_inner_ttl_kept_across_tunnel();
    run_server_client_info_bytes_tx_is_sent_bytes();
    run_server_path_mtu_negotiated();
    run_client_path_mtu_v6_minimum();
    run_server_reorder_mtu_only_when_negotiated();
    run_server_get_interest_wakes_for_reorder_gap_deadline();
    run_client_get_interest_wakes_for_reorder_gap_deadline();
    run_client_verifier_accepts_presented_chain();
    run_client_verifier_is_the_hostname_judge();
    run_client_verifier_reject_signals_tls_once();
    run_client_secure_without_verifier_rejects_self_signed_as_tls();
    run_client_secure_without_verifier_rejects_hostname_mismatch_as_tls();
    run_client_secure_without_verifier_rejects_expired_as_tls();
    run_client_tls_rejection_does_not_reconnect();
    run_client_unreachable_server_reports_closed();
    run_client_secure_without_verifier_uses_default_root_paths();
    run_client_verifier_receives_chain_leaf_first();
    run_client_secure_without_verifier_rejects_unknown_issuer_as_tls();
    run_server_reconnect_manual_connect();
    run_server_reconnect_manual_failure_rearm();
    run_client_conn_lost_in_tunnel_ready_reconnects();
    run_client_reconnect_clears_backpressure();
    run_client_reconnect_drops_dgram_queue();
    run_server_dgram_queue_drops_counted();
    run_server_ctx2_registered_delivered();
    run_server_ctx2_unregistered_dropped();
    run_server_ctx0_non_ip_dropped();
    run_server_ctx2_short_dropped();
    run_server_ctx4_first_passes_copy_dropped();
    run_server_ctx4_too_old_counted();
    run_server_ctx4_unregistered_dropped();
    run_server_ctx4_short_dropped();
    run_server_dedup_off_no_echo();
    run_server_client_dedup_off_no_advertise();
    run_server_new_connection_starts_empty_window();
    run_server_tunnel_stream_closed_while_queued();
    run_server_queue_drops_leave_no_reorder_gap();

    run_server_status_lists_live_paths_after_path_churn();
    run_client_reconnects_when_path_ids_run_out();
    run_client_keeps_connection_while_path_ids_are_granted();
    run_client_keeps_connection_while_a_grant_is_late();
    run_client_forgets_a_refusal_when_no_path_waits();
    run_client_reconnects_when_a_retrying_path_runs_out_of_path_ids();
    run_client_reconnects_when_path_ids_run_out_and_its_close_cannot_be_sent();
    run_client_keeps_connection_when_the_refused_path_goes_before_the_watchdog();
    run_client_gives_a_path_added_back_before_the_next_tick_its_own_wait();
    run_client_keeps_connection_when_a_path_id_turns_usable_before_the_watchdog();

    run_server_new_rejects_fixed_ip_outside_pool();
    run_fixed_ip_assigned();
    run_fixed_ip_takeover();
    run_fixed_ip_full_server_still_takes_over();
    run_full_server_refuses_second_client();
    run_exhausted_pool_refuses_second_client();
    run_fixed_ip_key_update_keeps_reservation();
    run_remove_last_user_keeps_auth_required();
    run_runtime_reserve_evicts_occupant();
    run_runtime_reserve_change_two_sessions();
    run_remove_then_reassign_while_old_conn_lingers();
    run_client_close_ends_session_before_teardown();
    run_server_close_stops_client_sends();
    run_add_user_ip_rejects_without_side_effects();
    run_remove_user_frees_reservation();
    run_user_routes_refused_configs();
    run_user_routes_accepted_configs();
    run_site_user_is_reserved_at_runtime();
    run_site_key_compared_as_stored();
    run_site_real_pair();
    run_site_takeover();
    run_routes_downlink_goes_to_owner();
    run_routes_slash0_downlink();
    run_routes_offline_owner_never_falls_back();
    run_routes_uplink_source_matrix();
    run_routes_malformed_downlink_dropped();
    run_site_tcp_is_plain_packets();
    run_routes_none_allocates_nothing();

    /* max_clients config boundary */
    run_server_max_clients_config();

    printf("\n  %d/%d tests passed\n", g_tests_passed, g_tests_run);
    return (g_tests_passed == g_tests_run) ? 0 : 1;
}
