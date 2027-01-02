// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * CLI → library config bridge for the server, the twin of
 * client_config_bridge.c. tests/test_config_bridge.c checks each field.
 * Platform-only knobs (Linux: UdpGso) stay at the call site.
 */

#include "vpn_server.h"
#include "log.h"
#include "mqvpn_internal.h" /* mqvpn_config_apply_reorder / _apply_hybrid */

/* Applies one setter and keeps the first failure: a setter the library
 * rejects must stop the server, not leave it running on the default. */
#define SET(what, call)                                     \
    do {                                                    \
        int set_rc_ = (call);                               \
        if (set_rc_ != MQVPN_OK && rc == MQVPN_OK) {        \
            rc = set_rc_;                                   \
            LOG_ERR("invalid %s; refusing to start", what); \
        }                                                   \
    } while (0)

int
mqvpn_platform_apply_server_config(mqvpn_config_t *lib_cfg, const mqvpn_server_cfg_t *cfg)
{
    int rc = MQVPN_OK;
    SET("listen address",
        mqvpn_config_set_listen(lib_cfg, cfg->listen_addr, cfg->listen_port));
    SET("subnet", mqvpn_config_set_subnet(lib_cfg, cfg->subnet));
    if (cfg->subnet6) SET("subnet6", mqvpn_config_set_subnet6(lib_cfg, cfg->subnet6));
    if (cfg->cert_file && cfg->key_file)
        SET("TLS certificate",
            mqvpn_config_set_tls_cert(lib_cfg, cfg->cert_file, cfg->key_file));
    if (cfg->auth_key) SET("auth key", mqvpn_config_set_auth_key(lib_cfg, cfg->auth_key));
    for (int i = 0; i < cfg->n_users && rc == MQVPN_OK; i++) {
        const mqvpn_user_spec_t *u = &cfg->users[i];
        const char *uip = u->ip[0] ? u->ip : NULL;
        rc = mqvpn_config_add_user_ip(lib_cfg, u->name, u->key, uip);
        if (rc != MQVPN_OK)
            LOG_ERR("invalid user '%s' (fixed IP %s)", u->name, uip ? uip : "none");
        for (int r = 0; r < u->n_routes && rc == MQVPN_OK; r++) {
            rc = mqvpn_config_add_user_route(lib_cfg, u->name, u->routes[r]);
            if (rc != MQVPN_OK)
                LOG_ERR("invalid UserRoutes '%s' for user '%s' (IPv4 prefix /0-/32 "
                        "without host bits, not 0.0.0.0/32)",
                        u->routes[r], u->name);
        }
    }
    SET("max_clients", mqvpn_config_set_max_clients(lib_cfg, cfg->max_clients));
    /* main.c fills scheduler from the name table; the setter rejects others. */
    SET("scheduler",
        mqvpn_config_set_scheduler(lib_cfg, (mqvpn_scheduler_t)cfg->scheduler));
    SET("allow_client_scheduler",
        mqvpn_config_set_allow_client_scheduler(lib_cfg, cfg->allow_client_scheduler));
    SET("congestion control", mqvpn_config_set_cc(lib_cfg, (mqvpn_cc_t)cfg->cc));
    SET("reinjection",
        mqvpn_config_set_reinjection(lib_cfg, (mqvpn_reinjection_t)cfg->reinjection));
    SET("reinjection deadline settings",
        mqvpn_config_set_reinjection_deadline_params(lib_cfg, cfg->reinj_srtt_factor_pct,
                                                     cfg->reinj_hard_deadline_ms,
                                                     cfg->reinj_deadline_lower_bound_ms));
    SET("redundant_dedup",
        mqvpn_config_set_redundant_dedup(lib_cfg, cfg->redundant_dedup));
    SET("init_max_path_id",
        mqvpn_config_set_init_max_path_id(lib_cfg, cfg->init_max_path_id));
    SET("bbr2_fast_convergence",
        mqvpn_config_set_bbr2_fast_convergence(lib_cfg, cfg->bbr2_fast_convergence));
    SET("bbr2_rttvar_compensation", mqvpn_config_set_bbr2_rttvar_compensation(
                                        lib_cfg, cfg->bbr2_rttvar_compensation));
    SET("TUN MTU", mqvpn_config_set_tun_mtu(lib_cfg, cfg->tun_mtu));
    SET("path MTU", mqvpn_config_set_path_mtu(lib_cfg, cfg->path_mtu));
    SET("PMTUD", mqvpn_config_set_pmtud(lib_cfg, cfg->pmtud));
    mqvpn_config_apply_reorder(lib_cfg,
                               &cfg->reorder); /* INI [Reorder]/[ReorderRule] bridge */
    mqvpn_config_apply_hybrid(lib_cfg, &cfg->hybrid); /* INI [Hybrid] bridge */
    SET("log level",
        mqvpn_config_set_log_level(lib_cfg, (mqvpn_log_level_t)cfg->log_level));
    return rc;
}
