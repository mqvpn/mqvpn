// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "server_config_bridge.h"
#include "mqvpn_internal.h"
#include "log.h"

mqvpn_config_t *
linux_server_config_new(const mqvpn_server_cfg_t *cfg)
{
    mqvpn_config_t *lib_cfg = mqvpn_config_new();
    if (!lib_cfg) {
        LOG_ERR("failed to allocate config");
        return NULL;
    }

    mqvpn_config_set_listen(lib_cfg, cfg->listen_addr, cfg->listen_port);
    mqvpn_config_set_subnet(lib_cfg, cfg->subnet);
    if (cfg->subnet6) mqvpn_config_set_subnet6(lib_cfg, cfg->subnet6);
    if (cfg->cert_file && cfg->key_file)
        mqvpn_config_set_tls_cert(lib_cfg, cfg->cert_file, cfg->key_file);
    if (cfg->auth_key) mqvpn_config_set_auth_key(lib_cfg, cfg->auth_key);
    for (int i = 0; i < cfg->n_users; i++) {
        const mqvpn_user_spec_t *u = &cfg->users[i];
        const char *uip = u->ip[0] ? u->ip : NULL;
        if (mqvpn_config_add_user_ip(lib_cfg, u->name, u->key, uip) != MQVPN_OK) {
            LOG_ERR("invalid user '%s' (fixed IP %s)", u->name, uip ? uip : "none");
            mqvpn_config_free(lib_cfg);
            return NULL;
        }
    }
    mqvpn_config_set_max_clients(lib_cfg, cfg->max_clients);
    /* main.c fills scheduler from the name table; the setter rejects others. */
    mqvpn_config_set_scheduler(lib_cfg, (mqvpn_scheduler_t)cfg->scheduler);
    mqvpn_config_set_allow_client_scheduler(lib_cfg, cfg->allow_client_scheduler);
    mqvpn_config_set_cc(lib_cfg, (mqvpn_cc_t)cfg->cc);
    mqvpn_config_set_reinjection(lib_cfg, (mqvpn_reinjection_t)cfg->reinjection);
    mqvpn_config_set_reinjection_deadline_params(lib_cfg, cfg->reinj_srtt_factor_pct,
                                                 cfg->reinj_hard_deadline_ms,
                                                 cfg->reinj_deadline_lower_bound_ms);
    mqvpn_config_set_redundant_dedup(lib_cfg, cfg->redundant_dedup);
    mqvpn_config_set_init_max_path_id(lib_cfg, cfg->init_max_path_id);
    mqvpn_config_set_bbr2_fast_convergence(lib_cfg, cfg->bbr2_fast_convergence);
    mqvpn_config_set_bbr2_rttvar_compensation(lib_cfg, cfg->bbr2_rttvar_compensation);
    mqvpn_config_set_tun_mtu(lib_cfg, cfg->tun_mtu);
    mqvpn_config_set_path_mtu(lib_cfg, cfg->path_mtu);
    mqvpn_config_set_pmtud(lib_cfg, cfg->pmtud);
    mqvpn_config_apply_reorder(lib_cfg,
                               &cfg->reorder); /* INI [Reorder]/[ReorderRule] bridge */
    mqvpn_config_apply_hybrid(lib_cfg, &cfg->hybrid); /* INI [Hybrid] bridge */
    /* Unconditional: 0 is a meaningful explicit-disable, not "unset". */
    mqvpn_config_set_udp_gso(lib_cfg, cfg->udp_gso);

    mqvpn_config_set_log_level(lib_cfg, (mqvpn_log_level_t)cfg->log_level);

    return lib_cfg;
}
