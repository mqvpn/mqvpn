// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#ifndef MQVPN_LINUX_SERVER_CONFIG_BRIDGE_H
#define MQVPN_LINUX_SERVER_CONFIG_BRIDGE_H

#include "libmqvpn.h"
#include "vpn_server.h"

/* Caller owns the result. Worker sharding is applied separately. */
mqvpn_config_t *linux_server_config_new(const mqvpn_server_cfg_t *cfg);

#endif
