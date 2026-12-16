// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * server_mt.h — Multi-threaded Linux server runner (1 I/O dispatcher thread +
 * N xqc_engine worker threads).
 */
#ifndef MQVPN_SERVER_MT_H
#define MQVPN_SERVER_MT_H

#include "vpn_server.h"

/* Run the Linux server with cfg->workers (> 1) worker threads.
 * Returns 0 on clean shutdown, non-zero on startup or runtime error. */
int linux_platform_run_server_mt(const mqvpn_server_cfg_t *cfg);

#endif /* MQVPN_SERVER_MT_H */
