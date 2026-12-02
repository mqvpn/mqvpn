// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * server_mt_ctrl.h — merge rules for the control API in multi-worker mode.
 *
 * Every worker runs its own mqvpn_server_t with its own user table and
 * clients, so the control backend in server_mt.c asks each worker in turn and
 * combines the answers with these helpers. They are pure functions, kept out
 * of server_mt.c so they can be unit-tested without xquic.
 */

#ifndef MQVPN_SERVER_MT_CTRL_H
#define MQVPN_SERVER_MT_CTRL_H

#include "libmqvpn.h"
#include "mqvpn_internal.h"

/* Folds one worker's whole-server stats into dst: counters (and the
 * tcp_flows_active gauge, which is per worker) add up; srtt_ms keeps the
 * larger value. dst->struct_size is left as is. */
void mt_ctrl_stats_accumulate(mqvpn_stats_t *dst, const mqvpn_stats_t *src);

/* One worker's get_status segment holds n_clients clients but the reinject
 * and scheduler getters may return fewer entries (or a negative error).
 * Fills the missing reinj[] entries with no paths and the missing sched[]
 * entries with "unknown", so the merged arrays stay index-aligned with the
 * merged clients[]. */
void mt_ctrl_status_pad(mqvpn_internal_client_reinject_t *reinj, int n_reinj,
                        mqvpn_internal_client_sched_t *sched, int n_sched, int n_clients);

/* Same for the dedup getter: missing entries get zero counters. */
void mt_ctrl_dedup_pad(mqvpn_internal_client_dedup_t *dedup, int n_dedup, int n_clients);

/* add_user ran on every worker: the result is the first failure, or MQVPN_OK.
 * *diverged is set when some workers succeeded and some failed, which means
 * their user tables no longer match. */
int mt_ctrl_merge_add_rc(const int *rcs, int n, int *diverged);

/* remove_user ran on every worker: MQVPN_OK if any worker had the user,
 * otherwise MQVPN_ERR_INVALID_ARG (user not found). */
int mt_ctrl_merge_remove_rc(const int *rcs, int n);

#endif /* MQVPN_SERVER_MT_CTRL_H */
