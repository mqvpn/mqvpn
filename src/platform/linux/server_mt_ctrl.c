// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "server_mt_ctrl.h"

#include <stdio.h>
#include <string.h>

/* A field added to mqvpn_stats_t must be added below too; this fails the
 * build until it is. */
_Static_assert(sizeof(mqvpn_stats_t) == 8 + 6 * 8 + 8 + 10 * 8,
               "mqvpn_stats_t changed: update mt_ctrl_stats_accumulate");

void
mt_ctrl_stats_accumulate(mqvpn_stats_t *dst, const mqvpn_stats_t *src)
{
    dst->bytes_tx += src->bytes_tx;
    dst->bytes_rx += src->bytes_rx;
    dst->dgram_sent += src->dgram_sent;
    dst->dgram_recv += src->dgram_recv;
    dst->dgram_lost += src->dgram_lost;
    dst->dgram_acked += src->dgram_acked;
    if (src->srtt_ms > dst->srtt_ms) dst->srtt_ms = src->srtt_ms;
    dst->pkts_lane_tcp += src->pkts_lane_tcp;
    dst->pkts_lane_dgram += src->pkts_lane_dgram;
    dst->pkts_lane_raw += src->pkts_lane_raw;
    dst->tcp_flows_active += src->tcp_flows_active;
    dst->tcp_flows_total += src->tcp_flows_total;
    dst->tcp_flows_rejected += src->tcp_flows_rejected;
    dst->pkts_lane_tcp_dropped += src->pkts_lane_tcp_dropped;
    dst->raw_markers_active += src->raw_markers_active;
    dst->udp_tx_sends += src->udp_tx_sends;
    dst->udp_tx_datagrams += src->udp_tx_datagrams;
}

void
mt_ctrl_status_pad(mqvpn_internal_client_reinject_t *reinj, int n_reinj,
                   mqvpn_internal_client_sched_t *sched, int n_sched, int n_clients)
{
    if (n_reinj < 0) n_reinj = 0;
    if (n_sched < 0) n_sched = 0;
    for (int i = n_reinj; i < n_clients; i++)
        memset(&reinj[i], 0, sizeof(reinj[i]));
    for (int i = n_sched; i < n_clients; i++)
        snprintf(sched[i].scheduler, sizeof(sched[i].scheduler), "unknown");
}

void
mt_ctrl_dedup_pad(mqvpn_internal_client_dedup_t *dedup, int n_dedup, int n_clients)
{
    if (n_dedup < 0) n_dedup = 0;
    for (int i = n_dedup; i < n_clients; i++)
        memset(&dedup[i], 0, sizeof(dedup[i]));
}

int
mt_ctrl_merge_add_rc(const int *rcs, int n, int *diverged)
{
    int first_err = MQVPN_OK, n_ok = 0;
    for (int i = 0; i < n; i++) {
        if (rcs[i] == MQVPN_OK)
            n_ok++;
        else if (first_err == MQVPN_OK)
            first_err = rcs[i];
    }
    if (diverged) *diverged = (n_ok > 0 && n_ok < n);
    return first_err;
}

int
mt_ctrl_merge_remove_rc(const int *rcs, int n)
{
    for (int i = 0; i < n; i++)
        if (rcs[i] == MQVPN_OK) return MQVPN_OK;
    return MQVPN_ERR_INVALID_ARG;
}
