// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "server_mt_route.h"

int
mt_route_quic_classify(const uint8_t *pkt, size_t len, int n_workers,
                       const uint8_t cid_key[MQVPN_MT_CID_KEY_LEN],
                       const uint8_t **out_client_dcid, size_t *out_client_dcid_len)
{
    if (out_client_dcid) *out_client_dcid = NULL;
    if (out_client_dcid_len) *out_client_dcid_len = 0;
    if (!pkt || len == 0 || n_workers <= 0 || !cid_key) return -1;
    if (n_workers == 1) return 0;

    uint8_t first = pkt[0];
    if (first & 0x80U) {
        if (len < 6) return -1;

        uint32_t version = ((uint32_t)pkt[1] << 24) | ((uint32_t)pkt[2] << 16) |
                           ((uint32_t)pkt[3] << 8) | (uint32_t)pkt[4];
        if (version == 0) return -1;

        uint8_t dcid_len = pkt[5];
        if (dcid_len == 0 || dcid_len > 20) return -1;
        if (len < (size_t)(6 + dcid_len)) return -1;

        const uint8_t *dcid = pkt + 6;
        int wid = mqvpn_server_cid_decode(dcid, dcid_len, n_workers, cid_key);
        if (wid >= 0) return wid;

        if (out_client_dcid) *out_client_dcid = dcid;
        if (out_client_dcid_len) *out_client_dcid_len = dcid_len;
        return -2;
    }

    if (len < 1 + MQVPN_MT_CID_LEN) return -1;
    int wid = mqvpn_server_cid_decode(pkt + 1, MQVPN_MT_CID_LEN, n_workers, cid_key);
    if (wid >= 0) return wid;

    if (out_client_dcid) *out_client_dcid = pkt + 1;
    if (out_client_dcid_len) *out_client_dcid_len = MQVPN_MT_CID_LEN;
    return -3;
}

int
mt_route_quic_packet(const uint8_t *pkt, size_t len, int n_workers,
                     const uint8_t cid_key[MQVPN_MT_CID_KEY_LEN])
{
    const uint8_t *dcid = NULL;
    size_t dcid_len = 0;
    int wid = mt_route_quic_classify(pkt, len, n_workers, cid_key, &dcid, &dcid_len);
    if (wid == -2 || wid == -3) {
        return mqvpn_server_cid_hash_client(dcid, dcid_len, cid_key, n_workers);
    }
    return wid;
}

int
mt_route_tun_packet(const mqvpn_addr_pool_t *pool, const uint8_t *pkt, size_t len,
                    int n_workers)
{
    return mqvpn_addr_pool_route_ip(pool, pkt, len, n_workers);
}

int
mt_should_pin(int n_allowed, int n_online)
{
    if (n_allowed < 2) return 0;
    if (n_online > 0 && n_allowed >= n_online) return 0;
    return 1;
}

int
mt_pick_cpu(const int *allowed, int n_allowed, int thread_idx)
{
    if (!allowed || n_allowed < 2 || thread_idx < 0) return -1;
    if (thread_idx == 0) return allowed[0];
    return allowed[1 + (thread_idx - 1) % (n_allowed - 1)];
}
