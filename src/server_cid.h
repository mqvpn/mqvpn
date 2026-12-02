// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * server_cid.h — Authenticated server Connection ID encoding for multi-worker
 * mqvpn servers.
 *
 * Layout (fixed 8 bytes, matching MQVPN_DGRAM_HEADROOM's 8-byte CID budget):
 *   byte 0     : (uint8_t)worker_id ^ key[0]
 *   bytes 1..5 : 40 bits of CSPRNG randomness
 *   bytes 6..7 : 16-bit SipHash-2-4 tag over bytes 0..5 using key[0..15]
 *
 * The 16-bit keyed tag lets the dispatcher distinguish server-issued SCIDs
 * (Handshake, post-Retry Initial, 1-RTT, multipath NEW_CONNECTION_ID) from
 * client-selected DCIDs (first Initial, early 0-RTT) without sharing a mutable
 * connection table across threads.
 */
#ifndef MQVPN_SERVER_CID_H
#define MQVPN_SERVER_CID_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define MQVPN_MT_CID_LEN     8
#define MQVPN_MT_CID_KEY_LEN 16

static inline uint64_t
mqvpn_rotl64(uint64_t x, int b)
{
    return (x << b) | (x >> (64 - b));
}

static inline void
mqvpn_sipround(uint64_t *v0, uint64_t *v1, uint64_t *v2, uint64_t *v3)
{
    *v0 += *v1;
    *v1 = mqvpn_rotl64(*v1, 13);
    *v1 ^= *v0;
    *v0 = mqvpn_rotl64(*v0, 32);
    *v2 += *v3;
    *v3 = mqvpn_rotl64(*v3, 16);
    *v3 ^= *v2;
    *v0 += *v3;
    *v3 = mqvpn_rotl64(*v3, 21);
    *v3 ^= *v0;
    *v2 += *v1;
    *v1 = mqvpn_rotl64(*v1, 17);
    *v1 ^= *v2;
    *v2 = mqvpn_rotl64(*v2, 32);
}

static inline uint64_t
mqvpn_load_le64(const uint8_t *p)
{
    return ((uint64_t)p[0]) | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) | ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

/* SipHash-2-4 over a fixed 6-byte message with a 16-byte key. */
static inline uint16_t
mqvpn_server_cid_tag16(const uint8_t key[MQVPN_MT_CID_KEY_LEN], const uint8_t msg[6])
{
    uint64_t k0 = mqvpn_load_le64(key);
    uint64_t k1 = mqvpn_load_le64(key + 8);
    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;

    uint64_t b = ((uint64_t)6 << 56) | ((uint64_t)msg[0]) | ((uint64_t)msg[1] << 8) |
                 ((uint64_t)msg[2] << 16) | ((uint64_t)msg[3] << 24) |
                 ((uint64_t)msg[4] << 32) | ((uint64_t)msg[5] << 40);

    v3 ^= b;
    mqvpn_sipround(&v0, &v1, &v2, &v3);
    mqvpn_sipround(&v0, &v1, &v2, &v3);
    v0 ^= b;

    v2 ^= 0xff;
    mqvpn_sipround(&v0, &v1, &v2, &v3);
    mqvpn_sipround(&v0, &v1, &v2, &v3);
    mqvpn_sipround(&v0, &v1, &v2, &v3);
    mqvpn_sipround(&v0, &v1, &v2, &v3);

    uint64_t h = v0 ^ v1 ^ v2 ^ v3;
    return (uint16_t)(h & 0xffffU);
}

/* Encode an 8-byte server CID. Caller supplies 5 CSPRNG bytes in rnd[0..4]. */
static inline void
mqvpn_server_cid_encode(uint8_t out[MQVPN_MT_CID_LEN], int worker_id,
                        const uint8_t key[MQVPN_MT_CID_KEY_LEN], const uint8_t rnd[5])
{
    out[0] = (uint8_t)((uint8_t)worker_id ^ key[0]);
    memcpy(out + 1, rnd, 5);
    uint16_t tag = mqvpn_server_cid_tag16(key, out);
    out[6] = (uint8_t)(tag & 0xffU);
    out[7] = (uint8_t)((tag >> 8) & 0xffU);
}

/* Try to decode a server-issued CID.
 * Returns worker_id in [0, worker_count) if the length, keyed tag, and worker
 * range all match; returns -1 otherwise (e.g. client-selected DCID). */
static inline int
mqvpn_server_cid_decode(const uint8_t *cid, size_t cid_len, int worker_count,
                        const uint8_t key[MQVPN_MT_CID_KEY_LEN])
{
    if (!cid || cid_len != MQVPN_MT_CID_LEN || worker_count <= 0) return -1;
    uint16_t expected = mqvpn_server_cid_tag16(key, cid);
    uint16_t actual = (uint16_t)cid[6] | ((uint16_t)cid[7] << 8);
    if (expected != actual) return -1;
    int wid = (int)(cid[0] ^ key[0]);
    if (wid < 0 || wid >= worker_count) return -1;
    return wid;
}

/* Stable hash of an arbitrary byte slice (client-selected DCID) into [0, n). */
static inline int
mqvpn_server_cid_hash_client(const uint8_t *dcid, size_t dcid_len,
                             const uint8_t key[MQVPN_MT_CID_KEY_LEN], int worker_count)
{
    if (worker_count <= 1) return 0;
    uint64_t h = mqvpn_load_le64(key) ^ 0x9e3779b97f4a7c15ULL;
    for (size_t i = 0; i < dcid_len; i++) {
        h ^= (uint64_t)dcid[i];
        h *= 0x100000001b3ULL;
    }
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    return (int)(h % (uint64_t)worker_count);
}

#endif /* MQVPN_SERVER_CID_H */
