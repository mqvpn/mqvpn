// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "classifier.h"

/* ::ffff:0:0/96 v4-mapped (RFC 4291 §2.5.5.2). */
static int
is_v4mapped(const uint8_t addr[16])
{
    for (int i = 0; i < 10; i++) {
        if (addr[i] != 0) return 0;
    }
    return addr[10] == 0xff && addr[11] == 0xff;
}

/* ff00::/8 multicast (RFC 4291 §2.7). */
static int
is_v6_multicast(const uint8_t addr[16])
{
    return addr[0] == 0xff;
}

/* :: unspecified (RFC 4291 §2.5.2). */
static int
is_unspecified(const uint8_t addr[16])
{
    for (int i = 0; i < 16; i++) {
        if (addr[i] != 0) return 0;
    }
    return 1;
}

/* IPv6 TCP addresses lwIP drops before accept, so they go RAW: v4-mapped
 * src or dst, multicast src or dst, and a :: source. A :: destination stays
 * eligible on purpose (pinned by test). */
static int
v6_lane_ineligible(const mqvpn_flow_key_t *key)
{
    return is_v4mapped(key->dst_ip) || is_v4mapped(key->src_ip) ||
           is_v6_multicast(key->src_ip) || is_v6_multicast(key->dst_ip) ||
           is_unspecified(key->src_ip);
}

mqvpn_hybrid_lane_t
mqvpn_hybrid_classify(const uint8_t *pkt, size_t len, const mqvpn_hybrid_config_t *pol,
                      mqvpn_flow_key_t *out_key)
{
    mqvpn_flow_key_t local;
    mqvpn_flow_key_t *key = out_key ? out_key : &local;

    switch (mqvpn_parse_l3l4(pkt, len, key)) {
    case MQVPN_L4_UDP: return MQVPN_LANE_DGRAM;
    case MQVPN_L4_TCP:
        if (!pol || !pol->enabled || pol->tcp_mode == MQVPN_HYBRID_TCP_RAW)
            return MQVPN_LANE_RAW;
        /* mqvpn_parse_l3l4 walks v6 extension headers, but lwIP drops TCP
         * behind one, so require the base Next Header to be TCP. The parser
         * already checked len >= 40. */
        if (key->ip_version == 6 && pkt[6] != MQVPN_IPPROTO_TCP) return MQVPN_LANE_RAW;
        if (key->ip_version == 6 && v6_lane_ineligible(key)) return MQVPN_LANE_RAW;
        /* Tunnel subnet and dialed server stay RAW (see the fields in
         * mqvpn_hybrid_config_t). An unlearned entry never matches. */
        if (mqvpn_cidr_match(&pol->client_tunnel_subnet[key->ip_version == 6 ? 1 : 0],
                             key->ip_version, key->dst_ip))
            return MQVPN_LANE_RAW;
        if (mqvpn_cidr_match(&pol->client_server_addr[key->ip_version == 6 ? 1 : 0],
                             key->ip_version, key->dst_ip))
            return MQVPN_LANE_RAW;
        return MQVPN_LANE_TCP;
    case MQVPN_L4_FRAGMENT:
    case MQVPN_L4_OTHER:
    case MQVPN_L4_MALFORMED:
    default: return MQVPN_LANE_RAW;
    }
}
