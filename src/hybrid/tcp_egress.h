// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* Server side of connect-tcp (`:protocol == "mqvpn-tcp"`): auth, egress ACL,
 * connect and relay, called from mqvpn_server.c's H3 dispatch. */
#ifndef MQVPN_HYBRID_TCP_EGRESS_H
#define MQVPN_HYBRID_TCP_EGRESS_H

#include "libmqvpn.h"              /* mqvpn_server_t */
#include "hybrid/classifier.h"     /* mqvpn_cidr_entry_t */
#include "mqvpn_server_internal.h" /* svr_req_headers_t */

#include <stdint.h>

#include <xquic/xquic.h>
#include <xquic/xqc_http3.h>

/* Most bytes one readable event relays from one egress socket before
 * svr_tcp_egress_on_relay_ready yields (four TCP_EGRESS_RELAY_CHUNKs; here
 * because tests/test_tcp_egress.c uses it).
 * A busy socket never empties, so the loop stops only when xquic's send
 * queue fills, and xquic frees that queue in steps (sndq_packets_used_max /
 * XQC_SNDQ_RELEASE_ENOUGH_SPACE_TH, 1638 packets for mqvpn's 16384). Without
 * a budget the first flow takes each whole step and the other flows on the
 * connection stall; the total is the same, the split is not.
 * The quantum must stay well below one step divided by the flows sharing
 * it; smaller just makes a lone flow yield more often for nothing. */
#define TCP_EGRESS_RELAY_BUDGET 65536

/* A CONNECT request with :protocol mqvpn-tcp: auth -> ACL -> connect ->
 * relay. `stream` is the caller's opaque svr_stream_t*; the flow hangs off
 * its tcp_egress_flow slot. */
int svr_tcp_egress_on_request(mqvpn_server_t *server, void *stream,
                              xqc_h3_request_t *h3_request,
                              const svr_req_headers_t *hdrs);
int svr_tcp_egress_on_body(mqvpn_server_t *server, void *stream,
                           xqc_h3_request_t *h3_request);

/* H3 stream writable: flush the uplink stash (then read the socket again)
 * and retry a pending FIN after egress EOF. No-op for an unknown flow. */
void svr_tcp_egress_on_h3_writable(mqvpn_server_t *server, void *stream);

/* Body of mqvpn_server_on_egress_fd_ready (libmqvpn.h). fd_ctx is the flow.
 * Handles connect completion and relay events. */
void svr_tcp_egress_fd_ready(mqvpn_server_t *server, int fd, void *fd_ctx, int readable,
                             int writable);

/* Per mqvpn_server_tick(): fail a flow still connecting past its deadline
 * (504), and reset the stream of an ACTIVE flow idle longer than
 * tcp_idle_timeout_sec (0 = never; no 5xx, the 200 was already sent). */
void svr_tcp_egress_tick(mqvpn_server_t *server, uint64_t now_us);

/* The one teardown of a flow: unregister and close the fd, unlink it,
 * decrement the per-connection and server-wide flow counts, clear the
 * stream's slot, free it. Never touches h3_request, so stream-close paths
 * may call it. */
void svr_tcp_egress_flow_destroy(mqvpn_server_t *server, void *flow);

/* Destroy every remaining flow, for mqvpn_server_destroy: xqc_engine_destroy
 * may not fire every close notify, which would leak fds. */
void svr_tcp_egress_destroy_all(mqvpn_server_t *server);

/* End every flow that logged in as the user `username` (a removed user;
 * global-PSK flows, also named "(global)", are skipped): close its egress
 * socket and reset its stream. A connection with no CONNECT-IP tunnel has no
 * session that mqvpn_server_remove_user could end. */
void svr_tcp_egress_close_user(mqvpn_server_t *server, const char *username);

/* connect() errno -> response :status. Exported for tests. */
int svr_tcp_egress_errno_to_status(int err);

/* Parse an untrusted :path of exactly "/.well-known/mqvpn/tcp/<ip>/<port>/"
 * (the form mqvpn_tcp_lane_format_connect_path writes; IPv6 unbracketed).
 * Splits on '/' only and does not validate the address (inet_pton does,
 * later). A host that does not fit out_host is rejected, never truncated;
 * use INET6_ADDRSTRLEN. Returns 0, or -1 on bad input. Exported for tests. */
int svr_tcp_egress_parse_path(const char *path, size_t path_len, char *out_host,
                              size_t out_host_cap, uint16_t *out_port);

/* ACL decision for one address; the request path uses
 * svr_tcp_egress_acl_decide_target instead. Pure, for tests. addr is network
 * order, 16 bytes, v4 in [0..3]; allow/deny may be NULL when their count is
 * 0; tunnel is non-NULL (family 0 = none). Returns 1 allowed, 0 denied.
 * Order:
 *   1. tunnel subnet   -> denied, even if in `allow`
 *   2. egress_allow    -> allowed, overriding 3
 *   3. built-in deny (DEFAULT_DENY_V4 / DEFAULT_DENY_V6)
 *   4. egress_deny     -> denied
 *   5. otherwise allowed: a general egress proxy. */
int svr_tcp_egress_acl_decide(uint8_t family, const uint8_t addr[16],
                              const mqvpn_cidr_entry_t *allow, int n_allow,
                              const mqvpn_cidr_entry_t *deny, int n_deny,
                              const mqvpn_cidr_entry_t *tunnel);

/* The request path's ACL decision (pure). A NAT64 or 6to4 target also
 * reaches the IPv4 address inside it (mqvpn_embedded_v4), so both addresses
 * must pass svr_tcp_egress_acl_decide with their own family's tunnel
 * subnet; the IPv4 one meets the same rules as if written directly
 * (RFC 6052 §5.3): EgressAllow ::/0 does not open 64:ff9b::7f00:1,
 * EgressAllow 10.0.5.0/24 opens 64:ff9b::a00:505, EgressDeny 64:ff9b::/96
 * still refuses it. tunnels is [0] v4, [1] v6.
 * is_local[0] / [1]: the address / its embedded IPv4 is the server's own
 * (from egress_dst_is_local). That is one more built-in deny, opened only
 * by egress_allow. Returns 1 allowed, 0 denied. */
int svr_tcp_egress_acl_decide_target(uint8_t family, const uint8_t addr[16],
                                     const mqvpn_cidr_entry_t *allow, int n_allow,
                                     const mqvpn_cidr_entry_t *deny, int n_deny,
                                     const mqvpn_cidr_entry_t tunnels[2],
                                     const uint8_t is_local[2]);

#endif /* MQVPN_HYBRID_TCP_EGRESS_H */
