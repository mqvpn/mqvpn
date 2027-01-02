// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * addr_list.h — the CONNECT-IP address list on the wire (RFC 9484 §4.7):
 * the full-list ADDRESS_ASSIGN, ADDRESS_REQUEST and ROUTE_ADVERTISEMENT
 * payloads, and the capability header that selects them.
 * Pure logic: no clock, no I/O, no logging.
 */
#ifndef MQVPN_ADDR_LIST_H
#define MQVPN_ADDR_LIST_H

#include <stddef.h>
#include <stdint.h>

#define MQVPN_ADDR_LIST_HDR_NAME  "mqvpn-addr-list"
#define MQVPN_ADDR_LIST_HDR_VALUE "1"
#define MQVPN_ADDR_LIST_MAX_LAN   16
/* Room for the largest list without requests (two hosts and 16 LANs are 138
 * bytes). An answer to a request of req_len payload bytes needs at most
 * req_len + MQVPN_ADDR_LIST_PAYLOAD_MAX: an answered entry is as long as the
 * entry that asked. Every request the capsule reader accepts (MQVPN_CAPSULE_MAX)
 * is answered in full; there is no limit on the number of requests. What bounds
 * the answers is the size of one capsule (MQVPN_CAPSULE_MAX) and the writer's
 * queue (MQVPN_CAPSULE_TX_MAX). */
#define MQVPN_ADDR_LIST_PAYLOAD_MAX 256
/* Entries a request payload of len bytes can hold (the shortest entry is 7). */
#define MQVPN_ADDR_REQ_MAX_ENTRIES(len) ((int)((len) / 7))

typedef struct {
    uint8_t addr[4];
    uint8_t prefix; /* 0..32 */
} mqvpn_lan_prefix_t;

typedef struct {
    int has_v4;
    uint8_t v4[4]; /* host, /32 */
    int has_v6;
    uint8_t v6[16]; /* host, /128 */
    int n_lan;
    mqvpn_lan_prefix_t lan[MQVPN_ADDR_LIST_MAX_LAN];
} mqvpn_addr_list_t;

typedef struct {
    uint64_t id;      /* never 0 */
    uint8_t ip_ver;   /* 4 or 6 */
    uint8_t addr[16]; /* requested address; all-zero = no preference */
    uint8_t prefix;
} mqvpn_addr_req_t;

/* 1 when name is the capability header's name (value not looked at). */
int mqvpn_addr_list_header_name(const void *name, size_t name_len);
/* 1 when value is exactly "1". */
int mqvpn_addr_list_header_value_ok(const void *value, size_t value_len);

/* ADDRESS_ASSIGN payload for the whole list. Entries, in this order:
 *  1. one per request, in request order, with the request's ID. An IPv4
 *     request whose address and prefix length both equal a LAN gets that LAN,
 *     the first time it is asked for; it never gets the host. Per family, the
 *     list's host goes to the first other request whose address equals the
 *     host, else to the first one with the all-zero address; every remaining
 *     request gets the denial (all-zero address, maximum prefix length). For
 *     the host the requested prefix length is not matched: the answer carries
 *     the assigned /32 or /128 (RFC 9484 §4.7.2).
 *  2. with ID 0: the IPv4 host if no request received it, the IPv6 host
 *     likewise, then every LAN no request received, in list order.
 * With at least one LAN the IPv4 host's entry comes before all others, under
 * the same ID: the decoder takes the first /32 for the host.
 * Returns the length, 0 if it does not fit in cap or a request ID is not a
 * varint (2^62 or more). */
size_t mqvpn_addr_list_encode(const mqvpn_addr_list_t *l, const mqvpn_addr_req_t *reqs,
                              int n_reqs, uint8_t *buf, size_t cap);

/* Whether an ADDRESS_ASSIGN capsule payload is well formed (RFC 9484
 * §4.7.1). 0 if it is, -1 if not. */
int mqvpn_address_assign_validate(const uint8_t *payload, size_t len);

/* Parse a full-list ADDRESS_ASSIGN payload into *out. Denials are skipped; the
 * first IPv4 /32 is the host and every other IPv4 entry, /32 or not, a LAN.
 * -1, with *out untouched, on: a malformed or truncated entry, host bits set,
 * a LAN equal to the host, the same LAN twice, two IPv6 /128, an IPv6 prefix
 * that is not /128, more than 16 LANs. An empty payload is 0 with an all-zero *out
 * (everything withdrawn). */
int mqvpn_addr_list_decode(const uint8_t *payload, size_t len, mqvpn_addr_list_t *out);

/* Same hosts and the same set of LANs, in any order. */
int mqvpn_addr_list_equal(const mqvpn_addr_list_t *a, const mqvpn_addr_list_t *b);

/* 1 when src is the IPv4 host or inside one of the LANs. */
int mqvpn_addr_list_src_allowed_v4(const mqvpn_addr_list_t *l, const uint8_t src[4]);

/* Parse an ADDRESS_REQUEST payload into out[0..*n_out); out has room for
 * max entries and the caller passes MQVPN_ADDR_REQ_MAX_ENTRIES(len), so a
 * well-formed payload always fits. Returns 0, or MQVPN_ADDR_REQ_MALFORMED on:
 * no entry, an ID of 0, an IP version other than 4 or 6, a prefix longer than
 * the address, host bits set, a truncated entry, more than max entries; out[]
 * is then undefined.
 * Not reusing a request ID is the sender's rule (RFC 9484 §4.7.2); the
 * receiver does not track IDs, in one capsule or across capsules, and answers
 * every entry. */
#define MQVPN_ADDR_REQ_MALFORMED (-1)
int mqvpn_addr_request_parse(const uint8_t *payload, size_t len, mqvpn_addr_req_t *out,
                             int max, int *n_out);

/* Answer an ADDRESS_REQUEST payload from list l: *out is a malloc'd
 * ADDRESS_ASSIGN payload of *out_len bytes (mqvpn_addr_list_encode with every
 * request), which the caller frees; *first, when not NULL, is the first
 * request. Returns 0, MQVPN_ADDR_REQ_MALFORMED or MQVPN_ADDR_REQ_NOMEM; *out
 * is then NULL. */
#define MQVPN_ADDR_REQ_NOMEM (-2)
int mqvpn_addr_request_answer(const mqvpn_addr_list_t *l, const uint8_t *payload,
                              size_t len, uint8_t **out, size_t *out_len,
                              mqvpn_addr_req_t *first);

/* ADDRESS_REQUEST payload with one entry: id, IPv4, 0.0.0.0, prefix 32.
 * Returns the length, 0 if it does not fit or id is 0 or not a varint. */
size_t mqvpn_addr_request_encode_v4_any(uint64_t id, uint8_t *buf, size_t cap);

/* One IP Address Range: every address of ip_ver (4 or 6), protocol 0.
 * Returns the length, 0 if it does not fit. */
size_t mqvpn_route_adv_encode_family(uint8_t ip_ver, uint8_t *buf, size_t cap);

/* ROUTE_ADVERTISEMENT payload: all of IPv4, then all of IPv6 when has_v6,
 * protocol 0. Returns the length, 0 if it does not fit. */
size_t mqvpn_route_adv_encode_all(int has_v6, uint8_t *buf, size_t cap);

#endif /* MQVPN_ADDR_LIST_H */
