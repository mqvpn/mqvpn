// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * user_routes.h — UserRoutes: which user owns an address behind a site client.
 * The table is a flat, sorted list of disjoint intervals; where prefixes
 * overlap, the most specific one owns the address.
 * Pure logic: no clock, no I/O, no logging, no allocation.
 */
#ifndef MQVPN_USER_ROUTES_H
#define MQVPN_USER_ROUTES_H

#include <stdint.h>

#include "addr_list.h"

#define MQVPN_USER_ROUTES_MAX  MQVPN_ADDR_LIST_MAX_LAN /* 16 per user */
#define MQVPN_ROUTE_TABLE_ROWS 1024                    /* 64 users x 16 */
/* Each prefix adds at most two interval starts: its own and the one after it. */
#define MQVPN_ROUTE_TABLE_SEGS (2 * MQVPN_ROUTE_TABLE_ROWS + 1)

typedef struct {
    mqvpn_lan_prefix_t net;
    uint8_t slot; /* 1..254 */
} mqvpn_user_route_t;

/* One interval: from start to the next interval's start. */
typedef struct {
    uint32_t start; /* host byte order */
    uint8_t slot;   /* 0 = nobody */
} mqvpn_route_seg_t;

typedef struct {
    int n;
    mqvpn_route_seg_t seg[MQVPN_ROUTE_TABLE_SEGS];
} mqvpn_route_table_t;

/* "a.b.c.d/len": IPv4, 0..32, no host bits, not 0.0.0.0/32 (ADDRESS_ASSIGN
 * uses it for a denial). 0, or -1 with *out untouched. */
int mqvpn_user_route_parse(const char *cidr, mqvpn_lan_prefix_t *out);

/* 1 when outer contains inner or they are equal. */
int mqvpn_lan_prefix_contains(const mqvpn_lan_prefix_t *outer,
                              const mqvpn_lan_prefix_t *inner);

/* Sorts r in place. 0, or -1 when a prefix is there twice or n is out of
 * range; *t is then not usable. */
int mqvpn_route_table_build(mqvpn_route_table_t *t, mqvpn_user_route_t *r, int n);

/* The slot owning addr (network byte order), 0 for nobody. t must come from a
 * successful build. */
uint8_t mqvpn_route_table_lookup(const mqvpn_route_table_t *t, const uint8_t addr[4]);

#endif /* MQVPN_USER_ROUTES_H */
