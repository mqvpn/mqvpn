// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * test_server_addrs.c — the server address list: its order, and which
 * address each connection attempt gets.
 */

/* Keep assert() live even in Release builds: CI runs ctest on Release too. */
#undef NDEBUG
#include <assert.h>

#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include "server_addrs.h"

static struct sockaddr_storage
v4(uint8_t host)
{
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    struct sockaddr_in *sin = (struct sockaddr_in *)&ss;
    sin->sin_family = AF_INET;
    sin->sin_port = htons(443);
    sin->sin_addr.s_addr = htonl(0xc0000200u | host); /* 192.0.2.x */
    return ss;
}

static struct sockaddr_storage
v6(uint8_t host)
{
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss;
    sin6->sin6_family = AF_INET6;
    sin6->sin6_port = htons(443);
    sin6->sin6_addr.s6_addr[0] = 0x20;
    sin6->sin6_addr.s6_addr[1] = 0x01;
    sin6->sin6_addr.s6_addr[15] = host;
    return ss;
}

/* "4.<host>" or "6.<host>" of entry i, to compare lists by eye */
static int
tag(const struct sockaddr_storage *ss)
{
    if (ss->ss_family == AF_INET)
        return 400 +
               (int)(ntohl(((const struct sockaddr_in *)ss)->sin_addr.s_addr) & 0xff);
    return 600 + ((const struct sockaddr_in6 *)ss)->sin6_addr.s6_addr[15];
}

static void
assert_list(const mqvpn_server_addrs_t *a, const int *want, int n)
{
    assert(a->n == n);
    for (int i = 0; i < n; i++)
        assert(tag(&a->addrs[i]) == want[i]);
}

static void
test_families_alternate_from_the_first(void)
{
    mqvpn_server_addrs_t a = {0};
    struct sockaddr_storage in[] = {v6(1), v6(2), v6(3), v4(1), v4(2)};
    assert(mqvpn_server_addrs_set(&a, in, 5) == 0);
    assert_list(&a, (int[]){601, 401, 602, 402, 603}, 5);

    struct sockaddr_storage in4[] = {v4(1), v6(1), v6(2)};
    assert(mqvpn_server_addrs_set(&a, in4, 3) == 0);
    assert_list(&a, (int[]){401, 601, 602}, 3);
}

static void
test_duplicates_dropped_and_list_capped(void)
{
    mqvpn_server_addrs_t a = {0};
    struct sockaddr_storage dup[] = {v4(1), v4(1), v6(1), v4(1)};
    assert(mqvpn_server_addrs_set(&a, dup, 4) == 0);
    assert_list(&a, (int[]){401, 601}, 2);

    /* the port is part of the address */
    struct sockaddr_storage ports[] = {v4(1), v4(1)};
    ((struct sockaddr_in *)&ports[1])->sin_port = htons(8443);
    assert(mqvpn_server_addrs_set(&a, ports, 2) == 0);
    assert(a.n == 2);

    /* so is an IPv6 scope */
    struct sockaddr_storage scopes[] = {v6(1), v6(1)};
    ((struct sockaddr_in6 *)&scopes[1])->sin6_scope_id = 3;
    assert(mqvpn_server_addrs_set(&a, scopes, 2) == 0);
    assert(a.n == 2);

    struct sockaddr_storage many[MQVPN_MAX_SERVER_ADDRS + 4];
    for (int i = 0; i < MQVPN_MAX_SERVER_ADDRS + 4; i++)
        many[i] = v4((uint8_t)(i + 1));
    many[MQVPN_MAX_SERVER_ADDRS + 3] = v6(1); /* the other family still gets a turn */
    assert(mqvpn_server_addrs_set(&a, many, MQVPN_MAX_SERVER_ADDRS + 4) == 0);
    assert(a.n == MQVPN_MAX_SERVER_ADDRS);
    assert(tag(&a.addrs[0]) == 401 && tag(&a.addrs[1]) == 601);
}

static void
test_refused_list_changes_nothing(void)
{
    mqvpn_server_addrs_t a = {0};
    assert(mqvpn_server_addrs_current(&a) == NULL);
    struct sockaddr_storage one = v4(1);
    assert(mqvpn_server_addrs_set(&a, &one, 1) == 0);

    struct sockaddr_storage bad[2] = {v4(2)};
    memset(&bad[1], 0, sizeof(bad[1])); /* family 0 */
    assert(mqvpn_server_addrs_set(&a, bad, 2) == -1);
    assert(mqvpn_server_addrs_set(&a, bad, 0) == -1);
    assert_list(&a, (int[]){401}, 1);
    assert(mqvpn_server_addr_len(&bad[1]) == 0);
    assert(mqvpn_server_addr_len(&one) == sizeof(struct sockaddr_in));
    struct sockaddr_storage six = v6(1);
    assert(mqvpn_server_addr_len(&six) == sizeof(struct sockaddr_in6));
}

/* n_paths * n attempts, the caller moving one path per attempt, try every
 * path with every address; no address waits longer than two attempts. */
static void
test_every_path_meets_every_address(void)
{
    for (int n_paths = 1; n_paths <= 4; n_paths++) {
        for (int n = 1; n <= 5; n++) {
            mqvpn_server_addrs_t a = {0};
            struct sockaddr_storage in[5];
            for (int i = 0; i < n; i++)
                in[i] = v4((uint8_t)(i + 1));
            assert(mqvpn_server_addrs_set(&a, in, n) == 0);

            int seen[4][5] = {{0}};
            int first = -1, second = -1;
            for (int attempt = 0; attempt < n_paths * n; attempt++) {
                int addr = tag(mqvpn_server_addrs_current(&a)) - 401;
                if (attempt == 0) first = addr;
                if (attempt == 1) second = addr;
                seen[attempt % n_paths][addr]++;
                mqvpn_server_addrs_next(&a, n_paths);
            }
            for (int p = 0; p < n_paths; p++)
                for (int i = 0; i < n; i++)
                    assert(seen[p][i] == 1);
            if (n > 1) assert(first != second);
        }
    }
}

/* A list set between two attempts does not restart the round. */
static void
test_new_list_keeps_the_place_in_the_lap(void)
{
    mqvpn_server_addrs_t a = {0};
    struct sockaddr_storage in[] = {v4(1), v4(2), v4(3)};
    assert(mqvpn_server_addrs_set(&a, in, 3) == 0);
    mqvpn_server_addrs_next(&a, 1);
    assert(tag(mqvpn_server_addrs_current(&a)) == 402);
    assert(mqvpn_server_addrs_set(&a, in, 3) == 0); /* resolved again, unchanged */
    assert(tag(mqvpn_server_addrs_current(&a)) == 402);
    mqvpn_server_addrs_next(&a, 1);
    assert(tag(mqvpn_server_addrs_current(&a)) == 403);
}

static void
test_last_good_address_comes_first(void)
{
    mqvpn_server_addrs_t a = {0};
    struct sockaddr_storage in[] = {v6(1), v4(1), v4(2)};
    assert(mqvpn_server_addrs_set(&a, in, 3) == 0); /* 601 401 402 */
    mqvpn_server_addrs_next(&a, 1);
    assert(tag(mqvpn_server_addrs_current(&a)) == 401);

    mqvpn_server_addrs_connected(&a);
    assert(tag(mqvpn_server_addrs_current(&a)) == 401);
    assert_list(&a, (int[]){401, 402, 601}, 3);
    /* the attempt after the tunnel ends stays on it, the one after moves on */
    mqvpn_server_addrs_next(&a, 1);
    assert(tag(mqvpn_server_addrs_current(&a)) == 401);
    mqvpn_server_addrs_next(&a, 1);
    assert(tag(mqvpn_server_addrs_current(&a)) == 402);

    /* resolved again: still listed, so still first */
    mqvpn_server_addrs_connected(&a); /* 402 is the good one now */
    assert(mqvpn_server_addrs_set(&a, in, 3) == 0);
    assert_list(&a, (int[]){402, 601, 401}, 3);
    assert(tag(mqvpn_server_addrs_current(&a)) == 402);

    /* no longer listed: forgotten, also when it comes back later */
    struct sockaddr_storage moved[] = {v4(9)};
    assert(mqvpn_server_addrs_set(&a, moved, 1) == 0);
    assert(tag(mqvpn_server_addrs_current(&a)) == 409);
    assert(mqvpn_server_addrs_set(&a, in, 3) == 0);
    assert_list(&a, (int[]){601, 401, 402}, 3);
}

int
main(void)
{
    test_families_alternate_from_the_first();
    test_duplicates_dropped_and_list_capped();
    test_refused_list_changes_nothing();
    test_every_path_meets_every_address();
    test_new_list_keeps_the_place_in_the_lap();
    test_last_good_address_comes_first();
    printf("test_server_addrs: all passed\n");
    return 0;
}
