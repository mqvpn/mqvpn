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
                int path = attempt % n_paths;
                int addr = tag(mqvpn_server_addrs_current(&a)) - 401;
                if (attempt == 0) first = addr;
                if (attempt == 1) second = addr;
                mqvpn_server_addrs_started(&a, path);
                seen[path][addr]++;
                mqvpn_server_addrs_next(&a, (attempt + 1) % n_paths);
            }
            for (int p = 0; p < n_paths; p++)
                for (int i = 0; i < n; i++)
                    assert(seen[p][i] == 1);
            if (n > 1) assert(first != second);
        }
    }
}

/* One attempt on one path, with the list set again before it (what a
 * platform that resolves before every retry does). Returns the tag dialed. */
static int
attempt_with_list(mqvpn_server_addrs_t *a, const struct sockaddr_storage *in, int n)
{
    assert(mqvpn_server_addrs_set(a, in, n) == 0);
    int dialed = tag(mqvpn_server_addrs_current(a));
    mqvpn_server_addrs_started(a, 0);
    mqvpn_server_addrs_next(a, 0);
    return dialed;
}

/* The place in the round belongs to the address, not to its index: a
 * resolver that returns the same addresses in another order each time
 * (round-robin DNS) does not keep the client on one of them. */
static void
test_reordered_list_still_tries_every_address(void)
{
    mqvpn_server_addrs_t a = {0};
    struct sockaddr_storage ab[] = {v4(1), v4(2)}, ba[] = {v4(2), v4(1)};
    int dialed[3] = {0};
    for (int i = 0; i < 12; i++)
        dialed[attempt_with_list(&a, i % 2 ? ba : ab, 2) - 401]++;
    assert(dialed[0] == 6 && dialed[1] == 6);

    mqvpn_server_addrs_t b = {0};
    struct sockaddr_storage r0[] = {v4(1), v4(2), v4(3)}, r1[] = {v4(2), v4(3), v4(1)},
                            r2[] = {v4(3), v4(1), v4(2)};
    const struct sockaddr_storage *rot[] = {r0, r1, r2};
    memset(dialed, 0, sizeof(dialed));
    for (int i = 0; i < 12; i++)
        dialed[attempt_with_list(&b, rot[i % 3], 3) - 401]++;
    assert(dialed[0] == 4 && dialed[1] == 4 && dialed[2] == 4);
}

/* An address only every second answer lists is tried too. */
static void
test_address_in_every_second_answer_is_tried(void)
{
    struct sockaddr_storage two[] = {v4(1), v4(2)}, three[] = {v4(1), v4(2), v4(3)};
    for (int phase = 0; phase < 2; phase++) {
        mqvpn_server_addrs_t a = {0};
        int dialed[3] = {0};
        for (int i = 0; i < 12; i++) {
            int with3 = (i + phase) % 2;
            dialed[attempt_with_list(&a, with3 ? three : two, with3 ? 3 : 2) - 401]++;
        }
        assert(dialed[0] > 0 && dialed[1] > 0 && dialed[2] > 0);
    }
}

/* A list set between two attempts does not restart the round. */
static void
test_new_list_keeps_the_place_in_the_round(void)
{
    mqvpn_server_addrs_t a = {0};
    struct sockaddr_storage in[] = {v4(1), v4(2), v4(3)};
    assert(mqvpn_server_addrs_set(&a, in, 3) == 0);
    mqvpn_server_addrs_started(&a, 0);
    mqvpn_server_addrs_next(&a, 0);
    assert(tag(mqvpn_server_addrs_current(&a)) == 402);
    assert(mqvpn_server_addrs_set(&a, in, 3) == 0); /* resolved again, unchanged */
    assert(tag(mqvpn_server_addrs_current(&a)) == 402);
    mqvpn_server_addrs_started(&a, 0);
    mqvpn_server_addrs_next(&a, 0);
    assert(tag(mqvpn_server_addrs_current(&a)) == 403);
}

/* An attempt that could not start (no socket of the address's family) gives
 * way to the other addresses like one that failed: on a host without IPv6 it
 * never will start. */
static void
test_attempt_that_cannot_start_gives_way(void)
{
    struct sockaddr_storage in[] = {v4(1), v6(1)};
    /* next_path: the path's own slot, or -1 while no path has a socket */
    for (int next_path = -1; next_path <= 0; next_path++) {
        mqvpn_server_addrs_t a = {0};
        assert(mqvpn_server_addrs_set(&a, in, 2) == 0);
        for (int round = 0; round < 3; round++) {
            assert(tag(mqvpn_server_addrs_current(&a)) == 401);
            mqvpn_server_addrs_started(&a, 0);
            mqvpn_server_addrs_next(&a, 0);
            assert(tag(mqvpn_server_addrs_current(&a)) == 601);
            assert(mqvpn_server_addrs_set(&a, in, 2) == 0); /* resolved again */
            assert(tag(mqvpn_server_addrs_current(&a)) == 601);
            mqvpn_server_addrs_next(&a, next_path);
        }
    }

    /* several paths, and the attempts that started were on another one */
    mqvpn_server_addrs_t b = {0};
    assert(mqvpn_server_addrs_set(&b, in, 2) == 0);
    mqvpn_server_addrs_started(&b, 1);
    mqvpn_server_addrs_next(&b, 2);
    assert(tag(mqvpn_server_addrs_current(&b)) == 601);
    mqvpn_server_addrs_next(&b, -1);
    assert(tag(mqvpn_server_addrs_current(&b)) == 401);
}

/* A list set while an attempt is under way (the name resolved again) picks
 * the address for the next attempt once: the attempt's failure does not move
 * on a second time and skip it. */
static void
test_list_set_during_an_attempt_skips_no_address(void)
{
    struct sockaddr_storage in[] = {v6(1), v4(2), v6(3)};
    struct sockaddr_storage rev[] = {v6(3), v4(2), v6(1)};
    const struct sockaddr_storage *lists[] = {in, rev};
    for (int k = 0; k < 2; k++) {
        mqvpn_server_addrs_t a = {0};
        assert(mqvpn_server_addrs_set(&a, in, 3) == 0);
        assert(tag(mqvpn_server_addrs_current(&a)) == 601);
        mqvpn_server_addrs_started(&a, 0);
        assert(mqvpn_server_addrs_set(&a, lists[k], 3) == 0);
        assert(mqvpn_server_addrs_set(&a, lists[k], 3) == 0); /* and once more */
        mqvpn_server_addrs_next(&a, 0); /* the attempt to 601 failed */

        /* the two others, each once, the list's first of them first */
        const int second = tag(mqvpn_server_addrs_current(&a));
        assert(second == (k ? 603 : 402));
        mqvpn_server_addrs_started(&a, 0);
        mqvpn_server_addrs_next(&a, 0);
        const int third = tag(mqvpn_server_addrs_current(&a));
        assert(third == (k ? 402 : 603));
        mqvpn_server_addrs_started(&a, 0);
        mqvpn_server_addrs_next(&a, 0);
        assert(tag(mqvpn_server_addrs_current(&a)) == 601);
    }

    /* the address under way is no longer listed: the next attempt starts
     * with the new list's first */
    mqvpn_server_addrs_t b = {0};
    struct sockaddr_storage one[] = {v4(1)}, two[] = {v4(2), v4(3)};
    assert(mqvpn_server_addrs_set(&b, one, 1) == 0);
    mqvpn_server_addrs_started(&b, 0);
    assert(mqvpn_server_addrs_set(&b, two, 2) == 0);
    mqvpn_server_addrs_next(&b, 0);
    assert(tag(mqvpn_server_addrs_current(&b)) == 402);
}

static void
test_last_good_address_comes_first(void)
{
    mqvpn_server_addrs_t a = {0};
    struct sockaddr_storage in[] = {v6(1), v4(1), v4(2)};
    assert(mqvpn_server_addrs_set(&a, in, 3) == 0); /* 601 401 402 */
    mqvpn_server_addrs_started(&a, 0);
    mqvpn_server_addrs_next(&a, 0);
    assert(tag(mqvpn_server_addrs_current(&a)) == 401);
    mqvpn_server_addrs_started(&a, 0);

    mqvpn_server_addrs_connected(&a, &in[1]);
    assert(tag(mqvpn_server_addrs_current(&a)) == 401);
    assert_list(&a, (int[]){401, 601, 402}, 3);
    /* the attempt after the tunnel ends stays on it, the one after moves on */
    mqvpn_server_addrs_next(&a, 0);
    assert(tag(mqvpn_server_addrs_current(&a)) == 401);
    mqvpn_server_addrs_started(&a, 0);
    mqvpn_server_addrs_next(&a, 0);
    assert(tag(mqvpn_server_addrs_current(&a)) == 601);

    /* resolved again: still listed, so still first */
    mqvpn_server_addrs_connected(&a, &in[2]); /* 402 is the good one now */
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

/* The good address is the one the tunnel used, whatever the list says is
 * current by then (a list set during the handshake). */
static void
test_last_good_is_the_address_used(void)
{
    mqvpn_server_addrs_t a = {0};
    struct sockaddr_storage ab[] = {v4(1), v4(2)}, ba[] = {v4(2), v4(1)};
    assert(mqvpn_server_addrs_set(&a, ab, 2) == 0);
    mqvpn_server_addrs_started(&a, 0);              /* dials 401 */
    assert(mqvpn_server_addrs_set(&a, ba, 2) == 0); /* during the handshake */
    mqvpn_server_addrs_connected(&a, &ab[0]);
    assert_list(&a, (int[]){401, 402}, 2);
    mqvpn_server_addrs_next(&a, 0); /* the tunnel is lost */
    assert(tag(mqvpn_server_addrs_current(&a)) == 401);
    assert(mqvpn_server_addrs_set(&a, ba, 2) == 0);
    assert(tag(mqvpn_server_addrs_current(&a)) == 401);

    /* the address used is gone from the list: nothing is remembered */
    mqvpn_server_addrs_t b = {0};
    struct sockaddr_storage cd[] = {v4(3), v4(4)};
    assert(mqvpn_server_addrs_set(&b, ab, 2) == 0);
    mqvpn_server_addrs_started(&b, 0);
    assert(mqvpn_server_addrs_set(&b, cd, 2) == 0);
    mqvpn_server_addrs_connected(&b, &ab[0]);
    assert_list(&b, (int[]){403, 404}, 2);
    /* and once the tunnel is lost the new list is tried from its first */
    mqvpn_server_addrs_next(&b, 0);
    assert(tag(mqvpn_server_addrs_current(&b)) == 403);
    mqvpn_server_addrs_started(&b, 0);
    mqvpn_server_addrs_next(&b, 0);
    assert(tag(mqvpn_server_addrs_current(&b)) == 404);
    assert(mqvpn_server_addrs_set(&b, ab, 2) == 0);
    assert_list(&b, (int[]){401, 402}, 2);
}

/* After the last good address the other family comes next, on connect and
 * when the same answer is set again. */
static void
test_families_alternate_after_the_last_good(void)
{
    mqvpn_server_addrs_t a = {0};
    struct sockaddr_storage in[] = {v4(1), v4(2), v6(1), v6(2)};
    assert(mqvpn_server_addrs_set(&a, in, 4) == 0);
    assert_list(&a, (int[]){401, 601, 402, 602}, 4);
    mqvpn_server_addrs_started(&a, 0);
    mqvpn_server_addrs_connected(&a, &in[0]);
    assert_list(&a, (int[]){401, 601, 402, 602}, 4);
    assert(mqvpn_server_addrs_set(&a, in, 4) == 0);
    assert_list(&a, (int[]){401, 601, 402, 602}, 4);

    mqvpn_server_addrs_connected(&a, &in[3]); /* 602 */
    assert_list(&a, (int[]){602, 401, 601, 402}, 4);
    assert(mqvpn_server_addrs_set(&a, in, 4) == 0);
    assert_list(&a, (int[]){602, 401, 601, 402}, 4);

    /* the last good address is the only one of its family */
    struct sockaddr_storage one6[] = {v6(1), v4(1), v4(2)};
    mqvpn_server_addrs_t b = {0};
    assert(mqvpn_server_addrs_set(&b, one6, 3) == 0);
    mqvpn_server_addrs_connected(&b, &one6[0]);
    assert_list(&b, (int[]){601, 401, 402}, 3);
}

int
main(void)
{
    test_families_alternate_from_the_first();
    test_duplicates_dropped_and_list_capped();
    test_refused_list_changes_nothing();
    test_every_path_meets_every_address();
    test_reordered_list_still_tries_every_address();
    test_address_in_every_second_answer_is_tried();
    test_new_list_keeps_the_place_in_the_round();
    test_attempt_that_cannot_start_gives_way();
    test_list_set_during_an_attempt_skips_no_address();
    test_last_good_address_comes_first();
    test_last_good_is_the_address_used();
    test_families_alternate_after_the_last_good();
    printf("test_server_addrs: all passed\n");
    return 0;
}
