// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "server_addrs.h"

#include <string.h>

#ifdef _WIN32
#  include <ws2tcpip.h>
#else
#  include <netinet/in.h>
#endif

socklen_t
mqvpn_server_addr_len(const struct sockaddr_storage *ss)
{
    if (ss->ss_family == AF_INET) return sizeof(struct sockaddr_in);
    if (ss->ss_family == AF_INET6) return sizeof(struct sockaddr_in6);
    return 0;
}

static int
addr_equal(const struct sockaddr_storage *x, const struct sockaddr_storage *y)
{
    if (x->ss_family != y->ss_family) return 0;
    if (x->ss_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)x;
        const struct sockaddr_in *b = (const struct sockaddr_in *)y;
        return a->sin_port == b->sin_port && a->sin_addr.s_addr == b->sin_addr.s_addr;
    }
    const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)x;
    const struct sockaddr_in6 *b = (const struct sockaddr_in6 *)y;
    return a->sin6_port == b->sin6_port && a->sin6_scope_id == b->sin6_scope_id &&
           memcmp(&a->sin6_addr, &b->sin6_addr, sizeof(a->sin6_addr)) == 0;
}

static int
addr_listed(const struct sockaddr_storage *list, int n, const struct sockaddr_storage *x)
{
    for (int i = 0; i < n; i++)
        if (addr_equal(&list[i], x)) return 1;
    return 0;
}

/* The next entry of in[*pos..n) in `family` (other = 0) or not in it
 * (other = 1) that out[0..n_out) does not hold yet; NULL when none is left. */
static const struct sockaddr_storage *
next_unlisted(const struct sockaddr_storage *in, int n, int *pos, int family, int other,
              const struct sockaddr_storage *out, int n_out)
{
    for (; *pos < n; (*pos)++) {
        const struct sockaddr_storage *x = &in[*pos];
        if ((x->ss_family != family) != other) continue;
        if (addr_listed(out, n_out, x)) continue;
        (*pos)++;
        return x;
    }
    return NULL;
}

static int
addr_index(const struct sockaddr_storage *list, int n, const struct sockaddr_storage *x)
{
    for (int i = 0; i < n; i++)
        if (addr_equal(&list[i], x)) return i;
    return -1;
}

/* in[0..n) in the order the list keeps, into out; returns how many. Clears
 * *last_good when in does not list it. */
static int
order_addrs(const struct sockaddr_storage *in, int n, struct sockaddr_storage *last_good,
            struct sockaddr_storage *out)
{
    int n_out = 0;
    int first = in[0].ss_family;
    memset(out, 0, sizeof(*out) * MQVPN_MAX_SERVER_ADDRS);

    if (last_good->ss_family != 0 && addr_listed(in, n, last_good)) {
        out[n_out++] = *last_good;
        first = last_good->ss_family == AF_INET ? AF_INET6 : AF_INET;
    } else {
        last_good->ss_family = 0;
    }

    int pos[2] = {0, 0}; /* [0] the family `first`, [1] the other one */
    int done[2] = {0, 0};
    for (int turn = 0; n_out < MQVPN_MAX_SERVER_ADDRS && !(done[0] && done[1]);
         turn ^= 1) {
        if (done[turn]) continue;
        const struct sockaddr_storage *x =
            next_unlisted(in, n, &pos[turn], first, turn, out, n_out);
        if (!x) {
            done[turn] = 1;
            continue;
        }
        memcpy(&out[n_out++], x, mqvpn_server_addr_len(x));
    }
    return n_out;
}

static int
path_ok(int path)
{
    return path >= 0 && path < MQVPN_MAX_PATHS;
}

/* The address a->next_path has gone longest without trying; `from` wins a
 * tie, then the earliest listed. */
static int
pick_addr(const mqvpn_server_addrs_t *a, int from)
{
    int best = from;
    for (int i = 0; i < a->n; i++)
        if (a->tried_at[i][a->next_path] < a->tried_at[best][a->next_path]) best = i;
    return best;
}

/* Make `out` the list; each address keeps its tried_at. */
static void
adopt_list(mqvpn_server_addrs_t *a, const struct sockaddr_storage *out, int n_out)
{
    uint32_t tried_at[MQVPN_MAX_SERVER_ADDRS][MQVPN_MAX_PATHS] = {{0}};
    int cur = a->n > 0 ? addr_index(out, n_out, &a->addrs[a->cur]) : -1;
    for (int i = 0; i < n_out; i++) {
        int old = addr_index(a->addrs, a->n, &out[i]);
        if (old >= 0) memcpy(tried_at[i], a->tried_at[old], sizeof(tried_at[i]));
    }
    memcpy(a->addrs, out, sizeof(a->addrs));
    memcpy(a->tried_at, tried_at, sizeof(a->tried_at));
    a->n = n_out;
    a->cur = cur >= 0 ? cur : 0;
}

int
mqvpn_server_addrs_set(mqvpn_server_addrs_t *a, const struct sockaddr_storage *in, int n)
{
    if (n < 1) return -1;
    for (int i = 0; i < n; i++)
        if (mqvpn_server_addr_len(&in[i]) == 0) return -1;

    struct sockaddr_storage out[MQVPN_MAX_SERVER_ADDRS];
    int n_out = order_addrs(in, n, &a->last_good, out);
    adopt_list(a, out, n_out);
    if (a->stay && a->last_good.ss_family != 0) {
        a->cur = 0;
    } else {
        a->cur = pick_addr(a, a->cur);
        /* the attempt's end must not move on a second time */
        a->picked = a->in_flight;
    }
    return 0;
}

const struct sockaddr_storage *
mqvpn_server_addrs_current(const mqvpn_server_addrs_t *a)
{
    return a->n > 0 ? &a->addrs[a->cur] : NULL;
}

void
mqvpn_server_addrs_started(mqvpn_server_addrs_t *a, int path)
{
    if (a->n > 0 && path_ok(path)) a->tried_at[a->cur][path] = ++a->n_started;
    a->in_flight = 1;
    a->picked = 0;
}

void
mqvpn_server_addrs_next(mqvpn_server_addrs_t *a, int path)
{
    if (a->n < 1) return;
    if (path_ok(path)) a->next_path = path;
    const int stay = a->stay, picked = a->picked, started = a->in_flight;
    a->stay = a->picked = a->in_flight = 0;
    if (stay) return;
    /* else pick_addr would return to an address that can never start */
    if (!started) a->tried_at[a->cur][a->next_path] = ++a->n_started;
    /* picked: cur is already the next address, chosen for the path known then */
    a->cur = pick_addr(a, picked ? a->cur : (a->cur + 1) % a->n);
}

void
mqvpn_server_addrs_connected(mqvpn_server_addrs_t *a, const struct sockaddr_storage *used)
{
    if (a->n < 1) return;
    a->in_flight = a->picked = 0;
    a->stay = 1;
    memset(a->tried_at, 0, sizeof(a->tried_at));
    if (!addr_listed(a->addrs, a->n, used)) return;

    memset(&a->last_good, 0, sizeof(a->last_good));
    memcpy(&a->last_good, used, mqvpn_server_addr_len(used));
    struct sockaddr_storage in[MQVPN_MAX_SERVER_ADDRS], out[MQVPN_MAX_SERVER_ADDRS];
    memcpy(in, a->addrs, sizeof(in));
    int n_out = order_addrs(in, a->n, &a->last_good, out);
    adopt_list(a, out, n_out);
    a->cur = 0;
}
