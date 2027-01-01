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

int
mqvpn_server_addrs_set(mqvpn_server_addrs_t *a, const struct sockaddr_storage *in, int n)
{
    if (n < 1) return -1;
    for (int i = 0; i < n; i++)
        if (mqvpn_server_addr_len(&in[i]) == 0) return -1;

    struct sockaddr_storage out[MQVPN_MAX_SERVER_ADDRS];
    int n_out = 0;
    memset(out, 0, sizeof(out));

    if (a->last_good.ss_family != 0 && addr_listed(in, n, &a->last_good))
        out[n_out++] = a->last_good;
    else
        a->last_good.ss_family = 0;

    int first = in[0].ss_family;
    int pos[2] = {0, 0}; /* [0] in[0]'s family, [1] the other one */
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

    memcpy(a->addrs, out, sizeof(out));
    a->n = n_out;
    return 0;
}

static int
current_idx(const mqvpn_server_addrs_t *a)
{
    return a->lap_pos < 0 ? 0 : (a->lap_pos + a->lap) % a->n;
}

const struct sockaddr_storage *
mqvpn_server_addrs_current(const mqvpn_server_addrs_t *a)
{
    return a->n > 0 ? &a->addrs[current_idx(a)] : NULL;
}

void
mqvpn_server_addrs_next(mqvpn_server_addrs_t *a, int n_paths)
{
    if (++a->lap_pos >= (n_paths > 1 ? n_paths : 1)) {
        a->lap_pos = 0;
        /* modulo n: the same address either way, and lap cannot overflow */
        a->lap = a->n > 0 ? (a->lap + 1) % a->n : 0;
    }
}

void
mqvpn_server_addrs_connected(mqvpn_server_addrs_t *a)
{
    if (a->n < 1) return;
    int idx = current_idx(a);
    a->last_good = a->addrs[idx];
    /* rotate the good address to the front, the others keep their order */
    struct sockaddr_storage tmp[MQVPN_MAX_SERVER_ADDRS];
    for (int i = 0; i < a->n; i++)
        tmp[i] = a->addrs[(idx + i) % a->n];
    memcpy(a->addrs, tmp, sizeof(tmp[0]) * (size_t)a->n);
    a->lap = 0;
    a->lap_pos = -1;
}
