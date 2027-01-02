// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "server_resolve.h"

#include <string.h>

#ifndef _WIN32
#  include <arpa/inet.h>
#endif

int
mqvpn_server_addrs_from_addrinfo(const struct addrinfo *res, struct sockaddr_storage *out,
                                 socklen_t *out_len, int max)
{
    int n = 0;
    for (const struct addrinfo *ai = res; ai && n < max; ai = ai->ai_next) {
        if (ai->ai_family != AF_INET && ai->ai_family != AF_INET6) continue;
        memset(&out[n], 0, sizeof(out[n]));
        memcpy(&out[n], ai->ai_addr, (size_t)ai->ai_addrlen);
        out_len[n] = (socklen_t)ai->ai_addrlen;
        n++;
    }
    return n;
}

int
mqvpn_server_host_is_literal(const char *host)
{
    unsigned char buf[sizeof(struct in6_addr)];
    return inet_pton(AF_INET, host, buf) == 1 || inet_pton(AF_INET6, host, buf) == 1;
}

int
mqvpn_server_resolve(const char *host, uint16_t port, struct sockaddr_storage *out,
                     socklen_t *out_len, int max, int *gai_err)
{
    if (gai_err) *gai_err = 0;
    /* getaddrinfo answers an empty name with the loopback address */
    if (!host || !host[0] || max < 1) return -1;

    /* An IP literal never reaches the resolver, which may rewrite one (a
     * NAT64 network's synthesized IPv6 address for an IPv4 literal). */
    memset(&out[0], 0, sizeof(out[0]));
    struct sockaddr_in *sin = (struct sockaddr_in *)&out[0];
    struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&out[0];
    if (inet_pton(AF_INET, host, &sin->sin_addr) == 1) {
        sin->sin_family = AF_INET;
        sin->sin_port = htons(port);
        out_len[0] = sizeof(*sin);
        return 1;
    }
    memset(&out[0], 0, sizeof(out[0]));
    if (inet_pton(AF_INET6, host, &sin6->sin6_addr) == 1) {
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(port);
        out_len[0] = sizeof(*sin6);
        return 1;
    }

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;

    /* No service: with one, glibc answers the name "*" with the loopback
     * address. The port is set on each result. */
    int rc = getaddrinfo(host, NULL, &hints, &res);
    if (rc != 0) {
        if (gai_err) *gai_err = rc;
        return -1;
    }

    int n = mqvpn_server_addrs_from_addrinfo(res, out, out_len, max);
    freeaddrinfo(res);
    for (int i = 0; i < n; i++) {
        if (out[i].ss_family == AF_INET)
            ((struct sockaddr_in *)&out[i])->sin_port = htons(port);
        else
            ((struct sockaddr_in6 *)&out[i])->sin6_port = htons(port);
    }
    return n > 0 ? n : -1;
}
