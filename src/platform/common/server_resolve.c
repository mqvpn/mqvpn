// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "server_resolve.h"

#include <stdio.h>
#include <string.h>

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
mqvpn_server_resolve(const char *host, uint16_t port, struct sockaddr_storage *out,
                     socklen_t *out_len, int max, int *gai_err)
{
    if (gai_err) *gai_err = 0;
    /* getaddrinfo answers an empty name with the loopback address */
    if (!host || !host[0] || max < 1) return -1;

    char service[8];
    snprintf(service, sizeof(service), "%u", (unsigned)port);

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_flags = AI_NUMERICSERV;

    int rc = getaddrinfo(host, service, &hints, &res);
    if (rc != 0) {
        if (gai_err) *gai_err = rc;
        return -1;
    }

    int n = mqvpn_server_addrs_from_addrinfo(res, out, out_len, max);
    freeaddrinfo(res);
    return n > 0 ? n : -1;
}
