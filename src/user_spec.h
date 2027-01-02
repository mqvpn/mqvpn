// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * user_spec.h — the "NAME:KEY[:IPV4]" user form shared by --user, the INI
 * User= key and the JSON "users" strings, and the "NAME:CIDR" form of
 * UserRoutes= and "user_routes" (static inline)
 */
#ifndef MQVPN_USER_SPEC_H
#define MQVPN_USER_SPEC_H

#include <string.h>
#ifdef _WIN32
#  include <winsock2.h>
#  include <ws2tcpip.h>
#else
#  include <arpa/inet.h>
#endif

#include "user_routes.h" /* MQVPN_USER_ROUTES_MAX */

/* One configured user as the CLI and the config file hold it. */
typedef struct {
    char name[64];
    char key[256];
    char ip[16];   /* fixed tunnel IPv4, "" = from the pool */
    int redefined; /* the name was given twice */
    int n_routes;
    char routes[MQVPN_USER_ROUTES_MAX][19]; /* "255.255.255.255/32" + NUL; checked by
                                               the library */
} mqvpn_user_spec_t;

static inline char *
mqvpn_user_spec_trim(char *s)
{
    while (*s == ' ' || *s == '\t')
        s++;
    char *end = s + strlen(s);
    while (end > s && (end[-1] == ' ' || end[-1] == '\t'))
        *--end = '\0';
    return s;
}

/* Split "NAME:KEY" or "NAME:KEY:IPV4" in place at the first two ':'; spaces and
 * tabs around each part are dropped. *ip = NULL when there is no second ':'.
 * Returns 0, -1 when there is no ':' or NAME or KEY is empty, or -2 when the text
 * after the second ':' is not an IPv4 address. A KEY therefore cannot contain ':'
 * in this form: reading a mistyped address as part of the key would lock the user
 * out without a word. */
static inline int
mqvpn_user_spec_split(char *spec, char **name, char **key, char **ip)
{
    char *k = spec ? strchr(spec, ':') : NULL;
    if (!k) return -1;
    *k++ = '\0';
    char *i = strchr(k, ':');
    if (i) *i++ = '\0';
    *name = mqvpn_user_spec_trim(spec);
    *key = mqvpn_user_spec_trim(k);
    *ip = i ? mqvpn_user_spec_trim(i) : NULL;
    if (!**name || !**key) return -1;
    struct in_addr a;
    if (*ip && inet_pton(AF_INET, *ip, &a) != 1) return -2;
    return 0;
}

/* Split "NAME:CIDR" at the first ':' into buf; spaces and tabs around each part are
 * dropped. Returns 0, or -1 when there is no ':', a part is empty, spec does not fit
 * in buf or CIDR not in mqvpn_user_spec_t.routes. The CIDR is not parsed. */
static inline int
mqvpn_user_route_split(const char *spec, char buf[128], char **name, char **cidr)
{
    size_t len = strlen(spec);
    if (len >= 128) return -1;
    memcpy(buf, spec, len + 1);
    char *c = strchr(buf, ':');
    if (!c) return -1;
    *c++ = '\0';
    *name = mqvpn_user_spec_trim(buf);
    *cidr = mqvpn_user_spec_trim(c);
    if (!**name || !**cidr) return -1;
    return strlen(*cidr) < sizeof(((mqvpn_user_spec_t *)0)->routes[0]) ? 0 : -1;
}

#endif /* MQVPN_USER_SPEC_H */
