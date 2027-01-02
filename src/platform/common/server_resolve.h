// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * server_resolve.h — the server name to its addresses, for every platform
 * layer that resolves in C (Linux, macOS, Windows, the Android JNI).
 */
#ifndef MQVPN_SERVER_RESOLVE_H
#define MQVPN_SERVER_RESOLVE_H

#include <stdint.h>

#ifdef _WIN32
#  include <winsock2.h>
#  include <ws2tcpip.h>
#else
#  include <sys/socket.h>
#  include <netdb.h> /* gai_strerror for the caller */
#endif

/* More addresses than this for one name are dropped. */
#define MQVPN_SERVER_ADDRS_MAX 8

/* Resolve host (a name or an IP literal) to at most max addresses, each with
 * port set, in the resolver's order: out[i] is a sockaddr_in or sockaddr_in6
 * of out_len[i] bytes. Blocks while the resolver does. Returns how many were
 * written (1 or more), or -1. *gai_err (may be NULL) gets the getaddrinfo
 * error, or 0 when it was not called (host NULL or empty). */
int mqvpn_server_resolve(const char *host, uint16_t port, struct sockaddr_storage *out,
                         socklen_t *out_len, int max, int *gai_err);

/* Whether host is an IPv4 or IPv6 literal, which never reaches a resolver. */
int mqvpn_server_host_is_literal(const char *host);

/* The copying half of mqvpn_server_resolve, on a list the caller owns:
 * entries that are neither IPv4 nor IPv6 are skipped. Returns how many were
 * written, 0 to max. */
int mqvpn_server_addrs_from_addrinfo(const struct addrinfo *res,
                                     struct sockaddr_storage *out, socklen_t *out_len,
                                     int max);

#endif /* MQVPN_SERVER_RESOLVE_H */
