// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * netlink_mon.c — Netlink link/address monitor (Linux Layer A)
 *
 * RTM_* event parsing and dispatch, plus the platform adapters that the
 * shared decision layer (src/platform/posix/netmon_common.c, also used by
 * Darwin) calls back into. Kept out of platform_linux.c so the reactor there
 * stays free of netlink types.
 */

#include "platform_internal.h"
#include "netlink_mon.h"
#include "netmon_common.h"
#include "log.h"
#include "mqvpn_bind_posix.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <linux/if.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>

/* ================================================================
 *  Platform adapters for the shared monitor core (netmon_common.h)
 * ================================================================ */

const char *const netmon_log_tag = "netlink";

int
netmon_platform_pin_socket(int fd, const char *ifname, sa_family_t af)
{
    (void)af; /* SO_BINDTODEVICE pins by name, family-agnostic */
    return linux_pin_socket_to_iface(fd, ifname);
}

void *
netmon_platform_transport_create(platform_ctx_t *p, int fd, const char *ifname)
{
    mqvpn_bind_posix_opts_t bopts = {0};
    bopts.struct_size = sizeof(bopts);
    bopts.udp_gso = p->udp_gso;
    bopts.udp_gro = p->udp_gro;
    bopts.socket_buf_bytes = 0;
    snprintf(bopts.tag, sizeof(bopts.tag), "%s", ifname);
    void *ctx = NULL;
    if (mqvpn_bind_posix_path_new(fd, &bopts, &ctx) != MQVPN_OK) {
        LOG_WRN("%s: transport setup for re-add %s failed", netmon_log_tag, ifname);
        return NULL;
    }
    /* A re-added path has a new fd; the bind repeats the startup GRO
     * decision, only this log line is ours (e2e greps just "udp-gro: "). */
    if (p->udp_gro) {
        if (mqvpn_bind_posix_path_gro_enabled(ctx))
            LOG_INF("udp-gro: enabled on re-added path '%s'", ifname);
        else
            LOG_INF("udp-gro: unavailable on re-added path '%s' (%s)", ifname,
                    strerror(mqvpn_bind_posix_path_gro_errno(ctx)));
    }
    return ctx;
}

void
netmon_platform_pre_readd(platform_ctx_t *p, const char *ifname)
{
    (void)p;
    (void)ifname; /* no Linux equivalent of Darwin's scoped server pin */
}

int
netmon_platform_pre_reactivate(platform_ctx_t *p, platform_path_t *s, const char *ifname)
{
    (void)p;
    (void)s;
    (void)ifname;
    return 0; /* always proceed — the lib's own state gate rejects the rest */
}

int
netmon_platform_pre_scan(platform_ctx_t *p)
{
    (void)p;
    return 0; /* netlink signals overflow (ENOBUFS); no timer-driven resync */
}

/* ================================================================
 *  Netlink event parsing + dispatch (Layer A)
 * ================================================================ */

/* Extract interface name from IFLA_IFNAME attribute in netlink message.
 * Required for RTM_DELLINK where if_indextoname() fails (interface gone). */
static const char *
nlmsg_get_ifname(struct nlmsghdr *nh)
{
    struct ifinfomsg *ifi = (struct ifinfomsg *)NLMSG_DATA(nh);
    struct rtattr *rta = IFLA_RTA(ifi);
    int rtl = (int)IFLA_PAYLOAD(nh);
    for (; RTA_OK(rta, rtl); rta = RTA_NEXT(rta, rtl)) {
        if (rta->rta_type == IFLA_IFNAME) return (const char *)RTA_DATA(rta);
    }
    return NULL;
}

/* Extract IFLA_OPERSTATE (RFC 2863 operational state) from a netlink message.
 * Returns the IF_OPER_* enum value (0..7), or -1 if the attribute is missing. */
static int
nlmsg_get_operstate(struct nlmsghdr *nh)
{
    struct ifinfomsg *ifi = (struct ifinfomsg *)NLMSG_DATA(nh);
    struct rtattr *rta = IFLA_RTA(ifi);
    int rtl = (int)IFLA_PAYLOAD(nh);
    for (; RTA_OK(rta, rtl); rta = RTA_NEXT(rta, rtl)) {
        if (rta->rta_type == IFLA_OPERSTATE && RTA_PAYLOAD(rta) >= 1)
            return *(const uint8_t *)RTA_DATA(rta);
    }
    return -1;
}

/* RTM_NEWADDR: an interface gained an IP address.
 * Try re-add first because RTM_DELLINK invalidates the fd; only fall back
 * to reactivate if this slot wasn't fully dropped (fd still valid). */
static void
handle_rtm_newaddr(platform_ctx_t *p, struct nlmsghdr *nh)
{
    struct ifaddrmsg *ifa = (struct ifaddrmsg *)NLMSG_DATA(nh);
    char ifname[IFNAMSIZ];
    if (!if_indextoname(ifa->ifa_index, ifname)) return;
    if (!netmon_try_readd_removed_path(p, ifname))
        netmon_try_reactivate_by_ifname(p, ifname);
}

/* RTM_DELADDR: an address went away while the link stayed up (nmcli
 * disconnect, profile switch, DHCP expiry). No link event fires and sends
 * keep succeeding into a black hole, so drop the path when no usable source
 * address of the server's family is left; RTM_NEWADDR re-adds it. The gates
 * are in netmon_on_addr_removed. Its up-and-running gate matters: on admin
 * down or link delete the kernel sends RTM_DELADDR before the link event, and
 * dropping here would report ADDR_REMOVED instead of the link reason. */
static void
handle_rtm_deladdr(platform_ctx_t *p, struct nlmsghdr *nh)
{
    struct ifaddrmsg *ifa = (struct ifaddrmsg *)NLMSG_DATA(nh);
    if (ifa->ifa_family != p->server_addr.ss_family) return;
    char ifname[IFNAMSIZ];
    if (!if_indextoname(ifa->ifa_index, ifname)) return;
    netmon_on_addr_removed(p, ifname, ifa->ifa_family);
}

/* RTM_DELLINK: interface gone. Drop, not orderly close, so surviving paths
 * are not held up by a shutdown handshake. */
static void
handle_rtm_dellink(platform_ctx_t *p, struct nlmsghdr *nh)
{
    const char *ifname = nlmsg_get_ifname(nh);
    if (!ifname) return;
    netmon_drop_paths_by_ifname(p, ifname, MQVPN_PLATFORM_REASON_RTM_DELLINK);
}

/* Carrier loss = a definite RFC 2863 down report: IF_OPER_DOWN or
 * IF_OPER_LOWERLAYERDOWN. Not !IFF_RUNNING, which also clears while Wi-Fi
 * associates and would drop a path on every roam. DORMANT, UNKNOWN (common on
 * virtual interfaces) and TESTING are tolerated. */
static int
is_carrier_loss(struct ifinfomsg *ifi, int operstate)
{
    return (ifi->ifi_flags & IFF_UP) &&
           (operstate == IF_OPER_DOWN || operstate == IF_OPER_LOWERLAYERDOWN);
}

/* RTM_NEWLINK: link state changed. Either drop on admin-down/carrier loss,
 * or attempt recovery if the link is now usable. */
static void
handle_rtm_newlink(platform_ctx_t *p, struct nlmsghdr *nh)
{
    struct ifinfomsg *ifi = (struct ifinfomsg *)NLMSG_DATA(nh);
    const char *ifname = nlmsg_get_ifname(nh);
    if (!ifname) return;

    int admin_down = !(ifi->ifi_flags & IFF_UP);
    if (admin_down || is_carrier_loss(ifi, nlmsg_get_operstate(nh))) {
        netmon_drop_paths_by_ifname(p, ifname,
                                    admin_down ? MQVPN_PLATFORM_REASON_ADMIN_DOWN
                                               : MQVPN_PLATFORM_REASON_CARRIER_LOST);
        return;
    }

    if (!(ifi->ifi_flags & IFF_RUNNING)) return;
    if (netmon_iface_has_usable_ip(ifname, p->server_addr.ss_family) != 1) return;

    /* First: try to re-add paths removed by RTM_DELLINK (dead fd).
     * Otherwise: reactivate degraded/closed paths (fd still valid). */
    if (netmon_try_readd_removed_path(p, ifname)) return;
    netmon_try_reactivate_by_ifname(p, ifname);
}

static void
on_netlink_event(evutil_socket_t fd, short what, void *arg)
{
    (void)what;
    platform_ctx_t *p = (platform_ctx_t *)arg;
    char buf[NETLINK_BUF_SIZE];

    for (;;) {
        ssize_t len = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
        if (len <= 0) break;

        /* Signed: NLMSG_NEXT can take it up to 3 bytes below zero. ssize_t
         * also keeps NLMSG_OK's comparison signed/signed under -Wextra. */
        ssize_t nlen = len;
        for (struct nlmsghdr *nh = (struct nlmsghdr *)buf; NLMSG_OK(nh, nlen);
             nh = NLMSG_NEXT(nh, nlen)) {
            switch (nh->nlmsg_type) {
            case RTM_NEWADDR: handle_rtm_newaddr(p, nh); break;
            case RTM_DELADDR: handle_rtm_deladdr(p, nh); break;
            case RTM_DELLINK: handle_rtm_dellink(p, nh); break;
            case RTM_NEWLINK: handle_rtm_newlink(p, nh); break;
            }
        }
    }

    /* The handlers may have queued frames (PATH_CHALLENGE): tick now, as
     * on_socket_read does, instead of waiting for an unrelated timer. */
    mqvpn_client_tick(p->client);
    schedule_next_tick(p);
}

int
setup_netlink(platform_ctx_t *p)
{
    p->nl_fd =
        socket(AF_NETLINK, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (p->nl_fd < 0) {
        LOG_WRN("netlink socket failed: %s (path recovery via timer only)",
                strerror(errno));
        return -1;
    }

    struct sockaddr_nl sa = {
        .nl_family = AF_NETLINK,
        .nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR,
    };
    if (bind(p->nl_fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        LOG_WRN("netlink bind failed: %s (path recovery via timer only)",
                strerror(errno));
        close(p->nl_fd);
        p->nl_fd = -1;
        return -1;
    }

    p->ev_netlink = event_new(p->eb, p->nl_fd, EV_READ | EV_PERSIST, on_netlink_event, p);
    if (!p->ev_netlink) {
        LOG_WRN("netlink event_new failed (OOM?)");
        close(p->nl_fd);
        p->nl_fd = -1;
        return -1;
    }
    event_add(p->ev_netlink, NULL);
    LOG_INF("netlink path recovery accelerator active");
    return 0;
}
