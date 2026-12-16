// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#define _GNU_SOURCE

#include "mt_internal.h"
#include "server_mt_route.h"
#include "bind/posix_offload.h"
#include "compat/socket_compat.h"
#include "log.h"
#include "mqvpn_internal.h"

#include <errno.h>
#include <netinet/udp.h>
#include <signal.h>
#include <string.h>
#include <sys/uio.h>

#define MT_TUN_READ_BATCH  64
#define MT_INIT_CID_TTL_US (10ULL * 1000000ULL)
#define MT_TUN_RX_BUF_SZ   65536
#define MT_CMSG_BUF_SZ     128

/* ── Dispatcher RX handlers (main thread) ── */

#ifndef UDP_GRO
#  define UDP_GRO 104
#endif
#ifndef SO_RXQ_OVFL
#  define SO_RXQ_OVFL 40
#endif

static void
mt_parse_udp_cmsgs(struct msghdr *mh, size_t *out_gro_seg, uint32_t *out_drops,
                   int *has_drops)
{
    *out_gro_seg = 0;
    *has_drops = 0;
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(mh); cm != NULL; cm = CMSG_NXTHDR(mh, cm)) {
        if (cm->cmsg_level == SOL_UDP && cm->cmsg_type == UDP_GRO &&
            cm->cmsg_len >= CMSG_LEN(sizeof(uint16_t))) {
            uint16_t g = 0;
            memcpy(&g, CMSG_DATA(cm), sizeof(g));
            if (g > 0) *out_gro_seg = (size_t)g;
        } else if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SO_RXQ_OVFL &&
                   cm->cmsg_len >= CMSG_LEN(sizeof(uint32_t))) {
            memcpy(out_drops, CMSG_DATA(cm), sizeof(*out_drops));
            *has_drops = 1;
        }
    }
}

static int
mt_disp_assign_client_dcid(mt_server_ctx_t *mt, const uint8_t *dcid, size_t dcid_len,
                           uint64_t now_us)
{
    for (int i = 0; i < MT_INIT_CID_CAP; i++) {
        mt_init_cid_entry_t *e = &mt->init_cids[i];
        if (e->dcid_len == dcid_len && (now_us - e->ts_us) <= MT_INIT_CID_TTL_US &&
            memcmp(e->dcid, dcid, dcid_len) == 0) {
            e->ts_us = now_us;
            return e->worker_id;
        }
    }
    int wid = (int)(mt->init_rr++ % (uint32_t)mt->n_workers);
    mt_init_cid_entry_t *slot =
        &mt->init_cids[mt->init_cid_next_slot++ % MT_INIT_CID_CAP];
    memcpy(slot->dcid, dcid, dcid_len);
    slot->dcid_len = (uint8_t)dcid_len;
    slot->worker_id = wid;
    slot->ts_us = now_us;
    return wid;
}

static void
mt_disp_on_udp_read(evutil_socket_t fd, short what, void *arg)
{
    (void)what;
    mt_server_ctx_t *mt = (mt_server_ctx_t *)arg;

    struct mmsghdr msgs[MT_RX_MMSG_BATCH];
    struct iovec iovs[MT_RX_MMSG_BATCH];
    struct sockaddr_storage peers[MT_RX_MMSG_BATCH];
    uint8_t cmsgs[MT_RX_MMSG_BATCH][MT_CMSG_BUF_SZ];

    memset(msgs, 0, sizeof(msgs));
    for (int i = 0; i < MT_RX_MMSG_BATCH; i++) {
        iovs[i].iov_base = mt->rx_bufs + (size_t)i * MT_UDP_RX_BUF_SZ;
        iovs[i].iov_len = MT_UDP_RX_BUF_SZ;
        msgs[i].msg_hdr.msg_iov = &iovs[i];
        msgs[i].msg_hdr.msg_iovlen = 1;
        msgs[i].msg_hdr.msg_name = &peers[i];
        msgs[i].msg_hdr.msg_namelen = sizeof(peers[i]);
        msgs[i].msg_hdr.msg_control = cmsgs[i];
        msgs[i].msg_hdr.msg_controllen = sizeof(cmsgs[i]);
    }

    int nmsg;
    do {
        nmsg = recvmmsg((int)fd, msgs, MT_RX_MMSG_BATCH, MSG_DONTWAIT, NULL);
    } while (nmsg < 0 && errno == EINTR);
    if (nmsg <= 0) return;

    uint64_t recv_ts = mqvpn_clock_us();
    uint64_t touched = 0;

    for (int i = 0; i < nmsg; i++) {
        struct msghdr *mh = &msgs[i].msg_hdr;
        size_t len = (size_t)msgs[i].msg_len;
        if (len == 0) continue;

        /* Track kernel RX queue drops via SO_RXQ_OVFL cmsg and read UDP_GRO. */
        size_t gso_seg = 0;
        uint32_t drops_now = 0;
        int has_drops = 0;
        mt_parse_udp_cmsgs(mh, &gso_seg, &drops_now, &has_drops);
        if (has_drops) {
            uint32_t delta = drops_now - mt->rx_queue_last;
            if (delta < 0x80000000U) {
                mt->rx_queue_drops += delta;
                mt->rx_queue_last = drops_now;
            }
        }

        if (mh->msg_flags & (MSG_TRUNC | MSG_CTRUNC)) continue;

        mt->rx_receives++;
        const uint8_t *base = (const uint8_t *)iovs[i].iov_base;
        const struct sockaddr *peer = (const struct sockaddr *)&peers[i];
        socklen_t peer_len = mh->msg_namelen;

        for (size_t off = 0; off < len;) {
            size_t slen = mqvpn_gro_seg_len(len, gso_seg, off);
            if (slen == 0) break;

            mt->rx_datagrams++;
            const uint8_t *client_dcid = NULL;
            size_t client_dcid_len = 0;
            int wid = mt_route_quic_classify(base + off, slen, mt->n_workers, mt->cid_key,
                                             &client_dcid, &client_dcid_len);
            if (wid == -2) {
                wid =
                    mt_disp_assign_client_dcid(mt, client_dcid, client_dcid_len, recv_ts);
            } else if (wid == -3) {
                /* Unknown short-header CID (e.g. issued before a restart): one
                 * worker answers with a Stateless Reset. A stateless hash, not
                 * the Initial table, so these never displace real Initials. */
                wid = mqvpn_server_cid_hash_client(client_dcid, client_dcid_len,
                                                   mt->cid_key, mt->n_workers);
            }
            if (wid >= 0 && wid < mt->n_workers) {
                if (mt_spsc_ring_push(&mt->workers[wid].udp_rx_ring, base + off, slen,
                                      peer, peer_len, recv_ts) == 0) {
                    touched |= (1ULL << wid);
                }
            } else {
                mt->rx_unknown_cid_drops++;
            }
            off += slen;
        }
    }

    while (touched) {
        int wid = __builtin_ctzll(touched);
        touched &= touched - 1;
        (void)mt_wake_worker(mt->workers[wid].wakeup_evfd, &mt->workers[wid].notified);
    }
}

static void
mt_disp_on_tun_read(evutil_socket_t fd, short what, void *arg)
{
    (void)fd;
    (void)what;
    mt_server_ctx_t *mt = (mt_server_ctx_t *)arg;
    uint8_t buf[MT_TUN_RX_BUF_SZ];
    uint64_t touched = 0;

    for (int i = 0; i < MT_TUN_READ_BATCH; i++) {
        int n = mqvpn_tun_read(&mt->tun, buf, sizeof(buf));
        if (n <= 0) break;

        int wid = mt_route_tun_packet(&mt->pool_view, buf, (size_t)n, mt->n_workers);
        /* Route unknown destinations to worker 0 for rate-limited ICMP reply. */
        if (wid < 0 || wid >= mt->n_workers) wid = 0;

        /* Never pause the shared TUN when a single worker ring is full: drop
         * the packet and keep servicing all other workers. */
        if (mt_spsc_ring_push(&mt->workers[wid].tun_rx_ring, buf, (size_t)n, NULL, 0,
                              0) == 0) {
            touched |= (1ULL << wid);
        }
    }

    while (touched) {
        int wid = __builtin_ctzll(touched);
        touched &= touched - 1;
        (void)mt_wake_worker(mt->workers[wid].wakeup_evfd, &mt->workers[wid].notified);
    }

    /* If TUN offload still holds segments from an earlier super-packet, re-arm
     * immediately since the fd itself may not be readable. */
    if (mqvpn_tun_has_pending(&mt->tun) && mt->ev_tun) {
        event_active(mt->ev_tun, EV_READ, 1);
    }
}

static void
mt_disp_on_signal(evutil_socket_t sig, short what, void *arg)
{
    (void)sig;
    (void)what;
    mt_server_ctx_t *mt = (mt_server_ctx_t *)arg;
    LOG_INF("received signal, shutting down multi-worker server...");
    mt->shutting_down = 1;
    event_base_loopbreak(mt->eb);
}

int
mt_dispatcher_setup(mt_server_ctx_t *mt)
{
    mt->eb = event_base_new();
    if (!mt->eb) {
        LOG_ERR("dispatcher: event_base_new failed");
        return -1;
    }
    mt->ev_udp =
        event_new(mt->eb, mt->udp_fd, EV_READ | EV_PERSIST, mt_disp_on_udp_read, mt);
    mt->ev_tun =
        event_new(mt->eb, mt->tun.fd, EV_READ | EV_PERSIST, mt_disp_on_tun_read, mt);
    mt->ev_sigint = evsignal_new(mt->eb, SIGINT, mt_disp_on_signal, mt);
    mt->ev_sigterm = evsignal_new(mt->eb, SIGTERM, mt_disp_on_signal, mt);
    if (!mt->ev_udp || !mt->ev_tun || !mt->ev_sigint || !mt->ev_sigterm ||
        event_add(mt->ev_udp, NULL) < 0 || event_add(mt->ev_tun, NULL) < 0 ||
        event_add(mt->ev_sigint, NULL) < 0 || event_add(mt->ev_sigterm, NULL) < 0) {
        LOG_ERR("dispatcher: event registration failed");
        return -1;
    }
    return 0;
}
