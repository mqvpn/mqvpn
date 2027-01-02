// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* server_reresolve.c against a scripted mqvpn_server_resolve(). */
#undef NDEBUG
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <event2/event.h>

#include "platform/common/server_reresolve.h"

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_cv = PTHREAD_COND_INITIALIZER;
static int g_hold;     /* resolvers wait while set */
static int g_returned; /* resolver calls that have returned */
static int g_same_thread;
static pthread_t g_loop_thread;

int
mqvpn_server_resolve(const char *host, uint16_t port, struct sockaddr_storage *out,
                     socklen_t *out_len, int max, int *gai_err)
{
    pthread_mutex_lock(&g_mu);
    if (pthread_equal(pthread_self(), g_loop_thread)) g_same_thread = 1;
    while (g_hold)
        pthread_cond_wait(&g_cv, &g_mu);
    g_returned++;
    pthread_cond_broadcast(&g_cv);
    pthread_mutex_unlock(&g_mu);

    *gai_err = 0;
    if (strcmp(host, "bad.example") == 0) {
        *gai_err = EAI_NONAME;
        return -1;
    }
    int n = max;
    for (int i = 0; i < n; i++) {
        struct sockaddr_in *sin = (struct sockaddr_in *)&out[i];
        sin->sin_family = AF_INET;
        sin->sin_port = htons(port);
        sin->sin_addr.s_addr = htonl(0x0a000001u + (uint32_t)i);
        out_len[i] = sizeof(*sin);
    }
    return n;
}

static int g_calls, g_n, g_gai;
static struct sockaddr_storage g_addrs[MQVPN_SERVER_ADDRS_MAX];

static void
on_done(const struct sockaddr_storage *addrs, int n, int gai_err, void *arg)
{
    g_calls++;
    g_n = n;
    g_gai = gai_err;
    if (n > 0) memcpy(g_addrs, addrs, (size_t)n * sizeof(*addrs));
    event_base_loopbreak(arg);
}

static void
set_hold(int hold)
{
    pthread_mutex_lock(&g_mu);
    g_hold = hold;
    pthread_cond_broadcast(&g_cv);
    pthread_mutex_unlock(&g_mu);
}

static void
wait_returned(int want)
{
    pthread_mutex_lock(&g_mu);
    while (g_returned < want)
        pthread_cond_wait(&g_cv, &g_mu);
    pthread_mutex_unlock(&g_mu);
}

/* Run the loop for ms, for what must not happen. */
static void
loop_for(struct event_base *eb, int ms)
{
    struct timeval tv = {ms / 1000, (ms % 1000) * 1000};
    event_base_loopexit(eb, &tv);
    event_base_dispatch(eb);
}

int
main(void)
{
    g_loop_thread = pthread_self();
    struct event_base *eb = event_base_new();
    assert(eb);

    /* a full list, off the loop's thread, and only from the loop */
    assert(mqvpn_reresolve_start(eb, "many.example", 4433, 5000, on_done, eb));
    wait_returned(1);
    assert(g_calls == 0);
    event_base_dispatch(eb);
    assert(g_calls == 1 && g_n == MQVPN_SERVER_ADDRS_MAX && g_gai == 0);
    assert(!g_same_thread);
    for (int i = 0; i < g_n; i++) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)&g_addrs[i];
        assert(sin->sin_family == AF_INET && ntohs(sin->sin_port) == 4433);
        assert(ntohl(sin->sin_addr.s_addr) == 0x0a000001u + (uint32_t)i);
    }

    /* the resolver's error is passed on */
    assert(mqvpn_reresolve_start(eb, "bad.example", 4433, 5000, on_done, eb));
    event_base_dispatch(eb);
    assert(g_calls == 2 && g_n < 1 && g_gai == EAI_NONAME);

    /* no answer in time; the late one goes nowhere */
    set_hold(1);
    assert(mqvpn_reresolve_start(eb, "slow.example", 4433, 50, on_done, eb));
    event_base_dispatch(eb);
    assert(g_calls == 3 && g_n < 1 && g_gai == 0);
    set_hold(0);
    wait_returned(3);
    loop_for(eb, 50);
    assert(g_calls == 3);

    /* cancelled while the thread resolves, and with an answer unread */
    set_hold(1);
    mqvpn_reresolve_cancel(
        mqvpn_reresolve_start(eb, "gone.example", 4433, 5000, on_done, eb));
    set_hold(0);
    wait_returned(4);
    mqvpn_reresolve_t *r =
        mqvpn_reresolve_start(eb, "gone.example", 4433, 5000, on_done, eb);
    wait_returned(5);
    mqvpn_reresolve_cancel(r);
    loop_for(eb, 50);
    assert(g_calls == 3);
    mqvpn_reresolve_cancel(NULL);

    event_base_free(eb);
    usleep(50000); /* let the last thread free its job (leak check) */
    printf("test_server_reresolve: all passed\n");
    return 0;
}
