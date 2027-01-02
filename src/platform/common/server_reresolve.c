// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "server_reresolve.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#  include <process.h>
#else
#  include <errno.h>
#  include <pthread.h>
#  include <signal.h>
#endif

#include <event2/event.h>
#include <event2/util.h>

/* The thread and the loop share no memory: the answer crosses a socket pair
 * by value, so neither side has to outlive the other. */
typedef struct {
    struct sockaddr_storage addrs[MQVPN_SERVER_ADDRS_MAX];
    int n;
    int gai_err;
} answer_t;

typedef struct {
    evutil_socket_t out;
    uint16_t port;
    char host[]; /* NUL-terminated */
} job_t;

struct mqvpn_reresolve {
    evutil_socket_t in;
    struct event *ev;
    answer_t answer;
    size_t got; /* bytes of answer received */
    mqvpn_reresolve_cb cb;
    void *arg;
};

static void
run_job(job_t *job)
{
    answer_t a;
    socklen_t len[MQVPN_SERVER_ADDRS_MAX];
    memset(&a, 0, sizeof(a));
    a.n = mqvpn_server_resolve(job->host, job->port, a.addrs, len, MQVPN_SERVER_ADDRS_MAX,
                               &a.gai_err);

    const char *p = (const char *)&a;
    size_t left = sizeof(a);
    while (left > 0) {
#ifdef MSG_NOSIGNAL
        long w = (long)send(job->out, p, left, MSG_NOSIGNAL);
#elif defined(_WIN32)
        long w = (long)send((SOCKET)job->out, p, (int)left, 0);
#else
        long w = (long)send(job->out, p, left, 0); /* SIGPIPE is blocked here */
#endif
        if (w <= 0) break; /* cancelled, or timed out */
        p += w;
        left -= (size_t)w;
    }
    evutil_closesocket(job->out);
    free(job);
}

#ifdef _WIN32
static unsigned __stdcall thread_main(void *arg)
{
    run_job(arg);
    return 0;
}

static int
start_thread(job_t *job)
{
    uintptr_t h = _beginthreadex(NULL, 0, thread_main, job, 0, NULL);
    if (!h) return -1;
    CloseHandle((HANDLE)h);
    return 0;
}
#else
static void *
thread_main(void *arg)
{
    run_job(arg);
    return NULL;
}

static int
start_thread(job_t *job)
{
    pthread_attr_t attr;
    if (pthread_attr_init(&attr) != 0) return -1;
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);

    /* signals belong to the loop's thread */
    sigset_t all, old;
    sigfillset(&all);
    pthread_sigmask(SIG_SETMASK, &all, &old);
    pthread_t t;
    int rc = pthread_create(&t, &attr, thread_main, job);
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    pthread_attr_destroy(&attr);
    return rc == 0 ? 0 : -1;
}
#endif

static void
finish(mqvpn_reresolve_t *r, int answered)
{
    mqvpn_reresolve_cb cb = r->cb;
    void *arg = r->arg;
    answer_t a = r->answer;
    mqvpn_reresolve_cancel(r);
    if (answered)
        cb(a.addrs, a.n, a.gai_err, arg);
    else
        cb(NULL, -1, 0, arg);
}

static void
on_answer(evutil_socket_t fd, short what, void *arg)
{
    mqvpn_reresolve_t *r = arg;
    if (!(what & EV_READ)) {
        finish(r, 0); /* timed out, or never started */
        return;
    }
    /* Winsock takes the length as an int */
    int left = (int)(sizeof(r->answer) - r->got);
    long n = (long)recv(fd, (char *)&r->answer + r->got, left, 0);
    if (n < 0) {
        int err = evutil_socket_geterror(fd);
#ifdef _WIN32
        if (err == WSAEWOULDBLOCK) return;
#else
        if (err == EAGAIN || err == EINTR) return;
#endif
    }
    if (n <= 0) {
        finish(r, 0);
        return;
    }
    r->got += (size_t)n;
    if (r->got == sizeof(r->answer)) finish(r, 1);
}

/* 0 once the thread runs; it then owns the job and the socket in it. */
static int
start_job(mqvpn_reresolve_t *r, const char *host, uint16_t port)
{
#ifdef _WIN32
    const int family = AF_INET;
#else
    const int family = AF_UNIX;
#endif
    size_t host_size = strlen(host) + 1;
    evutil_socket_t pair[2];
    job_t *job = malloc(sizeof(*job) + host_size);
    if (!job) return -1;
    if (evutil_socketpair(family, SOCK_STREAM, 0, pair) < 0) {
        free(job);
        return -1;
    }
    evutil_make_socket_closeonexec(pair[0]);
    evutil_make_socket_closeonexec(pair[1]);
    evutil_make_socket_nonblocking(pair[0]);
    job->out = pair[1];
    job->port = port;
    memcpy(job->host, host, host_size);
    if (start_thread(job) < 0) {
        evutil_closesocket(pair[0]);
        evutil_closesocket(pair[1]);
        free(job);
        return -1;
    }
    r->in = pair[0];
    return 0;
}

mqvpn_reresolve_t *
mqvpn_reresolve_start(struct event_base *eb, const char *host, uint16_t port,
                      int timeout_ms, mqvpn_reresolve_cb cb, void *arg)
{
    mqvpn_reresolve_t *r = calloc(1, sizeof(*r));
    if (!r) return NULL;
    r->in = (evutil_socket_t)-1;
    r->cb = cb;
    r->arg = arg;

    /* without a thread the event is a timer that reports it from the loop */
    int started = start_job(r, host, port) == 0;
    struct timeval tv = {0, 0};
    if (started) {
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
    }
    r->ev = event_new(eb, r->in, started ? EV_READ | EV_PERSIST : 0, on_answer, r);
    if (!r->ev || event_add(r->ev, &tv) < 0) {
        mqvpn_reresolve_cancel(r);
        return NULL;
    }
    return r;
}

void
mqvpn_reresolve_cancel(mqvpn_reresolve_t *r)
{
    if (!r) return;
    if (r->ev) event_free(r->ev);
    if (r->in != (evutil_socket_t)-1) evutil_closesocket(r->in);
    free(r);
}
