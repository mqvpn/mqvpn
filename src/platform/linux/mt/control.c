// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#define _GNU_SOURCE

#include "mt_internal.h"
#include "server_mt_ctrl.h"
#include "log.h"

#include <string.h>

/* ── Control API backend (dispatcher thread) ──
 *
 * Each op runs on every worker's thread in turn (mt_run_on_worker) and merges
 * the answers with the server_mt_ctrl.h rules. The dispatcher blocks while a
 * worker runs the op; workers never wait on the dispatcher, so this cannot
 * deadlock, and the control API is rare enough that the pause does not
 * matter. Users: every worker holds the same user table (built from the same
 * config and changed only through here), so add/remove go to all workers and
 * list_users asks worker 0. */

static int
mt_run_on_worker(mt_worker_t *w, mt_ctrl_fn fn, void *arg)
{
    if (!w->thread_started || atomic_load_explicit(&w->stop, memory_order_acquire))
        return -1;
    mt_ctrl_req_t req = {.fn = fn, .arg = arg, .done = 0};
    pthread_mutex_lock(&w->ctrl_mu);
    w->pending_cmd = &req;
    pthread_mutex_unlock(&w->ctrl_mu);
    if (mt_wake_worker(w->wakeup_evfd, &w->notified) < 0) {
        pthread_mutex_lock(&w->ctrl_mu);
        int ran = req.done;
        if (!ran) w->pending_cmd = NULL;
        pthread_mutex_unlock(&w->ctrl_mu);
        return ran ? 0 : -1;
    }
    pthread_mutex_lock(&w->ctrl_mu);
    while (!req.done)
        pthread_cond_wait(&w->ctrl_cv, &w->ctrl_mu);
    pthread_mutex_unlock(&w->ctrl_mu);
    return 0;
}

typedef struct {
    const char *name;
    const char *key;
    const char *ip;
    int rc;
} mt_user_op_t;

static void
mt_w_add_user(mqvpn_server_t *server, void *arg)
{
    mt_user_op_t *op = arg;
    op->rc = mqvpn_server_add_user_ip(server, op->name, op->key, op->ip);
}

static void
mt_w_remove_user(mqvpn_server_t *server, void *arg)
{
    mt_user_op_t *op = arg;
    op->rc = mqvpn_server_remove_user(server, op->name);
}

static int
mt_ctrl_add_user(void *ctx, const char *name, const char *key, const char *ip)
{
    mt_server_ctx_t *mt = ctx;
    if (ip) {
        /* see linux_platform_run_server_mt(): no fixed addresses here */
        LOG_ERR("control API: add_user '%s' with a fixed IP is not supported with "
                "Workers > 1",
                name);
        return MQVPN_ERR_INVALID_ARG;
    }
    int rcs[MT_MAX_WORKERS];
    for (int i = 0; i < mt->n_workers; i++) {
        mt_user_op_t op = {
            .name = name, .key = key, .ip = ip, .rc = MQVPN_ERR_INVALID_ARG};
        (void)mt_run_on_worker(&mt->workers[i], mt_w_add_user, &op);
        rcs[i] = op.rc;
    }
    int diverged = 0;
    int rc = mt_ctrl_merge_add_rc(rcs, mt->n_workers, &diverged);
    if (diverged)
        LOG_ERR("control API: add_user '%s' succeeded on some workers only (%d); "
                "worker user tables differ",
                name, rc);
    return rc;
}

static int
mt_ctrl_remove_user(void *ctx, const char *name)
{
    mt_server_ctx_t *mt = ctx;
    int rcs[MT_MAX_WORKERS];
    for (int i = 0; i < mt->n_workers; i++) {
        mt_user_op_t op = {.name = name, .rc = MQVPN_ERR_INVALID_ARG};
        (void)mt_run_on_worker(&mt->workers[i], mt_w_remove_user, &op);
        rcs[i] = op.rc;
    }
    return mt_ctrl_merge_remove_rc(rcs, mt->n_workers);
}

typedef struct {
    char (*names)[64];
    int max;
    int n;
} mt_list_users_op_t;

static void
mt_w_list_users(mqvpn_server_t *server, void *arg)
{
    mt_list_users_op_t *op = arg;
    op->n = mqvpn_server_list_users(server, op->names, op->max);
}

static int
mt_ctrl_list_users(void *ctx, char names[][64], int max)
{
    mt_server_ctx_t *mt = ctx;
    mt_list_users_op_t op = {.names = names, .max = max, .n = 0};
    if (mt_run_on_worker(&mt->workers[0], mt_w_list_users, &op) < 0) return 0;
    return op.n;
}

typedef struct {
    mqvpn_stats_t st;
    int n_clients;
    uint64_t uptime_sec;
} mt_stats_op_t;

static void
mt_w_get_stats(mqvpn_server_t *server, void *arg)
{
    mt_stats_op_t *op = arg;
    op->st.struct_size = sizeof(op->st);
    mqvpn_server_get_stats(server, &op->st);
    op->n_clients = mqvpn_server_get_n_clients(server);
    op->uptime_sec = mqvpn_server_uptime_seconds(server);
}

static void
mt_ctrl_get_stats(void *ctx, mqvpn_stats_t *st, int *n_clients, uint64_t *uptime_sec)
{
    mt_server_ctx_t *mt = ctx;
    *n_clients = 0;
    *uptime_sec = 0;
    for (int i = 0; i < mt->n_workers; i++) {
        mt_stats_op_t op = {0};
        if (mt_run_on_worker(&mt->workers[i], mt_w_get_stats, &op) < 0) continue;
        mt_ctrl_stats_accumulate(st, &op.st);
        *n_clients += op.n_clients;
        if (i == 0) *uptime_sec = op.uptime_sec;
    }
}

typedef struct {
    mqvpn_client_info_t *clients;
    mqvpn_internal_client_reinject_t *reinj;
    mqvpn_internal_client_sched_t *sched;
    mqvpn_internal_client_dedup_t *dedup;
    int max;
    int n_clients, n_reinj, n_sched, n_dedup;
} mt_status_op_t;

static void
mt_w_get_status(mqvpn_server_t *server, void *arg)
{
    mt_status_op_t *op = arg;
    op->n_clients = 0;
    mqvpn_server_get_client_info(server, op->clients, op->max, &op->n_clients);
    op->n_reinj = mqvpn_server_get_client_reinject(server, op->reinj, op->max);
    op->n_sched = mqvpn_server_get_client_sched(server, op->sched, op->max);
    op->n_dedup = 0;
    if (mqvpn_server_get_client_dedup(server, op->dedup, op->max, &op->n_dedup) != 0)
        op->n_dedup = 0;
}

static void
mt_ctrl_get_status(void *ctx, mqvpn_client_info_t *clients, int *n_clients,
                   mqvpn_internal_client_reinject_t *reinj, int *n_reinj,
                   mqvpn_internal_client_sched_t *sched, int *n_sched,
                   mqvpn_internal_client_dedup_t *dedup, int *n_dedup, int max)
{
    mt_server_ctx_t *mt = ctx;
    int total = 0;
    for (int i = 0; i < mt->n_workers && total < max; i++) {
        /* Each worker writes its segment in place after the previous ones;
         * the arrays stay index-aligned because each segment is padded to
         * its own client count. */
        mt_status_op_t op = {.clients = clients + total,
                             .reinj = reinj + total,
                             .sched = sched + total,
                             .dedup = dedup + total,
                             .max = max - total};
        if (mt_run_on_worker(&mt->workers[i], mt_w_get_status, &op) < 0) continue;
        if (op.n_clients < 0) op.n_clients = 0;
        if (op.n_clients > max - total) op.n_clients = max - total;
        mt_ctrl_status_pad(op.reinj, op.n_reinj, op.sched, op.n_sched, op.n_clients);
        mt_ctrl_dedup_pad(op.dedup, op.n_dedup, op.n_clients);
        total += op.n_clients;
    }
    *n_clients = total;
    *n_reinj = total;
    *n_sched = total;
    *n_dedup = total;
}

typedef struct {
    const char *label;
} mt_sched_label_op_t;

static void
mt_w_scheduler_label(mqvpn_server_t *server, void *arg)
{
    ((mt_sched_label_op_t *)arg)->label = mqvpn_server_scheduler_label(server);
}

static const char *
mt_ctrl_scheduler_label(void *ctx)
{
    mt_server_ctx_t *mt = ctx;
    mt_sched_label_op_t op = {.label = "unknown"};
    (void)mt_run_on_worker(&mt->workers[0], mt_w_scheduler_label, &op);
    return op.label; /* a static string in the library */
}

typedef struct {
    const char *user;
    mqvpn_internal_fec_stats_t *out;
    int rc;
} mt_fec_op_t;

static void
mt_w_get_client_fec_stats(mqvpn_server_t *server, void *arg)
{
    mt_fec_op_t *op = arg;
    op->rc = mqvpn_server_get_client_fec_stats(server, op->user, op->out);
}

static int
mt_ctrl_get_client_fec_stats(void *ctx, const char *user, mqvpn_internal_fec_stats_t *out)
{
    mt_server_ctx_t *mt = ctx;
    for (int i = 0; i < mt->n_workers; i++) {
        mt_fec_op_t op = {.user = user, .out = out, .rc = 0};
        if (mt_run_on_worker(&mt->workers[i], mt_w_get_client_fec_stats, &op) < 0)
            continue;
        if (op.rc != 0) return op.rc; /* found (>0) or FEC not built (<0) */
    }
    return 0;
}

typedef struct {
    mqvpn_internal_fec_entry_t *out;
    int max;
    int n;
} mt_all_fec_op_t;

static void
mt_w_get_all_fec_stats(mqvpn_server_t *server, void *arg)
{
    mt_all_fec_op_t *op = arg;
    op->n = mqvpn_server_get_all_fec_stats(server, op->out, op->max);
}

static int
mt_ctrl_get_all_fec_stats(void *ctx, mqvpn_internal_fec_entry_t *out, int max)
{
    mt_server_ctx_t *mt = ctx;
    int total = 0;
    for (int i = 0; i < mt->n_workers && total < max; i++) {
        mt_all_fec_op_t op = {.out = out + total, .max = max - total, .n = 0};
        if (mt_run_on_worker(&mt->workers[i], mt_w_get_all_fec_stats, &op) < 0) continue;
        if (op.n < 0) return op.n; /* FEC not built */
        total += op.n;
    }
    return total;
}

typedef struct {
    mqvpn_reorder_stats_t rs;
    int rc;
} mt_reorder_op_t;

static void
mt_w_get_reorder_stats(mqvpn_server_t *server, void *arg)
{
    mt_reorder_op_t *op = arg;
    op->rc = mqvpn_server_get_reorder_stats(server, &op->rs);
}

static int
mt_ctrl_get_reorder_stats(void *ctx, mqvpn_reorder_stats_t *out)
{
    mt_server_ctx_t *mt = ctx;
    memset(out, 0, sizeof(*out));
    for (int i = 0; i < mt->n_workers; i++) {
        mt_reorder_op_t op = {.rc = -1};
        if (mt_run_on_worker(&mt->workers[i], mt_w_get_reorder_stats, &op) < 0) continue;
        if (op.rc < 0) return -1;
        mqvpn_reorder_stats_accumulate(out, &op.rs);
    }
    return 0;
}

static const ctrl_backend_ops_t mt_ctrl_ops = {
    .add_user = mt_ctrl_add_user,
    .remove_user = mt_ctrl_remove_user,
    .list_users = mt_ctrl_list_users,
    .get_stats = mt_ctrl_get_stats,
    .get_status = mt_ctrl_get_status,
    .scheduler_label = mt_ctrl_scheduler_label,
    .get_client_fec_stats = mt_ctrl_get_client_fec_stats,
    .get_all_fec_stats = mt_ctrl_get_all_fec_stats,
    .get_reorder_stats = mt_ctrl_get_reorder_stats,
};

/* get_stats' udp_rx_* come from the dispatcher's own receive counters, which
 * only the dispatcher thread (the one serving the control socket) updates. */
static void
mt_ctrl_rx_stats(void *ctx, uint64_t *receives, uint64_t *datagrams,
                 uint64_t *queue_drops)
{
    mt_server_ctx_t *mt = ctx;
    *receives = mt->rx_receives;
    *datagrams = mt->rx_datagrams;
    *queue_drops = mt->rx_queue_drops;
}

ctrl_socket_t *
mt_control_create(mt_server_ctx_t *mt)
{
    return ctrl_socket_create_backend(mt->eb, mt->cfg->control_addr,
                                      mt->cfg->control_port, &mt_ctrl_ops, mt,
                                      mt_ctrl_rx_stats, mt);
}
