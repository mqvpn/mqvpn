// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * test_capsule_writer.c — unit tests for the capsule writer: a scripted send
 * function stands in for the stream.
 */

/* Keep assert() live even in Release builds (CI-checked). */
#undef NDEBUG
#include <assert.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <xquic/xquic.h>
#include <xquic/xqc_http3.h>

#include "addr_list.h"
#include "capsule_reader.h"
#include "capsule_writer.h"

static int g_run = 0;
#define RUN(fn)                  \
    do {                         \
        printf("  %-40s ", #fn); \
        fn();                    \
        g_run++;                 \
        printf("PASS\n");        \
    } while (0)

#define TYPE_A  0x01u
#define TYPE_B  0x4321u
#define LOG_MAX (2 * MQVPN_CAPSULE_TX_MAX)
#define ALL     ((ssize_t)1 << 30) /* script value: accept whatever is offered */

/* The stream: script[calls] answers each call (the last entry repeats); what
 * it accepts is appended to log. */
typedef struct {
    const ssize_t *script;
    size_t n_script;
    size_t calls;
    size_t last_len; /* len of the latest call */
    uint8_t *log;
    size_t log_len;
} fake_t;

static ssize_t
fake_send(void *ctx, const uint8_t *data, size_t len)
{
    fake_t *f = ctx;
    size_t i = f->calls < f->n_script ? f->calls : f->n_script - 1;
    ssize_t r = f->script[i];
    f->calls++;
    f->last_len = len;
    if (r <= 0) return r;
    size_t n = (size_t)r < len ? (size_t)r : len;
    assert(f->log_len + n <= LOG_MAX);
    memcpy(f->log + f->log_len, data, n);
    f->log_len += n;
    return (ssize_t)n;
}

#define FAKE(name, ...)                                                 \
    static const ssize_t name##_script[] = {__VA_ARGS__};               \
    fake_t name = {.script = name##_script,                             \
                   .n_script = sizeof(name##_script) / sizeof(ssize_t), \
                   .log = malloc(LOG_MAX)};                             \
    assert(name.log)

/* Append the encoded capsule to out; returns its size. */
static size_t
encode(uint8_t *out, uint64_t type, const uint8_t *payload, size_t len)
{
    size_t written = 0;
    assert(xqc_h3_ext_capsule_encode(out, len + 16, &written, type, payload, len) ==
           XQC_OK);
    return written;
}

static void
fill(uint8_t *p, size_t len, uint8_t seed)
{
    for (size_t i = 0; i < len; i++)
        p[i] = (uint8_t)(seed + i * 7);
}

static const uint8_t PAY_A[] = {1, 2, 3, 4, 5, 6, 7, 8, 9};
static const uint8_t PAY_B[] = {0xb0, 0xb1, 0xb2, 0xb3, 0xb4};

static void
all_at_once(void)
{
    FAKE(f, ALL);
    mqvpn_capsule_writer_t w = {0};
    uint8_t want[64];
    size_t n = encode(want, TYPE_A, PAY_A, sizeof(PAY_A));

    assert(mqvpn_capsule_writer_send(&w, fake_send, &f, TYPE_A, PAY_A, sizeof(PAY_A)) ==
           0);
    assert(f.calls == 1);
    assert(f.log_len == n && memcmp(f.log, want, n) == 0);
    assert(mqvpn_capsule_writer_pending(&w) == 0);
    free(f.log);
}

static void
short_then_rest(void)
{
    FAKE(f, 3, ALL);
    mqvpn_capsule_writer_t w = {0};
    uint8_t want[64];
    size_t n = encode(want, TYPE_A, PAY_A, sizeof(PAY_A));

    assert(mqvpn_capsule_writer_send(&w, fake_send, &f, TYPE_A, PAY_A, sizeof(PAY_A)) ==
           0);
    assert(f.calls == 1 && f.log_len == 3);
    assert(mqvpn_capsule_writer_pending(&w) == 1);

    assert(mqvpn_capsule_writer_flush(&w, fake_send, &f) == 0);
    assert(f.calls == 2 && f.last_len == n - 3);
    assert(f.log_len == n && memcmp(f.log, want, n) == 0);
    assert(mqvpn_capsule_writer_pending(&w) == 0);
    free(f.log);
}

static void
again_then_flush(void)
{
    FAKE(f, MQVPN_CAPSULE_SEND_AGAIN, ALL);
    mqvpn_capsule_writer_t w = {0};
    uint8_t want[64];
    size_t n = encode(want, TYPE_A, PAY_A, sizeof(PAY_A));

    assert(mqvpn_capsule_writer_send(&w, fake_send, &f, TYPE_A, PAY_A, sizeof(PAY_A)) ==
           0);
    assert(f.log_len == 0);
    assert(mqvpn_capsule_writer_pending(&w) == 1);

    assert(mqvpn_capsule_writer_flush(&w, fake_send, &f) == 0);
    assert(f.last_len == n);
    assert(f.log_len == n && memcmp(f.log, want, n) == 0);
    assert(mqvpn_capsule_writer_pending(&w) == 0);
    free(f.log);
}

static void
second_capsule_waits_behind_first(void)
{
    FAKE(f, 4, 2, ALL);
    mqvpn_capsule_writer_t w = {0};
    uint8_t want[64];
    size_t na = encode(want, TYPE_A, PAY_A, sizeof(PAY_A));
    size_t nb = encode(want + na, TYPE_B, PAY_B, sizeof(PAY_B));

    assert(mqvpn_capsule_writer_send(&w, fake_send, &f, TYPE_A, PAY_A, sizeof(PAY_A)) ==
           0);
    assert(f.log_len == 4);

    /* B's send offers A's remainder first, with B right behind it. */
    assert(mqvpn_capsule_writer_send(&w, fake_send, &f, TYPE_B, PAY_B, sizeof(PAY_B)) ==
           0);
    assert(f.calls == 2 && f.last_len == na - 4 + nb);
    assert(f.log_len == 6 && memcmp(f.log, want, 6) == 0);
    assert(mqvpn_capsule_writer_pending(&w) == 1);

    assert(mqvpn_capsule_writer_flush(&w, fake_send, &f) == 0);
    assert(f.log_len == na + nb && memcmp(f.log, want, na + nb) == 0);
    assert(mqvpn_capsule_writer_pending(&w) == 0);
    free(f.log);
}

static void
no_room(void)
{
    enum { PAY = 40000 };
    FAKE(f, MQVPN_CAPSULE_SEND_AGAIN, MQVPN_CAPSULE_SEND_AGAIN, MQVPN_CAPSULE_SEND_AGAIN,
         MQVPN_CAPSULE_SEND_AGAIN, ALL);
    mqvpn_capsule_writer_t w = {0};
    uint8_t *pay = malloc(PAY);
    uint8_t *want = malloc(LOG_MAX);
    assert(pay && want);
    size_t n = 0;

    /* Three fit (3 x 40,005 bytes); the fourth would pass the limit. */
    for (int i = 0; i < 3; i++) {
        fill(pay, PAY, (uint8_t)i);
        n += encode(want + n, TYPE_A, pay, PAY);
        assert(mqvpn_capsule_writer_send(&w, fake_send, &f, TYPE_A, pay, PAY) == 0);
    }
    assert(n <= MQVPN_CAPSULE_TX_MAX && n + PAY > MQVPN_CAPSULE_TX_MAX);
    fill(pay, PAY, 3);
    assert(mqvpn_capsule_writer_send(&w, fake_send, &f, TYPE_A, pay, PAY) == -1);
    /* Flushing after -1 is not a supported order: it shows the queue is intact. */
    assert(mqvpn_capsule_writer_pending(&w) == 1);

    assert(mqvpn_capsule_writer_flush(&w, fake_send, &f) == 0); /* still AGAIN */
    assert(f.log_len == 0);
    assert(mqvpn_capsule_writer_flush(&w, fake_send, &f) == 0);
    assert(f.log_len == n && memcmp(f.log, want, n) == 0);
    assert(mqvpn_capsule_writer_pending(&w) == 0);
    free(pay);
    free(want);
    free(f.log);
}

/* A capsule that exactly fills the limit is queued; one byte more is not. */
static void
limit_is_inclusive(void)
{
    FAKE(f, MQVPN_CAPSULE_SEND_AGAIN);
    mqvpn_capsule_writer_t w = {0};
    uint8_t *pay = calloc(1, MQVPN_CAPSULE_TX_MAX);
    assert(pay);
    size_t fit = MQVPN_CAPSULE_TX_MAX - 5; /* 1-byte type, 4-byte length */

    assert(mqvpn_capsule_writer_send(&w, fake_send, &f, TYPE_A, pay, fit + 1) == -1);
    assert(mqvpn_capsule_writer_pending(&w) == 0 && w.buf == NULL);
    assert(mqvpn_capsule_writer_send(&w, fake_send, &f, TYPE_A, pay, fit) == 0);
    assert(f.last_len == MQVPN_CAPSULE_TX_MAX);
    assert(mqvpn_capsule_writer_send(&w, fake_send, &f, TYPE_A, NULL, 0) == -1);
    assert(f.calls == 1);
    mqvpn_capsule_writer_free(&w);
    free(pay);
    free(f.log);
}

static void
stream_error(void)
{
    FAKE(f, -5);
    mqvpn_capsule_writer_t w = {0};
    assert(mqvpn_capsule_writer_send(&w, fake_send, &f, TYPE_A, PAY_A, sizeof(PAY_A)) ==
           -1);
    assert(mqvpn_capsule_writer_pending(&w) == 1 && f.log_len == 0);
    mqvpn_capsule_writer_free(&w);
    free(f.log);
}

static ssize_t
over_send(void *ctx, const uint8_t *data, size_t len)
{
    (void)ctx, (void)data;
    return (ssize_t)len + 1;
}

/* A stream that claims more than it was offered is a stream error. */
static void
more_than_offered_is_error(void)
{
    FAKE(f, MQVPN_CAPSULE_SEND_AGAIN);
    mqvpn_capsule_writer_t w = {0};
    uint8_t want[64];
    size_t n = encode(want, TYPE_A, PAY_A, sizeof(PAY_A));

    assert(mqvpn_capsule_writer_send(&w, fake_send, &f, TYPE_A, PAY_A, sizeof(PAY_A)) ==
           0);
    assert(mqvpn_capsule_writer_flush(&w, over_send, NULL) == -1);
    assert(w.len - w.off == n && memcmp(w.buf + w.off, want, n) == 0);
    mqvpn_capsule_writer_free(&w);
    free(f.log);
}

/* A stream whose first write runs the write notification before it returns:
 * it flushes the same writer and sends B on it from inside the callback. */
typedef struct {
    fake_t f;
    mqvpn_capsule_writer_t *w;
    size_t at;       /* the write (0 = the first) that runs the notification */
    int free_inside; /* the stream goes away inside the write instead */
    int nested_flush, nested_send;
} reenter_t;

static ssize_t
reenter_send(void *ctx, const uint8_t *data, size_t len)
{
    reenter_t *r = ctx;
    int now = r->f.calls == r->at;
    ssize_t n = fake_send(&r->f, data, len);
    if (!now) return n;
    if (r->free_inside) {
        mqvpn_capsule_writer_free(r->w);
        return n;
    }
    r->nested_flush = mqvpn_capsule_writer_flush(r->w, reenter_send, r);
    r->nested_send =
        mqvpn_capsule_writer_send(r->w, reenter_send, r, TYPE_B, PAY_B, sizeof(PAY_B));
    return n;
}

static void
send_reenters(void)
{
    static const ssize_t script[] = {4, ALL};
    reenter_t r = {.f = {.script = script, .n_script = 2, .log = malloc(LOG_MAX)},
                   .nested_flush = -2,
                   .nested_send = -2};
    mqvpn_capsule_writer_t w = {0};
    uint8_t want[64];
    size_t na = encode(want, TYPE_A, PAY_A, sizeof(PAY_A));
    size_t nb = encode(want + na, TYPE_B, PAY_B, sizeof(PAY_B));
    assert(r.f.log);
    r.w = &w;

    assert(mqvpn_capsule_writer_send(&w, reenter_send, &r, TYPE_A, PAY_A,
                                     sizeof(PAY_A)) == 0);
    /* The nested calls reached the stream zero times. */
    assert(r.nested_flush == 0 && r.nested_send == 0);
    assert(r.f.calls == 1 && r.f.log_len == 4);
    assert(w.sending == 0 && w.off <= w.len && w.len - w.off == na - 4 + nb);
    assert(mqvpn_capsule_writer_pending(&w) == 1);

    assert(mqvpn_capsule_writer_flush(&w, reenter_send, &r) == 0);
    assert(r.f.calls == 2 && r.f.last_len == na - 4 + nb);
    assert(r.f.log_len == na + nb && memcmp(r.f.log, want, na + nb) == 0);
    assert(w.buf == NULL && w.len == 0 && w.off == 0);
    free(r.f.log);
}

/* The outer write took all it was offered, so no write notification follows:
 * what the nested send queued must go out before the outer call returns. */
static void
send_reenters_after_full_write(void)
{
    static const ssize_t script[] = {ALL};
    reenter_t r = {.f = {.script = script, .n_script = 1, .log = malloc(LOG_MAX)}};
    mqvpn_capsule_writer_t w = {0};
    uint8_t want[64];
    size_t na = encode(want, TYPE_A, PAY_A, sizeof(PAY_A));
    size_t nb = encode(want + na, TYPE_B, PAY_B, sizeof(PAY_B));
    assert(r.f.log);
    r.w = &w;

    assert(mqvpn_capsule_writer_send(&w, reenter_send, &r, TYPE_A, PAY_A,
                                     sizeof(PAY_A)) == 0);
    assert(r.nested_flush == 0 && r.nested_send == 0);
    assert(r.f.calls == 2 && r.f.last_len == nb);
    assert(r.f.log_len == na + nb && memcmp(r.f.log, want, na + nb) == 0);
    assert(w.buf == NULL && w.len == 0 && w.off == 0 && w.sending == 0);
    free(r.f.log);
}

/* The notification runs in the second write, when part of A is already out
 * (off != 0): the nested send moves the queue and the outer flush still
 * accounts its two bytes against the right ones. */
static void
send_reenters_mid_capsule(void)
{
    static const ssize_t script[] = {4, 2, ALL};
    reenter_t r = {.f = {.script = script, .n_script = 3, .log = malloc(LOG_MAX)},
                   .at = 1,
                   .nested_flush = -2,
                   .nested_send = -2};
    mqvpn_capsule_writer_t w = {0};
    uint8_t want[64];
    size_t na = encode(want, TYPE_A, PAY_A, sizeof(PAY_A));
    size_t nb = encode(want + na, TYPE_B, PAY_B, sizeof(PAY_B));
    assert(r.f.log);
    r.w = &w;

    assert(mqvpn_capsule_writer_send(&w, reenter_send, &r, TYPE_A, PAY_A,
                                     sizeof(PAY_A)) == 0);
    assert(r.f.calls == 1 && w.off == 4);

    assert(mqvpn_capsule_writer_flush(&w, reenter_send, &r) == 0);
    assert(r.nested_flush == 0 && r.nested_send == 0);
    assert(r.f.calls == 2 && r.f.log_len == 6);
    assert(w.sending == 0 && w.len - w.off == na - 6 + nb);

    assert(mqvpn_capsule_writer_flush(&w, reenter_send, &r) == 0);
    assert(r.f.calls == 3);
    assert(r.f.log_len == na + nb && memcmp(r.f.log, want, na + nb) == 0);
    assert(w.buf == NULL && w.len == 0 && w.off == 0);
    free(r.f.log);
}

static void
freed_inside_send(void)
{
    static const ssize_t script[] = {4, ALL};
    reenter_t r = {.f = {.script = script, .n_script = 2, .log = malloc(LOG_MAX)},
                   .free_inside = 1};
    mqvpn_capsule_writer_t w = {0};
    uint8_t want[64];
    size_t nb = encode(want, TYPE_B, PAY_B, sizeof(PAY_B));
    assert(r.f.log);
    r.w = &w;

    assert(mqvpn_capsule_writer_send(&w, reenter_send, &r, TYPE_A, PAY_A,
                                     sizeof(PAY_A)) == 0);
    assert(w.buf == NULL && w.len == 0 && w.off == 0 && w.sending == 0);
    assert(mqvpn_capsule_writer_flush(&w, reenter_send, &r) == 0);
    assert(r.f.calls == 1);

    r.f.log_len = 0;
    assert(mqvpn_capsule_writer_send(&w, reenter_send, &r, TYPE_B, PAY_B,
                                     sizeof(PAY_B)) == 0);
    assert(r.f.log_len == nb && memcmp(r.f.log, want, nb) == 0);
    free(r.f.log);
}

static void
zero_is_error(void)
{
    FAKE(f, 0);
    mqvpn_capsule_writer_t w = {0};
    assert(mqvpn_capsule_writer_send(&w, fake_send, &f, TYPE_A, PAY_A, sizeof(PAY_A)) ==
           -1);
    mqvpn_capsule_writer_free(&w);
    free(f.log);
}

static void
flush_empty(void)
{
    FAKE(f, ALL);
    mqvpn_capsule_writer_t w = {0};
    assert(mqvpn_capsule_writer_flush(&w, fake_send, &f) == 0);
    assert(f.calls == 0);
    free(f.log);
}

static void
empty_payload(void)
{
    FAKE(f, ALL);
    mqvpn_capsule_writer_t w = {0};
    uint8_t want[16];
    size_t n = encode(want, TYPE_B, NULL, 0);

    assert(mqvpn_capsule_writer_send(&w, fake_send, &f, TYPE_B, NULL, 0) == 0);
    assert(f.log_len == n && memcmp(f.log, want, n) == 0);
    assert(w.buf == NULL);
    free(f.log);
}

static void
large_capsule(void)
{
    enum { PAY = 66000 };
    FAKE(f, 1000);
    mqvpn_capsule_writer_t w = {0};
    uint8_t *pay = malloc(PAY);
    uint8_t *want = malloc(PAY + 16);
    assert(pay && want);
    fill(pay, PAY, 0x5a);
    size_t n = encode(want, TYPE_A, pay, PAY);

    assert(mqvpn_capsule_writer_send(&w, fake_send, &f, TYPE_A, pay, PAY) == 0);
    assert(f.calls == 1 && f.log_len == 1000);
    while (mqvpn_capsule_writer_pending(&w)) {
        size_t before = f.log_len;
        assert(mqvpn_capsule_writer_flush(&w, fake_send, &f) == 0);
        assert(f.log_len > before);
    }
    assert(f.calls == (n + 999) / 1000);
    assert(f.log_len == n && memcmp(f.log, want, n) == 0);
    free(pay);
    free(want);
    free(f.log);
}

static void
released_after_drain(void)
{
    FAKE(f, 3, ALL, MQVPN_CAPSULE_SEND_AGAIN, ALL);
    mqvpn_capsule_writer_t w = {0};
    static const mqvpn_capsule_writer_t empty;
    uint8_t want[64];
    size_t nb = encode(want, TYPE_B, PAY_B, sizeof(PAY_B));

    assert(mqvpn_capsule_writer_send(&w, fake_send, &f, TYPE_A, PAY_A, sizeof(PAY_A)) ==
           0);
    assert(w.buf != NULL);
    assert(mqvpn_capsule_writer_flush(&w, fake_send, &f) == 0);
    assert(memcmp(&w, &empty, sizeof(w)) == 0);

    /* Freed while pending: nothing of A is left for the next capsule. */
    assert(mqvpn_capsule_writer_send(&w, fake_send, &f, TYPE_A, PAY_A, sizeof(PAY_A)) ==
           0);
    assert(mqvpn_capsule_writer_pending(&w) == 1);
    mqvpn_capsule_writer_free(&w);
    assert(memcmp(&w, &empty, sizeof(w)) == 0);
    mqvpn_capsule_writer_free(&w);

    f.log_len = 0;
    assert(mqvpn_capsule_writer_send(&w, fake_send, &f, TYPE_B, PAY_B, sizeof(PAY_B)) ==
           0);
    assert(f.log_len == nb && memcmp(f.log, want, nb) == 0);
    assert(w.buf == NULL);
    free(f.log);
}

int
main(void)
{
    /* The limit holds the largest answer this PR queues. */
    assert(MQVPN_CAPSULE_TX_MAX >= MQVPN_CAPSULE_MAX + MQVPN_ADDR_LIST_PAYLOAD_MAX + 16);

    printf("test_capsule_writer\n");
    RUN(all_at_once);
    RUN(short_then_rest);
    RUN(again_then_flush);
    RUN(second_capsule_waits_behind_first);
    RUN(no_room);
    RUN(limit_is_inclusive);
    RUN(stream_error);
    RUN(more_than_offered_is_error);
    RUN(send_reenters);
    RUN(send_reenters_after_full_write);
    RUN(send_reenters_mid_capsule);
    RUN(freed_inside_send);
    RUN(zero_is_error);
    RUN(flush_empty);
    RUN(empty_payload);
    RUN(large_capsule);
    RUN(released_after_drain);
    printf("%d tests passed\n", g_run);
    return 0;
}
