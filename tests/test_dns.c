// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * test_dns.c — unit tests for DNS resolv.conf management
 *
 * Uses temp files so no root access needed.
 *
 * Build: cc -o tests/test_dns tests/test_dns.c src/dns.c src/log.c -Isrc
 */
#include "dns.h"
#include "platform/common/server_resolve.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <arpa/inet.h>

static int g_pass = 0, g_fail = 0;

#define ASSERT_EQ_INT(a, b, msg)                                               \
    do {                                                                       \
        if ((a) == (b)) {                                                      \
            g_pass++;                                                          \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "FAIL [%s]: %d != %d\n", msg, (int)(a), (int)(b)); \
        }                                                                      \
    } while (0)

#define ASSERT_EQ_STR(a, b, msg)                                         \
    do {                                                                 \
        if (strcmp((a), (b)) == 0) {                                     \
            g_pass++;                                                    \
        } else {                                                         \
            g_fail++;                                                    \
            fprintf(stderr, "FAIL [%s]: '%s' != '%s'\n", msg, (a), (b)); \
        }                                                                \
    } while (0)

#define ASSERT_TRUE(cond, msg)                   \
    do {                                         \
        if (cond) {                              \
            g_pass++;                            \
        } else {                                 \
            g_fail++;                            \
            fprintf(stderr, "FAIL [%s]\n", msg); \
        }                                        \
    } while (0)

/* Read entire file into buf. Returns length or -1. */
static int
read_file(const char *path, char *buf, size_t bufsize)
{
    FILE *fp = fopen(path, "r");
    if (!fp) return -1;
    size_t n = fread(buf, 1, bufsize - 1, fp);
    buf[n] = '\0';
    fclose(fp);
    return (int)n;
}

/* Write string to file */
static void
write_file(const char *path, const char *content)
{
    FILE *fp = fopen(path, "w");
    if (fp) {
        fputs(content, fp);
        fclose(fp);
    }
}

static void
test_init(void)
{
    mqvpn_dns_t dns;
    mqvpn_dns_init(&dns);

    ASSERT_EQ_INT(dns.n_servers, 0, "init n_servers");
    ASSERT_EQ_INT(dns.active, 0, "init active");
}

static void
test_add_server(void)
{
    mqvpn_dns_t dns;
    mqvpn_dns_init(&dns);

    ASSERT_EQ_INT(mqvpn_dns_add_server(&dns, "1.1.1.1"), 0, "add 1st server");
    ASSERT_EQ_INT(dns.n_servers, 1, "1 server");
    ASSERT_EQ_STR(dns.servers[0], "1.1.1.1", "server[0]");

    ASSERT_EQ_INT(mqvpn_dns_add_server(&dns, "8.8.8.8"), 0, "add 2nd server");
    ASSERT_EQ_INT(dns.n_servers, 2, "2 servers");
    ASSERT_EQ_STR(dns.servers[1], "8.8.8.8", "server[1]");
}

static void
test_add_server_max(void)
{
    mqvpn_dns_t dns;
    mqvpn_dns_init(&dns);

    for (int i = 0; i < 4; i++) {
        char addr[16];
        snprintf(addr, sizeof(addr), "1.0.0.%d", i + 1);
        ASSERT_EQ_INT(mqvpn_dns_add_server(&dns, addr), 0, "add server");
    }
    ASSERT_EQ_INT(dns.n_servers, 4, "4 servers");

    /* 5th should fail */
    ASSERT_TRUE(mqvpn_dns_add_server(&dns, "1.0.0.5") != 0, "5th server rejected");
}

static void
test_apply_and_restore(void)
{
    /* Use temp files for resolv.conf and backup */
    char resolv_path[] = "/tmp/test_dns_resolv_XXXXXX";
    char backup_path[] = "/tmp/test_dns_backup_XXXXXX";
    int fd1 = mkstemp(resolv_path);
    int fd2 = mkstemp(backup_path);
    close(fd1);
    close(fd2);
    /* Remove the backup file so apply() creates it fresh */
    unlink(backup_path);

    /* Write original resolv.conf */
    const char *original = "nameserver 192.168.1.1\nsearch local\n";
    write_file(resolv_path, original);


    mqvpn_dns_t dns;
    mqvpn_dns_init(&dns);
    dns.resolv_path = resolv_path;
    dns.backup_path = backup_path;
    mqvpn_dns_add_server(&dns, "1.1.1.1");
    mqvpn_dns_add_server(&dns, "8.8.8.8");

    /* Apply */
    ASSERT_EQ_INT(mqvpn_dns_apply(&dns), 0, "apply ok");
    ASSERT_EQ_INT(dns.active, 1, "active after apply");
    ASSERT_TRUE(dns.lock_fd >= 0, "lock fd acquired");

    /* Check resolv.conf was replaced */
    char buf[512];
    read_file(resolv_path, buf, sizeof(buf));
    ASSERT_TRUE(strstr(buf, "nameserver 1.1.1.1") != NULL, "resolv contains 1.1.1.1");
    ASSERT_TRUE(strstr(buf, "nameserver 8.8.8.8") != NULL, "resolv contains 8.8.8.8");
    ASSERT_TRUE(strstr(buf, "mqvpn") != NULL, "resolv has mqvpn marker");

    /* Check backup was created with original content */
    read_file(backup_path, buf, sizeof(buf));
    ASSERT_TRUE(strstr(buf, "192.168.1.1") != NULL,
                "backup contains original nameserver");

    /* Restore */
    mqvpn_dns_restore(&dns);
    ASSERT_EQ_INT(dns.active, 0, "inactive after restore");
    ASSERT_EQ_INT(dns.lock_fd, -1, "lock fd released after restore");

    /* Check resolv.conf was restored */
    read_file(resolv_path, buf, sizeof(buf));
    ASSERT_TRUE(strstr(buf, "192.168.1.1") != NULL, "restored resolv contains original");

    unlink(resolv_path);
    unlink(backup_path);
}

/* A restore that cannot put resolv.conf back says so: the client's exit
 * code depends on it. The next successful restore clears it. */
static void
test_restore_failure_is_recorded(void)
{
    char resolv_path[] = "/tmp/test_dns_resolv_XXXXXX";
    char backup_path[] = "/tmp/test_dns_backup_XXXXXX";
    close(mkstemp(resolv_path));
    close(mkstemp(backup_path));
    unlink(backup_path);
    write_file(resolv_path, "nameserver 192.168.1.1\n");

    mqvpn_dns_t dns;
    mqvpn_dns_init(&dns);
    dns.resolv_path = resolv_path;
    dns.backup_path = backup_path;
    mqvpn_dns_add_server(&dns, "1.1.1.1");

    ASSERT_EQ_INT(mqvpn_dns_apply(&dns), 0, "apply ok");
    ASSERT_EQ_INT(dns.restore_failed, 0, "no failure before a restore");
    unlink(backup_path); /* nothing to restore from */
    mqvpn_dns_restore(&dns);
    ASSERT_EQ_INT(dns.restore_failed, 1, "failed restore recorded");

    write_file(resolv_path, "nameserver 192.168.1.1\n");
    ASSERT_EQ_INT(mqvpn_dns_apply(&dns), 0, "second apply ok");
    mqvpn_dns_restore(&dns);
    ASSERT_EQ_INT(dns.restore_failed, 0, "cleared by a restore that worked");

    /* A write that fails only when the file is closed (a full disk). */
    write_file(resolv_path, "nameserver 192.168.1.1\n");
    ASSERT_EQ_INT(mqvpn_dns_apply(&dns), 0, "third apply ok");
    dns.resolv_path = "/dev/full";
    mqvpn_dns_restore(&dns);
    ASSERT_EQ_INT(dns.restore_failed, 1, "failed write recorded");
    ASSERT_EQ_INT(access(backup_path, F_OK), 0, "backup kept after a failed write");

    unlink(resolv_path);
    unlink(backup_path);
}

static void
test_no_servers_no_apply(void)
{
    mqvpn_dns_t dns;
    mqvpn_dns_init(&dns);
    dns.resolv_path = "/tmp/test_dns_nonexistent";
    dns.backup_path = "/tmp/test_dns_backup_nonexistent";

    /* No servers added → apply should return 0 but not modify anything */
    ASSERT_EQ_INT(mqvpn_dns_apply(&dns), 0, "apply with no servers ok");
    ASSERT_EQ_INT(dns.active, 0, "not active when no servers");
}

static void
test_restore_without_apply(void)
{
    mqvpn_dns_t dns;
    mqvpn_dns_init(&dns);

    /* Restore should be a no-op when not active */
    mqvpn_dns_restore(&dns);
    ASSERT_EQ_INT(dns.active, 0, "restore no-op when not active");
}

/* Temp paths for one instance set; the backup starts out absent. */
typedef struct {
    char resolv[40];
    char backup[40];
} dns_paths_t;

static void
dns_paths_make(dns_paths_t *p, const char *original)
{
    strcpy(p->resolv, "/tmp/test_dns_resolv_XXXXXX");
    strcpy(p->backup, "/tmp/test_dns_backup_XXXXXX");
    close(mkstemp(p->resolv));
    close(mkstemp(p->backup));
    unlink(p->backup);
    write_file(p->resolv, original);
}

static void
dns_paths_remove(const dns_paths_t *p)
{
    unlink(p->resolv);
    unlink(p->backup);
}

static void
dns_on_paths(mqvpn_dns_t *dns, const dns_paths_t *p, const char *server)
{
    mqvpn_dns_init(dns);
    dns->resolv_path = p->resolv;
    dns->backup_path = p->backup;
    if (server) mqvpn_dns_add_server(dns, server);
}

/* An instance that applied its override and then died: resolv.conf holds the
 * generated file, the backup holds the original, and the kernel dropped the
 * lock with the process. */
static void
dns_apply_then_crash(const dns_paths_t *p)
{
    mqvpn_dns_t dead;
    dns_on_paths(&dead, p, "1.1.1.1");
    ASSERT_EQ_INT(mqvpn_dns_apply(&dead), 0, "apply before the crash");
    close(dead.lock_fd);
}

#define ORIGINAL_RESOLV "nameserver 192.168.1.1\n"

/* The next run after a crash must not take the dead run's generated file for
 * the original: after its own restore the user's resolv.conf is back. */
static void
test_apply_after_crash_keeps_original(void)
{
    dns_paths_t p;
    dns_paths_make(&p, ORIGINAL_RESOLV);
    dns_apply_then_crash(&p);

    mqvpn_dns_t dns;
    dns_on_paths(&dns, &p, "8.8.8.8");
    ASSERT_EQ_INT(mqvpn_dns_apply(&dns), 0, "apply after a crash");
    mqvpn_dns_restore(&dns);

    char buf[512];
    read_file(p.resolv, buf, sizeof(buf));
    ASSERT_EQ_STR(buf, ORIGINAL_RESOLV, "original back after crash + next run");
    dns_paths_remove(&p);
}

static void
test_restore_stale_after_crash(void)
{
    dns_paths_t p;
    dns_paths_make(&p, ORIGINAL_RESOLV);
    dns_apply_then_crash(&p);

    mqvpn_dns_t dns;
    dns_on_paths(&dns, &p, NULL);
    ASSERT_TRUE(mqvpn_dns_has_stale_backup(&dns), "stale backup detected");
    mqvpn_dns_restore_stale(&dns);

    char buf[512];
    read_file(p.resolv, buf, sizeof(buf));
    ASSERT_EQ_STR(buf, ORIGINAL_RESOLV, "stale restore brings the original back");
    ASSERT_EQ_INT(mqvpn_dns_has_stale_backup(&dns), 0, "backup gone after restore");
    ASSERT_EQ_INT(dns.lock_fd, -1, "stale restore leaves no lock held");
    dns_paths_remove(&p);
}

/* The backup in a directory the client may not write, as in the systemd
 * units (ProtectSystem=strict makes /etc read-only and ReadWritePaths= opens
 * only the backup file): unlinking it fails, so the restore empties it. The
 * user's file must not stay behind in it, or an empty resolv.conf later on
 * would look like a cut-off restore and get that old file back. As root the
 * unlink succeeds anyway and the backup is gone, which passes too. */
static void
test_restore_in_read_only_dir_empties_backup(void)
{
    char dir[] = "/tmp/test_dns_dir_XXXXXX";
    ASSERT_TRUE(mkdtemp(dir) != NULL, "temp dir for the backup");
    dns_paths_t p;
    dns_paths_make(&p, ORIGINAL_RESOLV);
    snprintf(p.backup, sizeof(p.backup), "%s/bak", dir);

    mqvpn_dns_t dns;
    dns_on_paths(&dns, &p, "8.8.8.8");
    ASSERT_EQ_INT(mqvpn_dns_apply(&dns), 0, "apply with the backup in the dir");
    ASSERT_TRUE(chmod(dir, 0555) == 0, "make the dir read-only");
    mqvpn_dns_restore(&dns);

    char buf[512];
    read_file(p.resolv, buf, sizeof(buf));
    ASSERT_EQ_STR(buf, ORIGINAL_RESOLV, "original back in place");
    ASSERT_EQ_INT(dns.restore_failed, 0, "restore not reported as failed");
    struct stat st;
    ASSERT_TRUE(stat(p.backup, &st) != 0 || st.st_size == 0,
                "backup removed or emptied, the original not left in it");

    /* the same after a crash, through the startup recovery */
    chmod(dir, 0755);
    dns_apply_then_crash(&p);
    chmod(dir, 0555);
    mqvpn_dns_restore_stale(&dns);
    read_file(p.resolv, buf, sizeof(buf));
    ASSERT_EQ_STR(buf, ORIGINAL_RESOLV, "stale restore brings the original back");
    ASSERT_TRUE(stat(p.backup, &st) != 0 || st.st_size == 0,
                "backup removed or emptied after the stale restore");

    chmod(dir, 0755);
    dns_paths_remove(&p);
    rmdir(dir);
}

/* A restore cut off after it truncated resolv.conf leaves an empty file and
 * the original still in the backup: the next run must restore it, with or
 * without an override of its own, and never back up the empty file. */
static void
test_restore_cut_off_is_retried(void)
{
    char buf[512];
    dns_paths_t p;
    dns_paths_make(&p, ORIGINAL_RESOLV);
    dns_apply_then_crash(&p);
    write_file(p.resolv, "");

    mqvpn_dns_t dns;
    dns_on_paths(&dns, &p, "8.8.8.8");
    ASSERT_EQ_INT(mqvpn_dns_apply(&dns), 0, "apply over a cut-off restore");
    mqvpn_dns_restore(&dns);
    read_file(p.resolv, buf, sizeof(buf));
    ASSERT_EQ_STR(buf, ORIGINAL_RESOLV, "original back after a cut-off restore + run");

    dns_apply_then_crash(&p);
    write_file(p.resolv, "");
    dns_on_paths(&dns, &p, NULL);
    mqvpn_dns_restore_stale(&dns);
    read_file(p.resolv, buf, sizeof(buf));
    ASSERT_EQ_STR(buf, ORIGINAL_RESOLV, "startup recovery retries a cut-off restore");
    dns_paths_remove(&p);
}

/* A running instance's override looks the same on disk as a crashed one's;
 * only its lock tells them apart. */
static void
test_restore_stale_leaves_live_instance(void)
{
    dns_paths_t p;
    dns_paths_make(&p, ORIGINAL_RESOLV);

    mqvpn_dns_t live, starting;
    dns_on_paths(&live, &p, "1.1.1.1");
    ASSERT_EQ_INT(mqvpn_dns_apply(&live), 0, "live instance apply");
    dns_on_paths(&starting, &p, NULL);
    mqvpn_dns_restore_stale(&starting);

    char buf[512];
    read_file(p.resolv, buf, sizeof(buf));
    ASSERT_TRUE(strstr(buf, "nameserver 1.1.1.1") != NULL,
                "live instance's resolv.conf untouched");

    mqvpn_dns_restore(&live);
    read_file(p.resolv, buf, sizeof(buf));
    ASSERT_EQ_STR(buf, ORIGINAL_RESOLV, "live instance restores the original");
    dns_paths_remove(&p);
}

/* A backup file beside a resolv.conf mqvpn did not write is not a crash
 * leftover: the systemd unit creates an empty one before every start. */
static void
test_restore_stale_ignores_foreign_backup(void)
{
    dns_paths_t p;
    dns_paths_make(&p, ORIGINAL_RESOLV);
    write_file(p.backup, "");

    mqvpn_dns_t dns;
    dns_on_paths(&dns, &p, NULL);
    mqvpn_dns_restore_stale(&dns);

    char buf[512];
    read_file(p.resolv, buf, sizeof(buf));
    ASSERT_EQ_STR(buf, ORIGINAL_RESOLV, "resolv.conf kept beside an empty backup");
    dns_paths_remove(&p);
}

static void
test_lock_contention(void)
{
    char resolv_path[] = "/tmp/test_dns_resolv3_XXXXXX";
    char backup_path[] = "/tmp/test_dns_backup3_XXXXXX";
    int fd1 = mkstemp(resolv_path);
    close(fd1);
    int fd2 = mkstemp(backup_path);
    close(fd2);
    unlink(backup_path);

    write_file(resolv_path, "nameserver 192.168.1.1\n");

    /* First instance acquires lock */
    mqvpn_dns_t dns1;
    mqvpn_dns_init(&dns1);
    dns1.resolv_path = resolv_path;
    dns1.backup_path = backup_path;
    mqvpn_dns_add_server(&dns1, "1.1.1.1");
    ASSERT_EQ_INT(mqvpn_dns_apply(&dns1), 0, "1st instance apply ok");

    /* Second instance should fail to acquire lock */
    mqvpn_dns_t dns2;
    mqvpn_dns_init(&dns2);
    dns2.resolv_path = resolv_path;
    dns2.backup_path = backup_path;
    mqvpn_dns_add_server(&dns2, "8.8.8.8");
    ASSERT_TRUE(mqvpn_dns_apply(&dns2) != 0, "2nd instance blocked by lock");
    ASSERT_EQ_INT(dns2.active, 0, "2nd instance not active");

    /* Release first instance */
    mqvpn_dns_restore(&dns1);

    /* Now second instance should succeed */
    ASSERT_EQ_INT(mqvpn_dns_apply(&dns2), 0, "2nd instance apply after release");
    mqvpn_dns_restore(&dns2);

    unlink(resolv_path);
    unlink(backup_path);
}

static void
test_apply_fopen_fail_releases_lock(void)
{
    /* apply() fails at fopen(resolv_path, "w") → lock must be released */
    char backup_path[] = "/tmp/test_dns_backup4_XXXXXX";
    int fd2 = mkstemp(backup_path);
    close(fd2);
    unlink(backup_path);

    mqvpn_dns_t dns;
    mqvpn_dns_init(&dns);
    dns.resolv_path = "/no/such/directory/resolv.conf"; /* fopen will fail */
    dns.backup_path = backup_path;
    mqvpn_dns_add_server(&dns, "1.1.1.1");

    /* apply should fail */
    ASSERT_TRUE(mqvpn_dns_apply(&dns) != 0, "apply fails on bad path");
    ASSERT_EQ_INT(dns.active, 0, "not active after failed apply");
    ASSERT_EQ_INT(dns.lock_fd, -1, "lock released after failed apply");

    /* Verify lock is actually free — a second instance should succeed in locking */
    int lfd = open(backup_path, O_RDONLY);
    if (lfd >= 0) {
        int got_lock = (flock(lfd, LOCK_EX | LOCK_NB) == 0);
        ASSERT_TRUE(got_lock, "lock is free after failed apply");
        close(lfd);
    }

    unlink(backup_path);
}

/* Without a backup of the original, apply() must leave resolv.conf alone: a
 * stop could not put the user's file back. */
static void
test_apply_needs_backup(void)
{
    /* The backup cannot be created; /dev/full can be opened but not written. */
    const char *bad_backup[] = {"/no/such/directory/backup", "/dev/full"};
    for (size_t i = 0; i < sizeof(bad_backup) / sizeof(bad_backup[0]); i++) {
        char resolv_path[] = "/tmp/test_dns_resolv_XXXXXX";
        close(mkstemp(resolv_path));
        write_file(resolv_path, ORIGINAL_RESOLV);

        mqvpn_dns_t dns;
        mqvpn_dns_init(&dns);
        dns.resolv_path = resolv_path;
        dns.backup_path = bad_backup[i];
        mqvpn_dns_add_server(&dns, "1.1.1.1");

        ASSERT_TRUE(mqvpn_dns_apply(&dns) != 0, "apply fails without a backup");
        ASSERT_EQ_INT(dns.active, 0, "not active without a backup");
        ASSERT_EQ_INT(dns.lock_fd, -1, "lock released without a backup");
        char buf[512];
        read_file(resolv_path, buf, sizeof(buf));
        ASSERT_EQ_STR(buf, ORIGINAL_RESOLV, "resolv.conf untouched without a backup");
        unlink(resolv_path);
    }
}

/* A host with no resolv.conf has nothing to save, so apply() still works. */
static void
test_apply_without_resolv_conf(void)
{
    dns_paths_t p;
    dns_paths_make(&p, "");
    unlink(p.resolv);

    mqvpn_dns_t dns;
    dns_on_paths(&dns, &p, "1.1.1.1");
    ASSERT_EQ_INT(mqvpn_dns_apply(&dns), 0, "apply ok with no resolv.conf");
    char buf[512];
    read_file(p.resolv, buf, sizeof(buf));
    ASSERT_TRUE(strstr(buf, "nameserver 1.1.1.1") != NULL, "resolv.conf written");
    mqvpn_dns_restore(&dns);
    dns_paths_remove(&p);
}

static void
test_restore_fail_releases_lock(void)
{
    /* restore() fails at copy_file() → lock must still be released */
    char resolv_path[] = "/tmp/test_dns_resolv5_XXXXXX";
    char backup_path[] = "/tmp/test_dns_backup5_XXXXXX";
    int fd1 = mkstemp(resolv_path);
    close(fd1);
    int fd2 = mkstemp(backup_path);
    close(fd2);
    unlink(backup_path);

    write_file(resolv_path, "nameserver 192.168.1.1\n");

    mqvpn_dns_t dns;
    mqvpn_dns_init(&dns);
    dns.resolv_path = resolv_path;
    dns.backup_path = backup_path;
    mqvpn_dns_add_server(&dns, "1.1.1.1");

    /* Apply succeeds */
    ASSERT_EQ_INT(mqvpn_dns_apply(&dns), 0, "apply ok before restore fail test");
    ASSERT_TRUE(dns.lock_fd >= 0, "lock held after apply");

    /* Delete backup to make restore's copy_file() fail */
    unlink(backup_path);

    /* Restore should fail but still release lock */
    mqvpn_dns_restore(&dns);
    ASSERT_EQ_INT(dns.active, 0, "not active after failed restore");
    ASSERT_EQ_INT(dns.lock_fd, -1, "lock released after failed restore");

    unlink(resolv_path);
}

static void
test_double_apply(void)
{
    /* apply() twice without restore → second should fail (lock held) */
    char resolv_path[] = "/tmp/test_dns_resolv6_XXXXXX";
    char backup_path[] = "/tmp/test_dns_backup6_XXXXXX";
    int fd1 = mkstemp(resolv_path);
    close(fd1);
    int fd2 = mkstemp(backup_path);
    close(fd2);
    unlink(backup_path);

    write_file(resolv_path, "nameserver 192.168.1.1\n");

    mqvpn_dns_t dns;
    mqvpn_dns_init(&dns);
    dns.resolv_path = resolv_path;
    dns.backup_path = backup_path;
    mqvpn_dns_add_server(&dns, "1.1.1.1");

    /* First apply succeeds */
    ASSERT_EQ_INT(mqvpn_dns_apply(&dns), 0, "1st apply ok");
    ASSERT_EQ_INT(dns.active, 1, "active after 1st apply");

    /* Second apply on a NEW dns instance should fail due to lock */
    mqvpn_dns_t dns2;
    mqvpn_dns_init(&dns2);
    dns2.resolv_path = resolv_path;
    dns2.backup_path = backup_path;
    mqvpn_dns_add_server(&dns2, "8.8.8.8");

    ASSERT_TRUE(mqvpn_dns_apply(&dns2) != 0, "2nd apply fails (lock held)");
    ASSERT_EQ_INT(dns2.active, 0, "2nd instance not active");

    /* Clean up */
    mqvpn_dns_restore(&dns);

    unlink(resolv_path);
    unlink(backup_path);
}

static void
test_long_server_address(void)
{
    mqvpn_dns_t dns;
    mqvpn_dns_init(&dns);

    /* Address near the 64-byte buffer limit */
    char long_addr[70];
    memset(long_addr, 'x', 63);
    long_addr[63] = '\0';

    ASSERT_EQ_INT(mqvpn_dns_add_server(&dns, long_addr), 0, "long address accepted");
    /* Should be truncated to fit buffer */
    ASSERT_TRUE(strlen(dns.servers[0]) <= 63, "long address fits in buffer");
}

static void
test_no_stale_backup(void)
{
    mqvpn_dns_t dns;
    mqvpn_dns_init(&dns);
    dns.backup_path = "/tmp/test_dns_nonexistent_backup_xyz";

    ASSERT_EQ_INT(mqvpn_dns_has_stale_backup(&dns), 0,
                  "no stale backup when file missing");
}

static void
test_restore_stale_noop(void)
{
    /* restore_stale when no backup exists → no-op */
    mqvpn_dns_t dns;
    mqvpn_dns_init(&dns);
    dns.backup_path = "/tmp/test_dns_nonexistent_backup_xyz";
    dns.resolv_path = "/tmp/test_dns_nonexistent_resolv_xyz";

    /* Should not crash */
    mqvpn_dns_restore_stale(&dns);
    ASSERT_EQ_INT(dns.active, 0, "restore_stale noop when no backup");
}

static void
test_apply_creates_marker(void)
{
    /* Verify the generated resolv.conf has the mqvpn marker comment */
    char resolv_path[] = "/tmp/test_dns_resolv7_XXXXXX";
    char backup_path[] = "/tmp/test_dns_backup7_XXXXXX";
    int fd1 = mkstemp(resolv_path);
    close(fd1);
    int fd2 = mkstemp(backup_path);
    close(fd2);
    unlink(backup_path);

    write_file(resolv_path, "nameserver 192.168.1.1\n");

    mqvpn_dns_t dns;
    mqvpn_dns_init(&dns);
    dns.resolv_path = resolv_path;
    dns.backup_path = backup_path;
    mqvpn_dns_add_server(&dns, "1.1.1.1");
    mqvpn_dns_add_server(&dns, "8.8.8.8");
    mqvpn_dns_add_server(&dns, "9.9.9.9");

    ASSERT_EQ_INT(mqvpn_dns_apply(&dns), 0, "apply for marker test");

    char buf[1024];
    read_file(resolv_path, buf, sizeof(buf));

    /* Should have all 3 nameservers */
    ASSERT_TRUE(strstr(buf, "nameserver 1.1.1.1") != NULL, "has 1.1.1.1");
    ASSERT_TRUE(strstr(buf, "nameserver 8.8.8.8") != NULL, "has 8.8.8.8");
    ASSERT_TRUE(strstr(buf, "nameserver 9.9.9.9") != NULL, "has 9.9.9.9");

    /* Should NOT have the original nameserver */
    ASSERT_TRUE(strstr(buf, "192.168.1.1") == NULL, "original nameserver removed");

    /* Backup has original */
    read_file(backup_path, buf, sizeof(buf));
    ASSERT_TRUE(strstr(buf, "192.168.1.1") != NULL, "backup has original");

    mqvpn_dns_restore(&dns);
    unlink(resolv_path);
    unlink(backup_path);
}

static void
test_init_defaults(void)
{
    mqvpn_dns_t dns;
    mqvpn_dns_init(&dns);

    ASSERT_EQ_INT(dns.lock_fd, -1, "init lock_fd is -1");
    ASSERT_TRUE(strcmp(dns.resolv_path, "/etc/resolv.conf") == 0,
                "init default resolv_path");
    ASSERT_TRUE(strcmp(dns.backup_path, "/etc/resolv.conf.mqvpn.bak") == 0,
                "init default backup_path");
}

static void
test_add_server_content(void)
{
    mqvpn_dns_t dns;
    mqvpn_dns_init(&dns);

    mqvpn_dns_add_server(&dns, "1.1.1.1");
    mqvpn_dns_add_server(&dns, "8.8.8.8");
    mqvpn_dns_add_server(&dns, "9.9.9.9");
    mqvpn_dns_add_server(&dns, "208.67.222.222");

    ASSERT_EQ_INT(dns.n_servers, 4, "4 servers added");
    ASSERT_TRUE(strcmp(dns.servers[0], "1.1.1.1") == 0, "server[0]");
    ASSERT_TRUE(strcmp(dns.servers[1], "8.8.8.8") == 0, "server[1]");
    ASSERT_TRUE(strcmp(dns.servers[2], "9.9.9.9") == 0, "server[2]");
    ASSERT_TRUE(strcmp(dns.servers[3], "208.67.222.222") == 0, "server[3]");
}

/* ================================================================
 *  mqvpn_server_resolve() tests
 * ================================================================ */

/* the first address only, port 0 */
static int
resolve1(const char *host, struct sockaddr_storage *out, socklen_t *out_len)
{
    return mqvpn_server_resolve(host, 0, out, out_len, 1, NULL) < 0 ? -1 : 0;
}

static void
test_resolve_sets_port_on_every_address(void)
{
    struct sockaddr_storage out[MQVPN_SERVER_ADDRS_MAX];
    socklen_t len[MQVPN_SERVER_ADDRS_MAX];

    ASSERT_EQ_INT(mqvpn_server_resolve("1.2.3.4", 443, out, len, 1, NULL), 1,
                  "one address for an IPv4 literal");
    ASSERT_EQ_INT(ntohs(((struct sockaddr_in *)&out[0])->sin_port), 443, "IPv4 port");

    ASSERT_EQ_INT(
        mqvpn_server_resolve("::1", 8443, out, len, MQVPN_SERVER_ADDRS_MAX, NULL), 1,
        "one address for an IPv6 literal");
    ASSERT_EQ_INT(ntohs(((struct sockaddr_in6 *)&out[0])->sin6_port), 8443, "IPv6 port");

    /* localhost has one or two addresses, depending on the hosts file */
    int n =
        mqvpn_server_resolve("localhost", 443, out, len, MQVPN_SERVER_ADDRS_MAX, NULL);
    ASSERT_TRUE(n >= 1 && n <= MQVPN_SERVER_ADDRS_MAX, "localhost address count");
    for (int i = 0; i < n; i++) {
        uint16_t port = out[i].ss_family == AF_INET
                            ? ((struct sockaddr_in *)&out[i])->sin_port
                            : ((struct sockaddr_in6 *)&out[i])->sin6_port;
        ASSERT_EQ_INT(ntohs(port), 443, "port on each localhost address");
    }
}

/* Every IPv4 and IPv6 entry of the resolver's list, in its order, cut at max. */
static void
test_resolve_keeps_resolver_order_up_to_max(void)
{
    struct sockaddr_in a4[2];
    struct sockaddr_in6 a6;
    struct sockaddr other;
    memset(a4, 0, sizeof(a4));
    memset(&a6, 0, sizeof(a6));
    memset(&other, 0, sizeof(other));
    a4[0].sin_family = a4[1].sin_family = AF_INET;
    a4[0].sin_addr.s_addr = htonl(0xc0000201);
    a4[1].sin_addr.s_addr = htonl(0xc0000202);
    a6.sin6_family = AF_INET6;
    a6.sin6_addr.s6_addr[15] = 1;
    other.sa_family = AF_UNIX;

    /* 192.0.2.1, (not an IP address), ::1, 192.0.2.2 */
    struct addrinfo ai[4];
    memset(ai, 0, sizeof(ai));
    ai[0].ai_family = AF_INET;
    ai[0].ai_addr = (struct sockaddr *)&a4[0];
    ai[0].ai_addrlen = sizeof(a4[0]);
    ai[1].ai_family = AF_UNIX;
    ai[1].ai_addr = &other;
    ai[1].ai_addrlen = sizeof(other);
    ai[2].ai_family = AF_INET6;
    ai[2].ai_addr = (struct sockaddr *)&a6;
    ai[2].ai_addrlen = sizeof(a6);
    ai[3].ai_family = AF_INET;
    ai[3].ai_addr = (struct sockaddr *)&a4[1];
    ai[3].ai_addrlen = sizeof(a4[1]);
    for (int i = 0; i < 3; i++)
        ai[i].ai_next = &ai[i + 1];

    struct sockaddr_storage out[4];
    socklen_t len[4];
    ASSERT_EQ_INT(mqvpn_server_addrs_from_addrinfo(ai, out, len, 4), 3,
                  "three IP entries");
    ASSERT_TRUE(memcmp(&out[0], &a4[0], sizeof(a4[0])) == 0, "first stays first");
    ASSERT_TRUE(memcmp(&out[1], &a6, sizeof(a6)) == 0, "second after the skipped one");
    ASSERT_TRUE(memcmp(&out[2], &a4[1], sizeof(a4[1])) == 0, "third stays last");
    ASSERT_EQ_INT((int)len[0], (int)sizeof(a4[0]), "IPv4 length");
    ASSERT_EQ_INT((int)len[1], (int)sizeof(a6), "IPv6 length");

    memset(out, 0, sizeof(out));
    ASSERT_EQ_INT(mqvpn_server_addrs_from_addrinfo(ai, out, len, 2), 2, "cut at max");
    ASSERT_EQ_INT(out[2].ss_family, 0, "nothing written past max");
    ASSERT_EQ_INT(mqvpn_server_addrs_from_addrinfo(NULL, out, len, 4), 0, "empty list");
}

static void
test_resolve_reports_gai_error(void)
{
    struct sockaddr_storage out;
    socklen_t len = 0;
    int gai = 0;

    ASSERT_EQ_INT(mqvpn_server_resolve("nonexistent.invalid", 443, &out, &len, 1, &gai),
                  -1, "unknown name fails");
    ASSERT_TRUE(gai != 0, "getaddrinfo error reported");

    gai = 1;
    ASSERT_EQ_INT(mqvpn_server_resolve("", 443, &out, &len, 1, &gai), -1,
                  "empty name fails");
    ASSERT_EQ_INT(gai, 0, "no getaddrinfo error for an empty name");

    ASSERT_EQ_INT(mqvpn_server_resolve("1.2.3.4", 443, &out, &len, 0, NULL), -1,
                  "no room fails");

    /* glibc answers "*" with a service as if no name was given */
    ASSERT_EQ_INT(mqvpn_server_resolve("*", 443, &out, &len, 1, &gai), -1,
                  "the name * is not the loopback address");
}

static void
test_resolve_ipv4_literal(void)
{
    struct sockaddr_storage out;
    socklen_t out_len = 0;
    memset(&out, 0, sizeof(out));

    ASSERT_EQ_INT(resolve1("1.2.3.4", &out, &out_len), 0, "resolve IPv4 literal");
    ASSERT_EQ_INT(out.ss_family, AF_INET, "family is AF_INET");
    ASSERT_EQ_INT((int)out_len, (int)sizeof(struct sockaddr_in), "addrlen correct");

    struct sockaddr_in *sin = (struct sockaddr_in *)&out;
    char buf[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf));
    ASSERT_EQ_STR(buf, "1.2.3.4", "resolved address");
}

static void
test_resolve_localhost(void)
{
    struct sockaddr_storage out;
    socklen_t out_len = 0;
    memset(&out, 0, sizeof(out));

    ASSERT_EQ_INT(resolve1("localhost", &out, &out_len), 0, "resolve localhost");
    /* May resolve to IPv4 or IPv6 depending on system config */
    ASSERT_TRUE(out.ss_family == AF_INET || out.ss_family == AF_INET6,
                "localhost resolves to IPv4 or IPv6");
}

static void
test_resolve_invalid(void)
{
    struct sockaddr_storage out;
    socklen_t out_len = 0;
    memset(&out, 0, sizeof(out));

    ASSERT_TRUE(resolve1("nonexistent.invalid", &out, &out_len) != 0,
                "resolve invalid hostname fails");
}

static void
test_resolve_empty(void)
{
    struct sockaddr_storage out;
    socklen_t out_len = 0;
    memset(&out, 0, sizeof(out));

    ASSERT_TRUE(resolve1("", &out, &out_len) != 0, "resolve empty string fails");
}

static void
test_resolve_null(void)
{
    struct sockaddr_storage out;
    socklen_t out_len = 0;
    memset(&out, 0, sizeof(out));

    ASSERT_TRUE(resolve1(NULL, &out, &out_len) != 0, "resolve NULL fails");
}

static void
test_resolve_ipv6_literal(void)
{
    struct sockaddr_storage out;
    socklen_t out_len = 0;
    memset(&out, 0, sizeof(out));

    ASSERT_EQ_INT(resolve1("::1", &out, &out_len), 0, "resolve IPv6 literal");
    ASSERT_EQ_INT(out.ss_family, AF_INET6, "family is AF_INET6");
    ASSERT_EQ_INT((int)out_len, (int)sizeof(struct sockaddr_in6), "addrlen correct");

    struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&out;
    char buf[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf));
    ASSERT_EQ_STR(buf, "::1", "resolved address");
}

static void
test_resolve_ipv4_preserved(void)
{
    struct sockaddr_storage out;
    socklen_t out_len = 0;
    memset(&out, 0, sizeof(out));

    ASSERT_EQ_INT(resolve1("10.0.0.1", &out, &out_len), 0, "resolve IPv4 still works");
    ASSERT_EQ_INT(out.ss_family, AF_INET, "IPv4 family preserved");
    ASSERT_EQ_INT((int)out_len, (int)sizeof(struct sockaddr_in), "addrlen correct");
}

/* Test helper functions */
static void
test_sa_ntop(void)
{
    struct sockaddr_storage ss;
    socklen_t len;
    char buf[INET6_ADDRSTRLEN];

    /* IPv4 */
    resolve1("192.168.1.1", &ss, &len);
    ASSERT_TRUE(mqvpn_sa_ntop(&ss, buf, sizeof(buf)) != NULL,
                "ntop returns non-NULL for IPv4");
    ASSERT_EQ_STR(buf, "192.168.1.1", "ntop IPv4");

    /* IPv6 */
    resolve1("::1", &ss, &len);
    ASSERT_TRUE(mqvpn_sa_ntop(&ss, buf, sizeof(buf)) != NULL,
                "ntop returns non-NULL for IPv6");
    ASSERT_EQ_STR(buf, "::1", "ntop IPv6");
}

static void
test_sa_host_prefix(void)
{
    struct sockaddr_storage ss;
    socklen_t len;

    resolve1("1.2.3.4", &ss, &len);
    ASSERT_EQ_INT(mqvpn_sa_host_prefix(&ss), 32, "IPv4 host prefix");

    resolve1("::1", &ss, &len);
    ASSERT_EQ_INT(mqvpn_sa_host_prefix(&ss), 128, "IPv6 host prefix");
}

int
main(void)
{
    test_init();
    test_add_server();
    test_add_server_max();
    test_apply_and_restore();
    test_no_servers_no_apply();
    test_restore_without_apply();
    test_apply_after_crash_keeps_original();
    test_restore_stale_after_crash();
    test_restore_cut_off_is_retried();
    test_restore_stale_leaves_live_instance();
    test_restore_stale_ignores_foreign_backup();
    test_lock_contention();
    test_apply_fopen_fail_releases_lock();
    test_apply_needs_backup();
    test_apply_without_resolv_conf();
    test_restore_fail_releases_lock();
    test_double_apply();
    test_long_server_address();
    test_restore_failure_is_recorded();
    test_no_stale_backup();
    test_restore_in_read_only_dir_empties_backup();
    test_restore_stale_noop();
    test_apply_creates_marker();
    test_init_defaults();
    test_add_server_content();

    /* server_resolve tests */
    test_resolve_sets_port_on_every_address();
    test_resolve_keeps_resolver_order_up_to_max();
    test_resolve_reports_gai_error();
    test_resolve_ipv4_literal();
    test_resolve_localhost();
    test_resolve_invalid();
    test_resolve_empty();
    test_resolve_null();
    test_resolve_ipv6_literal();
    test_resolve_ipv4_preserved();

    /* sockaddr helper tests */
    test_sa_ntop();
    test_sa_host_prefix();

    printf("\n=== test_dns: %d passed, %d failed ===\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
