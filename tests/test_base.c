/* test_base.c -- manifests as streams, both ways, whole and damaged; the
 * incremental base built on them; and the change-detection policy
 * (amisnap_entry_unchanged) from implementation-plan.md's "Decisions since
 * the proposal": the archive bit as corroboration only, never sole
 * evidence. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "backend_dir.h"
#include "base.h"
#include "repo.h"
#include "test.h"

#define BASEDIR "build/test-base"

static void put_entry(amisnap_repo_writer *rw, const char *path, int type, unsigned tag)
{
    amisnap_entry_meta e;
    amisnap_content_ref ref;

    memset(&e, 0, sizeof(e));
    e.path = (const uint8_t *)path;
    e.path_len = strlen(path);
    e.type = (uint8_t)type;
    e.date_days = tag;
    if (type == AMISNAP_ETYPE_FILE) {
        memset(ref.hash, (int)(tag & 0xFF), 32);
        ref.size = 42;
        e.has_size = 1; e.size = 42;
        e.content = &ref; e.content_count = 1;
    }
    TEST_CHECK(amisnap_repo_writer_entry(rw, &e) == AMISNAP_OK);
}

static void start(amisnap_repo_writer *rw, amisnap_backend *be, const amisnap_repo_subkeys *sk,
                  uint32_t days, uint8_t order)
{
    amisnap_snap_meta snap;
    amisnap_volume_meta vol;

    amisnap_repo_writer_init(rw, be, sk);
    amisnap_repo_writer_set_salt(rw, (const uint8_t *)"0123456789abcdef");
    memset(&snap, 0, sizeof(snap));
    snap.created_days = days;
    snap.order = order;
    TEST_CHECK(amisnap_repo_writer_snap(rw, &snap) == AMISNAP_OK);
    memset(&vol, 0, sizeof(vol));
    vol.vol_root = (const uint8_t *)"Work:"; vol.vol_root_len = 5;
    TEST_CHECK(amisnap_repo_writer_volume(rw, &vol) == AMISNAP_OK);
}

static void bulk_snapshot(amisnap_backend *be, const amisnap_repo_subkeys *sk, int files,
                          char snapid[17])
{
    amisnap_repo_writer rw;
    char path[40];
    int i;

    start(&rw, be, sk, 1, AMISNAP_ORDER_TREE);
    put_entry(&rw, "", AMISNAP_ETYPE_DIR, 0);
    for (i = 0; i < files; i++) {
        snprintf(path, sizeof(path), "file%06d", i);
        put_entry(&rw, path, AMISNAP_ETYPE_FILE, (unsigned)i);
    }
    TEST_CHECK(amisnap_repo_writer_volume_end(&rw, 10, 0, NULL) == AMISNAP_OK);
    TEST_CHECK(amisnap_repo_writer_finish(&rw, snapid) == AMISNAP_OK);
    amisnap_repo_writer_free(&rw);
}

static int count_entry(void *user, const amisnap_entry_meta *e)
{
    int *n = (int *)user;
    char want[40];

    snprintf(want, sizeof(want), "file%06d", *n - 1);
    if (*n > 0)
        TEST_CHECK(e->path_len == 10 && memcmp(e->path, want, 10) == 0 && e->content_count == 1 &&
                   e->content[0].hash[31] == ((*n - 1) & 0xFF));
    (*n)++;
    return 0;
}

/* What the streaming writer wrote, read back both ways. `wait` 0 is the
 * network backends' way out, collected and sent at the end. */
static void roundtrip(const amisnap_repo_subkeys *sk, int files, int wait)
{
    amisnap_backend be;
    amisnap_backend_ops ops;
    amisnap_manifest_visitor v;
    amisnap_buf raw, plain;
    char snapid[17], key[40];
    int n = 0;

    TEST_CHECK(system("rm -rf " BASEDIR) == 0);
    TEST_CHECK(amisnap_backend_dir_open(BASEDIR, &be) == AMISNAP_OK);
    ops = *be.ops;
    ops.put_may_wait = wait;
    be.ops = &ops;
    bulk_snapshot(&be, sk, files, snapid);

    memset(&v, 0, sizeof(v));
    v.user = &n;
    v.on_entry = count_entry;
    TEST_CHECK(amisnap_repo_manifest_visit(&be, sk, snapid, &v) == AMISNAP_OK);
    TEST_CHECK(n == files + 1);

    snprintf(key, sizeof(key), "snapshots/%s.mf", snapid);
    TEST_CHECK(amisnap_backend_get(&be, key, &raw) == AMISNAP_OK);
    TEST_CHECK(amisnap_repo_open_manifest(sk, snapid, raw.data, raw.len, &plain) == AMISNAP_OK);
    n = 0;
    TEST_CHECK(amisnap_manifest_decode(plain.data, plain.len, &v) == AMISNAP_OK);
    TEST_CHECK(n == files + 1);
    amisnap_buf_free(&raw);
    amisnap_buf_free(&plain);
    TEST_CHECK(amisnap_repo_manifest_visit(&be, sk, "ffffffffffffffff", &v) == AMISNAP_ERR_NOT_FOUND);
    amisnap_backend_close(&be);
}

/* No damaged manifest may ever read as sound: every truncation, every byte
 * changed, something added, and another snapshot's in its place. */
static void damage(const amisnap_repo_subkeys *sk, int files, size_t step)
{
    amisnap_backend be;
    amisnap_manifest_visitor v;
    amisnap_buf raw, more;
    char snapid[17], key[40];
    size_t i, bad = 0;

    TEST_CHECK(system("rm -rf " BASEDIR) == 0);
    TEST_CHECK(amisnap_backend_dir_open(BASEDIR, &be) == AMISNAP_OK);
    bulk_snapshot(&be, sk, files, snapid);
    snprintf(key, sizeof(key), "snapshots/%s.mf", snapid);
    TEST_CHECK(amisnap_backend_get(&be, key, &raw) == AMISNAP_OK);
    memset(&v, 0, sizeof(v));
    for (i = 0; i < raw.len; i += step) {
        TEST_CHECK(amisnap_backend_put(&be, key, raw.data, i) == AMISNAP_OK);
        if (amisnap_repo_manifest_visit(&be, sk, snapid, &v) >= 0) bad++;
        /* Not covered: END_SNAPID in a plain manifest, and the header flag
         * bits that readers are to ignore. */
        if (sk ? i == 6 : i + 16 >= raw.len) continue;
        raw.data[i] ^= 0x41;
        TEST_CHECK(amisnap_backend_put(&be, key, raw.data, raw.len) == AMISNAP_OK);
        if (amisnap_repo_manifest_visit(&be, sk, snapid, &v) >= 0) bad++;
        raw.data[i] ^= 0x41;
    }
    TEST_CHECK(bad == 0);
    amisnap_buf_init(&more);
    TEST_CHECK(amisnap_buf_bytes(&more, raw.data, raw.len) == AMISNAP_OK);
    TEST_CHECK(amisnap_buf_bytes(&more, "\0\0\0\0\0\0", 6) == AMISNAP_OK);
    TEST_CHECK(amisnap_backend_put(&be, key, more.data, more.len) == AMISNAP_OK);
    TEST_CHECK(amisnap_repo_manifest_visit(&be, sk, snapid, &v) < 0);
    if (sk) {
        TEST_CHECK(amisnap_backend_put(&be, "snapshots/ffffffffffffffff.mf", raw.data, raw.len) == AMISNAP_OK);
        TEST_CHECK(amisnap_repo_manifest_visit(&be, sk, "ffffffffffffffff", &v) == AMISNAP_ERR_MALFORMED);
    }
    TEST_CHECK(amisnap_backend_put(&be, key, raw.data, raw.len) == AMISNAP_OK);
    TEST_CHECK(amisnap_repo_manifest_visit(&be, sk, snapid, &v) == AMISNAP_OK);
    TEST_CHECK(amisnap_repo_manifest_visit(&be, sk ? NULL : (const amisnap_repo_subkeys *)&v, snapid, &v)
               == AMISNAP_ERR_MISSING_FIELD); /* plain where encrypted is due, and the reverse */
    amisnap_buf_free(&more);
    amisnap_buf_free(&raw);
    amisnap_backend_close(&be);
}

static int found(amisnap_base *b, const char *path)
{
    const amisnap_entry_meta *e = amisnap_base_find(b, (const uint8_t *)path, strlen(path));

    if (e) TEST_CHECK(e->path_len == strlen(path) && memcmp(e->path, path, e->path_len) == 0);
    return e != NULL;
}

/* How many entries next_below() yields, each checked to be below `dir`. */
static int below(amisnap_base *b, const char *dir)
{
    const amisnap_entry_meta *e;
    size_t len = strlen(dir);
    int n = 0;

    while ((e = amisnap_base_next_below(b, (const uint8_t *)dir, len)) != NULL) {
        TEST_CHECK(e->path_len > len && (len == 0 || e->path[len] == '/'));
        n++;
    }
    return n;
}

static void cursor_tests(void)
{
    /* names chosen to sort awkwardly around '/' */
    static const char *const paths[] = { "", "Sub", "Sub/a", "Sub/b", "Sub/b/c", "Sub-2", "Sub-2/x",
                                         "Sub.info", "Zed" };
    amisnap_backend be;
    amisnap_repo_writer rw;
    amisnap_base b;
    char sorted[17], unsorted[17], liar[17];
    size_t i, n = sizeof(paths) / sizeof(paths[0]);

    TEST_CHECK(system("rm -rf " BASEDIR) == 0);
    TEST_CHECK(amisnap_backend_dir_open(BASEDIR, &be) == AMISNAP_OK);
    start(&rw, &be, NULL, 1, AMISNAP_ORDER_TREE);
    for (i = 0; i < n; i++)
        put_entry(&rw, paths[i], strchr("ab.xcZ", paths[i][0] ? paths[i][strlen(paths[i]) - 1] : 'q')
                                 ? AMISNAP_ETYPE_FILE : AMISNAP_ETYPE_DIR, (unsigned)i);
    TEST_CHECK(amisnap_repo_writer_finish(&rw, sorted) == AMISNAP_OK);
    amisnap_repo_writer_free(&rw);
    start(&rw, &be, NULL, 2, AMISNAP_ORDER_NONE);
    TEST_CHECK(amisnap_repo_writer_finish(&rw, unsorted) == AMISNAP_OK);
    amisnap_repo_writer_free(&rw);
    start(&rw, &be, NULL, 3, AMISNAP_ORDER_TREE); /* declares an order it isn't in */
    put_entry(&rw, "b", AMISNAP_ETYPE_FILE, 1);
    put_entry(&rw, "a", AMISNAP_ETYPE_FILE, 2);
    TEST_CHECK(amisnap_repo_writer_finish(&rw, liar) == AMISNAP_OK);
    amisnap_repo_writer_free(&rw);

    /* every entry, then none of several absent ones in between */
    TEST_CHECK(amisnap_base_open(&b, &be, NULL, sorted, "work:") == AMISNAP_OK);
    for (i = 0; i < n; i++) {
        TEST_CHECK(found(&b, paths[i]));
        TEST_CHECK(found(&b, paths[i])); /* asking again is fine */
    }
    TEST_CHECK(!found(&b, "Zed2"));
    TEST_CHECK(amisnap_base_finish(&b) == AMISNAP_OK);
    amisnap_base_close(&b);

    TEST_CHECK(amisnap_base_open(&b, &be, NULL, sorted, "Work:") == AMISNAP_OK);
    TEST_CHECK(!found(&b, "A") && !found(&b, "Sub/a/x") && found(&b, "Sub/b") && !found(&b, "Sub-1"));
    TEST_CHECK(found(&b, "Sub.info"));
    TEST_CHECK(amisnap_base_finish(&b) == AMISNAP_OK);
    amisnap_base_close(&b);

    /* directories that can't be read, with and without a lookup before */
    TEST_CHECK(amisnap_base_open(&b, &be, NULL, sorted, "Work:") == AMISNAP_OK);
    TEST_CHECK(below(&b, "Sub") == 3);
    TEST_CHECK(below(&b, "Sub-1") == 0);
    TEST_CHECK(below(&b, "Sub-2") == 1);
    TEST_CHECK(found(&b, "Sub.info") && found(&b, "Zed"));
    TEST_CHECK(amisnap_base_finish(&b) == AMISNAP_OK);
    amisnap_base_close(&b);
    TEST_CHECK(amisnap_base_open(&b, &be, NULL, sorted, "Work:") == AMISNAP_OK);
    TEST_CHECK(found(&b, "Sub/a") && below(&b, "Sub/b") == 1 && below(&b, "Sub.info") == 0);
    TEST_CHECK(found(&b, "Zed") && below(&b, "Zed") == 0);
    amisnap_base_close(&b);
    TEST_CHECK(amisnap_base_open(&b, &be, NULL, sorted, "Work:") == AMISNAP_OK);
    TEST_CHECK(below(&b, "") == (int)n - 1);
    amisnap_base_close(&b);

    TEST_CHECK(amisnap_base_open(&b, &be, NULL, sorted, "Other:") == AMISNAP_BASE_OTHER_SOURCE);
    TEST_CHECK(amisnap_base_open(&b, &be, NULL, unsorted, "Work:") == AMISNAP_BASE_UNSORTED);
    TEST_CHECK(amisnap_base_open(&b, &be, NULL, "ffffffffffffffff", "Work:") == AMISNAP_ERR_NOT_FOUND);
    TEST_CHECK(amisnap_base_open(&b, &be, NULL, liar, "Work:") == AMISNAP_OK);
    TEST_CHECK(!found(&b, "c") && b.error == AMISNAP_ERR_MALFORMED);
    TEST_CHECK(amisnap_base_finish(&b) == AMISNAP_ERR_MALFORMED);
    amisnap_base_close(&b);
    amisnap_backend_close(&be);
}

/* Damage beyond what was looked up must still be found by finish(). */
static void late_damage_test(const amisnap_repo_subkeys *sk)
{
    amisnap_backend be;
    amisnap_base b;
    amisnap_buf raw;
    char snapid[17], key[40];

    TEST_CHECK(system("rm -rf " BASEDIR) == 0);
    TEST_CHECK(amisnap_backend_dir_open(BASEDIR, &be) == AMISNAP_OK);
    bulk_snapshot(&be, sk, 2000, snapid);
    snprintf(key, sizeof(key), "snapshots/%s.mf", snapid);
    TEST_CHECK(amisnap_backend_get(&be, key, &raw) == AMISNAP_OK);
    raw.data[raw.len - 40] ^= 1; /* in END_HASH, or the last block */
    TEST_CHECK(amisnap_backend_put(&be, key, raw.data, raw.len) == AMISNAP_OK);
    amisnap_buf_free(&raw);
    TEST_CHECK(amisnap_base_open(&b, &be, sk, snapid, "Work:") == AMISNAP_OK);
    TEST_CHECK(found(&b, "file000003") && b.error == AMISNAP_OK);
    TEST_CHECK(amisnap_base_finish(&b) < 0);
    amisnap_base_close(&b);
    amisnap_backend_close(&be);
}

void run_base_tests(void)
{
    static const int counts[] = { 0, 1, 239, 240, 241, 1000, 5000 };
    amisnap_repo_subkeys sk;
    uint8_t key[32];
    amisnap_entry_meta last, cur;
    size_t i;

    memset(key, 0x33, sizeof(key));
    amisnap_repo_derive_subkeys(key, &sk);
    for (i = 0; i < sizeof(counts) / sizeof(counts[0]); i++) {
        roundtrip(NULL, counts[i], (int)(i & 1));
        roundtrip(&sk, counts[i], (int)(i & 1));
        roundtrip(&sk, counts[i], (int)(~i & 1));
    }
    damage(NULL, 3, 1);
    damage(&sk, 3, 1);
    damage(NULL, 2000, 4999);
    damage(&sk, 2000, 4999);
    cursor_tests();
    late_damage_test(NULL);
    late_damage_test(&sk);

    /* --- amisnap_entry_unchanged --- */

    /* No prior entry at all: always "examine". */
    memset(&cur, 0, sizeof(cur));
    cur.type = AMISNAP_ETYPE_FILE;
    cur.prot = AMISNAP_FIBF_ARCHIVE;
    TEST_CHECK(amisnap_entry_unchanged(NULL, &cur) == 0);

    /* Baseline: identical file, archive bit set -- skip. */
    memset(&last, 0, sizeof(last));
    last.type = AMISNAP_ETYPE_FILE;
    last.prot = 0; /* archive bit clear in the stored record -- irrelevant, see below */
    last.date_days = 100; last.date_mins = 2; last.date_ticks = 3;
    last.has_size = 1; last.size = 1000;

    cur = last;
    cur.prot = AMISNAP_FIBF_ARCHIVE; /* only the live archive bit differs, and it's SET */
    TEST_CHECK(amisnap_entry_unchanged(&last, &cur) == 1);

    /* The archive bit is genuinely not compared against `last` -- a
     * stored record that already had it set behaves identically. */
    last.prot = AMISNAP_FIBF_ARCHIVE;
    TEST_CHECK(amisnap_entry_unchanged(&last, &cur) == 1);
    last.prot = 0;

    /* Archive bit currently CLEAR: examine, even though every other
     * field is identical -- this is the one condition that overrides
     * an otherwise-perfect metadata match (the whole point of the
     * policy: a rewrite-then-restore-datestamp trick still clears the
     * bit). */
    cur.prot = 0;
    TEST_CHECK(amisnap_entry_unchanged(&last, &cur) == 0);
    cur.prot = AMISNAP_FIBF_ARCHIVE;

    /* Type changed: examine. */
    {
        amisnap_entry_meta c2 = cur;
        c2.type = AMISNAP_ETYPE_DIR;
        TEST_CHECK(amisnap_entry_unchanged(&last, &c2) == 0);
    }

    /* A non-archive protection bit differs (e.g. write-protect
     * toggled): examine. */
    {
        amisnap_entry_meta c2 = cur;
        c2.prot |= 0x02u; /* FIBF_WRITE-ish bit, anything other than the archive bit */
        TEST_CHECK(amisnap_entry_unchanged(&last, &c2) == 0);
    }

    /* Datestamp differs (any of the three fields): examine. */
    { amisnap_entry_meta c2 = cur; c2.date_days++; TEST_CHECK(amisnap_entry_unchanged(&last, &c2) == 0); }
    { amisnap_entry_meta c2 = cur; c2.date_mins++; TEST_CHECK(amisnap_entry_unchanged(&last, &c2) == 0); }
    { amisnap_entry_meta c2 = cur; c2.date_ticks++; TEST_CHECK(amisnap_entry_unchanged(&last, &c2) == 0); }

    /* Size differs: examine. */
    { amisnap_entry_meta c2 = cur; c2.size++; TEST_CHECK(amisnap_entry_unchanged(&last, &c2) == 0); }

    /* Comment: absent-vs-present, and content, both matter. */
    {
        amisnap_entry_meta l2 = last, c2 = cur;
        c2.has_comment = 1;
        c2.comment = (const uint8_t *)"new note";
        c2.comment_len = 8;
        TEST_CHECK(amisnap_entry_unchanged(&l2, &c2) == 0); /* last has none, current does */

        l2.has_comment = 1;
        l2.comment = (const uint8_t *)"old note";
        l2.comment_len = 8;
        TEST_CHECK(amisnap_entry_unchanged(&l2, &c2) == 0); /* both have one, different text */

        l2.comment = (const uint8_t *)"new note";
        TEST_CHECK(amisnap_entry_unchanged(&l2, &c2) == 1); /* identical comment: unchanged */
    }

    /* Owner: absent-vs-present, and uid/gid, both matter. */
    {
        amisnap_entry_meta l2 = last, c2 = cur;
        c2.has_owner = 1; c2.uid = 1; c2.gid = 2;
        TEST_CHECK(amisnap_entry_unchanged(&l2, &c2) == 0);

        l2.has_owner = 1; l2.uid = 1; l2.gid = 2;
        TEST_CHECK(amisnap_entry_unchanged(&l2, &c2) == 1);

        l2.gid = 3;
        TEST_CHECK(amisnap_entry_unchanged(&l2, &c2) == 0);
    }

    /* Links: target text matters; size/content are irrelevant for
     * this type. */
    {
        amisnap_entry_meta l2, c2;
        memset(&l2, 0, sizeof(l2));
        l2.type = AMISNAP_ETYPE_SOFTLINK;
        l2.date_days = 1;
        l2.has_link = 1; l2.link = (const uint8_t *)"DEVS:"; l2.link_len = 5;

        c2 = l2;
        c2.prot = AMISNAP_FIBF_ARCHIVE;
        TEST_CHECK(amisnap_entry_unchanged(&l2, &c2) == 1);

        c2.link = (const uint8_t *)"S:"; c2.link_len = 2;
        TEST_CHECK(amisnap_entry_unchanged(&l2, &c2) == 0);
    }

    /* Directories: size is simply not part of the comparison. */
    {
        amisnap_entry_meta l2, c2;
        memset(&l2, 0, sizeof(l2));
        l2.type = AMISNAP_ETYPE_DIR;
        l2.date_days = 1;
        c2 = l2;
        c2.prot = AMISNAP_FIBF_ARCHIVE;
        TEST_CHECK(amisnap_entry_unchanged(&l2, &c2) == 1);
    }
}
