/* test_journal.c -- journal.c, and a restore cut off at every point and
 * then finished. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "backend_dir.h"
#include "compare.h"
#include "journal.h"
#include "repo.h"
#include "restore.h"
#include "test.h"

#define REPODIR "build/test-journal-repo"
#define DESTDIR "build/test-journal-dest"

static int decode(const char *text, amisnap_journal *j)
{
    return amisnap_journal_decode((const uint8_t *)text, strlen(text), j);
}

static void text_tests(void)
{
    static const char full[] =
        "AmiSnap unfinished restore 1\nSNAPID 0123456789abcdef\nDELETE\nSUBTREE a/\nEND\nb\nEND\n";
    amisnap_journal j, k;
    amisnap_buf b;
    size_t i;

    memset(&j, 0, sizeof(j));
    strcpy(j.snapid, "0123456789abcdef");
    TEST_CHECK(amisnap_journal_encode(&j, &b) == AMISNAP_OK);
    TEST_CHECK(b.len == 57 && memcmp(b.data, "AmiSnap unfinished restore 1\nSNAPID 0123456789abcdef\nEND\n", 57) == 0);
    TEST_CHECK(amisnap_journal_decode(b.data, b.len, &k) == AMISNAP_OK);
    TEST_CHECK(amisnap_journal_same(&j, &k) && !k.subtree);
    amisnap_buf_free(&b);

    j.with_delete = 1;
    j.subtree = (char *)"a/\nEND\nb"; /* no name can break it */
    TEST_CHECK(!amisnap_journal_same(&j, &k));
    TEST_CHECK(amisnap_journal_encode(&j, &b) == AMISNAP_OK);
    TEST_CHECK(b.len == sizeof(full) - 1 && memcmp(b.data, full, b.len) == 0);
    TEST_CHECK(amisnap_journal_decode(b.data, b.len, &k) == AMISNAP_OK);
    TEST_CHECK(amisnap_journal_same(&j, &k) && k.with_delete && strcmp(k.subtree, j.subtree) == 0);
    amisnap_journal_free(&k);
    k = j;
    k.keep_old = 1;
    TEST_CHECK(!amisnap_journal_same(&j, &k));
    /* Cut short, or with something more, it is not a journal. */
    for (i = 0; i < b.len; i++) {
        if (i == 75) continue; /* a shorter path that ends in END */
        TEST_CHECK(amisnap_journal_decode(b.data, i, &k) == AMISNAP_ERR_MALFORMED);
    }
    amisnap_buf_free(&b);
    TEST_CHECK(decode("AmiSnap unfinished restore 1\nSNAPID 0123456789abcdef\nDELETE\nKEEPOLD\nEND\n", &k) == AMISNAP_OK);
    TEST_CHECK(k.with_delete && k.keep_old);
    TEST_CHECK(decode("AmiSnap unfinished restore 1\nSNAPID 0123456789abcdef\nUNDO\nEND\n", &k) == AMISNAP_ERR_MALFORMED);
    TEST_CHECK(decode("AmiSnap unfinished restore 2\nSNAPID 0123456789abcdef\nEND\n", &k) == AMISNAP_ERR_MALFORMED);
    TEST_CHECK(decode("AmiSnap unfinished restore 1\nSNAPID 0123456789abcdeg\nEND\n", &k) == AMISNAP_ERR_MALFORMED);
    TEST_CHECK(decode("AmiSnap unfinished restore 1\nSNAPID 0123456789abcdef\nEND\nx", &k) == AMISNAP_ERR_MALFORMED);

    TEST_CHECK(amisnap_journal_is_staging("amisnap-restore.tmp", 19));
    TEST_CHECK(amisnap_journal_is_staging("AmiSnap-Restore.TMP/x", 21));
    TEST_CHECK(!amisnap_journal_is_staging("amisnap-restore.tmp2", 20));
    TEST_CHECK(!amisnap_journal_is_staging("a/amisnap-restore.tmp", 21));
}

static const struct { const char *path; int type; const char *text; } tree[] = {
    { "", AMISNAP_ETYPE_DIR, 0 }, { "a", AMISNAP_ETYPE_DIR, 0 }, { "a/one", AMISNAP_ETYPE_FILE, "one" },
    { "a/two", AMISNAP_ETYPE_FILE, "two" }, { "empty", AMISNAP_ETYPE_FILE, "" },
    { "link", AMISNAP_ETYPE_SOFTLINK, "a" }, { "three", AMISNAP_ETYPE_FILE, "three" }
};
#define COUNT (sizeof(tree) / sizeof(tree[0]))

static void snapshot(amisnap_backend *repo, char snapid[17])
{
    amisnap_repo_writer rw;
    amisnap_snap_meta snap;
    amisnap_volume_meta vol;
    size_t i;

    memset(&snap, 0, sizeof(snap));
    memset(&vol, 0, sizeof(vol));
    vol.vol_root = (const uint8_t *)"Work:"; vol.vol_root_len = 5;
    amisnap_repo_writer_init(&rw, repo, NULL);
    TEST_CHECK(amisnap_repo_writer_snap(&rw, &snap) == AMISNAP_OK);
    TEST_CHECK(amisnap_repo_writer_volume(&rw, &vol) == AMISNAP_OK);
    for (i = 0; i < COUNT; i++) {
        amisnap_entry_meta e;

        memset(&e, 0, sizeof(e));
        e.path = (const uint8_t *)tree[i].path; e.path_len = strlen(tree[i].path);
        e.type = (uint8_t)tree[i].type;
        if (e.type == AMISNAP_ETYPE_SOFTLINK) {
            e.has_link = 1; e.link = (const uint8_t *)tree[i].text; e.link_len = strlen(tree[i].text);
        }
        if (e.type == AMISNAP_ETYPE_FILE)
            TEST_CHECK(amisnap_repo_writer_file(&rw, &e, tree[i].text, strlen(tree[i].text)) == AMISNAP_OK);
        else
            TEST_CHECK(amisnap_repo_writer_entry(&rw, &e) == AMISNAP_OK);
    }
    TEST_CHECK(amisnap_repo_writer_finish(&rw, snapid) == AMISNAP_OK);
    amisnap_repo_writer_free(&rw);
}

/* --- A destination, and callbacks as src/cli/main.c has them --- */
static amisnap_backend dest;
static int calls_left, links_made, journal_at_root;
static char stamped[200];

static int stop(void *user)
{
    (void)user;
    return calls_left-- == 0;
}

typedef struct { amisnap_buf b; size_t pos; } reader;

static int read_buf(void *user, void *buf, size_t want, size_t *got)
{
    reader *r = (reader *)user;

    *got = r->b.len - r->pos < want ? r->b.len - r->pos : want;
    if (*got) memcpy(buf, r->b.data + r->pos, *got);
    r->pos += *got;
    return AMISNAP_OK;
}

static int answer = 1;

static int is_there(void *user, const amisnap_entry_meta *e)
{
    char key[40];
    uint8_t buf[2];
    reader r;
    int same;

    (void)user;
    snprintf(key, sizeof(key), "%.*s", (int)e->path_len, (const char *)e->path);
    r.pos = 0;
    if (amisnap_backend_get(&dest, key, &r.b) != AMISNAP_OK) return 0;
    same = amisnap_compare_data(e, buf, sizeof(buf), read_buf, &r) == 1;
    amisnap_buf_free(&r.b);
    return same ? answer : 0;
}

static int make_link(void *user, const amisnap_entry_meta *e)
{
    (void)user; (void)e;
    links_made++;
    return 1;
}

static int journal_there(void)
{
    return amisnap_backend_exists(&dest, AMISNAP_JOURNAL_KEY) == 1;
}

static void restored(void *user, const amisnap_entry_meta *e)
{
    (void)user;
    if (e->path_len == 0) journal_at_root = journal_there();
    strncat(stamped, (const char *)e->path, e->path_len);
    strcat(stamped, ";");
}

static void check_done(void)
{
    size_t i;

    for (i = 0; i < COUNT; i++) {
        amisnap_buf b;

        if (tree[i].type != AMISNAP_ETYPE_FILE) continue;
        TEST_CHECK(amisnap_backend_get(&dest, tree[i].path, &b) == AMISNAP_OK);
        TEST_CHECK(b.len == strlen(tree[i].text) && memcmp(b.data, tree[i].text, b.len) == 0);
        amisnap_buf_free(&b);
    }
    TEST_CHECK(amisnap_backend_exists(&dest, AMISNAP_RESTORE_STAGING) == 0);
}

static void put(const char *key, const char *text)
{
    TEST_CHECK(amisnap_backend_put(&dest, key, text, strlen(text)) == AMISNAP_OK);
}

static void interrupted_tests(amisnap_backend *repo, const char *snapid)
{
    amisnap_restore_options o;
    amisnap_restore_result r;
    amisnap_buf note;
    size_t most = 0;
    int n, rc;

    amisnap_buf_init(&note);
    TEST_CHECK(amisnap_buf_bytes(&note, "note", 4) == AMISNAP_OK);
    /* Three passes ask once for each entry. */
    for (n = 0; n <= 3 * (int)COUNT; n++) {
        TEST_CHECK(system("rm -rf " DESTDIR) == 0);
        TEST_CHECK(amisnap_backend_dir_open(DESTDIR, &dest) == AMISNAP_OK);
        put("a/one", "ONE"); /* what was there before */
        memset(&o, 0, sizeof(o));
        o.should_abort = stop;
        o.make_link = make_link;
        o.on_entry_restored = restored;
        o.journal = &note;
        calls_left = n;
        rc = amisnap_restore_snapshot(repo, &dest, NULL, 0, snapid, &o, &r);
        TEST_CHECK(rc == (n < 3 * (int)COUNT ? AMISNAP_ERR_ABORTED : AMISNAP_OK));
        /* Left behind exactly if something was written and not all done. */
        TEST_CHECK(journal_there() == (n >= (int)COUNT && n < 3 * (int)COUNT));
        TEST_CHECK(r.unfinished == journal_there());
        if (rc == AMISNAP_OK) {
            check_done();
            amisnap_backend_close(&dest);
            continue;
        }
        if (r.unfinished) { /* as a power failure would have it */
            put(AMISNAP_RESTORE_STAGING "/three.12345678", "th");
            if (amisnap_backend_exists(&dest, "three") == 1) put("three", "thr??");
        }
        o.is_there = is_there;
        calls_left = -1;
        links_made = 0;
        stamped[0] = '\0';
        journal_at_root = 1;
        TEST_CHECK(amisnap_restore_snapshot(repo, &dest, NULL, 0, snapid, &o, &r) == AMISNAP_OK);
        TEST_CHECK(r.files_there + r.files_written == 4 && r.files_written >= 1 && !r.unfinished);
        if (r.files_there > most) most = r.files_there;
        TEST_CHECK(links_made == 1 && !journal_at_root);
        TEST_CHECK(strcmp(stamped, "a/one;a/two;empty;three;a;;") == 0); /* also what was there */
        check_done();
        amisnap_backend_close(&dest);
    }
    TEST_CHECK(most == 3);
    amisnap_buf_free(&note);

    /* 2: left alone, metadata and all. */
    TEST_CHECK(amisnap_backend_dir_open(DESTDIR, &dest) == AMISNAP_OK);
    put("a/two", "changed");
    o.journal = NULL;
    o.is_there = is_there;
    calls_left = -1;
    answer = 2;
    stamped[0] = '\0';
    TEST_CHECK(amisnap_restore_snapshot(repo, &dest, NULL, 0, snapid, &o, &r) == AMISNAP_OK);
    TEST_CHECK(r.files_there == 3 && r.files_written == 1);
    TEST_CHECK(strcmp(stamped, "a/two;a;;") == 0);
    check_done();
    amisnap_backend_close(&dest);
    answer = 1;
}

/* Ctrl-C in the middle of anything, not only between entries. */
static int polls_left, broken;

static int on_break(void *user)
{
    (void)user;
    if (polls_left-- == 0) broken = 1;
    return broken;
}

static void break_tests(amisnap_backend *repo, const char *snapid)
{
    amisnap_restore_options o;
    amisnap_restore_result r;
    amisnap_verify_result v;
    amisnap_buf note;
    int n, rc, breaks = 0;

    amisnap_buf_init(&note);
    TEST_CHECK(amisnap_buf_bytes(&note, "note", 4) == AMISNAP_OK);
    memset(&o, 0, sizeof(o));
    o.journal = &note;
    for (n = 0;; n++) {
        TEST_CHECK(system("rm -rf " DESTDIR) == 0);
        TEST_CHECK(amisnap_backend_dir_open(DESTDIR, &dest) == AMISNAP_OK);
        polls_left = n;
        broken = 0;
        o.is_there = NULL;
        amisnap_backend_break = on_break;
        rc = amisnap_restore_snapshot(repo, &dest, NULL, 0, snapid, &o, &r);
        amisnap_backend_break = NULL;
        TEST_CHECK(rc == (broken ? AMISNAP_ERR_ABORTED : AMISNAP_OK));
        TEST_CHECK(r.unfinished == journal_there());
        if (!broken) {
            check_done();
            amisnap_backend_close(&dest);
            break;
        }
        breaks++;
        if (!r.unfinished) TEST_CHECK(amisnap_backend_exists(&dest, AMISNAP_RESTORE_STAGING) == 0);
        o.is_there = is_there;
        TEST_CHECK(amisnap_restore_snapshot(repo, &dest, NULL, 0, snapid, &o, &r) == AMISNAP_OK);
        check_done();
        amisnap_backend_close(&dest);
    }
    TEST_CHECK(breaks > 20);
    amisnap_buf_free(&note);

    /* Not a damaged repository. */
    for (n = 0;; n++) {
        polls_left = n;
        broken = 0;
        amisnap_backend_break = on_break;
        rc = amisnap_verify_snapshot(repo, NULL, 0, snapid, n % 2, &v);
        amisnap_backend_break = NULL;
        if (!broken) break;
        TEST_CHECK(rc == AMISNAP_ERR_ABORTED && v.objects_missing == 0 && v.objects_corrupt == 0);
    }
    TEST_CHECK(rc == AMISNAP_OK && n > 4);
}

void run_journal_tests(void)
{
    amisnap_backend repo;
    char snapid[17];

    text_tests();
    TEST_CHECK(system("rm -rf " REPODIR) == 0);
    TEST_CHECK(amisnap_backend_dir_open(REPODIR, &repo) == AMISNAP_OK);
    snapshot(&repo, snapid);
    interrupted_tests(&repo, snapid);
    break_tests(&repo, snapid);
    amisnap_backend_close(&repo);
    TEST_CHECK(system("rm -rf " REPODIR " " DESTDIR) == 0);
}
