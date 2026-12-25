/* test_restore.c -- amisnap_restore_snapshot() against real directory
 * backends (repo source and restore destination are two separate
 * amisnap_backend_dir instances, exactly like a real restore-to-
 * alternate-path run).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "backend_dir.h"
#include "blake2s.h"
#include "manifest.h"
#include "repo.h"
#include "restore.h"
#include "test.h"

#define REPODIR "build/test-restore-repo"
#define DESTDIR "build/test-restore-dest"

static amisnap_buf build_and_commit(amisnap_backend *repo, char snapid_out[17])
{
    amisnap_repo_writer rw;
    amisnap_snap_meta snap;
    amisnap_volume_meta vol;
    amisnap_entry_meta e;
    static const char root_data[] = "root file";
    static const char sub_data[] = "nested file content";
    amisnap_buf mf;

    amisnap_repo_writer_init(&rw, repo, NULL);

    memset(&snap, 0, sizeof(snap));
    snap.created_days = 2000; snap.created_mins = 1; snap.created_ticks = 1;
    TEST_CHECK(amisnap_repo_writer_snap(&rw, &snap) == AMISNAP_OK);

    memset(&vol, 0, sizeof(vol));
    vol.vol_root = (const uint8_t *)"Work:"; vol.vol_root_len = 5;
    TEST_CHECK(amisnap_repo_writer_volume(&rw, &vol) == AMISNAP_OK);

    /* root dir */
    memset(&e, 0, sizeof(e));
    e.path = (const uint8_t *)""; e.path_len = 0;
    e.type = AMISNAP_ETYPE_DIR; e.date_days = 2000;
    TEST_CHECK(amisnap_repo_writer_entry(&rw, &e) == AMISNAP_OK);

    /* a file directly under the root */
    memset(&e, 0, sizeof(e));
    e.path = (const uint8_t *)"root.txt"; e.path_len = 8;
    e.type = AMISNAP_ETYPE_FILE; e.date_days = 2000;
    TEST_CHECK(amisnap_repo_writer_file(&rw, &e, root_data, sizeof(root_data) - 1) == AMISNAP_OK);

    /* an empty subdirectory -- restore must create it even though no
     * file ever writes into it. */
    memset(&e, 0, sizeof(e));
    e.path = (const uint8_t *)"Empty"; e.path_len = 5;
    e.type = AMISNAP_ETYPE_DIR; e.date_days = 2000;
    TEST_CHECK(amisnap_repo_writer_entry(&rw, &e) == AMISNAP_OK);

    /* a subdirectory with a file in it */
    memset(&e, 0, sizeof(e));
    e.path = (const uint8_t *)"Sub"; e.path_len = 3;
    e.type = AMISNAP_ETYPE_DIR; e.date_days = 2000;
    TEST_CHECK(amisnap_repo_writer_entry(&rw, &e) == AMISNAP_OK);

    memset(&e, 0, sizeof(e));
    e.path = (const uint8_t *)"Sub/nested.txt"; e.path_len = 14;
    e.type = AMISNAP_ETYPE_FILE; e.date_days = 2000;
    TEST_CHECK(amisnap_repo_writer_file(&rw, &e, sub_data, sizeof(sub_data) - 1) == AMISNAP_OK);

    /* a zero-byte file */
    memset(&e, 0, sizeof(e));
    e.path = (const uint8_t *)"Sub/empty.txt"; e.path_len = 13;
    e.type = AMISNAP_ETYPE_FILE; e.date_days = 2000;
    TEST_CHECK(amisnap_repo_writer_file(&rw, &e, NULL, 0) == AMISNAP_OK);

    /* a softlink -- without a make_link it is skipped and counted. */
    memset(&e, 0, sizeof(e));
    e.path = (const uint8_t *)"LinkToWork"; e.path_len = 10;
    e.type = AMISNAP_ETYPE_SOFTLINK; e.date_days = 2000;
    e.has_link = 1; e.link = (const uint8_t *)"Work:"; e.link_len = 5;
    TEST_CHECK(amisnap_repo_writer_entry(&rw, &e) == AMISNAP_OK);

    TEST_CHECK(amisnap_repo_writer_finish(&rw, snapid_out) == AMISNAP_OK);
    amisnap_repo_writer_free(&rw);

    {
        char key[32];
        snprintf(key, sizeof(key), "snapshots/%s.mf", snapid_out);
        TEST_CHECK(amisnap_backend_get(repo, key, &mf) == AMISNAP_OK);
    }
    return mf;
}

typedef struct {
    amisnap_backend *dest;
    size_t count;
    int sub_children_existed;
} meta_cb_ctx;

static int path_is(const amisnap_entry_meta *entry, const char *s)
{
    size_t len = strlen(s);
    return entry->path_len == len && memcmp(entry->path, s, len) == 0;
}

/* Regression check for the real bug the real-FFS Copperline harness found
 * (implementation-plan.md item 8's real-FFS follow-up, 2026-08-12): real
 * AmigaDOS filesystems update a directory's own datestamp (and evidently
 * its protection) whenever an entry is later created inside it, so a
 * directory's metadata must not be applied until every entry -- including
 * its own children -- already exists at `dest`. Confirms this by checking
 * "Sub"'s two children already exist at the moment "Sub" itself is handed
 * to the callback; under the old immediately-after-mkcol() ordering this
 * would be false (Sub/nested.txt and Sub/empty.txt are later entries in
 * the same manifest, not yet restored when "Sub" was created). */
static void record_entry_restored(void *user, const amisnap_entry_meta *entry)
{
    meta_cb_ctx *ctx = (meta_cb_ctx *)user;

    ctx->count++;
    if (path_is(entry, "Sub")) {
        ctx->sub_children_existed =
            amisnap_backend_exists(ctx->dest, "Sub/nested.txt") == 1 &&
            amisnap_backend_exists(ctx->dest, "Sub/empty.txt") == 1;
    }
}

/* opts->user is a size_t* call counter -- aborts on the 3rd call so at
 * least one entry gets through before the abort, proving this is a
 * clean early stop rather than refusing to do anything at all. */
static int should_abort_after_two(void *user)
{
    size_t *calls = (size_t *)user;
    return ++(*calls) > 2;
}

/* The fixture's 7 entries are looked at twice, so this is in the second
 * pass, the one that writes. */
static int should_abort_after_ten(void *user)
{
    size_t *calls = (size_t *)user;
    return ++(*calls) > 10;
}

typedef struct {
    char order[256];
    amisnap_backend *repo;
    const char *snapid;
    size_t calls;
} order_ctx;

static void record_order(void *user, const amisnap_entry_meta *entry)
{
    order_ctx *ctx = (order_ctx *)user;
    size_t n = strlen(ctx->order);

    snprintf(ctx->order + n, sizeof(ctx->order) - n, "%.*s%s;", (int)entry->path_len,
             entry->path_len ? (const char *)entry->path : "", entry->has_comment ? "!" : "");
}

static void put_entry(amisnap_repo_writer *rw, const char *path, int type)
{
    amisnap_entry_meta e;

    memset(&e, 0, sizeof(e));
    e.path = (const uint8_t *)path; e.path_len = strlen(path);
    e.type = (uint8_t)type;
    if (type == AMISNAP_ETYPE_DIR) {
        e.has_comment = 1; e.comment = (const uint8_t *)"c"; e.comment_len = 1;
        TEST_CHECK(amisnap_repo_writer_entry(rw, &e) == AMISNAP_OK);
    } else {
        TEST_CHECK(amisnap_repo_writer_file(rw, &e, path, strlen(path)) == AMISNAP_OK);
    }
}

/* Changes a path in the stored manifest at the first pass's last entry. */
static int swap_manifest(void *user)
{
    order_ctx *ctx = (order_ctx *)user;

    if (++ctx->calls == 10) {
        char key[40];
        amisnap_buf mf;
        size_t i;

        snprintf(key, sizeof(key), "snapshots/%s.mf", ctx->snapid);
        TEST_CHECK(amisnap_backend_get(ctx->repo, key, &mf) == AMISNAP_OK);
        for (i = 0; i + 3 < mf.len && memcmp(mf.data + i, "A/B", 3) != 0; i++) ;
        TEST_CHECK(i + 3 < mf.len);
        mf.data[i] = 'Q';
        TEST_CHECK(amisnap_backend_put(ctx->repo, key, mf.data, mf.len) == AMISNAP_OK);
        amisnap_buf_free(&mf);
    }
    return 0;
}

static void run_order_tests(void)
{
    amisnap_backend repo, dest;
    amisnap_repo_writer rw;
    amisnap_snap_meta snap;
    amisnap_restore_options opts;
    amisnap_restore_result r;
    order_ctx ctx;
    char snapid[17], key[AMISNAP_OBJECT_KEY_LEN];
    uint8_t hash[32];

    TEST_CHECK(system("rm -rf " REPODIR "-o " DESTDIR "-o") == 0);
    TEST_CHECK(amisnap_backend_dir_open(REPODIR "-o", &repo) == AMISNAP_OK);
    TEST_CHECK(amisnap_backend_dir_open(DESTDIR "-o", &dest) == AMISNAP_OK);
    amisnap_repo_writer_init(&rw, &repo, NULL);
    memset(&snap, 0, sizeof(snap));
    TEST_CHECK(amisnap_repo_writer_snap(&rw, &snap) == AMISNAP_OK);
    put_entry(&rw, "", AMISNAP_ETYPE_DIR);
    put_entry(&rw, "A", AMISNAP_ETYPE_DIR);
    put_entry(&rw, "A/B", AMISNAP_ETYPE_DIR);
    put_entry(&rw, "A/B/f", AMISNAP_ETYPE_FILE);
    put_entry(&rw, "A/C", AMISNAP_ETYPE_FILE);
    put_entry(&rw, "AB", AMISNAP_ETYPE_DIR); /* not in A */
    put_entry(&rw, "Dmp", AMISNAP_ETYPE_DIR);
    put_entry(&rw, "Dmp/g", AMISNAP_ETYPE_FILE);
    put_entry(&rw, "tmp", AMISNAP_ETYPE_FILE);
    put_entry(&rw, "z", AMISNAP_ETYPE_FILE);
    TEST_CHECK(amisnap_repo_writer_finish(&rw, snapid) == AMISNAP_OK);
    amisnap_repo_writer_free(&rw);

    /* A directory after its contents, the root last. */
    memset(&ctx, 0, sizeof(ctx));
    memset(&opts, 0, sizeof(opts));
    opts.on_entry_restored = record_order;
    opts.user = &ctx;
    TEST_CHECK(amisnap_restore_snapshot(&repo, &dest, NULL, AMISNAP_OBJCOMP_RAW, snapid, &opts, &r) == AMISNAP_OK);
    TEST_CHECK(strcmp(ctx.order, "A/B/f;A/B!;A/C;A!;AB!;Dmp/g;Dmp!;tmp;z;!;") == 0);
    TEST_CHECK(amisnap_backend_exists(&dest, "amisnap-restore.tmp") == 0);
    {
        amisnap_buf got; /* once in the way of the restore's own tmp directory */
        TEST_CHECK(amisnap_backend_get(&dest, "tmp", &got) == AMISNAP_OK);
        TEST_CHECK(got.len == 3);
        amisnap_buf_free(&got);
    }

    memset(ctx.order, 0, sizeof(ctx.order));
    opts.subtree_prefix = (const uint8_t *)"Dmp";
    opts.subtree_prefix_len = 3;
    TEST_CHECK(amisnap_restore_snapshot(&repo, &dest, NULL, AMISNAP_OBJCOMP_RAW, snapid, &opts, &r) == AMISNAP_OK);
    TEST_CHECK(strcmp(ctx.order, "Dmp/g;Dmp!;") == 0);

    /* Damage elsewhere doesn't stand in the way of a subtree... */
    amisnap_blake2s256("A/C", 3, hash);
    amisnap_repo_object_key(hash, key);
    TEST_CHECK(amisnap_backend_put(&repo, key, "A/X", 3) == AMISNAP_OK);
    TEST_CHECK(amisnap_restore_snapshot(&repo, &dest, NULL, AMISNAP_OBJCOMP_RAW, snapid, &opts, &r) == AMISNAP_OK);
    /* ...but in it, or without one, it stops everything before the first write. */
    amisnap_backend_close(&dest);
    TEST_CHECK(system("rm -rf " DESTDIR "-o") == 0);
    TEST_CHECK(amisnap_backend_dir_open(DESTDIR "-o", &dest) == AMISNAP_OK);
    opts.subtree_prefix = (const uint8_t *)"A";
    opts.subtree_prefix_len = 1;
    TEST_CHECK(amisnap_restore_snapshot(&repo, &dest, NULL, AMISNAP_OBJCOMP_RAW, snapid, &opts, &r) ==
               AMISNAP_ERR_HASH_MISMATCH);
    opts.subtree_prefix_len = 0;
    TEST_CHECK(amisnap_restore_snapshot(&repo, &dest, NULL, AMISNAP_OBJCOMP_RAW, snapid, &opts, &r) ==
               AMISNAP_ERR_HASH_MISMATCH);
    TEST_CHECK(r.dirs_created == 0 && r.files_written == 0);
    TEST_CHECK(amisnap_backend_exists(&dest, "A") == 0);
    TEST_CHECK(amisnap_backend_put(&repo, key, "A/C", 3) == AMISNAP_OK);

    /* A manifest that changes between the passes is not acted on, though
     * its END_HASH only comes at the end. */
    memset(&ctx, 0, sizeof(ctx));
    ctx.repo = &repo;
    ctx.snapid = snapid;
    opts.should_abort = swap_manifest;
    TEST_CHECK(amisnap_restore_snapshot(&repo, &dest, NULL, AMISNAP_OBJCOMP_RAW, snapid, &opts, &r) ==
               AMISNAP_ERR_HASH_MISMATCH);
    TEST_CHECK(ctx.calls == 10);
    TEST_CHECK(r.dirs_created == 0 && r.files_written == 0);

    amisnap_backend_close(&repo);
    amisnap_backend_close(&dest);
    TEST_CHECK(system("rm -rf " REPODIR "-o " DESTDIR "-o") == 0);
}

static void put_link(amisnap_repo_writer *rw, const char *path, int type, const char *target)
{
    amisnap_entry_meta e;

    memset(&e, 0, sizeof(e));
    e.path = (const uint8_t *)path; e.path_len = strlen(path);
    e.type = (uint8_t)type;
    e.has_link = 1; e.link = (const uint8_t *)target; e.link_len = strlen(target);
    TEST_CHECK(amisnap_repo_writer_entry(rw, &e) == AMISNAP_OK);
}

static int record_link(void *user, const amisnap_entry_meta *entry)
{
    order_ctx *ctx = (order_ctx *)user;
    size_t n = strlen(ctx->order);

    snprintf(ctx->order + n, sizeof(ctx->order) - n, "%.*s>%.*s;", (int)entry->path_len,
             (const char *)entry->path, (int)entry->link_len, (const char *)entry->link);
    return entry->type == AMISNAP_ETYPE_HARDLINK;
}

/* One snapshot: a link, and maybe something else after it. */
static int try_link(amisnap_backend *repo, amisnap_backend *dest, const char *path, int type,
                    const char *target, const char *next, const char *subtree)
{
    amisnap_repo_writer rw;
    amisnap_snap_meta snap;
    amisnap_volume_meta vol;
    amisnap_restore_options opts;
    amisnap_restore_result r;
    order_ctx ctx;
    char snapid[17];

    memset(&snap, 0, sizeof(snap));
    memset(&vol, 0, sizeof(vol));
    memset(&opts, 0, sizeof(opts));
    memset(&ctx, 0, sizeof(ctx));
    vol.vol_root = (const uint8_t *)"Work:"; vol.vol_root_len = 5;
    amisnap_repo_writer_init(&rw, repo, NULL);
    TEST_CHECK(amisnap_repo_writer_snap(&rw, &snap) == AMISNAP_OK);
    TEST_CHECK(amisnap_repo_writer_volume(&rw, &vol) == AMISNAP_OK);
    put_entry(&rw, "", AMISNAP_ETYPE_DIR);
    put_link(&rw, path, type, target);
    if (next) put_entry(&rw, next, AMISNAP_ETYPE_FILE);
    TEST_CHECK(amisnap_repo_writer_finish(&rw, snapid) == AMISNAP_OK);
    amisnap_repo_writer_free(&rw);
    opts.make_link = record_link;
    opts.user = &ctx;
    if (subtree) {
        opts.subtree_prefix = (const uint8_t *)subtree;
        opts.subtree_prefix_len = strlen(subtree);
    }
    return amisnap_restore_snapshot(repo, dest, NULL, AMISNAP_OBJCOMP_RAW, snapid, &opts, &r);
}

/* A drawer has the file's name: stands in for a protected file. */
static int clear_way(void *user, const amisnap_entry_meta *entry)
{
    order_ctx *ctx = (order_ctx *)user;

    ctx->calls++;
    return path_is(entry, "m") && system("rm -rf " DESTDIR "-l/m") == 0;
}

static void run_link_tests(void)
{
    amisnap_backend repo, dest;
    amisnap_repo_writer rw;
    amisnap_snap_meta snap;
    amisnap_volume_meta vol;
    amisnap_restore_options opts;
    amisnap_restore_result r;
    order_ctx ctx;
    char snapid[17];

    TEST_CHECK(system("rm -rf " REPODIR "-l " DESTDIR "-l") == 0);
    TEST_CHECK(amisnap_backend_dir_open(REPODIR "-l", &repo) == AMISNAP_OK);
    TEST_CHECK(amisnap_backend_dir_open(DESTDIR "-l", &dest) == AMISNAP_OK);
    memset(&snap, 0, sizeof(snap));
    memset(&vol, 0, sizeof(vol));
    vol.vol_root = (const uint8_t *)"Work:"; vol.vol_root_len = 5;
    amisnap_repo_writer_init(&rw, &repo, NULL);
    TEST_CHECK(amisnap_repo_writer_snap(&rw, &snap) == AMISNAP_OK);
    TEST_CHECK(amisnap_repo_writer_volume(&rw, &vol) == AMISNAP_OK);
    put_entry(&rw, "", AMISNAP_ETYPE_DIR);
    put_entry(&rw, "A", AMISNAP_ETYPE_DIR);
    put_link(&rw, "A/h", AMISNAP_ETYPE_HARDLINK, "B/x");
    put_entry(&rw, "B", AMISNAP_ETYPE_DIR);
    put_entry(&rw, "B/x", AMISNAP_ETYPE_FILE);
    put_link(&rw, "s", AMISNAP_ETYPE_SOFTLINK, "/up:anything");
    TEST_CHECK(amisnap_repo_writer_finish(&rw, snapid) == AMISNAP_OK);
    amisnap_repo_writer_free(&rw);

    /* Links after all files; a directory after its links, once. */
    memset(&ctx, 0, sizeof(ctx));
    memset(&opts, 0, sizeof(opts));
    opts.on_entry_restored = record_order;
    opts.make_link = record_link;
    opts.user = &ctx;
    TEST_CHECK(amisnap_restore_snapshot(&repo, &dest, NULL, AMISNAP_OBJCOMP_RAW, snapid, &opts, &r) == AMISNAP_OK);
    TEST_CHECK(strcmp(ctx.order, "B/x;A/h>B/x;A!;B!;s>/up:anything;!;") == 0);
    TEST_CHECK(r.links_made == 1 && r.links_skipped == 1 && r.dirs_created == 3 && r.files_written == 1);

    /* No link in the chosen part: two passes do. */
    ctx.order[0] = '\0';
    opts.subtree_prefix = (const uint8_t *)"B"; opts.subtree_prefix_len = 1;
    TEST_CHECK(amisnap_restore_snapshot(&repo, &dest, NULL, AMISNAP_OBJCOMP_RAW, snapid, &opts, &r) == AMISNAP_OK);
    TEST_CHECK(strcmp(ctx.order, "B/x;B!;") == 0);
    TEST_CHECK(r.links_made == 0 && r.links_skipped == 0 && r.entries_skipped == 4);

    /* A file that can't be written is tried again if `unprotect` helped. */
    {
        amisnap_repo_writer_init(&rw, &repo, NULL);
        TEST_CHECK(amisnap_repo_writer_snap(&rw, &snap) == AMISNAP_OK);
        TEST_CHECK(amisnap_repo_writer_volume(&rw, &vol) == AMISNAP_OK);
        put_entry(&rw, "", AMISNAP_ETYPE_DIR);
        put_entry(&rw, "m", AMISNAP_ETYPE_FILE);
        put_entry(&rw, "n", AMISNAP_ETYPE_FILE);
        TEST_CHECK(amisnap_repo_writer_finish(&rw, snapid) == AMISNAP_OK);
        amisnap_repo_writer_free(&rw);
        memset(&ctx, 0, sizeof(ctx));
        memset(&opts, 0, sizeof(opts));
        opts.unprotect = clear_way;
        opts.user = &ctx;
        TEST_CHECK(amisnap_backend_put(&dest, "m/in", "x", 1) == AMISNAP_OK);
        TEST_CHECK(amisnap_restore_snapshot(&repo, &dest, NULL, AMISNAP_OBJCOMP_RAW, snapid, &opts, &r) ==
                   AMISNAP_OK);
        TEST_CHECK(ctx.calls == 1 && r.files_written == 2);
        TEST_CHECK(system("rm -f " DESTDIR "-l/n") == 0);
        TEST_CHECK(amisnap_backend_put(&dest, "n/in", "x", 1) == AMISNAP_OK);
        TEST_CHECK(amisnap_restore_snapshot(&repo, &dest, NULL, AMISNAP_OBJCOMP_RAW, snapid, &opts, &r) !=
                   AMISNAP_OK);
        TEST_CHECK(ctx.calls == 2);
        TEST_CHECK(system("rm -rf " DESTDIR "-l/n") == 0);
    }

    /* Nothing may lead outside DEST. */
    TEST_CHECK(try_link(&repo, &dest, "l", AMISNAP_ETYPE_HARDLINK, "x", "m", NULL) == AMISNAP_OK);
    TEST_CHECK(try_link(&repo, &dest, "l", AMISNAP_ETYPE_HARDLINK, "Sys:x", NULL, NULL) == AMISNAP_ERR_UNSAFE_PATH);
    TEST_CHECK(try_link(&repo, &dest, "l", AMISNAP_ETYPE_HARDLINK, "/x", NULL, NULL) == AMISNAP_ERR_UNSAFE_PATH);
    TEST_CHECK(try_link(&repo, &dest, "l", AMISNAP_ETYPE_HARDLINK, "../x", NULL, NULL) == AMISNAP_ERR_UNSAFE_PATH);
    TEST_CHECK(try_link(&repo, &dest, "l", AMISNAP_ETYPE_SOFTLINK, "Sys:", "l/x", NULL) == AMISNAP_ERR_UNSAFE_PATH);
    TEST_CHECK(try_link(&repo, &dest, "l", AMISNAP_ETYPE_SOFTLINK, "Sys:", "l/x", "l/x") == AMISNAP_ERR_UNSAFE_PATH);
    TEST_CHECK(try_link(&repo, &dest, "l", AMISNAP_ETYPE_SOFTLINK, "Sys:", "lx", NULL) == AMISNAP_OK);

    amisnap_backend_close(&repo);
    amisnap_backend_close(&dest);
    TEST_CHECK(system("rm -rf " REPODIR "-l " DESTDIR "-l") == 0);
}

void run_restore_tests(void)
{
    amisnap_backend repo, dest;
    amisnap_buf mf;
    char snapid[17];
    amisnap_restore_result result;

    TEST_CHECK(system("rm -rf " REPODIR " " DESTDIR) == 0);
    TEST_CHECK(amisnap_backend_dir_open(REPODIR, &repo) == AMISNAP_OK);
    TEST_CHECK(amisnap_backend_dir_open(DESTDIR, &dest) == AMISNAP_OK);

    mf = build_and_commit(&repo, snapid);

    /* --- Full restore --- */
    TEST_CHECK(amisnap_restore_snapshot(&repo, &dest, NULL, AMISNAP_OBJCOMP_RAW,
                                             snapid, NULL, &result) == AMISNAP_OK);
    TEST_CHECK(result.files_written == 3); /* root.txt, Sub/nested.txt, Sub/empty.txt */
    TEST_CHECK(result.dirs_created == 3);  /* "", Empty, Sub */
    TEST_CHECK(result.links_skipped == 1);
    TEST_CHECK(result.entries_skipped == 0);
    TEST_CHECK(result.bytes_written == 9 + 19); /* "root file" + "nested file content" */

    {
        amisnap_buf got;
        TEST_CHECK(amisnap_backend_get(&dest, "root.txt", &got) == AMISNAP_OK);
        TEST_CHECK(got.len == 9 && memcmp(got.data, "root file", 9) == 0);
        amisnap_buf_free(&got);

        TEST_CHECK(amisnap_backend_get(&dest, "Sub/nested.txt", &got) == AMISNAP_OK);
        TEST_CHECK(got.len == 19 && memcmp(got.data, "nested file content", 19) == 0);
        amisnap_buf_free(&got);

        TEST_CHECK(amisnap_backend_get(&dest, "Sub/empty.txt", &got) == AMISNAP_OK);
        TEST_CHECK(got.len == 0);
        amisnap_buf_free(&got);

        /* The empty directory really was created, not just implied
         * by some other file's parent-dir side effect. */
        TEST_CHECK(amisnap_backend_exists(&dest, "Empty") == 1);

        /* The softlink target was never written as a file. */
        TEST_CHECK(amisnap_backend_exists(&dest, "LinkToWork") == 0);
    }

    /* --- on_entry_restored (the Amiga metadata hook) fires only after
     * every entry's content/container already exists -- see
     * record_entry_restored's own comment above for why this matters. --- */
    {
        amisnap_backend dest6;
        amisnap_restore_options opts6;
        amisnap_restore_result r6;
        meta_cb_ctx ctx;

        TEST_CHECK(system("rm -rf " DESTDIR "6") == 0);
        TEST_CHECK(amisnap_backend_dir_open(DESTDIR "6", &dest6) == AMISNAP_OK);

        memset(&ctx, 0, sizeof(ctx));
        ctx.dest = &dest6;

        memset(&opts6, 0, sizeof(opts6));
        opts6.on_entry_restored = record_entry_restored;
        opts6.user = &ctx;

        TEST_CHECK(amisnap_restore_snapshot(&repo, &dest6, NULL, AMISNAP_OBJCOMP_RAW,
                                             snapid, &opts6, &r6) == AMISNAP_OK);
        /* every non-link entry: "", root.txt, Empty, Sub, Sub/nested.txt, Sub/empty.txt */
        TEST_CHECK(ctx.count == 6);
        TEST_CHECK(ctx.sub_children_existed == 1);

        amisnap_backend_close(&dest6);
        TEST_CHECK(system("rm -rf " DESTDIR "6") == 0);
    }

    /* --- Subtree restore: only "Sub" and its contents --- */
    {
        amisnap_backend dest2;
        amisnap_restore_options opts;
        amisnap_restore_result r2;

        TEST_CHECK(system("rm -rf " DESTDIR "2") == 0);
        TEST_CHECK(amisnap_backend_dir_open(DESTDIR "2", &dest2) == AMISNAP_OK);

        memset(&opts, 0, sizeof(opts));
        opts.subtree_prefix = (const uint8_t *)"Sub";
        opts.subtree_prefix_len = 3;

        TEST_CHECK(amisnap_restore_snapshot(&repo, &dest2, NULL, AMISNAP_OBJCOMP_RAW,
                                             snapid, &opts, &r2) == AMISNAP_OK);
        TEST_CHECK(r2.dirs_created == 1);   /* "Sub" itself */
        TEST_CHECK(r2.files_written == 2);  /* Sub/nested.txt, Sub/empty.txt */
        /* everything else ("", root.txt, Empty, LinkToWork) is outside
         * the subtree and must be skipped, not restored. */
        TEST_CHECK(r2.entries_skipped == 4);
        TEST_CHECK(amisnap_backend_exists(&dest2, "root.txt") == 0);
        TEST_CHECK(amisnap_backend_exists(&dest2, "Sub/nested.txt") == 1);

        /* A prefix that only looks similar ("Su") must not match --
         * component-boundary correctness. */
        {
            amisnap_backend dest3;
            amisnap_restore_options opts3;
            amisnap_restore_result r3;
            TEST_CHECK(system("rm -rf " DESTDIR "3") == 0);
            TEST_CHECK(amisnap_backend_dir_open(DESTDIR "3", &dest3) == AMISNAP_OK);
            memset(&opts3, 0, sizeof(opts3));
            opts3.subtree_prefix = (const uint8_t *)"Su";
            opts3.subtree_prefix_len = 2;
            TEST_CHECK(amisnap_restore_snapshot(&repo, &dest3, NULL, AMISNAP_OBJCOMP_RAW,
                                             snapid, &opts3, &r3) == AMISNAP_OK);
            TEST_CHECK(r3.dirs_created == 0 && r3.files_written == 0);
            amisnap_backend_close(&dest3);
            TEST_CHECK(system("rm -rf " DESTDIR "3") == 0);
        }

        amisnap_backend_close(&dest2);
        TEST_CHECK(system("rm -rf " DESTDIR "2") == 0);
    }

    /* --- A missing object aborts the restore, reported via the
     * return code (implementation-plan.md principle 1: a data-losing
     * bug is fatal -- restore must not silently produce a partial
     * tree with no indication anything went wrong). --- */
    {
        amisnap_backend dest4;
        amisnap_restore_result r4;
        char objkey[AMISNAP_OBJECT_KEY_LEN];
        uint8_t hash[32];
        static const char root_data[] = "root file";

        amisnap_blake2s256(root_data, sizeof(root_data) - 1, hash);
        amisnap_repo_object_key(hash, objkey);
        TEST_CHECK(amisnap_backend_remove(&repo, objkey) == AMISNAP_OK);

        TEST_CHECK(system("rm -rf " DESTDIR "4") == 0);
        TEST_CHECK(amisnap_backend_dir_open(DESTDIR "4", &dest4) == AMISNAP_OK);
        TEST_CHECK(amisnap_restore_snapshot(&repo, &dest4, NULL, AMISNAP_OBJCOMP_RAW,
                                             snapid, NULL, &r4) == AMISNAP_ERR_NOT_FOUND);
        amisnap_backend_close(&dest4);
        TEST_CHECK(system("rm -rf " DESTDIR "4") == 0);

        /* Restore that object so later assertions in this function
         * (none currently, but future edits) aren't left with a
         * corrupted fixture repo. */
        TEST_CHECK(amisnap_backend_put(&repo, objkey, root_data, sizeof(root_data) - 1) == AMISNAP_OK);
    }

    /* --- A corrupted object (bytes don't match its declared hash)
     * aborts with AMISNAP_ERR_HASH_MISMATCH, never gets written out. --- */
    {
        amisnap_backend dest5;
        amisnap_restore_result r5;
        char objkey[AMISNAP_OBJECT_KEY_LEN];
        uint8_t hash[32];
        static const char sub_data[] = "nested file content";

        amisnap_blake2s256(sub_data, sizeof(sub_data) - 1, hash);
        amisnap_repo_object_key(hash, objkey);
        /* Same length as the real content (so the length check alone
         * wouldn't catch it) but different bytes. */
        TEST_CHECK(amisnap_backend_put(&repo, objkey, "XXXXXXXXXXXXXXXXXXX", 19) == AMISNAP_OK);

        TEST_CHECK(system("rm -rf " DESTDIR "5") == 0);
        TEST_CHECK(amisnap_backend_dir_open(DESTDIR "5", &dest5) == AMISNAP_OK);
        TEST_CHECK(amisnap_restore_snapshot(&repo, &dest5, NULL, AMISNAP_OBJCOMP_RAW,
                                             snapid, NULL, &r5) == AMISNAP_ERR_HASH_MISMATCH);
        /* The corrupted file itself must never have been written. */
        TEST_CHECK(amisnap_backend_exists(&dest5, "Sub/nested.txt") == 0);
        amisnap_backend_close(&dest5);
        TEST_CHECK(system("rm -rf " DESTDIR "5") == 0);
    }

    /* --- A manifest path with an empty component (leading/doubled
     * '/') or an embedded ':' -- as a damaged or tampered unencrypted
     * manifest could carry -- aborts with AMISNAP_ERR_UNSAFE_PATH
     * before anything is written, rather than being handed straight
     * to the destination backend as a key/path. --- */
    {
        static const char *const unsafe_paths[] = {
            "/evil",      /* leading '/': AmigaDOS "go to parent" */
            "Sub//evil",  /* doubled '/': same, mid-path */
            "Sub/",       /* trailing '/': empty final component */
            "DH1:evil",   /* embedded ':': volume/assign switch */
            "../evil",    /* ".." component: a host build's real OS parent */
            "Sub/../evil",/* same, not just at the start */
        };
        size_t i;

        for (i = 0; i < sizeof(unsafe_paths) / sizeof(unsafe_paths[0]); i++) {
            amisnap_backend urepo, udest;
            amisnap_repo_writer rw;
            amisnap_snap_meta snap;
            amisnap_entry_meta e;
            amisnap_buf umf;
            amisnap_restore_result ur;
            char usnapid[17];

            TEST_CHECK(system("rm -rf " REPODIR "-u " DESTDIR "-u") == 0);
            TEST_CHECK(amisnap_backend_dir_open(REPODIR "-u", &urepo) == AMISNAP_OK);
            TEST_CHECK(amisnap_backend_dir_open(DESTDIR "-u", &udest) == AMISNAP_OK);

            amisnap_repo_writer_init(&rw, &urepo, NULL);
            memset(&snap, 0, sizeof(snap));
            snap.created_days = 2000; snap.created_mins = 1; snap.created_ticks = 1;
            TEST_CHECK(amisnap_repo_writer_snap(&rw, &snap) == AMISNAP_OK);

            memset(&e, 0, sizeof(e));
            e.path = (const uint8_t *)unsafe_paths[i];
            e.path_len = strlen(unsafe_paths[i]);
            e.type = AMISNAP_ETYPE_FILE; e.date_days = 2000;
            TEST_CHECK(amisnap_repo_writer_file(&rw, &e, "x", 1) == AMISNAP_OK);

            TEST_CHECK(amisnap_repo_writer_finish(&rw, usnapid) == AMISNAP_OK);
            {
                char mfkey[64];
                snprintf(mfkey, sizeof(mfkey), "snapshots/%s.mf", usnapid);
                TEST_CHECK(amisnap_backend_get(&urepo, mfkey, &umf) == AMISNAP_OK);
            }

            TEST_CHECK(amisnap_restore_snapshot(&urepo, &udest, NULL, AMISNAP_OBJCOMP_RAW,
                                             usnapid, NULL, &ur) == AMISNAP_ERR_UNSAFE_PATH);
            TEST_CHECK(ur.files_written == 0 && ur.dirs_created == 0);

            amisnap_buf_free(&umf);
            amisnap_backend_close(&urepo);
            amisnap_backend_close(&udest);
            TEST_CHECK(system("rm -rf " REPODIR "-u " DESTDIR "-u") == 0);
        }
    }

    /* --- opts->should_abort aborts with AMISNAP_ERR_ABORTED partway
     * through, leaving fewer than the full set of entries restored --
     * the hook point an Amiga caller uses for Ctrl-C/Break. A fresh
     * repo is built for this (not the shared `repo` above, which the
     * corrupted-object block just above deliberately left with a
     * corrupt "Sub/nested.txt" object and never repaired -- restoring
     * from it would hit the pre-flight FULL verify and fail with
     * AMISNAP_ERR_HASH_MISMATCH before should_abort ever got a
     * chance to run). --- */
    {
        amisnap_backend repo6, dest6;
        char snapid6[17];
        amisnap_buf mf6;
        amisnap_restore_options opts6;
        amisnap_restore_result r6;
        size_t calls = 0;

        TEST_CHECK(system("rm -rf " REPODIR "6 " DESTDIR "6") == 0);
        TEST_CHECK(amisnap_backend_dir_open(REPODIR "6", &repo6) == AMISNAP_OK);
        TEST_CHECK(amisnap_backend_dir_open(DESTDIR "6", &dest6) == AMISNAP_OK);
        mf6 = build_and_commit(&repo6, snapid6);

        memset(&opts6, 0, sizeof(opts6));
        opts6.should_abort = should_abort_after_two;
        opts6.user = &calls;

        TEST_CHECK(amisnap_restore_snapshot(&repo6, &dest6, NULL, AMISNAP_OBJCOMP_RAW,
                                             snapid6, &opts6, &r6) == AMISNAP_ERR_ABORTED);
        TEST_CHECK(r6.dirs_created + r6.files_written == 0); /* still checking */

        calls = 0;
        opts6.should_abort = should_abort_after_ten;
        TEST_CHECK(amisnap_restore_snapshot(&repo6, &dest6, NULL, AMISNAP_OBJCOMP_RAW, snapid6,
                                             &opts6, &r6) == AMISNAP_ERR_ABORTED);
        TEST_CHECK(r6.dirs_created + r6.files_written > 0);
        TEST_CHECK(r6.dirs_created + r6.files_written < 6);

        amisnap_buf_free(&mf6);
        amisnap_backend_close(&repo6);
        amisnap_backend_close(&dest6);
        TEST_CHECK(system("rm -rf " REPODIR "6 " DESTDIR "6") == 0);
    }

    amisnap_buf_free(&mf);
    amisnap_backend_close(&repo);
    amisnap_backend_close(&dest);
    TEST_CHECK(system("rm -rf " REPODIR " " DESTDIR) == 0);

    run_order_tests();
    run_link_tests();
}
