/* test_prune.c -- amisnap_prune_execute() (prune.h) against a real
 * directory backend: two snapshots sharing one deduplicated object,
 * each with one object unique to itself, plus a stray tmp/ leftover
 * simulating an interrupted run. Confirms mark-and-sweep keeps exactly
 * what's still referenced and nothing else -- format.md's "Prune"
 * section, checked end to end rather than trusted from reading the
 * code.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "backend_dir.h"
#include "blake2s.h"
#include "prune.h"
#include "repo.h"
#include "test.h"

#define REPODIR "build/test-prune-repo"

static char *g_snapid_a;
static char *g_snapid_b;

static char snapid_a_buf[17];
static char snapid_b_buf[17];

/* commit_snapshot writes one snapshot with two files: "shared.txt"
 * (identical bytes across both calls -- dedup must land on the same
 * object) and "only<tag>.txt" (unique bytes per call). snap.created_*
 * must differ between the two calls, or amisnap_repo_writer_finish's
 * own id-collision bump would silently make them adjacent ticks --
 * still two real snapshots either way, but distinct days keeps this
 * test's intent obvious to a reader. */
static void commit_snapshot_of(amisnap_backend *repo, const char *source, uint32_t days,
                                const char *tag, char snapid_out[17])
{
    amisnap_repo_writer rw;
    amisnap_snap_meta snap;
    amisnap_volume_meta vol;
    amisnap_entry_meta e;
    char unique_data[32];
    char path[32];

    amisnap_repo_writer_init(&rw, repo, NULL);

    memset(&snap, 0, sizeof(snap));
    snap.created_days = days; snap.created_mins = 1; snap.created_ticks = 1;
    TEST_CHECK(amisnap_repo_writer_snap(&rw, &snap) == AMISNAP_OK);

    memset(&vol, 0, sizeof(vol));
    vol.vol_root = (const uint8_t *)source; vol.vol_root_len = strlen(source);
    TEST_CHECK(amisnap_repo_writer_volume(&rw, &vol) == AMISNAP_OK);

    memset(&e, 0, sizeof(e));
    e.path = (const uint8_t *)"shared.txt"; e.path_len = 10;
    e.type = AMISNAP_ETYPE_FILE; e.date_days = days;
    TEST_CHECK(amisnap_repo_writer_file(&rw, &e, "same bytes", 10) == AMISNAP_OK);

    snprintf(path, sizeof(path), "only%s.txt", tag);
    snprintf(unique_data, sizeof(unique_data), "unique to %s", tag);
    memset(&e, 0, sizeof(e));
    e.path = (const uint8_t *)path; e.path_len = strlen(path);
    e.type = AMISNAP_ETYPE_FILE; e.date_days = days;
    TEST_CHECK(amisnap_repo_writer_file(&rw, &e, unique_data, strlen(unique_data)) == AMISNAP_OK);

    TEST_CHECK(amisnap_repo_writer_finish(&rw, snapid_out) == AMISNAP_OK);
    amisnap_repo_writer_free(&rw);
}

static void commit_snapshot(amisnap_backend *repo, uint32_t days, const char *tag,
                             char snapid_out[17])
{
    commit_snapshot_of(repo, "Work:", days, tag, snapid_out);
}

/* OFS/FFS cut names at 30 characters, so that is what the sweep sees
 * there. It once took every object for garbage and deleted them all. */
static void short_name_tests(void)
{
    amisnap_backend repo;
    amisnap_prune_result result;
    char a[17], b[17], key[AMISNAP_OBJECT_KEY_LEN];
    const char *delete_ids[1];
    uint8_t hash[32];

    TEST_CHECK(system("rm -rf " REPODIR "-short") == 0);
    TEST_CHECK(amisnap_backend_dir_open(REPODIR "-short", &repo) == AMISNAP_OK);
    commit_snapshot(&repo, 2000, "a", a);
    commit_snapshot(&repo, 2001, "b", b);
    TEST_CHECK(system("cd " REPODIR "-short/objects && for f in */*; do "
                      "mv $f $(echo $f | cut -c1-33); done") == 0);
    TEST_CHECK(amisnap_backend_put(&repo, "objects/00/readme", "x", 1) == AMISNAP_OK);

    delete_ids[0] = a;
    TEST_CHECK(amisnap_prune_execute(&repo, NULL, delete_ids, 1, &result) == AMISNAP_OK);
    TEST_CHECK(result.objects_deleted == 1);
    amisnap_blake2s256("same bytes", 10, hash);
    amisnap_repo_object_key(hash, key);
    key[8 + 33] = '\0'; /* "objects/" + "hh/" + 30 */
    TEST_CHECK(amisnap_backend_exists(&repo, key) == 1);
    amisnap_blake2s256("unique to b", 11, hash);
    amisnap_repo_object_key(hash, key);
    key[8 + 33] = '\0';
    TEST_CHECK(amisnap_backend_exists(&repo, key) == 1);
    amisnap_blake2s256("unique to a", 11, hash);
    amisnap_repo_object_key(hash, key);
    key[8 + 33] = '\0';
    TEST_CHECK(amisnap_backend_exists(&repo, key) == 0);
    TEST_CHECK(amisnap_backend_exists(&repo, "objects/00/readme") == 1); /* not ours */

    /* What is left must still verify and be readable by its full name. */
    {
        amisnap_verify_result vr;
        amisnap_content_ref ref;
        amisnap_buf mf, content;
        char mfkey[64];
        int full;

        snprintf(mfkey, sizeof(mfkey), "snapshots/%s.mf", b);
        TEST_CHECK(amisnap_backend_get(&repo, mfkey, &mf) == AMISNAP_OK);
        for (full = 0; full <= 1; full++) {
            TEST_CHECK(amisnap_verify_manifest(&repo, NULL, 0, b, mf.data, mf.len, full, &vr) == AMISNAP_OK);
            TEST_CHECK(vr.objects_checked == 2 && vr.objects_missing == 0 && vr.objects_corrupt == 0);
        }
        amisnap_buf_free(&mf);
        memset(&ref, 0, sizeof(ref));
        amisnap_blake2s256("unique to b", 11, ref.hash);
        ref.size = 11;
        TEST_CHECK(amisnap_repo_fetch_object(&repo, NULL, 0, &ref, &content) == AMISNAP_OK);
        TEST_CHECK(content.len == 11 && memcmp(content.data, "unique to b", 11) == 0);
        amisnap_buf_free(&content);
        amisnap_blake2s256("unique to a", 11, ref.hash); /* pruned: really missing */
        TEST_CHECK(amisnap_repo_fetch_object(&repo, NULL, 0, &ref, &content) == AMISNAP_ERR_NOT_FOUND);
    }
    amisnap_backend_close(&repo);
}

/* KEEP_LAST counts per source: DH0: daily and DH1: once, long ago, must
 * not cost DH1: its only snapshot. */
static void keep_last_tests(void)
{
    /* oldest first; case and a trailing slash don't make a new source */
    static const char *const sources[] = { "DH1:", "DH0:", "Work:A", "dh0:", "DH0:", "Work:a/", "DH0:" };
    enum { N = sizeof(sources) / sizeof(sources[0]) };
    amisnap_backend repo;
    amisnap_prune_result result;
    char ids[N][17], key[64];
    const char *delete_ids[N];
    unsigned char del[N];
    size_t i, bad, n = 0;

    TEST_CHECK(system("rm -rf " REPODIR "-keep") == 0);
    TEST_CHECK(amisnap_backend_dir_open(REPODIR "-keep", &repo) == AMISNAP_OK);
    for (i = 0; i < N; i++) {
        char tag[8];
        snprintf(tag, sizeof(tag), "k%d", (int)i);
        commit_snapshot_of(&repo, sources[i], 3000 + (uint32_t)i, tag, ids[i]);
    }

    TEST_CHECK(amisnap_prune_keep_last(&repo, NULL, (const char (*)[17])ids, N, 2, del, &bad) == AMISNAP_OK);
    /* DH0: has four, so its two oldest go; nothing else has more than two */
    TEST_CHECK(memcmp(del, "\0\1\0\1\0\0\0", N) == 0);

    TEST_CHECK(amisnap_prune_keep_last(&repo, NULL, (const char (*)[17])ids, N, 1, del, &bad) == AMISNAP_OK);
    TEST_CHECK(memcmp(del, "\0\1\1\1\1\0\0", N) == 0);
    for (i = 0; i < N; i++)
        if (del[i]) delete_ids[n++] = ids[i];
    TEST_CHECK(amisnap_prune_execute(&repo, NULL, delete_ids, n, &result) == AMISNAP_OK);
    TEST_CHECK(result.snapshots_deleted == 4 && result.objects_deleted == 4);
    snprintf(key, sizeof(key), "snapshots/%s.mf", ids[0]);
    TEST_CHECK(amisnap_backend_exists(&repo, key) == 1);

    /* An unreadable manifest: refuse, and say which. Not needed for 0
     * (delete all) or when nothing could be deleted anyway. */
    TEST_CHECK(amisnap_backend_remove(&repo, key) == AMISNAP_OK);
    TEST_CHECK(amisnap_backend_put(&repo, key, "junk", 4) == AMISNAP_OK);
    memcpy(ids[1], ids[5], 17);
    memcpy(ids[2], ids[6], 17); /* the three left: DH1: (damaged), Work:A, DH0: */
    TEST_CHECK(amisnap_prune_keep_last(&repo, NULL, (const char (*)[17])ids, 3, 1, del, &bad) < 0);
    TEST_CHECK(bad == 0);
    TEST_CHECK(amisnap_prune_keep_last(&repo, NULL, (const char (*)[17])ids, 3, 3, del, &bad) == AMISNAP_OK);
    TEST_CHECK(memcmp(del, "\0\0\0", 3) == 0);
    TEST_CHECK(amisnap_prune_keep_last(&repo, NULL, (const char (*)[17])ids, 3, 0, del, &bad) == AMISNAP_OK);
    TEST_CHECK(memcmp(del, "\1\1\1", 3) == 0);

    amisnap_backend_close(&repo);
}

/* snapshots/<id>.keep: never deleted, and not counted. */
static void protect_tests(void)
{
    amisnap_backend repo;
    amisnap_prune_result result;
    char ids[4][17], key[64];
    const char *delete_ids[2];
    unsigned char del[4];
    size_t bad;
    int i;

    TEST_CHECK(system("rm -rf " REPODIR "-protect") == 0);
    TEST_CHECK(amisnap_backend_dir_open(REPODIR "-protect", &repo) == AMISNAP_OK);
    for (i = 0; i < 4; i++) {
        char tag[8];
        snprintf(tag, sizeof(tag), "p%d", i);
        commit_snapshot(&repo, 3000 + (uint32_t)i, tag, ids[i]);
    }
    TEST_CHECK(amisnap_prune_protect(&repo, ids[1], 1) == 1);
    TEST_CHECK(amisnap_prune_protect(&repo, ids[1], 1) == 0);
    snprintf(key, sizeof(key), "snapshots/%s.keep", ids[1]);
    TEST_CHECK(amisnap_backend_exists(&repo, key) == 1);
    TEST_CHECK(amisnap_prune_protect(&repo, ids[1], 0) == 1);
    TEST_CHECK(amisnap_prune_protect(&repo, ids[1], 0) == 0);
    TEST_CHECK(amisnap_backend_exists(&repo, key) == 0);
    TEST_CHECK(amisnap_backend_put(&repo, key, "", 0) == AMISNAP_OK); /* any contents will do */
    TEST_CHECK(amisnap_prune_protect(&repo, "0123456789abcdef", 1) == AMISNAP_ERR_NOT_FOUND);
    TEST_CHECK(amisnap_prune_protect(&repo, "0123456789abcdef", 0) == 0);
    TEST_CHECK(amisnap_prune_protect(&repo, "0123456789ABCDEF", 1) == AMISNAP_ERR_MALFORMED);
    TEST_CHECK(amisnap_prune_protect(&repo, "../amisnap.repo", 1) == AMISNAP_ERR_MALFORMED);
    TEST_CHECK(amisnap_prune_protect(&repo, "0123456789abcdef0", 1) == AMISNAP_ERR_MALFORMED);
    /* Names we don't know are not ours to touch. */
    TEST_CHECK(amisnap_backend_put(&repo, "packs/0/x", "x", 1) == AMISNAP_OK);
    TEST_CHECK(amisnap_backend_put(&repo, "snapshots/notes", "x", 1) == AMISNAP_OK);

    TEST_CHECK(amisnap_prune_keep_last(&repo, NULL, (const char (*)[17])ids, 4, 2, del, &bad) == AMISNAP_OK);
    TEST_CHECK(memcmp(del, "\1\2\0\0", 4) == 0);
    TEST_CHECK(amisnap_prune_keep_last(&repo, NULL, (const char (*)[17])ids, 4, 0, del, &bad) == AMISNAP_OK);
    TEST_CHECK(memcmp(del, "\1\2\1\1", 4) == 0);
    TEST_CHECK(amisnap_prune_keep_last(&repo, NULL, (const char (*)[17])ids, 4, 9, del, &bad) == AMISNAP_OK);
    TEST_CHECK(memcmp(del, "\0\2\0\0", 4) == 0);

    delete_ids[0] = ids[0];
    delete_ids[1] = ids[1];
    TEST_CHECK(amisnap_prune_execute(&repo, NULL, delete_ids, 2, &result) == AMISNAP_ERR_PROTECTED);
    TEST_CHECK(result.snapshots_deleted == 0);
    snprintf(key, sizeof(key), "snapshots/%s.mf", ids[0]);
    TEST_CHECK(amisnap_backend_exists(&repo, key) == 1);
    TEST_CHECK(amisnap_prune_execute(&repo, NULL, delete_ids, 1, &result) == AMISNAP_OK);
    TEST_CHECK(result.snapshots_deleted == 1 && result.objects_deleted == 1);
    TEST_CHECK(amisnap_backend_exists(&repo, "packs/0/x") == 1);
    TEST_CHECK(amisnap_backend_exists(&repo, "snapshots/notes") == 1);
    amisnap_backend_close(&repo);
}

/* Enough objects for the mark set to grow several times: exactly the ones
 * only the deleted snapshot had must go. */
static void many_objects_tests(void)
{
    enum { MANY = 1500 }; /* a: 0..999, b: 500..1499 */
    amisnap_backend repo;
    amisnap_prune_result result;
    amisnap_verify_result vr;
    char ids[2][17], data[16], key[AMISNAP_OBJECT_KEY_LEN];
    const char *delete_ids[1];
    uint8_t hash[32];
    int s, i, wrong = 0;

    TEST_CHECK(system("rm -rf " REPODIR "-many") == 0);
    TEST_CHECK(amisnap_backend_dir_open(REPODIR "-many", &repo) == AMISNAP_OK);
    for (s = 0; s < 2; s++) {
        amisnap_repo_writer rw;
        amisnap_snap_meta snap;
        amisnap_volume_meta vol;

        amisnap_repo_writer_init(&rw, &repo, NULL);
        memset(&snap, 0, sizeof(snap));
        snap.created_days = 100 + (uint32_t)s;
        TEST_CHECK(amisnap_repo_writer_snap(&rw, &snap) == AMISNAP_OK);
        memset(&vol, 0, sizeof(vol));
        vol.vol_root = (const uint8_t *)"Work:"; vol.vol_root_len = 5;
        TEST_CHECK(amisnap_repo_writer_volume(&rw, &vol) == AMISNAP_OK);
        for (i = s * 500; i < s * 500 + 1000; i++) {
            amisnap_entry_meta e;
            int n = snprintf(data, sizeof(data), "f%05d", i);

            memset(&e, 0, sizeof(e));
            e.path = (const uint8_t *)data; e.path_len = (size_t)n;
            e.type = AMISNAP_ETYPE_FILE;
            if (amisnap_repo_writer_file(&rw, &e, data, (size_t)n) != AMISNAP_OK) wrong++;
        }
        TEST_CHECK(amisnap_repo_writer_finish(&rw, ids[s]) == AMISNAP_OK);
        amisnap_repo_writer_free(&rw);
    }
    delete_ids[0] = ids[0];
    TEST_CHECK(amisnap_prune_execute(&repo, NULL, delete_ids, 1, &result) == AMISNAP_OK);
    TEST_CHECK(result.objects_deleted == 500);
    for (i = 0; i < MANY; i++) {
        int n = snprintf(data, sizeof(data), "f%05d", i);

        amisnap_blake2s256(data, (size_t)n, hash);
        amisnap_repo_object_key(hash, key);
        if (amisnap_backend_exists(&repo, key) != (i >= 500)) wrong++;
    }
    TEST_CHECK(wrong == 0);
    TEST_CHECK(amisnap_verify_snapshot(&repo, NULL, 0, ids[1], 1, &vr) == AMISNAP_OK);
    TEST_CHECK(vr.objects_checked == 1000 && vr.objects_missing == 0 && vr.objects_corrupt == 0);
    amisnap_backend_close(&repo);
    TEST_CHECK(system("rm -rf " REPODIR "-many") == 0);
}

static int count_snapshots_cb_n;
static void count_snapshots_cb(void *user, const char *snapid)
{
    (void)user; (void)snapid;
    count_snapshots_cb_n++;
}

void run_prune_tests(void)
{
    amisnap_backend repo;
    amisnap_prune_result result;
    const char *delete_ids[1];
    char obj_shared[AMISNAP_OBJECT_KEY_LEN];
    char obj_only_a[AMISNAP_OBJECT_KEY_LEN];
    char obj_only_b[AMISNAP_OBJECT_KEY_LEN];
    uint8_t hash[32];

    g_snapid_a = snapid_a_buf;
    g_snapid_b = snapid_b_buf;

    short_name_tests();
    keep_last_tests();
    protect_tests();
    many_objects_tests();

    TEST_CHECK(system("rm -rf " REPODIR) == 0);
    TEST_CHECK(amisnap_backend_dir_open(REPODIR, &repo) == AMISNAP_OK);

    commit_snapshot(&repo, 2000, "a", g_snapid_a);
    commit_snapshot(&repo, 2001, "b", g_snapid_b);

    /* Recompute the three objects' own keys independently of the
     * writer, the same way the format.md disaster-recovery reader
     * would: hash the plaintext ourselves, don't trust repo.c's own
     * bookkeeping for what this test is checking. */
    {
        amisnap_blake2s256("same bytes", 10, hash);
        amisnap_repo_object_key(hash, obj_shared);
        amisnap_blake2s256("unique to a", 11, hash);
        amisnap_repo_object_key(hash, obj_only_a);
        amisnap_blake2s256("unique to b", 11, hash);
        amisnap_repo_object_key(hash, obj_only_b);
    }

    TEST_CHECK(amisnap_backend_exists(&repo, obj_shared) == 1);
    TEST_CHECK(amisnap_backend_exists(&repo, obj_only_a) == 1);
    TEST_CHECK(amisnap_backend_exists(&repo, obj_only_b) == 1);

    /* A stray tmp/ leftover, simulating an interrupted run -- prune
     * must sweep it even though nothing ever referenced it. */
    TEST_CHECK(amisnap_backend_put(&repo, "tmp/orphan", "x", 1) == AMISNAP_OK);
    TEST_CHECK(amisnap_backend_exists(&repo, "tmp/orphan") == 1);

    /* --- Prune snapshot A. "shared.txt"'s object must survive (B
     * still references it); "onlyA.txt"'s object must not. --- */
    delete_ids[0] = g_snapid_a;
    TEST_CHECK(amisnap_prune_execute(&repo, NULL, delete_ids, 1, &result) == AMISNAP_OK);
    TEST_CHECK(result.snapshots_deleted == 1);
    TEST_CHECK(result.objects_deleted == 1); /* only "onlyA.txt"'s object */
    TEST_CHECK(result.tmp_deleted == 1);

    TEST_CHECK(amisnap_backend_exists(&repo, obj_shared) == 1);
    TEST_CHECK(amisnap_backend_exists(&repo, obj_only_a) == 0);
    TEST_CHECK(amisnap_backend_exists(&repo, obj_only_b) == 1);
    TEST_CHECK(amisnap_backend_exists(&repo, "tmp/orphan") == 0);

    /* Snapshot A itself is gone; B remains and is the only one listed. */
    {
        char key[64];
        snprintf(key, sizeof(key), "snapshots/%s.mf", g_snapid_a);
        TEST_CHECK(amisnap_backend_exists(&repo, key) == 0);
        snprintf(key, sizeof(key), "snapshots/%s.mf", g_snapid_b);
        TEST_CHECK(amisnap_backend_exists(&repo, key) == 1);
    }
    count_snapshots_cb_n = 0;
    TEST_CHECK(amisnap_repo_list_snapshots(&repo, count_snapshots_cb, NULL) == AMISNAP_OK);
    TEST_CHECK(count_snapshots_cb_n == 1);

    /* --- A repeat prune of the same (now-gone) id is a harmless no-op,
     * not an error -- amisnap_backend_remove's own AMISNAP_ERR_NOT_FOUND
     * must not abort the call. --- */
    TEST_CHECK(amisnap_prune_execute(&repo, NULL, delete_ids, 1, &result) == AMISNAP_OK);
    TEST_CHECK(result.snapshots_deleted == 0);
    TEST_CHECK(amisnap_backend_exists(&repo, obj_shared) == 1);
    TEST_CHECK(amisnap_backend_exists(&repo, obj_only_b) == 1);

    /* --- Pruning every remaining snapshot leaves an empty repository:
     * every object gone, nothing left referenced. --- */
    delete_ids[0] = g_snapid_b;
    TEST_CHECK(amisnap_prune_execute(&repo, NULL, delete_ids, 1, &result) == AMISNAP_OK);
    TEST_CHECK(result.snapshots_deleted == 1);
    TEST_CHECK(amisnap_backend_exists(&repo, obj_shared) == 0);
    TEST_CHECK(amisnap_backend_exists(&repo, obj_only_b) == 0);
    count_snapshots_cb_n = 0;
    TEST_CHECK(amisnap_repo_list_snapshots(&repo, count_snapshots_cb, NULL) == AMISNAP_OK);
    TEST_CHECK(count_snapshots_cb_n == 0);

    amisnap_backend_close(&repo);
    TEST_CHECK(system("rm -rf " REPODIR) == 0);

    /* --- Safety guard: a repository whose snapshots/ directory is
     * missing (accidentally removed, or a half-finished copy that has
     * objects/ but not snapshots/) must NOT let one prune wipe every
     * object. The directory backend maps a missing dir to an empty
     * listing, so without the guard the sweep would delete all of
     * objects/. prune must refuse (error, objects intact) when it saw
     * zero snapshots AND deleted none of its own this run. --- */
    {
        amisnap_backend repo2;

        TEST_CHECK(system("rm -rf " REPODIR) == 0);
        TEST_CHECK(amisnap_backend_dir_open(REPODIR, &repo2) == AMISNAP_OK);
        commit_snapshot(&repo2, 2002, "c", snapid_a_buf);
        /* Blow away just snapshots/, leaving objects/ intact. */
        TEST_CHECK(system("rm -rf " REPODIR "/snapshots") == 0);

        /* A KEEP_LAST-style no-op (empty delete list): nothing deleted,
         * zero snapshots seen -> must refuse rather than sweep. */
        TEST_CHECK(amisnap_prune_execute(&repo2, NULL, NULL, 0, &result)
                   == AMISNAP_ERR_MISSING_FIELD);
        /* Objects survived -- the whole point. */
        {
            amisnap_blake2s256("same bytes", 10, hash);
            amisnap_repo_object_key(hash, obj_shared);
            TEST_CHECK(amisnap_backend_exists(&repo2, obj_shared) == 1);
        }
        amisnap_backend_close(&repo2);
        TEST_CHECK(system("rm -rf " REPODIR) == 0);
    }
}
