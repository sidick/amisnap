/* test_plan.c -- plan.c's arithmetic, and amisnap_restore_plan(). */
#include <stdlib.h>
#include <string.h>

#include "backend_dir.h"
#include "plan.h"
#include "repo.h"
#include "restore.h"
#include "test.h"

#define REPODIR "build/test-plan-repo"

static amisnap_entry_meta entry(const char *path, int type, uint64_t size)
{
    amisnap_entry_meta e;

    memset(&e, 0, sizeof(e));
    e.path = (const uint8_t *)path;
    e.path_len = strlen(path);
    e.type = (uint8_t)type;
    e.size = size;
    e.has_size = type == AMISNAP_ETYPE_FILE;
    return e;
}

static amisnap_plan_old there(int is_dir, uint64_t size)
{
    amisnap_plan_old o;

    memset(&o, 0, sizeof(o));
    o.present = 1;
    o.is_dir = is_dir;
    o.size = size;
    return o;
}

static uint64_t blocks_for(uint32_t block_size, uint64_t size)
{
    static const amisnap_plan_old none;
    amisnap_entry_meta e = entry("f", AMISNAP_ETYPE_FILE, size);
    amisnap_plan p;

    amisnap_plan_init(&p, block_size, 0);
    amisnap_plan_add(&p, &e, &none);
    return amisnap_plan_need(&p) / block_size - 4; /* less what every restore takes */
}

static void cost_tests(void)
{
    /* Measured on real floppies under Kickstart 3.1, by Info() before and
     * after writing a file of that size. */
    static const struct { uint32_t size, ffs, ofs; } seen[] = {
        { 0, 1, 1 }, { 1, 2, 2 }, { 488, 2, 2 }, { 489, 2, 3 }, { 512, 2, 3 }, { 513, 3, 3 },
        { 35136, 70, 73 }, { 35137, 70, 75 }, { 36864, 73, 78 }, { 36865, 75, 78 },
        { 73728, 146, 155 }, { 73729, 148, 155 }
    };
    static const amisnap_plan_old none;
    amisnap_plan p;
    amisnap_entry_meta e;
    amisnap_plan_old old;
    size_t i;

    for (i = 0; i < sizeof(seen) / sizeof(seen[0]); i++) {
        TEST_CHECK(blocks_for(512, seen[i].size) == seen[i].ffs);
        TEST_CHECK(blocks_for(488, seen[i].size) == seen[i].ofs);
    }

    /* Bytes only. The old file is there until the new one is complete. */
    amisnap_plan_init(&p, 0, 0);
    e = entry("a", AMISNAP_ETYPE_FILE, 1000);
    old = there(0, 900);
    amisnap_plan_add(&p, &e, &old);
    TEST_CHECK(p.net == 100 && amisnap_plan_need(&p) == 1000);
    /* KEEPOLD: nothing gets free, and there is a list. */
    {
        amisnap_plan k;

        amisnap_plan_init(&k, 0, 0);
        k.keep_old = 1;
        amisnap_plan_add(&k, &e, &old);
        amisnap_plan_add(&k, &e, &old);
        TEST_CHECK(k.net == 2000 && amisnap_plan_need(&k) == 2000 + 2 * 64);
        amisnap_plan_init(&k, 512, 0);
        k.keep_old = 1;
        amisnap_plan_add(&k, &e, &old);
        TEST_CHECK(amisnap_plan_need(&k) == (4 + 3 + 2 + 1) * 512);
    }
    e = entry("b", AMISNAP_ETYPE_FILE, 10);
    old = there(0, 5000);
    amisnap_plan_add(&p, &e, &old); /* makes room */
    e = entry("c", AMISNAP_ETYPE_FILE, 4000);
    amisnap_plan_add(&p, &e, &none);
    TEST_CHECK(p.net == -890 && amisnap_plan_need(&p) == 1000);
    e = entry("d", AMISNAP_ETYPE_FILE, 0x100000000ull);
    amisnap_plan_add(&p, &e, &none);
    TEST_CHECK(amisnap_plan_need(&p) == 0x100000000ull - 890);
}

static void step_tests(void)
{
    static const amisnap_plan_old none;
    amisnap_plan p;
    amisnap_plan_step s;
    amisnap_entry_meta e = entry("x/file", AMISNAP_ETYPE_FILE, 7);
    amisnap_plan_old old = there(0, 7);

    amisnap_plan_init(&p, 512, 30);
    TEST_CHECK(amisnap_plan_add(&p, &e, &none).action == AMISNAP_PLAN_NEW);
    old.prot = 0x10; /* the archive bit is no difference */
    s = amisnap_plan_add(&p, &e, &old);
    TEST_CHECK(s.action == AMISNAP_PLAN_SAME && s.diff == 0 && !s.name_cut);
    old.size = 8; old.prot = 1; old.date_ticks = 1; old.comment = (const uint8_t *)"c"; old.comment_len = 1;
    s = amisnap_plan_add(&p, &e, &old);
    TEST_CHECK(s.action == AMISNAP_PLAN_CHANGE && s.diff == 15);
    e.has_comment = 1; e.comment = (const uint8_t *)"d"; e.comment_len = 1;
    old = there(0, 7);
    old.comment = (const uint8_t *)"d"; old.comment_len = 1;
    TEST_CHECK(amisnap_plan_add(&p, &e, &old).action == AMISNAP_PLAN_SAME);
    old.comment = (const uint8_t *)"e";
    TEST_CHECK(amisnap_plan_add(&p, &e, &old).diff == AMISNAP_DIFF_COMMENT);
    TEST_CHECK(p.files == 5 && p.new_files == 1 && p.same_files == 2 && p.changed_files == 2);

    old = there(1, 0);
    TEST_CHECK(amisnap_plan_add(&p, &e, &old).action == AMISNAP_PLAN_BLOCKED);
    e = entry("d", AMISNAP_ETYPE_DIR, 0);
    old.size = 9; /* means nothing for a directory */
    TEST_CHECK(amisnap_plan_add(&p, &e, &old).action == AMISNAP_PLAN_SAME);
    old = there(0, 0);
    TEST_CHECK(amisnap_plan_add(&p, &e, &old).action == AMISNAP_PLAN_BLOCKED);
    TEST_CHECK(p.blocked == 2);
    TEST_CHECK(amisnap_plan_add(&p, &e, &none).action == AMISNAP_PLAN_NEW && p.new_dirs == 1);
    e = entry("l", AMISNAP_ETYPE_SOFTLINK, 0);
    TEST_CHECK(amisnap_plan_add(&p, &e, &none).action == AMISNAP_PLAN_LINK && p.links == 1);

    e = entry("0123456789012345678901234567890/012345678901234567890123456789", AMISNAP_ETYPE_FILE, 0);
    TEST_CHECK(!amisnap_plan_add(&p, &e, &none).name_cut); /* 30: fits */
    e = entry("d/0123456789012345678901234567890", AMISNAP_ETYPE_FILE, 0);
    TEST_CHECK(amisnap_plan_add(&p, &e, &none).name_cut && p.names_cut == 1);
    amisnap_plan_init(&p, 0, 0);
    TEST_CHECK(!amisnap_plan_add(&p, &e, &none).name_cut);
}

static int collect(void *user, const amisnap_entry_meta *e)
{
    char *out = (char *)user;

    if (e->path_len == 4 && memcmp(e->path, "stop", 4) == 0) return 77;
    strncat(out, e->path_len ? (const char *)e->path : "", e->path_len);
    strcat(out, ";");
    return 0;
}

static void commit(amisnap_backend *repo, const amisnap_entry_meta *list, size_t n, char snapid[17])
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
    for (i = 0; i < n; i++) {
        amisnap_entry_meta e = list[i];

        if (e.type == AMISNAP_ETYPE_FILE) TEST_CHECK(amisnap_repo_writer_file(&rw, &e, "abc", 3) == AMISNAP_OK);
        else TEST_CHECK(amisnap_repo_writer_entry(&rw, &e) == AMISNAP_OK);
    }
    TEST_CHECK(amisnap_repo_writer_finish(&rw, snapid) == AMISNAP_OK);
    amisnap_repo_writer_free(&rw);
}

static void walk_tests(void)
{
    amisnap_backend repo;
    amisnap_restore_options opts;
    amisnap_entry_meta list[5];
    char snapid[17], out[100] = "", key[40];
    amisnap_buf mf;

    TEST_CHECK(system("rm -rf " REPODIR) == 0);
    TEST_CHECK(amisnap_backend_dir_open(REPODIR, &repo) == AMISNAP_OK);
    list[0] = entry("", AMISNAP_ETYPE_DIR, 0);
    list[1] = entry("a", AMISNAP_ETYPE_DIR, 0);
    list[2] = entry("a/b", AMISNAP_ETYPE_FILE, 3);
    list[3] = entry("l", AMISNAP_ETYPE_SOFTLINK, 0);
    list[3].has_link = 1; list[3].link = (const uint8_t *)"a"; list[3].link_len = 1;
    list[4] = entry("z", AMISNAP_ETYPE_FILE, 3);
    commit(&repo, list, 5, snapid);
    /* Contents aren't needed: a plan is quick. */
    TEST_CHECK(system("rm -rf " REPODIR "/objects") == 0);
    TEST_CHECK(amisnap_restore_plan(&repo, NULL, snapid, NULL, collect, out) == AMISNAP_OK);
    TEST_CHECK(strcmp(out, ";a;a/b;l;z;") == 0);
    out[0] = '\0';
    memset(&opts, 0, sizeof(opts));
    opts.subtree_prefix = (const uint8_t *)"a"; opts.subtree_prefix_len = 1;
    TEST_CHECK(amisnap_restore_plan(&repo, NULL, snapid, &opts, collect, out) == AMISNAP_OK);
    TEST_CHECK(strcmp(out, "a;a/b;") == 0);

    /* A damaged manifest is found, and so are paths leading outside. */
    snprintf(key, sizeof(key), "snapshots/%s.mf", snapid);
    TEST_CHECK(amisnap_backend_get(&repo, key, &mf) == AMISNAP_OK);
    mf.data[mf.len - 40] ^= 1;
    TEST_CHECK(amisnap_backend_put(&repo, key, mf.data, mf.len) == AMISNAP_OK);
    amisnap_buf_free(&mf);
    TEST_CHECK(amisnap_restore_plan(&repo, NULL, snapid, NULL, collect, out) < 0);
    list[1] = entry("Sys:x", AMISNAP_ETYPE_FILE, 3);
    commit(&repo, list, 2, snapid);
    out[0] = '\0';
    TEST_CHECK(amisnap_restore_plan(&repo, NULL, snapid, NULL, collect, out) == AMISNAP_ERR_UNSAFE_PATH);
    TEST_CHECK(strcmp(out, ";") == 0);
    list[1] = list[3];
    list[2] = entry("l/x", AMISNAP_ETYPE_FILE, 3);
    commit(&repo, list, 3, snapid);
    out[0] = '\0';
    TEST_CHECK(amisnap_restore_plan(&repo, NULL, snapid, NULL, collect, out) == AMISNAP_ERR_UNSAFE_PATH);
    list[1] = entry("stop", AMISNAP_ETYPE_FILE, 3);
    commit(&repo, list, 2, snapid);
    TEST_CHECK(amisnap_restore_plan(&repo, NULL, snapid, NULL, collect, out) == 77);
    amisnap_backend_close(&repo);
    TEST_CHECK(system("rm -rf " REPODIR) == 0);
}

void run_plan_tests(void)
{
    cost_tests();
    step_tests();
    walk_tests();
}
