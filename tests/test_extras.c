/* test_extras.c -- extras.c: what RESTORE DELETE may delete, and what the
 * snapshot says it missed. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "backend_dir.h"
#include "base.h"
#include "extras.h"
#include "repo.h"
#include "restore.h"
#include "test.h"

#define REPODIR "build/test-extras-repo"
#define DESTDIR "build/test-extras-dest"

static amisnap_entry_meta entry(const char *path, int type)
{
    amisnap_entry_meta e;

    memset(&e, 0, sizeof(e));
    e.path = (const uint8_t *)path; e.path_len = strlen(path);
    e.type = (uint8_t)type;
    return e;
}

static void add(amisnap_extras *x, const char *path)
{
    amisnap_entry_meta e = entry(path, AMISNAP_ETYPE_FILE);
    TEST_CHECK(amisnap_extras_add(x, &e) == AMISNAP_OK);
}

static void spare(amisnap_extras *x, const char *path)
{
    TEST_CHECK(amisnap_extras_spare(x, (const uint8_t *)path, strlen(path)) == AMISNAP_OK);
}

/* One letter for each: d(elete), s(ame), k(eep). */
static const char *fates(const amisnap_extras *x)
{
    static char out[64];
    size_t i;

    for (i = 0; i < x->count; i++) out[i] = "dsk"[x->list[i]->fate];
    out[i] = '\0';
    return out;
}

#define N30 "123456789012345678901234567890"

static void name_tests(void)
{
    amisnap_extras x;
    char many[20];
    int i;

    amisnap_extras_init(&x, 30);
    spare(&x, "nothing here yet");
    add(&x, "a"); add(&x, "a/b"); add(&x, "a/bc"); add(&x, "caf\xe9"); add(&x, "x\xf7"); add(&x, N30);
    add(&x, N30 "/y");
    TEST_CHECK(strcmp(fates(&x), "ddddddd") == 0);
    spare(&x, "A/B");
    TEST_CHECK(strcmp(fates(&x), "dsddddd") == 0);
    spare(&x, "CAF\xc9"); spare(&x, "X\xd7"); /* a times sign is no letter */
    TEST_CHECK(strcmp(fates(&x), "dsdsddd") == 0);
    spare(&x, N30 "and more"); /* cut short when it was restored */
    TEST_CHECK(strcmp(fates(&x), "dsdsdsd") == 0);
    spare(&x, N30 "and more/Y");
    TEST_CHECK(strcmp(fates(&x), "dsdsdss") == 0);
    spare(&x, "a/b/c"); spare(&x, "ab"); spare(&x, "");
    TEST_CHECK(strcmp(fates(&x), "dsdsdss") == 0);
    amisnap_extras_free(&x);

    /* Longest name not known: only a guess, so it says so. */
    amisnap_extras_init(&x, 0);
    add(&x, N30); add(&x, N30 "x"); add(&x, N30 "z");
    spare(&x, N30 "X");
    TEST_CHECK(strcmp(fates(&x), "ksk") == 0);
    amisnap_extras_free(&x);

    amisnap_extras_init(&x, 107);
    add(&x, N30 "x"); add(&x, N30 "z");
    spare(&x, N30 "X");
    TEST_CHECK(strcmp(fates(&x), "sd") == 0);
    for (i = 0; i < 1000; i++) {
        sprintf(many, "many/%d", i);
        add(&x, many);
    }
    for (i = 0; i < 1000; i += 2) {
        sprintf(many, "MANY/%d", i);
        spare(&x, many);
    }
    for (i = 0; i < 1000; i++)
        TEST_CHECK(x.list[i + 2]->fate == (i % 2 ? AMISNAP_EXTRA_DELETE : AMISNAP_EXTRA_SAME));
    amisnap_extras_free(&x);
}

static void missed_tests(void)
{
    static const char *const repos[] = {
        "snapshots/0123456789abcdef.mf", "Old/Snapshots/0123456789ABCDEF.MF"
    };
    static const char *const others[] = {
        "snapshots/0123456789abcdef.mfx", "xsnapshots/0123456789abcdef.mf", "snapshots/0123456789abcdeg.mf",
        "0123456789abcdef.mf"
    };
    amisnap_extras x;
    size_t i;

    amisnap_extras_init(&x, 30);
    add(&x, "a"); add(&x, "a/b"); add(&x, "a/b/c"); add(&x, "a/b/c/d"); add(&x, "a/bb"); add(&x, "b");
    amisnap_extras_spare_below(&x, (const uint8_t *)"A/B/c", 5);
    TEST_CHECK(strcmp(fates(&x), "kkkkdd") == 0); /* and the way there */
    amisnap_extras_spare_below(&x, (const uint8_t *)"zz", 2);
    TEST_CHECK(strcmp(fates(&x), "kkkkdd") == 0);
    amisnap_extras_free(&x);

    for (i = 0; i < 2; i++) {
        amisnap_extras_init(&x, 30);
        add(&x, repos[i]);
        TEST_CHECK(x.has_repo);
        amisnap_extras_free(&x);
    }
    amisnap_extras_init(&x, 30);
    for (i = 0; i < 4; i++) add(&x, others[i]);
    TEST_CHECK(!x.has_repo);
    amisnap_extras_free(&x);
}

static void append(void *user, const uint8_t *path, size_t len)
{
    strncat((char *)user, (const char *)path, len);
    strcat((char *)user, ";");
}

static void snapshot(amisnap_backend *repo, const amisnap_buf *missed, char snapid[17])
{
    amisnap_repo_writer rw;
    amisnap_snap_meta snap;
    amisnap_volume_meta vol;
    amisnap_entry_meta e = entry("", AMISNAP_ETYPE_DIR);

    memset(&snap, 0, sizeof(snap));
    snap.order = AMISNAP_ORDER_TREE;
    memset(&vol, 0, sizeof(vol));
    vol.vol_root = (const uint8_t *)"Work:"; vol.vol_root_len = 5;
    amisnap_repo_writer_init(&rw, repo, NULL);
    TEST_CHECK(amisnap_repo_writer_snap(&rw, &snap) == AMISNAP_OK);
    TEST_CHECK(amisnap_repo_writer_volume(&rw, &vol) == AMISNAP_OK);
    TEST_CHECK(amisnap_repo_writer_entry(&rw, &e) == AMISNAP_OK);
    e = entry("f", AMISNAP_ETYPE_FILE);
    e.has_size = 1; e.size = 3;
    TEST_CHECK(amisnap_repo_writer_file(&rw, &e, "abc", 3) == AMISNAP_OK);
    e = entry("l", AMISNAP_ETYPE_SOFTLINK);
    e.has_link = 1; e.link = (const uint8_t *)"f"; e.link_len = 1;
    TEST_CHECK(amisnap_repo_writer_entry(&rw, &e) == AMISNAP_OK);
    TEST_CHECK(amisnap_repo_writer_volume_end(&rw, 9, 0, missed) == AMISNAP_OK);
    TEST_CHECK(amisnap_repo_writer_finish(&rw, snapid) == AMISNAP_OK);
    amisnap_repo_writer_free(&rw);
}

/* Read back as RESTORE does, through a base read to its end or not at all. */
static void check_missed(amisnap_backend *repo, const char *snapid, int walk, int has, const char *want)
{
    amisnap_base b;
    char got[100] = "";

    TEST_CHECK(amisnap_base_open(&b, repo, NULL, snapid, NULL) == AMISNAP_OK);
    while (walk && amisnap_base_next_before(&b, NULL, 0))
        ;
    TEST_CHECK(amisnap_base_finish(&b) == AMISNAP_OK);
    TEST_CHECK(b.has_missed == has);
    TEST_CHECK(amisnap_manifest_missed(b.missed.data, b.missed.len, append, got) == AMISNAP_OK);
    TEST_CHECK(strcmp(got, want) == 0);
    amisnap_base_close(&b);
}

/* --- before_links: after the files, before links and metadata --- */
static char order[100];
static int hook_result;

static void restored(void *user, const amisnap_entry_meta *e)
{
    (void)user;
    append(order, e->path, e->path_len);
}

static int make_link(void *user, const amisnap_entry_meta *e)
{
    restored(user, e);
    return 1;
}

static int before_links(void *user)
{
    FILE *f = fopen(DESTDIR "/f", "rb");

    (void)user;
    TEST_CHECK(f != NULL);
    if (f) fclose(f);
    strcat(order, "HOOK;");
    return hook_result;
}

static void hook_tests(amisnap_backend *repo, const char *snapid)
{
    amisnap_backend dest;
    amisnap_restore_options o;
    amisnap_restore_result r;

    TEST_CHECK(amisnap_backend_dir_open(DESTDIR, &dest) == AMISNAP_OK);
    memset(&o, 0, sizeof(o));
    o.on_entry_restored = restored;
    o.before_links = before_links;
    TEST_CHECK(amisnap_restore_snapshot(repo, &dest, NULL, 0, snapid, &o, &r) == AMISNAP_OK);
    TEST_CHECK(strcmp(order, "f;HOOK;;") == 0 && r.links_skipped == 1); /* the root last */
    o.make_link = make_link;
    order[0] = '\0';
    TEST_CHECK(amisnap_restore_snapshot(repo, &dest, NULL, 0, snapid, &o, &r) == AMISNAP_OK);
    TEST_CHECK(strcmp(order, "f;HOOK;l;;") == 0 && r.links_made == 1);
    hook_result = AMISNAP_ERR_ABORTED;
    order[0] = '\0';
    TEST_CHECK(amisnap_restore_snapshot(repo, &dest, NULL, 0, snapid, &o, &r) == AMISNAP_ERR_ABORTED);
    TEST_CHECK(strcmp(order, "f;HOOK;") == 0);
    amisnap_backend_close(&dest);
}

void run_extras_tests(void)
{
    amisnap_backend repo;
    amisnap_buf missed;
    char snapid[17];

    name_tests();
    missed_tests();

    TEST_CHECK(system("rm -rf " REPODIR " " DESTDIR) == 0);
    TEST_CHECK(amisnap_backend_dir_open(REPODIR, &repo) == AMISNAP_OK);
    amisnap_buf_init(&missed);
    snapshot(&repo, NULL, snapid);
    check_missed(&repo, snapid, 1, 0, "");
    snapshot(&repo, &missed, snapid);
    check_missed(&repo, snapid, 1, 1, "");
    TEST_CHECK(amisnap_buf_bytes(&missed, "a/b\0c", 6) == AMISNAP_OK);
    snapshot(&repo, &missed, snapid);
    check_missed(&repo, snapid, 1, 1, "a/b;c;");
    check_missed(&repo, snapid, 0, 1, "a/b;c;");
    amisnap_buf_free(&missed);
    hook_tests(&repo, snapid);
    amisnap_backend_close(&repo);
    TEST_CHECK(system("rm -rf " REPODIR " " DESTDIR) == 0);
}
