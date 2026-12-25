/* test_compare.c -- compare.c, against a list of entries as the scanner
 * would give them, and against a second snapshot. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "backend_dir.h"
#include "blake2s.h"
#include "compare.h"
#include "repo.h"
#include "test.h"

#define REPODIR "build/test-compare-repo"

typedef struct {
    const char *path;
    int type;
    const char *text; /* contents, or where a link leads */
    uint32_t prot, date;
    const char *comment;
} item;

#define F AMISNAP_ETYPE_FILE
#define D AMISNAP_ETYPE_DIR
#define S AMISNAP_ETYPE_SOFTLINK
#define A 0x10 /* the archive bit */

static const item before[] = {
    { "", D, 0, 0, 1, 0 },
    { "Docs", D, 0, 0, 1, 0 },
    { "Docs/a", F, "one", 0, 1, 0 },
    { "Docs/b", F, "two", 0, 1, "note" },
    { "Docs.info", F, "icon", 0, 1, 0 },
    { "comment", F, "same", 0, 1, "old" },
    { "edited", F, "abc", 0, 1, 0 },
    { "gone", D, 0, 0, 1, 0 },
    { "gone/x", F, "x", 0, 1, 0 },
    { "grown", F, "abc", 0, 1, 0 },
    { "kind", F, "abc", 0, 1, 0 },
    { "link", S, "Docs/a", 0, 1, 0 },
    { "link2", S, "Docs/a", 0, 1, 0 },
    { "prot", F, "same", 0, 1, 0 },
    { "sly", F, "abc", 0, 1, 0 },
    { "touched", F, "same", 0, 1, 0 },
    { "zero", F, "", 0, 1, 0 }
};
static const item after[] = {
    { "", D, 0, 0, 2, 0 },
    { "Docs", D, 0, 0, 1, 0 },
    { "Docs/a", F, "one", A, 1, 0 },
    { "Docs/b", F, "two", A, 1, "note" },
    { "Docs/c", F, "new", 0, 1, 0 },
    { "Docs.info", F, "icon", A, 1, 0 },
    { "comment", F, "same", A, 1, "new" },
    { "edited", F, "abd", 0, 1, 0 }, /* only the archive bit tells */
    { "grown", F, "abcd", 0, 2, 0 },
    { "kind", D, 0, 0, 1, 0 },
    { "link", S, "Docs/b", 0, 1, 0 },
    { "link2", S, "Docs/a", 0, 2, 0 },
    { "prot", F, "same", A | 1, 1, 0 },
    { "sly", F, "abd", A, 1, 0 }, /* nothing tells: needs `full` */
    { "touched", F, "same", 0, 2, 0 },
    { "zero", F, "", 0, 1, 0 }
};
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

static amisnap_entry_meta entry(const item *it)
{
    amisnap_entry_meta e;

    memset(&e, 0, sizeof(e));
    e.path = (const uint8_t *)it->path; e.path_len = strlen(it->path);
    e.type = (uint8_t)it->type;
    e.prot = it->prot;
    e.date_days = it->date;
    if (it->comment) {
        e.has_comment = 1;
        e.comment = (const uint8_t *)it->comment; e.comment_len = strlen(it->comment);
    }
    if (it->type == F) { e.has_size = 1; e.size = strlen(it->text); }
    if (it->type == S) { e.has_link = 1; e.link = (const uint8_t *)it->text; e.link_len = strlen(it->text); }
    return e;
}

static void commit(amisnap_backend *repo, const item *list, size_t n, const char *rules, char snapid[17])
{
    amisnap_repo_writer rw;
    amisnap_snap_meta snap;
    amisnap_volume_meta vol;
    amisnap_exclude_list ex;
    size_t i;

    memset(&snap, 0, sizeof(snap));
    snap.order = AMISNAP_ORDER_TREE;
    memset(&vol, 0, sizeof(vol));
    vol.vol_root = (const uint8_t *)"Work:"; vol.vol_root_len = 5;
    TEST_CHECK(amisnap_exclude_parse(rules, strlen(rules), &ex) == AMISNAP_OK);
    vol.has_exclude = 1; vol.exclude = &ex;
    amisnap_repo_writer_init(&rw, repo, NULL);
    TEST_CHECK(amisnap_repo_writer_snap(&rw, &snap) == AMISNAP_OK);
    TEST_CHECK(amisnap_repo_writer_volume(&rw, &vol) == AMISNAP_OK);
    for (i = 0; i < n; i++) {
        amisnap_entry_meta e = entry(&list[i]);

        if (e.type == F) TEST_CHECK(amisnap_repo_writer_file(&rw, &e, list[i].text, strlen(list[i].text)) == AMISNAP_OK);
        else TEST_CHECK(amisnap_repo_writer_entry(&rw, &e) == AMISNAP_OK);
    }
    TEST_CHECK(amisnap_repo_writer_finish(&rw, snapid) == AMISNAP_OK);
    amisnap_repo_writer_free(&rw);
    amisnap_exclude_free(&ex);
}

/* --- What a run said, and what it read --- */
static char said[1000];
static char was_read[1000];
static const char *unreadable;

static int say(void *user, const amisnap_entry_meta *was, const amisnap_entry_meta *is, unsigned diff)
{
    const amisnap_entry_meta *e = is ? is : was;

    (void)user;
    sprintf(said + strlen(said), "%s%.*s", !was ? "+" : !is ? "-" : diff & AMISNAP_DIFF_REAL ? "!" : "~",
            (int)e->path_len, (const char *)e->path);
    if (was && is) sprintf(said + strlen(said), "=%u", diff);
    strcat(said, " ");
    return 0;
}

typedef struct { const char *at; size_t step; int fail; } text_reader;

static int read_text(void *user, void *buf, size_t want, size_t *got)
{
    text_reader *t = (text_reader *)user;

    if (t->fail) return AMISNAP_ERR_IO;
    *got = strlen(t->at);
    if (*got > want) *got = want;
    if (*got > t->step) *got = t->step;
    memcpy(buf, t->at, *got);
    t->at += *got;
    return AMISNAP_OK;
}

static int same_content(void *user, const amisnap_entry_meta *was, const amisnap_entry_meta *is)
{
    uint8_t buf[2];
    size_t i;

    (void)user;
    sprintf(was_read + strlen(was_read), "%.*s ", (int)is->path_len, (const char *)is->path);
    for (i = 0; i < COUNT(after); i++) {
        text_reader t = { after[i].text, 9, 0 };

        if (strlen(after[i].path) != is->path_len || memcmp(after[i].path, is->path, is->path_len) != 0) continue;
        if (unreadable && strcmp(unreadable, after[i].path) == 0) return AMISNAP_COMPARE_UNREAD;
        return amisnap_compare_data(was, buf, sizeof(buf), read_text, &t);
    }
    return AMISNAP_ERR_IO;
}

static amisnap_compare run(amisnap_backend *repo, const char *snapid, const char *subtree, int full)
{
    amisnap_base was;
    amisnap_compare c;
    amisnap_compare_options o;
    size_t i;

    said[0] = was_read[0] = '\0';
    memset(&o, 0, sizeof(o));
    o.report = say; o.same_content = same_content; o.full = full;
    o.subtree = (const uint8_t *)subtree; o.subtree_len = strlen(subtree);
    TEST_CHECK(amisnap_base_open(&was, repo, NULL, snapid, NULL) == AMISNAP_OK);
    amisnap_compare_init(&c, &was, &o);
    for (i = 0; i < COUNT(after); i++) {
        amisnap_entry_meta e = entry(&after[i]);
        TEST_CHECK(amisnap_compare_entry(&c, &e) == AMISNAP_OK);
    }
    TEST_CHECK(amisnap_compare_finish(&c) == AMISNAP_OK);
    amisnap_base_close(&was);
    return c;
}

static void live_tests(amisnap_backend *repo, const char *snapid)
{
    amisnap_compare c = run(repo, snapid, "", 0);

    TEST_CHECK(strcmp(said, "+Docs/c ~comment=8 !edited=128 -gone -gone/x !grown=131 !kind=64 !link=32 "
                            "~prot=4 ~touched=2 ") == 0);
    /* What looks unchanged isn't read, nor what is of another size. */
    TEST_CHECK(strcmp(was_read, "comment edited prot touched zero ") == 0);
    TEST_CHECK(c.added == 1 && c.removed == 2 && c.changed == 4 && c.metadata == 3);
    TEST_CHECK(c.same == 6 && c.only_dates == 2 && c.seen == 18 && c.unread == 0 && c.left_out == 0);

    c = run(repo, snapid, "", 1);
    TEST_CHECK(strstr(said, "!sly=128 ") != NULL && c.changed == 5 && c.same == 5);

    unreadable = "comment";
    c = run(repo, snapid, "", 0);
    TEST_CHECK(strstr(said, "~comment=264 ") != NULL && c.unread == 1 && c.metadata == 3);
    unreadable = "zero";
    c = run(repo, snapid, "", 0);
    TEST_CHECK(strstr(said, "~zero=256 ") != NULL && c.unread == 1 && c.metadata == 3);
    unreadable = NULL;

    c = run(repo, snapid, "docs", 0); /* not Docs.info */
    TEST_CHECK(strcmp(said, "+Docs/c ") == 0 && c.seen == 4 && c.same == 3);
    c = run(repo, snapid, "GONE", 0);
    TEST_CHECK(strcmp(said, "-gone -gone/x ") == 0 && c.seen == 2);
    c = run(repo, snapid, "grown", 0);
    TEST_CHECK(strcmp(said, "!grown=131 ") == 0);
    c = run(repo, snapid, "nowhere", 0);
    TEST_CHECK(said[0] == '\0' && c.seen == 0);
}

static void small_tests(amisnap_backend *repo, const char *snapid)
{
    amisnap_base was;
    amisnap_compare c;
    amisnap_compare_options o;
    amisnap_entry_meta e;
    amisnap_content_ref refs[2];
    text_reader t;
    uint8_t buf[3];
    size_t i;

    /* A drawer that can't be read: what was in it is not "removed". */
    memset(&o, 0, sizeof(o));
    o.report = say; o.same_content = same_content;
    said[0] = '\0';
    TEST_CHECK(amisnap_base_open(&was, repo, NULL, snapid, "WORK:") == AMISNAP_OK);
    amisnap_compare_init(&c, &was, &o);
    for (i = 0; i < 2; i++) {
        e = entry(&after[i]);
        TEST_CHECK(amisnap_compare_entry(&c, &e) == AMISNAP_OK);
    }
    TEST_CHECK(amisnap_compare_unread(&c, (const uint8_t *)"Docs", 4) == AMISNAP_OK);
    TEST_CHECK(amisnap_compare_unread(&c, (const uint8_t *)"link", 4) == AMISNAP_OK);
    TEST_CHECK(amisnap_compare_finish(&c) == AMISNAP_OK);
    amisnap_base_close(&was);
    TEST_CHECK(strncmp(said, "-Docs.info -comment ", 20) == 0 && !strstr(said, "-link ") && c.unread == 2);

    o.subtree = (const uint8_t *)"Docs/a"; o.subtree_len = 6;
    TEST_CHECK(amisnap_compare_wants(&c, (const uint8_t *)"", 0));
    TEST_CHECK(amisnap_compare_wants(&c, (const uint8_t *)"DOCS", 4));
    TEST_CHECK(amisnap_compare_wants(&c, (const uint8_t *)"Docs/a/b", 8));
    TEST_CHECK(!amisnap_compare_wants(&c, (const uint8_t *)"Doc", 3));
    TEST_CHECK(!amisnap_compare_wants(&c, (const uint8_t *)"Docs/ab", 7));

    /* A file in two pieces, read in uneven steps. */
    memset(&e, 0, sizeof(e));
    amisnap_blake2s256("abcdefgh", 8, refs[0].hash); refs[0].size = 8;
    amisnap_blake2s256("ij", 2, refs[1].hash); refs[1].size = 2;
    e.content = refs; e.content_count = 2;
#define DATA(text, st, bad) (t.at = (text), t.step = (st), t.fail = (bad), \
                             amisnap_compare_data(&e, buf, sizeof(buf), read_text, &t))
    TEST_CHECK(DATA("abcdefghij", 9, 0) == 1 && DATA("abcdefghij", 1, 0) == 1);
    TEST_CHECK(DATA("abcdefghiJ", 9, 0) == 0 && DATA("Abcdefghij", 9, 0) == 0);
    TEST_CHECK(DATA("abcdefghi", 9, 0) == 0 && DATA("abcdefghijk", 9, 0) == 0);
    TEST_CHECK(DATA("abcdefghij", 9, 1) == AMISNAP_ERR_IO);
}

static amisnap_compare two(amisnap_backend *repo, const char *a, const char *b, int expect)
{
    amisnap_base was, is;
    amisnap_exclude_list rules[2];
    amisnap_compare c;
    amisnap_compare_options o;
    const amisnap_entry_meta *e;
    int rc = AMISNAP_OK;

    said[0] = '\0';
    memset(&o, 0, sizeof(o));
    o.report = say;
    TEST_CHECK(amisnap_base_open(&was, repo, NULL, a, NULL) == AMISNAP_OK);
    TEST_CHECK(amisnap_base_open(&is, repo, NULL, b, NULL) == AMISNAP_OK);
    TEST_CHECK(amisnap_manifest_exclude(&was.rec.u.volume, &rules[0]) == AMISNAP_OK);
    TEST_CHECK(amisnap_manifest_exclude(&is.rec.u.volume, &rules[1]) == AMISNAP_OK);
    o.was_rules = &rules[0]; o.is_rules = &rules[1];
    amisnap_compare_init(&c, &was, &o);
    while (rc == AMISNAP_OK && (e = amisnap_base_next_before(&is, NULL, 0)) != NULL)
        rc = amisnap_compare_entry(&c, e);
    if (rc == AMISNAP_OK) rc = amisnap_base_finish(&is);
    if (rc == AMISNAP_OK) rc = amisnap_compare_finish(&c);
    TEST_CHECK((rc == AMISNAP_OK) == expect);
    amisnap_base_close(&was);
    amisnap_base_close(&is);
    amisnap_exclude_free(&rules[0]);
    amisnap_exclude_free(&rules[1]);
    return c;
}

static void against_tests(amisnap_backend *repo, const char *first)
{
    char second[17], ruled[17], key[40];
    amisnap_compare c;
    amisnap_buf mf;

    commit(repo, after, COUNT(after), "", second);
    c = two(repo, first, second, 1);
    TEST_CHECK(strcmp(said, "+Docs/c ~comment=8 !edited=128 -gone -gone/x !grown=131 !kind=64 !link=32 "
                            "~prot=4 !sly=128 ~touched=2 ") == 0);
    TEST_CHECK(c.changed == 5 && c.same == 5);
    c = two(repo, second, second, 1);
    TEST_CHECK(said[0] == '\0' && c.same == COUNT(after));

    /* Left out by one side's rules: neither came nor went. */
    commit(repo, before, 5, "comment\nedited\n/gone/\ngr*\n#?nk\n", ruled);
    c = two(repo, first, ruled, 1);
    TEST_CHECK(strcmp(said, "-kind -link2 -prot -sly -touched -zero ") == 0 && c.left_out == 6);
    c = two(repo, ruled, first, 1);
    TEST_CHECK(strcmp(said, "+kind +link2 +prot +sly +touched +zero ") == 0 && c.left_out == 6);

    snprintf(key, sizeof(key), "snapshots/%s.mf", second);
    TEST_CHECK(amisnap_backend_get(repo, key, &mf) == AMISNAP_OK);
    mf.data[mf.len - 40] ^= 1;
    TEST_CHECK(amisnap_backend_put(repo, key, mf.data, mf.len) == AMISNAP_OK);
    amisnap_buf_free(&mf);
    two(repo, first, second, 0);
    two(repo, second, first, 0);
}

void run_compare_tests(void)
{
    amisnap_backend repo;
    char snapid[17];

    TEST_CHECK(system("rm -rf " REPODIR) == 0);
    TEST_CHECK(amisnap_backend_dir_open(REPODIR, &repo) == AMISNAP_OK);
    commit(&repo, before, COUNT(before), "", snapid);
    live_tests(&repo, snapid);
    small_tests(&repo, snapid);
    against_tests(&repo, snapid);
    amisnap_backend_close(&repo);
    TEST_CHECK(system("rm -rf " REPODIR) == 0);
}
