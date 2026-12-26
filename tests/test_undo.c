/* test_undo.c -- undo.c: a restore with KEEPOLD cut off at every change it
 * makes, then undone, or finished and undone, with the undo cut off as well.
 * In the end everything must be as before, metadata included.
 *
 * On a filesystem made up here, with what AmigaDOS does that matters: a
 * change to a directory changes its date, and deleting what a hard link leads
 * to turns the link into the file. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "backend_dir.h"
#include "compare.h"
#include "journal.h"
#include "repo.h"
#include "restore.h"
#include "test.h"
#include "undo.h"

#define REPODIR "build/test-undo-repo"
#define NODES 80

typedef struct node {
    int type; /* 0: free */
    char path[100];
    char *data;
    size_t len;
    struct node *target; /* hard link */
    char soft[20];
    uint32_t prot, date;
    char comment[20];
} node;

static node nodes[NODES];
static uint32_t now;
static int changes_left; /* then the power goes; < 0: never */
static int changes;

static int powered(void)
{
    if (changes_left == 0) return 0;
    if (changes_left > 0) changes_left--;
    changes++;
    return 1;
}

static node *find(const char *path)
{
    int i;

    for (i = 0; i < NODES; i++)
        if (nodes[i].type && strcmp(nodes[i].path, path) == 0) return &nodes[i];
    return NULL;
}

static void touch_parent(const char *path)
{
    char dir[100];
    char *slash;
    node *d;

    if (!path[0]) return;
    strcpy(dir, path);
    slash = strrchr(dir, '/');
    if (slash) *slash = '\0';
    else dir[0] = '\0';
    d = find(dir);
    if (d) d->date = ++now;
}

static node *make(const char *path, int type)
{
    node *n = NULL;
    char dir[100];
    char *slash;
    int i;

    strcpy(dir, path);
    slash = strrchr(dir, '/');
    if (slash) *slash = '\0';
    if (path[0] && !find(slash ? dir : "")) return NULL;
    for (i = 0; i < NODES && !n; i++)
        if (!nodes[i].type) n = &nodes[i];
    if (!n) { printf("test_undo: out of nodes\n"); exit(1); }
    memset(n, 0, sizeof(*n));
    n->type = type;
    strcpy(n->path, path);
    n->date = ++now;
    touch_parent(path);
    return n;
}

static void set_data(node *n, const void *data, size_t len)
{
    n->data = (char *)malloc(len + 1);
    if (len) memcpy(n->data, data, len);
    n->len = len;
}

static int has_children(const char *path)
{
    size_t len = strlen(path);
    int i;

    for (i = 0; i < NODES; i++)
        if (nodes[i].type && strncmp(nodes[i].path, path, len) == 0 && nodes[i].path[len] == '/') return 1;
    return 0;
}

static void drop(node *n)
{
    node *heir = NULL;
    int i;

    for (i = 0; i < NODES; i++) {
        node *l = &nodes[i];

        if (l->type != AMISNAP_ETYPE_HARDLINK || l->target != n) continue;
        if (!heir) {
            heir = l;
            l->type = n->type;
            l->data = n->data;
            l->len = n->len;
            l->prot = n->prot;
            l->date = n->date;
            strcpy(l->comment, n->comment);
            n->data = NULL;
        } else {
            l->target = heir;
        }
    }
    free(n->data);
    n->type = 0;
    n->data = NULL;
    touch_parent(n->path);
}

/* --- As a filesystem for undo.c --- */
static int fs_look(void *user, const char *path, amisnap_entry_meta *out)
{
    node *n = find(path), *t;
    const char *slash = strrchr(path, '/');

    (void)user;
    if (!n) return 0;
    t = n->type == AMISNAP_ETYPE_HARDLINK ? n->target : n;
    memset(out, 0, sizeof(*out));
    out->type = (uint8_t)n->type;
    out->prot = t->prot;
    out->date_days = t->date;
    out->size = t->len;
    out->comment = (const uint8_t *)t->comment;
    out->comment_len = strlen(t->comment);
    out->has_comment = out->comment_len > 0;
    out->path = (const uint8_t *)(slash ? slash + 1 : path);
    out->path_len = strlen((const char *)out->path);
    return 1;
}

static int fs_remove(void *user, const char *path)
{
    node *n = find(path);

    (void)user;
    if (!n) return AMISNAP_ERR_NOT_FOUND;
    if (n->type == AMISNAP_ETYPE_DIR && has_children(path)) return AMISNAP_ERR_IO;
    if (!powered()) return AMISNAP_ERR_IO;
    drop(n);
    return AMISNAP_OK;
}

static int fs_move(void *user, const char *from, const char *to)
{
    node *n = find(from);

    (void)user;
    if (!n || find(to) || !powered()) return AMISNAP_ERR_IO;
    touch_parent(from);
    strcpy(n->path, to);
    touch_parent(to);
    return AMISNAP_OK;
}

static int fs_make_dir(void *user, const char *path)
{
    node *n = find(path);

    (void)user;
    if (n) return n->type == AMISNAP_ETYPE_DIR ? AMISNAP_OK : AMISNAP_ERR_IO;
    if (!powered()) return AMISNAP_ERR_IO;
    return make(path, AMISNAP_ETYPE_DIR) ? AMISNAP_OK : AMISNAP_ERR_IO;
}

static void fs_set_meta(void *user, const char *path, const amisnap_entry_meta *m)
{
    node *n = find(path);

    (void)user;
    if (!n || !powered()) return;
    n->prot = m->prot;
    n->date = m->date_days;
    n->comment[0] = '\0';
    if (m->has_comment) strncat(n->comment, (const char *)m->comment, m->comment_len);
}

static const amisnap_undo_fs fs = { NULL, fs_look, fs_remove, fs_move, fs_make_dir, fs_set_meta };

/* --- The same as a backend for restore.c --- */
typedef struct { char key[100]; amisnap_buf b; } upload;

static int be_mkcol(amisnap_backend *be, const char *key)
{
    char dir[100];
    size_t i;

    (void)be;
    strcpy(dir, key);
    for (i = 1; dir[0] && dir[i]; i++) {
        if (dir[i] != '/') continue;
        dir[i] = '\0';
        if (fs_make_dir(NULL, dir) != AMISNAP_OK) return AMISNAP_ERR_IO;
        dir[i] = '/';
    }
    return fs_make_dir(NULL, key);
}

/* As libnix does it: deletes the old, then renames. */
static int be_put(amisnap_backend *be, const char *key, const void *data, size_t len)
{
    char temp[100];
    node *n;

    sprintf(temp, "%s/%s", be->staging, "part.12345678");
    if (be_mkcol(be, be->staging) != AMISNAP_OK) return AMISNAP_ERR_IO;
    if (!powered()) return AMISNAP_ERR_IO;
    n = find(temp);
    if (!n) n = make(temp, AMISNAP_ETYPE_FILE);
    free(n->data);
    set_data(n, data, len);
    if (find(key) && fs_remove(NULL, key) != AMISNAP_OK) return AMISNAP_ERR_IO;
    return fs_move(NULL, temp, key);
}

static int be_exists(amisnap_backend *be, const char *key) { (void)be; return find(key) != NULL; }
static int be_remove(amisnap_backend *be, const char *key) { (void)be; return fs_remove(NULL, key); }

static int be_list(amisnap_backend *be, const char *prefix, void (*cb)(void *, const char *), void *user)
{
    size_t len = strlen(prefix);
    int i;

    (void)be;
    for (i = 0; i < NODES; i++)
        if (nodes[i].type && strncmp(nodes[i].path, prefix, len) == 0 && nodes[i].path[len] == '/')
            cb(user, nodes[i].path + len + 1);
    return AMISNAP_OK;
}

static int be_begin(amisnap_backend *be, const char *key, void **out)
{
    upload *u = (upload *)calloc(1, sizeof(*u));

    (void)be;
    strcpy(u->key, key);
    *out = u;
    return AMISNAP_OK;
}

static int be_append(amisnap_backend *be, void *h, const void *data, size_t len)
{
    (void)be;
    return amisnap_buf_bytes(&((upload *)h)->b, data, len);
}

static void be_abort(amisnap_backend *be, void *h)
{
    (void)be;
    amisnap_buf_free(&((upload *)h)->b);
    free(h);
}

static int be_finish(amisnap_backend *be, void *h)
{
    upload *u = (upload *)h;
    int rc = be_put(be, u->key, u->b.data, u->b.len);

    be_abort(be, h);
    return rc;
}

static amisnap_backend_ops be_ops;
static amisnap_backend dest;

/* --- What main.c does --- */
static amisnap_backend repo;
static char snapid[17];
static int resuming;
static amisnap_entry_meta root_was;
static const char *const extras[] = { "a/extra", "gone", "gone/deep", "gone/sub", "gone/sub/x", "oldlink" };
#define EXTRAS (sizeof(extras) / sizeof(extras[0]))

static void path_of(const amisnap_entry_meta *e, char *out)
{
    memcpy(out, e->path, e->path_len);
    out[e->path_len] = '\0';
}

static int list_write(void *user, const void *data, size_t len)
{
    node *n = find(AMISNAP_UNDO_LIST);

    (void)user;
    if (!powered()) return AMISNAP_ERR_IO;
    n->data = (char *)realloc(n->data, n->len + len);
    memcpy(n->data + n->len, data, len);
    n->len += len;
    return AMISNAP_OK;
}

static int list_read(void *user, uint32_t pos, void *buf, size_t len)
{
    node *n = find(AMISNAP_UNDO_LIST);

    (void)user;
    if (!n || pos + len > n->len) return AMISNAP_ERR_IO;
    memcpy(buf, n->data + pos, len);
    return AMISNAP_OK;
}

static int note_entry(void *user, const amisnap_entry_meta *e)
{
    char path[100];

    path_of(e, path);
    return amisnap_undo_note((amisnap_undo_writer *)user, &fs, path, e);
}

static amisnap_undo_options undo_options(void)
{
    amisnap_undo_options o;
    node *n = find(AMISNAP_UNDO_LIST);

    memset(&o, 0, sizeof(o));
    o.read_at = list_read;
    o.size = n ? (uint32_t)n->len : 0;
    o.unfinished = find(AMISNAP_JOURNAL_KEY) != NULL;
    return o;
}

static int before_files(void *user)
{
    amisnap_undo_options o = undo_options();
    amisnap_undo_writer w;
    amisnap_entry_meta date;
    size_t i;
    int rc, end;

    (void)user;
    if (find(AMISNAP_UNDO_LIST)) {
        if (amisnap_undo_check(&o) == AMISNAP_OK) return AMISNAP_OK;
        if (fs_remove(NULL, AMISNAP_UNDO_LIST) != AMISNAP_OK) return AMISNAP_ERR_IO;
    }
    if (fs_make_dir(NULL, AMISNAP_UNDO_DIR) != AMISNAP_OK || !powered()) return AMISNAP_ERR_IO;
    make(AMISNAP_UNDO_LIST, AMISNAP_ETYPE_FILE);
    memset(&date, 0, sizeof(date));
    date.date_days = now;
    amisnap_undo_begin(&w, &date, &root_was, list_write, NULL);
    rc = amisnap_restore_plan(&repo, NULL, snapid, NULL, note_entry, &w);
    for (i = 0; rc == AMISNAP_OK && i < EXTRAS; i++) rc = amisnap_undo_note(&w, &fs, extras[i], NULL);
    end = amisnap_undo_end(&w);
    return rc == AMISNAP_OK ? end : rc;
}

static int set_aside(void *user, const amisnap_entry_meta *e)
{
    char path[100];

    (void)user;
    path_of(e, path);
    return amisnap_undo_aside(&fs, path, 0);
}

static int before_links(void *user)
{
    size_t i;
    int rc = AMISNAP_OK;

    (void)user;
    for (i = EXTRAS; rc == AMISNAP_OK && i-- > 0;) rc = amisnap_undo_aside(&fs, extras[i], 1);
    return rc;
}

static int links_copied; /* as if there were no hard links */

static int make_link(void *user, const amisnap_entry_meta *e)
{
    char path[100], to[100];
    node *n, *t;

    (void)user;
    path_of(e, path);
    memcpy(to, e->link, e->link_len);
    to[e->link_len] = '\0';
    t = find(to);
    n = find(path);
    if (n && e->type == AMISNAP_ETYPE_HARDLINK && n->type == e->type && n->target == t) return 1;
    if (amisnap_undo_aside(&fs, path, 1) != AMISNAP_OK || !powered()) return 0;
    if (e->type == AMISNAP_ETYPE_HARDLINK && links_copied) {
        n = make(path, AMISNAP_ETYPE_FILE);
        set_data(n, t->data, t->len);
        n->prot = t->prot;
        n->date = t->date;
        return 1;
    }
    n = make(path, e->type);
    if (e->type == AMISNAP_ETYPE_HARDLINK) n->target = t;
    else strcpy(n->soft, to);
    return 1;
}

static void restored(void *user, const amisnap_entry_meta *e)
{
    char path[100];

    path_of(e, path);
    fs_set_meta(user, path, e);
}

typedef struct { node *n; size_t pos; } reader;

static int read_node(void *user, void *buf, size_t want, size_t *got)
{
    reader *r = (reader *)user;

    *got = r->n->len - r->pos < want ? r->n->len - r->pos : want;
    memcpy(buf, r->n->data + r->pos, *got);
    r->pos += *got;
    return AMISNAP_OK;
}

static int skipping; /* SKIPSAME */

static int is_there(void *user, const amisnap_entry_meta *e)
{
    char path[100];
    uint8_t buf[4];
    reader r;

    (void)user;
    path_of(e, path);
    r.n = find(path);
    r.pos = 0;
    return r.n && r.n->type == AMISNAP_ETYPE_FILE && r.n->date == e->date_days && r.n->prot == e->prot &&
           amisnap_compare_data(e, buf, sizeof(buf), read_node, &r) == 1 ? 1 + (skipping && !resuming) : 0;
}

static int restore(void)
{
    amisnap_restore_options o;
    amisnap_restore_result r;
    amisnap_buf note;
    int rc;

    fs_look(NULL, "", &root_was);
    amisnap_buf_init(&note);
    amisnap_buf_bytes(&note, "note", 4);
    memset(&o, 0, sizeof(o));
    o.on_entry_restored = restored;
    o.make_link = make_link;
    o.before_links = before_links;
    o.before_files = before_files;
    o.set_aside = set_aside;
    o.journal = &note;
    if (resuming || skipping) o.is_there = is_there;
    rc = amisnap_restore_snapshot(&repo, &dest, NULL, 0, snapid, &o, &r);
    amisnap_buf_free(&note);
    return rc;
}

static amisnap_undo_result last;

static int undo(void)
{
    amisnap_undo_options o = undo_options();
    amisnap_entry_meta root;
    int rc = AMISNAP_OK;

    memset(&root, 0, sizeof(root));
    memset(&last, 0, sizeof(last));
    /* Cut off while the list was written, or after it went: nothing to do. */
    if (!find(AMISNAP_UNDO_LIST) || (o.unfinished && amisnap_undo_check(&o) == AMISNAP_ERR_MALFORMED)) {
        rc = amisnap_undo_finish(&fs, &dest, NULL);
        if (rc == AMISNAP_OK) { /* only the journal's making is seen */
            find("")->date = 50;
            find("")->prot = 0;
            strcpy(find("")->comment, "root");
        }
        return rc;
    }
    rc = amisnap_undo_run(&fs, &o, &root, &last);
    if (rc == AMISNAP_OK && last.failed) rc = AMISNAP_ERR_IO;
    if (rc == AMISNAP_OK) rc = amisnap_undo_finish(&fs, &dest, &root);
    free((void *)root.comment);
    return rc;
}

/* --- The trees --- */
static void file(const char *path, const char *text, uint32_t prot, uint32_t date, const char *comment)
{
    node *n = make(path, AMISNAP_ETYPE_FILE);

    set_data(n, text, strlen(text));
    n->prot = prot;
    n->date = date;
    strcpy(n->comment, comment);
}

static void clear(void)
{
    int i;

    for (i = 0; i < NODES; i++) free(nodes[i].data);
    memset(nodes, 0, sizeof(nodes));
}

static void set_up(void)
{
    static const char *const dirs[] = { "", "a", "gone", "gone/sub", "swap" };
    uint32_t i;

    clear();
    now = 1000;
    changes_left = -1;
    for (i = 0; i < 5; i++) make(dirs[i], AMISNAP_ETYPE_DIR);
    file("a/one", "old one", 5, 101, "mine");
    file("a/same", "same", 0, 7, "");
    file("a/extra", "extra", 1, 102, "");
    file("gone/deep", "deep", 0, 103, "deep");
    file("gone/sub/x", "x", 0, 104, "");
    file("wasfile", "was a file", 0, 105, "");
    make("hard", AMISNAP_ETYPE_HARDLINK)->target = find("a/one");
    make("oldlink", AMISNAP_ETYPE_HARDLINK)->target = find("a/one");
    strcpy(make("waslink", AMISNAP_ETYPE_SOFTLINK)->soft, "nowhere");
    for (i = 0; i < 5; i++) {
        node *n = find(dirs[i]);

        n->date = 50 + i;
        n->prot = i;
        strcpy(n->comment, i == 0 ? "root" : i == 2 ? "goes" : "");
    }
}

static void snapshot(void)
{
    static const struct { const char *path; int type; const char *text; uint32_t date; } t[] = {
        { "", AMISNAP_ETYPE_DIR, 0, 1 }, { "a", AMISNAP_ETYPE_DIR, 0, 2 },
        { "a/one", AMISNAP_ETYPE_FILE, "new one", 3 }, { "a/same", AMISNAP_ETYPE_FILE, "same", 7 },
        { "empty", AMISNAP_ETYPE_FILE, "", 4 }, { "hard", AMISNAP_ETYPE_HARDLINK, "a/one", 3 },
        { "newdir", AMISNAP_ETYPE_DIR, 0, 5 }, { "newdir/f", AMISNAP_ETYPE_FILE, "f", 6 },
        { "newhard", AMISNAP_ETYPE_HARDLINK, "newdir/f", 6 }, { "swap", AMISNAP_ETYPE_SOFTLINK, "a", 8 },
        { "wasfile", AMISNAP_ETYPE_SOFTLINK, "a/one", 8 }, { "waslink", AMISNAP_ETYPE_FILE, "now a file", 9 }
    };
    amisnap_repo_writer rw;
    amisnap_snap_meta snap;
    amisnap_volume_meta vol;
    size_t i;

    memset(&snap, 0, sizeof(snap));
    memset(&vol, 0, sizeof(vol));
    vol.vol_root = (const uint8_t *)"Work:"; vol.vol_root_len = 5;
    amisnap_repo_writer_init(&rw, &repo, NULL);
    TEST_CHECK(amisnap_repo_writer_snap(&rw, &snap) == AMISNAP_OK);
    TEST_CHECK(amisnap_repo_writer_volume(&rw, &vol) == AMISNAP_OK);
    for (i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        amisnap_entry_meta e;

        memset(&e, 0, sizeof(e));
        e.path = (const uint8_t *)t[i].path; e.path_len = strlen(t[i].path);
        e.type = (uint8_t)t[i].type;
        e.date_days = t[i].date;
        if (e.type >= AMISNAP_ETYPE_SOFTLINK) {
            e.has_link = 1; e.link = (const uint8_t *)t[i].text; e.link_len = strlen(t[i].text);
        }
        TEST_CHECK((e.type == AMISNAP_ETYPE_FILE ? amisnap_repo_writer_file(&rw, &e, t[i].text, strlen(t[i].text))
                                                 : amisnap_repo_writer_entry(&rw, &e)) == AMISNAP_OK);
    }
    TEST_CHECK(amisnap_repo_writer_finish(&rw, snapid) == AMISNAP_OK);
    amisnap_repo_writer_free(&rw);
}

static int by_text(const void *a, const void *b)
{
    return strcmp((const char *)a, (const char *)b);
}

/* All there is, as text, without KEEPOLD's drawer. */
static char *dump(void)
{
    static char lines[NODES][240];
    char *out = (char *)calloc(1, sizeof(lines) + 1);
    int i, n = 0;

    for (i = 0; i < NODES; i++) {
        node *f = &nodes[i];

        if (!f->type || amisnap_undo_is_dir(f->path, strlen(f->path))) continue;
        if (f->type == AMISNAP_ETYPE_HARDLINK) sprintf(lines[n++], "%s => %s\n", f->path, f->target->path);
        else if (f->type == AMISNAP_ETYPE_SOFTLINK) sprintf(lines[n++], "%s -> %s\n", f->path, f->soft);
        else sprintf(lines[n++], "%s type %d prot %u date %u \"%s\": %.*s\n", f->path, f->type, (unsigned)f->prot,
                     (unsigned)f->date, f->comment, (int)f->len, f->data ? f->data : "");
    }
    qsort(lines, (size_t)n, sizeof(lines[0]), by_text);
    for (i = 0; i < n; i++) strcat(out, lines[i]);
    return out;
}

static int same(const char *want)
{
    char *is = dump();
    int ok = strcmp(is, want) == 0;

    if (!ok) printf("--- wanted\n%s--- is\n%s", want, is);
    free(is);
    return ok;
}

static void cut_tests(void)
{
    char *before, *after;
    amisnap_undo_options o;
    int n, m, all, undo_all, early;

    set_up();
    before = dump();
    changes = 0;
    TEST_CHECK(restore() == AMISNAP_OK);
    all = changes;
    after = dump();
    TEST_CHECK(strcmp(before, after) != 0 && !find(AMISNAP_JOURNAL_KEY) && find(AMISNAP_UNDO_LIST));
    TEST_CHECK(!find("gone") && !find("a/extra") && !find("oldlink") && find("newhard"));
    changes = 0;
    TEST_CHECK(undo() == AMISNAP_OK);
    undo_all = changes;
    TEST_CHECK(same(before) && !find(AMISNAP_UNDO_DIR));
    TEST_CHECK(!last.changed && !last.not_empty && !last.failed && !last.left);

    for (n = 0; n < all; n++) {
        /* Cut off, undone. */
        set_up();
        changes_left = n;
        resuming = 0;
        restore();
        changes_left = -1;
        TEST_CHECK(undo() == AMISNAP_OK);
        if (!same(before) || find(AMISNAP_UNDO_DIR) || last.changed || last.left) {
            TEST_CHECK(!"cut off and undone");
            printf("restore cut off after %d of %d changes\n", n, all);
            break;
        }
        /* Cut off, finished, undone. */
        set_up();
        changes_left = n;
        restore();
        changes_left = -1;
        o = undo_options();
        /* The journal changed the root's date, and the list doesn't say what
         * it was: all that is lost, if it is cut off just there. */
        early = amisnap_undo_check(&o) != AMISNAP_OK;
        resuming = 1;
        TEST_CHECK(restore() == AMISNAP_OK);
        TEST_CHECK(same(after));
        TEST_CHECK(undo() == AMISNAP_OK);
        if (early) find("")->date = 50;
        if (!same(before) || find(AMISNAP_UNDO_DIR)) {
            TEST_CHECK(!"cut off, finished and undone");
            printf("restore cut off after %d of %d changes\n", n, all);
            break;
        }
        resuming = 0;
    }
    /* The undo cut off, and run again. */
    for (n = 5; n <= all; n += 7) {
        for (m = 0; m < undo_all; m++) {
            set_up();
            changes_left = n;
            restore();
            changes_left = m;
            undo();
            changes_left = -1;
            TEST_CHECK(undo() == AMISNAP_OK);
            if (!same(before) || find(AMISNAP_UNDO_DIR)) {
                TEST_CHECK(!"undo cut off and run again");
                printf("restore cut off after %d, undo after %d\n", n, m);
                n = all;
                break;
            }
        }
    }
    free(before);
    free(after);
}

/* What the user did after the restore is not lost. */
static void changed_tests(void)
{
    char *before;
    node *n;

    set_up();
    before = dump();
    resuming = 0;
    TEST_CHECK(restore() == AMISNAP_OK);
    n = find("a/one");
    free(n->data);
    set_data(n, "edited", 6);
    n->date = ++now;
    file("newdir/mine", "mine", 0, 200, "");
    file("gone", "in the way", 0, 201, "");
    TEST_CHECK(undo() == AMISNAP_OK);
    TEST_CHECK(last.changed == 2 && last.not_empty == 1 && !last.failed);
    n = find("amisnap-undo/changed/a/one");
    TEST_CHECK(n && strcmp((n->data[n->len] = '\0', n->data), "edited") == 0);
    TEST_CHECK(find("amisnap-undo/changed/gone") && find("newdir/mine") && !find("newdir/f"));
    TEST_CHECK(!find(AMISNAP_UNDO_LIST));
    fs_remove(NULL, "newdir/mine");
    fs_remove(NULL, "newdir");
    find("")->date = 50;
    TEST_CHECK(same(before));

    /* Copies where there are no hard links. */
    set_up();
    links_copied = 1;
    TEST_CHECK(restore() == AMISNAP_OK && find("hard")->type == AMISNAP_ETYPE_FILE);
    TEST_CHECK(undo() == AMISNAP_OK && last.changed == 0);
    TEST_CHECK(same(before));
    set_up();
    TEST_CHECK(restore() == AMISNAP_OK);
    find("newhard")->date = ++now;
    TEST_CHECK(undo() == AMISNAP_OK && last.changed == 1 && find("amisnap-undo/changed/newhard"));
    links_copied = 0;
    free(before);
}

static void damage_tests(void)
{
    amisnap_undo_options o;
    amisnap_undo_result r;
    amisnap_entry_meta root;
    char *restored_tree, *list;
    size_t i, len;

    set_up();
    TEST_CHECK(restore() == AMISNAP_OK);
    restored_tree = dump();
    len = find(AMISNAP_UNDO_LIST)->len;
    list = find(AMISNAP_UNDO_LIST)->data;
    o = undo_options();
    TEST_CHECK(amisnap_undo_check(&o) == AMISNAP_OK);
    o.dry_run = 1;
    TEST_CHECK(amisnap_undo_run(&fs, &o, &root, &r) == AMISNAP_OK);
    TEST_CHECK(r.removed == 10 && r.brought == 12 && !r.changed && same(restored_tree));
    o.dry_run = 0;
    /* Cut short: refused, and nothing done. */
    for (i = 0; i < len; i++) {
        o.size = (uint32_t)i;
        TEST_CHECK(amisnap_undo_run(&fs, &o, &root, &r) == AMISNAP_ERR_MALFORMED);
    }
    o.size = (uint32_t)len;
    /* A path that leads out, of the same length. */
    for (i = 0; i + 5 < len && memcmp(list + i, "a/one", 5) != 0; i++) ;
    memcpy(list + i, "../ne", 5);
    TEST_CHECK(amisnap_undo_run(&fs, &o, &root, &r) == AMISNAP_ERR_MALFORMED);
    memcpy(list + i, "RAM:e", 5);
    TEST_CHECK(amisnap_undo_run(&fs, &o, &root, &r) == AMISNAP_ERR_MALFORMED);
    memcpy(list + i, "a/one", 5);
    list[16 + 12 + 3]++; /* a length */
    TEST_CHECK(amisnap_undo_run(&fs, &o, &root, &r) == AMISNAP_ERR_MALFORMED);
    TEST_CHECK(same(restored_tree));
    free(restored_tree);
}

void run_undo_tests(void)
{
    be_ops.put = be_put;
    be_ops.exists = be_exists;
    be_ops.list = be_list;
    be_ops.remove = be_remove;
    be_ops.mkcol = be_mkcol;
    be_ops.put_begin = be_begin;
    be_ops.put_append = be_append;
    be_ops.put_finish = be_finish;
    be_ops.put_abort = be_abort;
    dest.ops = &be_ops;
    dest.staging = "tmp";

    TEST_CHECK(system("rm -rf " REPODIR) == 0);
    TEST_CHECK(amisnap_backend_dir_open(REPODIR, &repo) == AMISNAP_OK);
    snapshot();
    cut_tests();
    skipping = 1;
    cut_tests();
    skipping = 0;
    changed_tests();
    damage_tests();
    clear();
    amisnap_backend_close(&repo);
    TEST_CHECK(system("rm -rf " REPODIR) == 0);
}
