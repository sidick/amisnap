/* undo.c -- see undo.h. */
#include <stdlib.h>
#include <string.h>

#include "journal.h"
#include "restore.h"
#include "undo.h"

#define OLD     AMISNAP_UNDO_OLD
#define CHANGED AMISNAP_UNDO_DIR "/changed"
#define PATH_LEN 2400 /* OLD "/" and a path restore.c would take */

/* The list: a head, the date it was made, records, a tail. A record has its
 * length at both ends, to be read either way. */
static const char head[16] = "AmiSnap undo 1\n";
static const char tail[8] = "ENDLIST";
#define HEAD_LEN (sizeof(head) + 12)
#define FIXED_LEN 55 /* of a record, without lengths and strings */
#define WINDOW 8192

/* --- Writing --- */

static void flush(amisnap_undo_writer *w, size_t keep)
{
    if (w->status == AMISNAP_OK && w->buf.len > keep) {
        w->status = w->write(w->user, w->buf.data, w->buf.len);
        w->buf.len = 0;
    }
}

static void put_date(uint8_t *p, const amisnap_entry_meta *e)
{
    amisnap_put_be32(p, e->date_days);
    amisnap_put_be32(p + 4, e->date_mins);
    amisnap_put_be32(p + 8, e->date_ticks);
}

static void add(amisnap_undo_writer *w, const void *data, size_t len)
{
    if (w->status == AMISNAP_OK && len > 0) w->status = amisnap_buf_bytes(&w->buf, data, len);
}

void amisnap_undo_begin(amisnap_undo_writer *w, const amisnap_entry_meta *now, const amisnap_entry_meta *root,
                         int (*write)(void *user, const void *data, size_t len), void *user)
{
    uint8_t date[12];

    memset(w, 0, sizeof(*w));
    amisnap_buf_init(&w->buf);
    w->write = write;
    w->user = user;
    w->root = root;
    add(w, head, sizeof(head));
    put_date(date, now);
    add(w, date, sizeof(date));
}

int amisnap_undo_note(amisnap_undo_writer *w, const amisnap_undo_fs *fs, const char *path,
                       const amisnap_entry_meta *will_be)
{
    amisnap_entry_meta was;
    uint8_t f[FIXED_LEN], n[4];
    size_t path_len = strlen(path), comment_len, name_len;
    int there;

    memset(&was, 0, sizeof(was));
    if (path_len == 0) {
        there = w->root != NULL;
        if (there) was = *w->root;
    } else {
        there = fs->look(fs->user, path, &was);
    }
    if (there < 0) return there;
    comment_len = there && was.has_comment ? was.comment_len : 0;
    name_len = there && was.path && path_len ? was.path_len : 0;
    if (path_len + sizeof(OLD) + 1 > PATH_LEN || comment_len > 255 || name_len > 255) return AMISNAP_ERR_TOO_LONG;

    memset(f, 0, sizeof(f));
    if (will_be) {
        f[0] = will_be->type;
        amisnap_put_be64(f + 1, will_be->type == AMISNAP_ETYPE_FILE ? will_be->size : 0);
        put_date(f + 9, will_be);
    }
    if (there) {
        f[21] = was.type;
        f[22] = (uint8_t)(was.has_owner != 0);
        amisnap_put_be16(f + 23, was.uid);
        amisnap_put_be16(f + 25, was.gid);
        amisnap_put_be64(f + 27, was.size);
        amisnap_put_be32(f + 35, was.prot);
        put_date(f + 39, &was);
    }
    f[51] = (uint8_t)comment_len;
    f[52] = (uint8_t)name_len;
    amisnap_put_be16(f + 53, (uint16_t)path_len);
    amisnap_put_be32(n, (uint32_t)(FIXED_LEN + comment_len + name_len + path_len));
    add(w, n, sizeof(n));
    add(w, f, sizeof(f));
    add(w, was.comment, comment_len);
    add(w, was.path, name_len);
    add(w, path, path_len);
    add(w, n, sizeof(n));
    flush(w, 4096);
    return w->status;
}

int amisnap_undo_end(amisnap_undo_writer *w)
{
    add(w, tail, sizeof(tail));
    flush(w, 0);
    amisnap_buf_free(&w->buf);
    return w->status;
}

/* --- Moving things aside --- */

static int under(const char *dir, const char *path, char out[PATH_LEN])
{
    if (strlen(dir) + 1 + strlen(path) + 1 > PATH_LEN) return AMISNAP_ERR_TOO_LONG;
    strcpy(out, dir);
    strcat(out, "/");
    strcat(out, path);
    return AMISNAP_OK;
}

static int make_parents(const amisnap_undo_fs *fs, char *path)
{
    size_t i;
    int rc = AMISNAP_OK;

    for (i = strlen(path); i > 0 && path[i] != '/'; i--) ;
    if (i == 0) return AMISNAP_OK;
    path[i] = '\0'; /* most often it is there */
    {
        amisnap_entry_meta e;
        int there = fs->look(fs->user, path, &e);

        path[i] = '/';
        if (there != 0) return there < 0 ? there : AMISNAP_OK;
    }
    for (i = 1; rc == AMISNAP_OK && path[i]; i++) {
        if (path[i] != '/') continue;
        path[i] = '\0';
        rc = fs->make_dir(fs->user, path);
        path[i] = '/';
    }
    return rc;
}

static int move_under(const amisnap_undo_fs *fs, const char *dir, const char *path)
{
    char *to = (char *)malloc(PATH_LEN);
    int rc = to ? under(dir, path, to) : AMISNAP_ERR_NOMEM;

    if (rc == AMISNAP_OK) rc = make_parents(fs, to);
    if (rc == AMISNAP_OK) rc = fs->move(fs->user, path, to);
    free(to);
    return rc;
}

/* 1, 0 or an error, as look(). */
static int in_old(const amisnap_undo_fs *fs, const char *path)
{
    amisnap_entry_meta e;
    char *old = (char *)malloc(PATH_LEN);
    int rc = old ? under(OLD, path, old) : AMISNAP_ERR_NOMEM;

    if (rc == AMISNAP_OK) rc = fs->look(fs->user, old, &e);
    free(old);
    return rc;
}

int amisnap_undo_aside(const amisnap_undo_fs *fs, const char *path, int clear)
{
    amisnap_entry_meta e;
    int rc = fs->look(fs->user, path, &e);

    if (rc <= 0) return rc;
    if (e.type == AMISNAP_ETYPE_DIR) return fs->remove(fs->user, path);
    rc = in_old(fs, path);
    if (rc < 0) return rc;
    if (rc) return clear ? fs->remove(fs->user, path) : AMISNAP_OK;
    return move_under(fs, OLD, path);
}

/* --- Reading --- */

typedef struct {
    amisnap_entry_meta now; /* what the restore made of it; type 0: deleted */
    amisnap_entry_meta was; /* type 0: nothing; was.path is the name */
    char *path;
} record;

typedef struct {
    const amisnap_undo_fs *fs;
    const amisnap_undo_options *opts;
    amisnap_undo_result *result;
    uint32_t start, len; /* what of the list is in `window` */
    amisnap_entry_meta made; /* the list's date */
    uint8_t *window;     /* WINDOW */
    uint8_t *bytes;      /* the record's own, WINDOW */
    char *name;          /* PATH_LEN, for whoever needs it */
} undo_ctx;

static int fetch(undo_ctx *u, uint32_t pos, size_t n, int backward, const uint8_t **out)
{
    if (n > WINDOW || pos > u->opts->size || n > u->opts->size - pos) return AMISNAP_ERR_MALFORMED;
    if (pos < u->start || pos + n > u->start + u->len) {
        uint32_t end = pos + (uint32_t)n;
        int rc;

        u->start = !backward ? pos : end > WINDOW ? end - WINDOW : 0;
        u->len = u->opts->size - u->start < WINDOW ? u->opts->size - u->start : WINDOW;
        rc = u->opts->read_at(u->opts->user, u->start, u->window, u->len);
        if (rc != AMISNAP_OK) {
            u->len = 0;
            return rc;
        }
    }
    *out = u->window + (pos - u->start);
    return AMISNAP_OK;
}

static void get_date(const uint8_t *p, amisnap_entry_meta *e)
{
    e->date_days = amisnap_get_be32(p);
    e->date_mins = amisnap_get_be32(p + 4);
    e->date_ticks = amisnap_get_be32(p + 8);
}

/* The list says where things are deleted: it must not lead elsewhere. */
static int safe(const char *path, size_t len)
{
    size_t i, start = 0;

    if (memchr(path, '\0', len) || memchr(path, ':', len)) return 0;
    for (i = 0; len > 0 && i <= len; i++) {
        if (i < len && path[i] != '/') continue;
        if (i == start || (i - start == 2 && path[start] == '.' && path[start + 1] == '.')) return 0;
        start = i + 1;
    }
    return !amisnap_undo_is_dir(path, len) && !amisnap_journal_is_staging(path, len);
}

/* The record at *pos, or the one that ends there; moves *pos past it. */
static int read_record(undo_ctx *u, uint32_t *pos, int backward, record *r)
{
    const uint8_t *p;
    uint32_t n, at = *pos;
    size_t comment_len, name_len, path_len;
    int rc = fetch(u, backward ? at - 4 : at, 4, backward, &p);

    if (rc != AMISNAP_OK) return rc;
    n = amisnap_get_be32(p);
    if (n < FIXED_LEN || n > WINDOW - 8 || (backward && at < HEAD_LEN + n + 8)) return AMISNAP_ERR_MALFORMED;
    if (backward) at -= n + 8;
    rc = fetch(u, at, n + 8, backward, &p);
    if (rc != AMISNAP_OK) return rc;
    if (amisnap_get_be32(p) != n || amisnap_get_be32(p + 4 + n) != n) return AMISNAP_ERR_MALFORMED;
    memcpy(u->bytes, p + 4, n);
    p = u->bytes;
    *pos = backward ? at : at + n + 8;

    memset(r, 0, sizeof(*r));
    r->now.type = p[0];
    r->now.size = amisnap_get_be64(p + 1);
    get_date(p + 9, &r->now);
    r->was.type = p[21];
    r->was.has_owner = p[22];
    r->was.uid = amisnap_get_be16(p + 23);
    r->was.gid = amisnap_get_be16(p + 25);
    r->was.size = amisnap_get_be64(p + 27);
    r->was.prot = amisnap_get_be32(p + 35);
    get_date(p + 39, &r->was);
    comment_len = p[51];
    name_len = p[52];
    path_len = amisnap_get_be16(p + 53);
    if (r->now.type > AMISNAP_ETYPE_HARDLINK || r->was.type > AMISNAP_ETYPE_HARDLINK ||
        n != FIXED_LEN + comment_len + name_len + path_len || path_len + sizeof(CHANGED) + 1 > PATH_LEN)
        return AMISNAP_ERR_MALFORMED;
    r->was.comment = p + FIXED_LEN;
    r->was.comment_len = comment_len;
    r->was.has_comment = comment_len > 0;
    r->was.path = p + FIXED_LEN + comment_len;
    r->was.path_len = name_len;
    if (name_len && (memchr(r->was.path, '/', name_len) || !safe((const char *)r->was.path, name_len)))
        return AMISNAP_ERR_MALFORMED;
    r->path = (char *)u->bytes + n - path_len;
    r->path[path_len] = '\0'; /* n is well below WINDOW */
    return safe(r->path, path_len) ? AMISNAP_OK : AMISNAP_ERR_MALFORMED;
}

static int check(undo_ctx *u)
{
    const uint8_t *p;
    uint32_t pos = HEAD_LEN, end;
    int rc = fetch(u, 0, HEAD_LEN, 0, &p);
    record r;

    if (rc != AMISNAP_OK) return rc;
    if (memcmp(p, head, sizeof(head)) != 0 || u->opts->size < HEAD_LEN + sizeof(tail)) return AMISNAP_ERR_MALFORMED;
    get_date(p + sizeof(head), &u->made);
    end = u->opts->size - sizeof(tail);
    rc = fetch(u, end, sizeof(tail), 0, &p);
    if (rc != AMISNAP_OK) return rc;
    if (memcmp(p, tail, sizeof(tail)) != 0) return AMISNAP_ERR_MALFORMED;
    while (rc == AMISNAP_OK && pos < end) rc = read_record(u, &pos, 0, &r);
    return rc == AMISNAP_OK && pos != end ? AMISNAP_ERR_MALFORMED : rc;
}

/* --- Undoing --- */

static void say(undo_ctx *u, amisnap_undo_event what, const char *path)
{
    if (what == AMISNAP_UNDO_REMOVE) u->result->removed++;
    if (what == AMISNAP_UNDO_BRING) u->result->brought++;
    if (what == AMISNAP_UNDO_CHANGED) u->result->changed++;
    if (what == AMISNAP_UNDO_NOT_EMPTY) u->result->not_empty++;
    if (what == AMISNAP_UNDO_FAILED) u->result->failed++;
    if (u->opts->say && (u->opts->dry_run || what > AMISNAP_UNDO_BRING)) u->opts->say(u->opts->say_user, what, path);
}

static int64_t ticks(const amisnap_entry_meta *e)
{
    return ((int64_t)e->date_days * 1440 + e->date_mins) * 3000 + e->date_ticks;
}

static int is_link(uint8_t type)
{
    return type == AMISNAP_ETYPE_SOFTLINK || type == AMISNAP_ETYPE_HARDLINK;
}

/* Is what is there now what the restore wrote? */
static int is_ours(undo_ctx *u, const amisnap_entry_meta *is, const record *r, int cut_off)
{
    int64_t late = ticks(is) - ticks(&r->now);

    if (r->now.type == AMISNAP_ETYPE_HARDLINK && is->type == AMISNAP_ETYPE_FILE)
        return ticks(is) < ticks(&u->made); /* a copy, for want of links */
    if (is->type != r->now.type) return 0;
    if (is->type != AMISNAP_ETYPE_FILE) return 1;
    /* Some filesystems keep only every other second. */
    return is->size == r->now.size && (cut_off || (late >= -100 && late <= 100));
}

/* Gets what is at `at` out of the way; it is r->path or that in old/.
 * `cut_off`: the restore may not have got to giving it its date. */
static void clear_away(undo_ctx *u, const char *at, const record *r, int cut_off)
{
    amisnap_entry_meta is;
    int rc = u->fs->look(u->fs->user, at, &is), ours;

    if (rc == 0) return;
    if (rc < 0) {
        say(u, AMISNAP_UNDO_FAILED, at);
        return;
    }
    ours = is_ours(u, &is, r, cut_off);
    if (u->opts->dry_run) {
        say(u, ours ? AMISNAP_UNDO_REMOVE : AMISNAP_UNDO_CHANGED, at);
    } else if (!ours) {
        say(u, move_under(u->fs, CHANGED, at) == AMISNAP_OK ? AMISNAP_UNDO_CHANGED : AMISNAP_UNDO_FAILED, at);
    } else if (u->fs->remove(u->fs->user, at) == AMISNAP_OK) {
        say(u, AMISNAP_UNDO_REMOVE, at);
    } else {
        say(u, is.type == AMISNAP_ETYPE_DIR ? AMISNAP_UNDO_NOT_EMPTY : AMISNAP_UNDO_FAILED, at);
    }
}

/* In use, perhaps: the rest can be undone all the same. */
static int unreadable(undo_ctx *u, const record *r, int rc)
{
    if (rc == AMISNAP_ERR_NOMEM || rc == AMISNAP_ERR_ABORTED) return rc;
    say(u, AMISNAP_UNDO_FAILED, r->path);
    return AMISNAP_OK;
}

static int pass_clear(undo_ctx *u, const record *r)
{
    amisnap_entry_meta is;
    int old;

    if (r->was.type == AMISNAP_ETYPE_DIR) {
        int there = u->fs->look(u->fs->user, r->path, &is);

        if (there < 0) return unreadable(u, r, there);
        if (there && is.type != AMISNAP_ETYPE_DIR) clear_away(u, r->path, r, u->opts->unfinished);
        return AMISNAP_OK;
    }
    old = in_old(u->fs, r->path);
    if (old < 0) return unreadable(u, r, old);
    if (old || !r->was.type) clear_away(u, r->path, r, u->opts->unfinished);
    /* A run that was cut off wrote it, and the next one took it for what
     * was there before. */
    if (old && !r->was.type) {
        int rc = under(OLD, r->path, u->name);

        if (rc != AMISNAP_OK) return rc;
        clear_away(u, u->name, r, 1);
    }
    return AMISNAP_OK;
}

static int same_meta(const amisnap_entry_meta *a, const amisnap_entry_meta *b)
{
    size_t alen = a->has_comment ? a->comment_len : 0, blen = b->has_comment ? b->comment_len : 0;

    return a->prot == b->prot && alen == blen && (alen == 0 || memcmp(a->comment, b->comment, alen) == 0) &&
           (!b->has_owner || (a->uid == b->uid && a->gid == b->gid));
}

static int pass_bring(undo_ctx *u, const record *r)
{
    amisnap_entry_meta is;
    char *to;
    size_t n;
    int there, old, rc;

    if (!r->was.type) return AMISNAP_OK;
    there = u->fs->look(u->fs->user, r->path, &is);
    if (there < 0) return unreadable(u, r, there);
    if (r->was.type == AMISNAP_ETYPE_DIR) {
        if (there && (is.type == AMISNAP_ETYPE_DIR || !u->opts->dry_run)) return AMISNAP_OK;
        if (u->opts->dry_run) say(u, AMISNAP_UNDO_BRING, r->path);
        else say(u, u->fs->make_dir(u->fs->user, r->path) == AMISNAP_OK ? AMISNAP_UNDO_BRING : AMISNAP_UNDO_FAILED,
                 r->path);
        return AMISNAP_OK;
    }
    if (there && r->was.type == AMISNAP_ETYPE_FILE && is.type == AMISNAP_ETYPE_FILE && !u->opts->dry_run &&
        is.size == r->was.size && ticks(&is) == ticks(&r->was) && !same_meta(&is, &r->was))
        u->fs->set_meta(u->fs->user, r->path, &r->was);
    old = in_old(u->fs, r->path);
    if (old < 0) return unreadable(u, r, old);
    if (!old) return AMISNAP_OK;
    if (u->opts->dry_run) {
        say(u, AMISNAP_UNDO_BRING, r->path);
        return AMISNAP_OK;
    }
    if (there) return AMISNAP_OK; /* it couldn't be cleared: said so */
    rc = under(OLD, r->path, u->name);
    if (rc != AMISNAP_OK) return rc;
    /* Under the name as it was spelt. */
    to = (char *)malloc(PATH_LEN + 256);
    if (!to) return AMISNAP_ERR_NOMEM;
    strcpy(to, r->path);
    for (n = strlen(to); n > 0 && to[n - 1] != '/'; n--) ;
    if (r->was.path_len) {
        memcpy(to + n, r->was.path, r->was.path_len);
        to[n + r->was.path_len] = '\0';
    }
    rc = u->fs->move(u->fs->user, u->name, to);
    say(u, rc == AMISNAP_OK ? AMISNAP_UNDO_BRING : AMISNAP_UNDO_FAILED, r->path);
    /* It may have had to be unprotected to be moved. */
    if (rc == AMISNAP_OK && r->was.type == AMISNAP_ETYPE_FILE && u->fs->look(u->fs->user, to, &is) == 1 &&
        is.type == AMISNAP_ETYPE_FILE && !same_meta(&is, &r->was))
        u->fs->set_meta(u->fs->user, to, &r->was);
    free(to);
    return AMISNAP_OK;
}

typedef enum { CLEAR_LINKS, CLEAR_REST, BRING, FINISH } pass;

static int run_pass(undo_ctx *u, pass which, amisnap_entry_meta *root)
{
    uint32_t end = u->opts->size - sizeof(tail), pos = which == BRING ? HEAD_LEN : end;
    int rc = AMISNAP_OK;
    record r;

    while (rc == AMISNAP_OK && (which == BRING ? pos < end : pos > HEAD_LEN)) {
        if (u->opts->should_abort && u->opts->should_abort(u->opts->user)) return AMISNAP_ERR_ABORTED;
        rc = read_record(u, &pos, which != BRING, &r);
        if (rc != AMISNAP_OK) break;
        if (which == BRING) {
            rc = pass_bring(u, &r);
        } else if (which != FINISH) {
            /* Links first: deleting what a hard link leads to turns the link
             * into the file. */
            if (is_link(r.now.type) == (which == CLEAR_LINKS)) rc = pass_clear(u, &r);
        } else {
            if ((r.was.type == AMISNAP_ETYPE_DIR || r.now.type == AMISNAP_ETYPE_DIR) && r.path[0] &&
                under(OLD, r.path, u->name) == AMISNAP_OK)
                u->fs->remove(u->fs->user, u->name); /* the mirror's, if it is empty */
            if (r.was.type != AMISNAP_ETYPE_DIR) continue;
            if (r.path[0]) {
                u->fs->set_meta(u->fs->user, r.path, &r.was);
            } else if (!root->type) {
                uint8_t *comment = (uint8_t *)malloc(r.was.comment_len + 1);

                if (!comment) return AMISNAP_ERR_NOMEM;
                memcpy(comment, r.was.comment, r.was.comment_len);
                *root = r.was;
                root->comment = comment;
                root->path = NULL;
                root->path_len = 0;
            }
        }
    }
    return rc;
}

static int start(undo_ctx *u, const amisnap_undo_fs *fs, const amisnap_undo_options *opts,
                 amisnap_undo_result *result)
{
    memset(u, 0, sizeof(*u));
    u->fs = fs;
    u->opts = opts;
    u->result = result;
    u->window = (uint8_t *)malloc(2 * WINDOW + PATH_LEN);
    if (!u->window) return AMISNAP_ERR_NOMEM;
    u->bytes = u->window + WINDOW;
    u->name = (char *)u->bytes + WINDOW;
    return check(u);
}

int amisnap_undo_check(const amisnap_undo_options *opts)
{
    undo_ctx u;
    int rc = start(&u, NULL, opts, NULL);

    free(u.window);
    return rc;
}

int amisnap_undo_run(const amisnap_undo_fs *fs, const amisnap_undo_options *opts, amisnap_entry_meta *root,
                      amisnap_undo_result *result)
{
    undo_ctx u;
    amisnap_entry_meta e;
    int which, rc;

    memset(root, 0, sizeof(*root));
    memset(result, 0, sizeof(*result));
    rc = start(&u, fs, opts, result);
    for (which = CLEAR_LINKS; rc == AMISNAP_OK && which <= (opts->dry_run ? BRING : FINISH); which++)
        rc = run_pass(&u, (pass)which, root);
    if (rc == AMISNAP_OK && !opts->dry_run) {
        fs->remove(fs->user, OLD);
        result->left = fs->look(fs->user, OLD, &e) != 0;
    }
    free(u.window);
    return rc;
}

int amisnap_undo_finish(const amisnap_undo_fs *fs, amisnap_backend *dest, const amisnap_entry_meta *root)
{
    int rc = AMISNAP_OK, i;

    /* The list goes last, as without it nothing can be undone. A broken one
     * goes first: it is only known to be of no use while there is a journal. */
    for (i = 0; rc == AMISNAP_OK && i < 2; i++) {
        rc = !root == !i ? fs->remove(fs->user, AMISNAP_UNDO_LIST) : amisnap_restore_forget(dest);
        if (rc == AMISNAP_ERR_NOT_FOUND) rc = AMISNAP_OK;
    }
    if (rc == AMISNAP_OK) {
        fs->remove(fs->user, AMISNAP_UNDO_DIR); /* if it is empty */
        if (root && root->type) fs->set_meta(fs->user, "", root);
    }
    return rc;
}

int amisnap_undo_is_dir(const char *path, size_t len)
{
    static const char name[] = AMISNAP_UNDO_DIR;
    size_t i;

    if (len < sizeof(name) - 1 || (len > sizeof(name) - 1 && path[sizeof(name) - 1] != '/')) return 0;
    for (i = 0; i < sizeof(name) - 1; i++) {
        char c = path[i] >= 'A' && path[i] <= 'Z' ? (char)(path[i] + 32) : path[i];
        if (c != name[i]) return 0;
    }
    return 1;
}
