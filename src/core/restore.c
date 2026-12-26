/* restore.c -- see restore.h. */
#include <stdlib.h>
#include <string.h>

#include "journal.h"
#include "manifest.h"
#include "repo.h"
#include "repo_manifest.h"
#include "restore.h"

/* A directory whose contents are being restored. Its metadata waits here. */
typedef struct open_dir {
    struct open_dir *parent;
    amisnap_entry_meta entry; /* path and comment point into `text` */
    uint8_t text[1];
} open_dir;

typedef struct {
    amisnap_backend *repo;
    amisnap_backend *dest;
    const amisnap_repo_subkeys *subkeys;
    uint8_t objcomp;
    const amisnap_restore_options *opts;
    amisnap_restore_result *result;
    open_dir *dirs; /* innermost first */
    enum { PASS_CHECK, PASS_WRITE, PASS_LINKS, PASS_PLAN } pass;
    size_t links;       /* to be made, as counted by PASS_CHECK */
    uint8_t *link_path; /* the last link PASS_CHECK saw */
    size_t link_path_len;
    uint8_t *there;     /* two bits per file, in order: is_there()'s answers */
    size_t files, there_cap; /* files seen in this pass; bytes at `there` */
    int working;        /* there may be something in the staging directory */
    int last;           /* nothing comes after the directories still open */
    int (*visit)(void *user, const amisnap_entry_meta *entry); /* PASS_PLAN */
    void *visit_user;
} restore_ctx;

static int is_link(const amisnap_entry_meta *entry)
{
    return entry->type == AMISNAP_ETYPE_SOFTLINK || entry->type == AMISNAP_ETYPE_HARDLINK;
}

static int path_in_subtree(const uint8_t *path, size_t path_len,
                            const uint8_t *prefix, size_t prefix_len)
{
    if (prefix_len == 0)
        return 1; /* no filter: full restore */
    if (path_len < prefix_len)
        return 0;
    if (memcmp(path, prefix, prefix_len) != 0)
        return 0;
    if (path_len == prefix_len)
        return 1; /* the subtree root itself */
    return path[prefix_len] == '/'; /* a real path-component boundary, not a string prefix */
}

/* NUL-terminates a borrowed, non-NUL-terminated path into a fixed
 * stack buffer for use as a backend key (amisnap_backend's key
 * parameter is a C string; E_PATH is length-prefixed, not NUL-
 * terminated). format.md's own path Limits section caps a single
 * path at 65535 bytes, but AMISNAP_BACKEND_DIR_MAX_PATH-driven
 * repository keys are far shorter in every real case (see that
 * section's own reasoning) -- a path this module can't fit is
 * reported via AMISNAP_ERR_TOO_LONG rather than silently truncated. */
#define RESTORE_PATH_BUF_LEN 2048

static int path_to_key(const uint8_t *path, size_t path_len, char out[RESTORE_PATH_BUF_LEN])
{
    if (path_len + 1 > RESTORE_PATH_BUF_LEN)
        return AMISNAP_ERR_TOO_LONG;
    memcpy(out, path, path_len);
    out[path_len] = '\0';
    return AMISNAP_OK;
}

/* format.md's E_PATH is "components joined with /", and both '/' and
 * ':' are illegal in a real Amiga filename, so a well-formed path never
 * contains an empty component or a ':'. An empty component means a
 * leading '/' (AmigaDOS: "go to parent"), a doubled '/' (same, mid-path),
 * or a trailing '/' -- any of those, or an embedded ':' (a volume/assign
 * switch), would let a corrupted or tampered manifest steer a restore
 * destination key/path outside the chosen destination on a real Amiga
 * (e.g. up to its parent, or onto a different volume entirely).
 *
 * A literal ".." component is rejected too: it isn't special to
 * AmigaDOS (nothing stops a real Amiga filename from being exactly
 * "..", and backend_dir.c's join_path() does no path normalization of
 * its own either way), but `dest` on a *host* build is a plain POSIX
 * directory, where ".." really does mean "parent" to the OS doing the
 * actual open()/mkdir() underneath -- the same escape, just via a
 * different mechanism on a different platform this format also needs
 * to be read back on (docs/format.md's own disaster-recovery story,
 * tools/amisnap_reader.py).
 *
 * This only matters for an unencrypted manifest -- an encrypted one's
 * HMAC already rules out tampering -- but a damaged unencrypted
 * manifest is just as capable of carrying any of this by accident, so
 * the check applies unconditionally. */
static int entry_path_is_safe(const uint8_t *path, size_t path_len)
{
    size_t i, start = 0;

    if (path_len == 0)
        return 1; /* the root entry itself */

    for (i = 0; i <= path_len; i++) {
        if (i == path_len || path[i] == '/') {
            size_t complen = i - start;
            if (complen == 0)
                return 0; /* empty component */
            if (complen == 2 && path[start] == '.' && path[start + 1] == '.')
                return 0; /* ".." */
            start = i + 1;
        } else if (path[i] == ':') {
            return 0;
        }
    }
    return 1;
}

static int set_aside(restore_ctx *rc, const amisnap_entry_meta *entry)
{
    return rc->opts && rc->opts->set_aside ? rc->opts->set_aside(rc->opts->user, entry) : AMISNAP_OK;
}

/* Streams each content object straight to the destination via
 * backend.h's put_begin/put_append/put_finish rather than accumulating
 * the whole reconstructed file into one buffer first -- for a file
 * chunked by amisnap_repo_writer_file_chunked() (repo.h), that
 * accumulation would defeat the entire point of chunking on the write
 * side: the destination-side buffer would still need to hold the full
 * file at once. Each amisnap_backend_get() below only ever needs to
 * hold one content object (at most AMISNAP_DEFAULT_CHUNK_SIZE bytes for
 * a chunked entry) in memory at a time. */
static int restore_file(restore_ctx *rc, const amisnap_entry_meta *entry, const char *key)
{
    void *handle;
    uint64_t total = 0;
    size_t i;
    int status;

    if (entry->content_count == 0) {
        status = set_aside(rc, entry);
        if (status == AMISNAP_OK) status = amisnap_backend_put(rc->dest, key, NULL, 0);
        if (status == AMISNAP_OK)
            rc->result->files_written++;
        return status;
    }

    status = amisnap_backend_put_begin(rc->dest, key, &handle);
    if (status != AMISNAP_OK) return status;

    for (i = 0; i < entry->content_count; i++) {
        amisnap_buf obj;

        /* format.md's own disaster-recovery procedure: "verifying each
         * against its name" -- amisnap_repo_fetch_object() decrypts (if
         * rc->subkeys is set) and verifies against the declared hash in
         * one call, so a corrupt or tampered object never reaches
         * put_append below. */
        status = amisnap_repo_fetch_object(rc->repo, rc->subkeys, rc->objcomp,
                                           &entry->content[i], &obj);
        if (status != AMISNAP_OK) { amisnap_backend_put_abort(rc->dest, handle); return status; }

        status = amisnap_backend_put_append(rc->dest, handle, obj.data, obj.len);
        total += obj.len;
        amisnap_buf_free(&obj);
        if (status != AMISNAP_OK) { amisnap_backend_put_abort(rc->dest, handle); return status; }
    }

    status = set_aside(rc, entry);
    if (status != AMISNAP_OK) { amisnap_backend_put_abort(rc->dest, handle); return status; }
    status = amisnap_backend_put_finish(rc->dest, handle);
    if (status == AMISNAP_OK) {
        rc->result->files_written++;
        rc->result->bytes_written += total;
    }
    return status;
}

static void apply_metadata(restore_ctx *rc, const amisnap_entry_meta *entry)
{
    if (rc->opts && rc->opts->on_entry_restored)
        rc->opts->on_entry_restored(rc->opts->user, entry);
}

static int open_dir_push(restore_ctx *rc, const amisnap_entry_meta *entry)
{
    size_t comment_len = entry->has_comment ? entry->comment_len : 0;
    open_dir *d = (open_dir *)malloc(sizeof(*d) + entry->path_len + comment_len);

    if (!d) return AMISNAP_ERR_NOMEM;
    d->entry = *entry;
    d->entry.content = NULL;
    d->entry.content_count = 0;
    d->entry.has_link = 0;
    if (entry->path_len) memcpy(d->text, entry->path, entry->path_len);
    if (comment_len) memcpy(d->text + entry->path_len, entry->comment, comment_len);
    d->entry.path = d->text;
    d->entry.comment = d->text + entry->path_len;
    d->parent = rc->dirs;
    rc->dirs = d;
    return AMISNAP_OK;
}

static void add_name(void *user, const char *name)
{
    amisnap_buf *names = (amisnap_buf *)user;

    amisnap_buf_bytes(names, name, strlen(name) + 1);
}

/* What a restore that was cut off left behind: files not yet whole. */
static void clear_staging(amisnap_backend *dest)
{
    amisnap_buf names;
    size_t pos;

    amisnap_buf_init(&names); /* not while listing: that may confuse the list */
    amisnap_backend_list(dest, AMISNAP_RESTORE_STAGING, add_name, &names);
    for (pos = 0; pos < names.len; pos += strlen((const char *)names.data + pos) + 1) {
        const char *name = (const char *)names.data + pos;
        char key[sizeof(AMISNAP_RESTORE_STAGING) + 260];

        if (strlen(name) > 256 || strcmp(name, "journal") == 0) continue;
        strcpy(key, AMISNAP_RESTORE_STAGING "/");
        strcat(key, name);
        amisnap_backend_remove(dest, key);
    }
    amisnap_buf_free(&names);
}

int amisnap_restore_forget(amisnap_backend *dest)
{
    int status;

    clear_staging(dest);
    status = amisnap_backend_remove(dest, AMISNAP_JOURNAL_KEY);
    amisnap_backend_remove(dest, AMISNAP_RESTORE_STAGING);
    return status == AMISNAP_ERR_NOT_FOUND ? AMISNAP_OK : status;
}

static int start_work(restore_ctx *rc)
{
    const amisnap_buf *journal = rc->opts ? rc->opts->journal : NULL;
    int status;

    rc->working = 1;
    if (!journal) return rc->opts && rc->opts->before_files ? rc->opts->before_files(rc->opts->user) : AMISNAP_OK;
    clear_staging(rc->dest);
    status = amisnap_backend_put(rc->dest, AMISNAP_JOURNAL_KEY, journal->data, journal->len);
    if (status != AMISNAP_OK) { /* nothing was begun */
        amisnap_backend_remove(rc->dest, AMISNAP_RESTORE_STAGING);
        rc->working = 0;
    }
    if (status == AMISNAP_OK && rc->opts->before_files) status = rc->opts->before_files(rc->opts->user);
    return status;
}

static int end_work(restore_ctx *rc)
{
    int status = AMISNAP_OK;

    if (rc->working && rc->opts && rc->opts->journal)
        status = amisnap_backend_remove(rc->dest, AMISNAP_JOURNAL_KEY);
    if (rc->working) amisnap_backend_remove(rc->dest, AMISNAP_RESTORE_STAGING);
    rc->working = 0;
    return status;
}

static int one_more_pass(const restore_ctx *rc)
{
    return rc->links > 0 || (rc->opts && rc->opts->before_links);
}

/* Applies the metadata of every open directory that `path` is not in, or of
 * all of them if NULL.
 *
 * It has to wait for the contents. Tried on real FFS (run-ffs.sh): creating
 * something in a directory changes its datestamp, and so does setting the
 * metadata of something in it. Entries are depth-first, so the first one
 * outside a directory says that nothing more will happen in it.
 */
static int close_dirs(restore_ctx *rc, const uint8_t *path, size_t path_len)
{
    int status = AMISNAP_OK;
    /* Making a link changes the directory it is in, too, and so may
     * before_links(). */
    int more_to_come = rc->pass == PASS_WRITE && one_more_pass(rc);

    while (rc->dirs) {
        open_dir *d = rc->dirs;

        if (path && path_in_subtree(path, path_len, d->entry.path, d->entry.path_len)) return status;
        /* The outermost is likely the root, whose datestamp this changes. */
        if (rc->last && !d->parent) status = end_work(rc);
        if (!more_to_come) apply_metadata(rc, &d->entry);
        rc->dirs = d->parent;
        free(d);
    }
    return status;
}

static int check_paths(const amisnap_entry_meta *entry)
{
    if (!entry_path_is_safe(entry->path, entry->path_len)) return AMISNAP_ERR_UNSAFE_PATH;
    if (entry->type == AMISNAP_ETYPE_HARDLINK && !entry_path_is_safe(entry->link, entry->link_len))
        return AMISNAP_ERR_UNSAFE_PATH;
    return entry->path_len + 1 > RESTORE_PATH_BUF_LEN ? AMISNAP_ERR_TOO_LONG : AMISNAP_OK;
}

static int plan_entry(restore_ctx *rc, const amisnap_entry_meta *entry)
{
    int status = check_paths(entry);

    return status == AMISNAP_OK ? rc->visit(rc->visit_user, entry) : status;
}

static int ask_if_there(restore_ctx *rc, const amisnap_entry_meta *entry)
{
    size_t i = rc->files++;
    int answer;

    if (!rc->opts || !rc->opts->is_there) return 0;
    if (i / 4 >= rc->there_cap) {
        size_t cap = rc->there_cap ? rc->there_cap * 2 : 256;
        uint8_t *grown = (uint8_t *)realloc(rc->there, cap);

        if (!grown) return AMISNAP_ERR_NOMEM;
        memset(grown + rc->there_cap, 0, cap - rc->there_cap);
        rc->there = grown;
        rc->there_cap = cap;
    }
    answer = rc->opts->is_there(rc->opts->user, entry);
    if (answer != 1 && answer != 2) return 0;
    rc->there[i / 4] |= (uint8_t)((unsigned)answer << (i % 4 * 2));
    return 1;
}

static int was_there(const restore_ctx *rc, size_t i)
{
    return i / 4 < rc->there_cap ? rc->there[i / 4] >> (i % 4 * 2) & 3 : 0;
}

/* First pass: everything the second will need, without writing anything. */
static int check_entry(restore_ctx *rc, const amisnap_entry_meta *entry)
{
    size_t i;
    int status = check_paths(entry);

    if (status == AMISNAP_OK && is_link(entry) && rc->opts && rc->opts->make_link) rc->links++;
    if (status == AMISNAP_OK && entry->type == AMISNAP_ETYPE_FILE && (status = ask_if_there(rc, entry)) != 0)
        return status == 1 ? AMISNAP_OK : status;

    for (i = 0; status == AMISNAP_OK && i < entry->content_count; i++) {
        amisnap_buf obj;

        status = amisnap_repo_fetch_object(rc->repo, rc->subkeys, rc->objcomp, &entry->content[i], &obj);
        if (status == AMISNAP_OK) amisnap_buf_free(&obj);
    }
    return status;
}

/* Entries come right after what they are in, so one inside a link is always
 * found here. Only a forged manifest has any: restored twice to the same
 * place, it would be written wherever the first run's link leads. */
static int check_not_in_link(restore_ctx *rc, const amisnap_entry_meta *entry)
{
    if (rc->link_path && path_in_subtree(entry->path, entry->path_len, rc->link_path, rc->link_path_len))
        return AMISNAP_ERR_UNSAFE_PATH;
    if (!is_link(entry) || entry->path_len == 0) return AMISNAP_OK;
    free(rc->link_path);
    rc->link_path = (uint8_t *)malloc(entry->path_len);
    if (!rc->link_path) return AMISNAP_ERR_NOMEM;
    memcpy(rc->link_path, entry->path, entry->path_len);
    rc->link_path_len = entry->path_len;
    return AMISNAP_OK;
}

static int link_entry(restore_ctx *rc, const amisnap_entry_meta *entry)
{
    close_dirs(rc, entry->path, entry->path_len);
    if (entry->type == AMISNAP_ETYPE_DIR) return open_dir_push(rc, entry);
    if (is_link(entry) && rc->links > 0) {
        if (rc->opts->make_link(rc->opts->user, entry)) rc->result->links_made++;
        else rc->result->links_skipped++;
    }
    return AMISNAP_OK;
}

static int restore_entry(restore_ctx *rc, const amisnap_entry_meta *entry)
{
    char key[RESTORE_PATH_BUF_LEN];
    int status = path_to_key(entry->path, entry->path_len, key), there;

    if (status != AMISNAP_OK) return status;
    close_dirs(rc, entry->path, entry->path_len);

    if (is_link(entry)) {
        if (rc->links == 0) rc->result->links_skipped++;
        return AMISNAP_OK;
    }
    if (entry->type == AMISNAP_ETYPE_DIR) {
        status = amisnap_backend_mkcol(rc->dest, key);
        if (status != AMISNAP_OK) return status;
        rc->result->dirs_created++;
        return open_dir_push(rc, entry);
    }
    there = was_there(rc, rc->files++);
    if (there) {
        rc->result->files_there++;
        if (there == 1) apply_metadata(rc, entry);
        return AMISNAP_OK;
    }
    status = restore_file(rc, entry, key);
    if (status != AMISNAP_OK && rc->opts && rc->opts->unprotect && rc->opts->unprotect(rc->opts->user, entry))
        status = restore_file(rc, entry, key);
    if (status == AMISNAP_OK) apply_metadata(rc, entry);
    return status;
}

static int restore_pass(restore_ctx *rc, const char *snapid, amisnap_manifest_pins *pins)
{
    const amisnap_restore_options *opts = rc->opts;
    amisnap_repo_manifest m;
    amisnap_manifest_record rec;
    int status = amisnap_repo_manifest_begin_pinned(&m, rc->repo, rc->subkeys, snapid, pins);

    if (status != AMISNAP_OK) return status;
    while ((status = amisnap_repo_manifest_next(&m, &rec)) == 1) {
        const amisnap_entry_meta *entry = &rec.u.entry;

        if (rec.kind != AMISNAP_MREC_ENTRY) continue;
        if (opts && opts->should_abort && opts->should_abort(opts->user)) {
            status = AMISNAP_ERR_ABORTED;
            break;
        }
        if ((rc->pass == PASS_CHECK || rc->pass == PASS_PLAN) && (status = check_not_in_link(rc, entry)) != AMISNAP_OK) break;
        if (opts && !path_in_subtree(entry->path, entry->path_len,
                                      opts->subtree_prefix, opts->subtree_prefix_len)) {
            if (rc->pass == PASS_WRITE) rc->result->entries_skipped++;
            continue;
        }
        status = rc->pass == PASS_CHECK ? check_entry(rc, entry)
               : rc->pass == PASS_WRITE ? restore_entry(rc, entry)
               : rc->pass == PASS_PLAN  ? plan_entry(rc, entry)
                                        : link_entry(rc, entry);
        if (status != AMISNAP_OK) break;
    }
    amisnap_repo_manifest_end(&m);
    return status;
}

int amisnap_restore_plan(amisnap_backend *repo, const amisnap_repo_subkeys *subkeys, const char *snapid,
                          const amisnap_restore_options *opts,
                          int (*visit)(void *user, const amisnap_entry_meta *entry), void *user)
{
    restore_ctx rc;
    int status;

    memset(&rc, 0, sizeof(rc));
    rc.repo = repo;
    rc.subkeys = subkeys;
    rc.opts = opts;
    rc.pass = PASS_PLAN;
    rc.visit = visit;
    rc.visit_user = user;
    status = restore_pass(&rc, snapid, NULL);
    free(rc.link_path);
    return status;
}

int amisnap_restore_snapshot(amisnap_backend *repo, amisnap_backend *dest,
                              const amisnap_repo_subkeys *subkeys, uint8_t objcomp,
                              const char *snapid, const amisnap_restore_options *opts,
                              amisnap_restore_result *result)
{
    restore_ctx rc;
    amisnap_manifest_pins pins;
    const char *staging = dest->staging;
    int status;

    memset(result, 0, sizeof(*result));
    memset(&rc, 0, sizeof(rc));
    memset(&pins, 0, sizeof(pins));
    rc.repo = repo;
    rc.dest = dest;
    rc.subkeys = subkeys;
    rc.objcomp = objcomp;
    rc.opts = opts;
    rc.result = result;

    status = restore_pass(&rc, snapid, &pins);
    free(rc.link_path);
    if (status == AMISNAP_OK) {
        pins.compare = 1;
        rc.pass = PASS_WRITE;
        rc.files = 0;
        /* Not "tmp": the snapshot may have something of that name. */
        dest->staging = AMISNAP_RESTORE_STAGING;
        status = start_work(&rc);
        if (status == AMISNAP_OK) status = restore_pass(&rc, snapid, &pins);
    }
    if (status == AMISNAP_OK && one_more_pass(&rc)) {
        close_dirs(&rc, NULL, 0);
        if (opts && opts->before_links) status = opts->before_links(opts->user);
        rc.pass = PASS_LINKS;
        if (status == AMISNAP_OK) status = restore_pass(&rc, snapid, &pins);
    }
    if (status == AMISNAP_OK) {
        rc.last = 1;
        status = close_dirs(&rc, NULL, 0);
        if (status == AMISNAP_OK) status = end_work(&rc); /* no directories at all */
    } else if (rc.working && !(opts && opts->journal)) {
        end_work(&rc);
    }
    result->unfinished = rc.working;
    dest->staging = staging;
    free(rc.there);

    while (rc.dirs) {
        open_dir *d = rc.dirs;

        rc.dirs = d->parent;
        free(d);
    }
    amisnap_manifest_pins_free(&pins);
    return status;
}
