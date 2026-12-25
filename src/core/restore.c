/* restore.c -- see restore.h. */
#include <stdlib.h>
#include <string.h>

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
    open_dir *dirs;  /* innermost first */
    open_dir *stage; /* see close_dirs() */
} restore_ctx;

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
        status = amisnap_backend_put(rc->dest, key, NULL, 0);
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

/* Applies the metadata of every open directory that `path` is not in, or of
 * all of them if NULL.
 *
 * It has to wait for the contents. Tried on real FFS (run-ffs.sh): creating
 * something in a directory changes its datestamp, and so does setting the
 * metadata of something in it. Entries are depth-first, so the first one
 * outside a directory says that nothing more will happen in it.
 *
 * With one exception: backend_dir.c stages every file in "tmp" at the
 * destination, so a directory of that name waits for the last file. */
static void close_dirs(restore_ctx *rc, const uint8_t *path, size_t path_len)
{
    while (rc->dirs) {
        open_dir *d = rc->dirs;
        const amisnap_entry_meta *e = &d->entry;

        if (path && path_in_subtree(path, path_len, e->path, e->path_len)) return;
        if (!path && rc->stage && e->path_len == 0) { /* before the root, its parent */
            apply_metadata(rc, &rc->stage->entry);
            free(rc->stage);
            rc->stage = NULL;
        }
        rc->dirs = d->parent;
        if (!rc->stage && e->path_len == 3 && (e->path[0] | 32) == 't' &&
            (e->path[1] | 32) == 'm' && (e->path[2] | 32) == 'p') {
            rc->stage = d;
            continue;
        }
        apply_metadata(rc, e);
        free(d);
    }
    if (!path && rc->stage) { /* a subtree restore has no root */
        apply_metadata(rc, &rc->stage->entry);
        free(rc->stage);
        rc->stage = NULL;
    }
}

/* First pass: everything the second will need, without writing anything. */
static int check_entry(restore_ctx *rc, const amisnap_entry_meta *entry)
{
    char key[RESTORE_PATH_BUF_LEN];
    size_t i;
    int status;

    if (!entry_path_is_safe(entry->path, entry->path_len)) return AMISNAP_ERR_UNSAFE_PATH;
    status = path_to_key(entry->path, entry->path_len, key);

    for (i = 0; status == AMISNAP_OK && i < entry->content_count; i++) {
        amisnap_buf obj;

        status = amisnap_repo_fetch_object(rc->repo, rc->subkeys, rc->objcomp, &entry->content[i], &obj);
        if (status == AMISNAP_OK) amisnap_buf_free(&obj);
    }
    return status;
}

static int restore_entry(restore_ctx *rc, const amisnap_entry_meta *entry)
{
    char key[RESTORE_PATH_BUF_LEN];
    int status = path_to_key(entry->path, entry->path_len, key);

    if (status != AMISNAP_OK) return status;
    close_dirs(rc, entry->path, entry->path_len);

    if (entry->type == AMISNAP_ETYPE_DIR) {
        status = amisnap_backend_mkcol(rc->dest, key);
        if (status != AMISNAP_OK) return status;
        rc->result->dirs_created++;
        return open_dir_push(rc, entry);
    }
    status = restore_file(rc, entry, key);
    if (status == AMISNAP_OK) apply_metadata(rc, entry);
    return status;
}

static int restore_pass(restore_ctx *rc, const char *snapid, amisnap_manifest_pins *pins)
{
    const amisnap_restore_options *opts = rc->opts;
    amisnap_repo_manifest m;
    amisnap_manifest_record rec;
    int writing = pins->compare;
    int status = amisnap_repo_manifest_begin_pinned(&m, rc->repo, rc->subkeys, snapid, pins);

    if (status != AMISNAP_OK) return status;
    while ((status = amisnap_repo_manifest_next(&m, &rec)) == 1) {
        const amisnap_entry_meta *entry = &rec.u.entry;

        if (rec.kind != AMISNAP_MREC_ENTRY) continue;
        if (opts && opts->should_abort && opts->should_abort(opts->user)) {
            status = AMISNAP_ERR_ABORTED;
            break;
        }
        if (opts && !path_in_subtree(entry->path, entry->path_len,
                                      opts->subtree_prefix, opts->subtree_prefix_len)) {
            if (writing) rc->result->entries_skipped++;
            continue;
        }
        if (entry->type == AMISNAP_ETYPE_SOFTLINK || entry->type == AMISNAP_ETYPE_HARDLINK) {
            /* Honest gap -- see restore.h's own header comment. */
            if (writing) rc->result->links_skipped++;
            continue;
        }
        status = writing ? restore_entry(rc, entry) : check_entry(rc, entry);
        if (status != AMISNAP_OK) break;
    }
    amisnap_repo_manifest_end(&m);
    return status;
}

int amisnap_restore_snapshot(amisnap_backend *repo, amisnap_backend *dest,
                              const amisnap_repo_subkeys *subkeys, uint8_t objcomp,
                              const char *snapid, const amisnap_restore_options *opts,
                              amisnap_restore_result *result)
{
    restore_ctx rc;
    amisnap_manifest_pins pins;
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
    if (status == AMISNAP_OK) {
        pins.compare = 1;
        status = restore_pass(&rc, snapid, &pins);
    }
    if (status == AMISNAP_OK) close_dirs(&rc, NULL, 0);

    while (rc.dirs) {
        open_dir *d = rc.dirs;

        rc.dirs = d->parent;
        free(d);
    }
    free(rc.stage);
    amisnap_manifest_pins_free(&pins);
    return status;
}
