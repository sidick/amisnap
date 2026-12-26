/* undo.h -- takes a restore back.
 *
 * RESTORE KEEPOLD moves what it would replace or delete into a drawer that
 * mirrors the destination's tree, instead of losing it:
 *
 *   amisnap-undo/list       what was there before, for all the restore touches
 *   amisnap-undo/old/...    what was moved, under its own path
 *   amisnap-undo/changed/.. what UNDO found in the way that isn't the restore's
 *
 * The list is complete before anything else is changed. How far the restore
 * got is not written down: whether something is in old/ says so. So a restore
 * can be undone wherever it was cut off, and so can an undo be run again. */
#ifndef AMISNAP_UNDO_H
#define AMISNAP_UNDO_H

#include <stddef.h>
#include <stdint.h>

#include "backend.h"
#include "meta.h"

#define AMISNAP_UNDO_DIR  "amisnap-undo"
#define AMISNAP_UNDO_LIST AMISNAP_UNDO_DIR "/list"
#define AMISNAP_UNDO_OLD  AMISNAP_UNDO_DIR "/old" /* there: the list was whole once */

/* The destination. Paths are relative to it, "" is itself. All return
 * AMISNAP_OK or an error unless they say otherwise. */
typedef struct {
    void *user;
    /* What has this name, itself and not what a link leads to: 1, 0 if
     * nothing, or an error. Pointers in `out` are good until the next call.
     * out->path is the last component as it is spelt there, or NULL if that
     * can't be told. */
    int (*look)(void *user, const char *path, amisnap_entry_meta *out);
    /* Protected from deletion or not; a directory only if it is empty. */
    int (*remove)(void *user, const char *path);
    /* Must not replace anything. */
    int (*move)(void *user, const char *from, const char *to);
    int (*make_dir)(void *user, const char *path); /* there already: fine */
    void (*set_meta)(void *user, const char *path, const amisnap_entry_meta *meta);
} amisnap_undo_fs;

/* --- While restoring --- */

typedef struct {
    int (*write)(void *user, const void *data, size_t len);
    void *user;
    const amisnap_entry_meta *root;
    amisnap_buf buf;
    int status;
} amisnap_undo_writer;

/* `now`: only its date is used. `root`: as look() gave it for "" before even
 * the journal was written, which changes its date; NULL if it wasn't there.
 * The list goes to `write` in pieces. */
void amisnap_undo_begin(amisnap_undo_writer *w, const amisnap_entry_meta *now, const amisnap_entry_meta *root,
                         int (*write)(void *user, const void *data, size_t len), void *user);
/* Before anything is changed: `path` will become `will_be`, or be deleted if
 * that is NULL. A directory comes before what is in it. */
int amisnap_undo_note(amisnap_undo_writer *w, const amisnap_undo_fs *fs, const char *path,
                       const amisnap_entry_meta *will_be);
/* Must be called. The list is no good unless this and all of the above, and
 * closing it, returned AMISNAP_OK. */
int amisnap_undo_end(amisnap_undo_writer *w);

/* Moves what is at `path` out of the way of a file, link or nothing. If what
 * was there before the restore has been moved already, by a run that was cut
 * off, this isn't it: that is deleted if `clear`, else left to be replaced.
 * An empty directory is deleted: the list has all there is to know of it. */
int amisnap_undo_aside(const amisnap_undo_fs *fs, const char *path, int clear);

/* --- Undoing --- */

typedef enum {
    AMISNAP_UNDO_REMOVE,    /* the restore brought it; dry run only */
    AMISNAP_UNDO_BRING,     /* back from old/; dry run only */
    AMISNAP_UNDO_CHANGED,   /* not what the restore wrote: moved to changed/ */
    AMISNAP_UNDO_NOT_EMPTY, /* a new directory with something else in it */
    AMISNAP_UNDO_FAILED
} amisnap_undo_event;

typedef struct {
    int (*read_at)(void *user, uint32_t pos, void *buf, size_t len);
    void *user;
    uint32_t size;
    int unfinished; /* the restore was cut off: its last file may lack its date */
    int dry_run;
    void (*say)(void *user, amisnap_undo_event what, const char *path); /* may be NULL */
    void *say_user;
    int (*should_abort)(void *user);                                    /* may be NULL */
} amisnap_undo_options;

typedef struct {
    size_t removed, brought, changed, not_empty, failed;
    int left; /* something is still in old/ */
} amisnap_undo_result;

/* AMISNAP_OK if the list is whole, AMISNAP_ERR_MALFORMED, or what read_at
 * returned. */
int amisnap_undo_check(const amisnap_undo_options *opts);

/* Checks the list to its end, then puts everything back but the root's own
 * metadata, which goes to `root`: removing the list and so on changes that.
 * root->type is 0 if there is none; free root->comment. If result->failed,
 * keep the list and try again later. */
int amisnap_undo_run(const amisnap_undo_fs *fs, const amisnap_undo_options *opts, amisnap_entry_meta *root,
                      amisnap_undo_result *result);

/* If nothing failed: removes the restore's journal and the list, and gives
 * the root back its metadata (`root` from above). `dest` is the same place
 * as `fs`. Without a whole list, but with the journal, the restore had not
 * changed anything yet: then only this is needed, with root NULL. */
int amisnap_undo_finish(const amisnap_undo_fs *fs, amisnap_backend *dest, const amisnap_entry_meta *root);

/* Is `path`, relative to a destination, the drawer or in it? */
int amisnap_undo_is_dir(const char *path, size_t len);

#endif /* AMISNAP_UNDO_H */
