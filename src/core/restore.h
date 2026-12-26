/* restore.h -- the portable content-restore layer: reconstructs file
 * content and directory structure from a snapshot into a
 * destination backend, per docs/format.md's own disaster-recovery
 * reading procedure ("for each entry concatenate its E_CONTENT objects
 * (verifying each against its name) and apply metadata as far as the
 * target system allows").
 *
 * This module handles the "concatenate and verify content" half only.
 * Metadata application (SetProtection/SetComment/SetFileDate/SetOwner)
 * is inherently Amiga-only and does NOT happen here -- it lands in
 * src/amiga/restore_meta.c (implementation-plan.md Phase 1 item 6),
 * which consumes the same amisnap_entry_meta this module already hands
 * to its optional per-entry callback for exactly that purpose. This
 * split is "portable core, thin Amiga rind" (implementation-plan.md
 * principle 4) applied to restore specifically.
 *
 * Destination is any amisnap_backend, in practice backend_dir pointed
 * at wherever the user chose (docs/proposal.md "restore... to original
 * or alternate path" -- that choice is entirely which root the caller
 * opens as `dest`; this module has no opinion on it).
 *
 * Full-tree relative paths are always preserved under `dest`, even for
 * a subtree restore -- restoring "Work/Projects" into "T:Recovered"
 * produces "T:Recovered/Work/Projects/...", not a flattened
 * "T:Recovered/...". This matches how restic/borg-style tools behave
 * and avoids a family of edge cases a path-stripping design would
 * otherwise need to handle (a single-file subtree, the subtree root's
 * own metadata) -- a deliberate design choice, not an oversight.
 *
 * backend.h has no link concept, and a real Amiga link needs MakeLink(),
 * so links are made by the caller's `make_link`.
 */
#ifndef AMISNAP_RESTORE_H
#define AMISNAP_RESTORE_H

#include <stddef.h>
#include <stdint.h>

#include "backend.h"
#include "meta.h"
#include "repo_crypto.h"

typedef struct {
    /* NULL/0 = full restore (every entry). Otherwise selects the
     * entry at this exact path plus everything under it (a real path-
     * component boundary, not a naive string prefix -- "Work" does
     * not match "Workbench/foo"). */
    const uint8_t *subtree_prefix;
    size_t subtree_prefix_len;

    /* Optional: called once for each non-link entry, when nothing more
     * will happen to it: for a file, once it is written; for a directory,
     * after everything in it. The hook point for applying protection/
     * comment/datestamp/owner on Amiga. NULL is fine for a portable-core-
     * only restore (e.g. the host tests). */
    void (*on_entry_restored)(void *user, const amisnap_entry_meta *entry);
    void *user;

    /* Optional: called when the file `entry` could not be written. If one
     * of that name is protected from deletion, takes that away, and if a
     * link has that name, deletes it. Returns nonzero if it did either:
     * the file is then tried once more. */
    int (*unprotect)(void *user, const amisnap_entry_meta *entry);

    /* Optional: makes the soft or hard link `entry`, whose E_LINK has been
     * checked like a path if it is a hard link. Every file and directory
     * is there by then. Returns nonzero if it was made. NULL: links are
     * counted in links_skipped and otherwise ignored. */
    int (*make_link)(void *user, const amisnap_entry_meta *entry);

    /* Optional: called once, when every file and directory is there, but no
     * link yet, and no directory has its metadata. Returns AMISNAP_OK, or an
     * error that ends the restore. */
    int (*before_links)(void *user);

    /* Optional: does `dest` have the file `entry` already, contents and all?
     * Asked once for each file, before anything is written. 1: only its
     * metadata is applied. 2: that is as it should be, too, and the file is
     * left alone. 0: it is written. */
    int (*is_there)(void *user, const amisnap_entry_meta *entry);

    /* Optional: called once, just before the first change to `dest`, the
     * journal apart. */
    int (*before_files)(void *user);

    /* Optional: called for each file just before it replaces what has its
     * name, to get that out of the way first (undo.h). Returns AMISNAP_OK, or
     * an error: the file is then not written. */
    int (*set_aside)(void *user, const amisnap_entry_meta *entry);

    /* Optional: journal.h's note. In `dest` from before the first file is
     * written until all is done but the outermost directory's metadata; left
     * there if the restore fails after it has begun writing. */
    const amisnap_buf *journal;

    /* Optional: polled once per entry in each pass (see below).
     * Returning nonzero aborts the restore immediately with
     * AMISNAP_ERR_ABORTED -- what's already been written to `dest`
     * stays (this is a user-requested stop, not a corruption, so
     * there's nothing to roll back; RESTORE can simply be re-run).
     * The hook point for an Amiga CheckSignal(SIGBREAKF_CTRL_C) check
     * -- restore.c has no AmigaOS dependency of its own, so this
     * stays a plain function pointer rather than calling exec.library
     * directly. NULL = never abort (e.g. these host tests). */
    int (*should_abort)(void *user);
} amisnap_restore_options;

typedef struct {
    size_t dirs_created;
    size_t files_written;
    size_t bytes_written;
    size_t files_there;       /* is_there() said so; not in files_written */
    int unfinished;           /* the journal was left behind */
    size_t entries_skipped;   /* outside the subtree filter */
    size_t links_made;
    size_t links_skipped;     /* no make_link, or it failed */
} amisnap_restore_result;

/* Reads the manifest twice, or three times if there are links, holding only
 * the directories it is inside.
 *
 * The first pass writes nothing. It checks the manifest to its end, that
 * no path could lead outside `dest` (AMISNAP_ERR_UNSAFE_PATH: an empty or
 * ".." component, a ':', or something inside a link), and re-hashes every
 * object about to be restored, so that a damaged snapshot leaves `dest` as
 * it was. Damage outside the chosen subtree doesn't matter and isn't looked for. The cost
 * is reading every object twice.
 *
 * The second pass restores. Each piece of the manifest must be what the
 * first pass read, and each object is checked against its hash again.
 *
 * Links are made in a third pass, so that nothing is ever written through
 * one, and a hard link finds its target wherever that is in the manifest.
 *
 * Returns AMISNAP_OK (check *result for what actually happened) or the
 * first error; *result then says what was written before it.
 * AMISNAP_ERR_ABORTED if opts->should_abort asked to stop. Pass
 * subkeys=NULL for a CIPHER 0 repository; `objcomp` is the repository
 * header's object encoding (repo_header.h). */
int amisnap_restore_snapshot(amisnap_backend *repo, amisnap_backend *dest,
                              const amisnap_repo_subkeys *subkeys, uint8_t objcomp,
                              const char *snapid, const amisnap_restore_options *opts,
                              amisnap_restore_result *result);

/* Hands `visit` each entry that amisnap_restore_snapshot() would restore with
 * the same `opts`, in order, having made the same checks on paths and links,
 * and on the manifest to its end. Contents aren't read, and there is no
 * destination: `visit` looks at it if it wants to (see plan.h). Only
 * AMISNAP_OK in the end makes what `visit` was told good.
 *
 * Returns AMISNAP_OK, the first error, or what `visit` returned if that
 * wasn't 0. */
int amisnap_restore_plan(amisnap_backend *repo, const amisnap_repo_subkeys *subkeys, const char *snapid,
                          const amisnap_restore_options *opts,
                          int (*visit)(void *user, const amisnap_entry_meta *entry), void *user);

/* Removes the journal of a restore into `dest` that was cut off, and what it
 * hadn't finished writing. */
int amisnap_restore_forget(amisnap_backend *dest);

#endif /* AMISNAP_RESTORE_H */
