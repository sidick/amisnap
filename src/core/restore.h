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
 * Soft/hard link restoration is an explicit, honest gap right now:
 * backend.h has no link concept, and creating a real Amiga link needs
 * MakeLink(), which is inherently Amiga-only -- link entries are
 * counted in `links_skipped`, never silently dropped or attempted as
 * plain files. Follow-up work (naturally alongside restore_meta.c)
 * needs to add a distinct mechanism for these, not shoehorn them
 * through amisnap_backend_put().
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

    /* Optional: polled once per entry in both passes (see below).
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
    size_t entries_skipped;   /* outside the subtree filter */
    size_t links_skipped;     /* soft/hard links -- see this header's own note above */
} amisnap_restore_result;

/* Reads the manifest twice, holding only the directories it is inside.
 *
 * The first pass writes nothing. It checks the manifest to its end, that
 * no path could lead outside `dest` (AMISNAP_ERR_UNSAFE_PATH: an empty or
 * ".." component, or a ':'), and re-hashes every object about to be
 * restored, so that a damaged snapshot leaves `dest` as it was. Damage
 * outside the chosen subtree doesn't matter and isn't looked for. The cost
 * is reading every object twice.
 *
 * The second pass restores. Each piece of the manifest must be what the
 * first pass read, and each object is checked against its hash again.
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

#endif /* AMISNAP_RESTORE_H */
