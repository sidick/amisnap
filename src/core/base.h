/* base.h -- the incremental base: the previous snapshot of the same source,
 * read as a stream in step with the scan (both are in amisnap_path_cmp()
 * order), and the change-detection policy decided in
 * implementation-plan.md's "Decisions since the proposal" ("The archive
 * bit is corroboration, never sole evidence"). */
#ifndef AMISNAP_BASE_H
#define AMISNAP_BASE_H

#include <stddef.h>
#include <stdint.h>

#include "repo_manifest.h"

/* fib_Protection bit 4 (dos/dos.h FIBF_ARCHIVE) -- the archive bit
 * this module's change-detection policy reads out of E_PROT's already-
 * verbatim mask. Defined here rather than pulled from a real Amiga
 * header because this file is portable core (host-buildable); when
 * src/amiga/scan.c lands (implementation-plan.md Phase 1 item 6) it
 * must #include <dos/dos.h> and statically assert this matches the
 * real FIBF_ARCHIVE, not silently drift from it. */
#define AMISNAP_FIBF_ARCHIVE 0x10u

typedef struct {
    amisnap_repo_manifest m;
    amisnap_manifest_record rec; /* the current entry, if `have` */
    uint8_t *last;               /* its path, to check the next one's order */
    size_t last_len, last_cap;
    int have, at_end, complete;
    int yielded; /* the current entry was returned */
    int has_missed;     /* once amisnap_base_finish() says it is sound: */
    amisnap_buf missed; /* for amisnap_manifest_missed() */
    int error; /* AMISNAP_OK, or why the base can no longer be used */
} amisnap_base;

/* amisnap_base_open() results other than AMISNAP_OK and AMISNAP_ERR_*. */
#define AMISNAP_BASE_OTHER_SOURCE 1
#define AMISNAP_BASE_UNSORTED     2 /* doesn't declare ORDER */

/* Opens snapshot `snapid` as the base for `source` (NULL: of any), reading
 * only its start. Until the first entry is asked for, b->rec.u.volume is its
 * volume.
 * There is something to close only after AMISNAP_OK. `b` must stay where
 * it is until then. */
int amisnap_base_open(amisnap_base *b, amisnap_backend *be, const amisnap_repo_subkeys *subkeys,
                       const char *snapid, const char *source);
void amisnap_base_close(amisnap_base *b);

/* The base's entry for `path`, or NULL. Paths must be asked for in
 * ascending order. The entry is valid until the next call with `b`. NULL is
 * also returned when the base fails: check b->error. */
const amisnap_entry_meta *amisnap_base_find(amisnap_base *b, const uint8_t *path, size_t len);

/* The next entry below directory `dir` ("" = all but the root), or NULL
 * after the last one. Same rules. */
const amisnap_entry_meta *amisnap_base_next_below(amisnap_base *b, const uint8_t *dir, size_t len);

/* The next entry before `path` (NULL: at all) that no call has returned yet,
 * or NULL if there is none. Same rules. */
const amisnap_entry_meta *amisnap_base_next_before(amisnap_base *b, const uint8_t *path, size_t len);

/* Reads the rest and returns AMISNAP_OK if the base was sound. Everything
 * returned before came from a manifest not yet checked (its hash and MAC
 * are at the end), so a snapshot that used it must not be committed
 * without this. */
int amisnap_base_finish(amisnap_base *b);

/* Do two SOURCE=/VOL_ROOT strings name the same source? Case (ASCII) and
 * one trailing '/' don't count; "Work:A//" is a different place. */
int amisnap_same_source(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen);

/* The change-detection policy: is `current` (freshly scanned) the
 * same as `last` (the base's entry for that same path -- this function
 * does not itself compare paths)?
 *
 * Returns 1 ("skip -- unchanged") only when:
 *   - `last` is non-NULL (a NULL `last`, e.g. no lookup hit, always
 *     means "examine": first run or a genuinely new path), AND
 *   - type, protection (excluding the archive bit), datestamp,
 *     comment (present-vs-absent and content), and owner all match
 *     exactly, AND for files, size also matches; for links, the link
 *     target also matches, AND
 *   - `current`'s archive bit (AMISNAP_FIBF_ARCHIVE within E_PROT) is
 *     currently SET.
 *
 * The archive bit is deliberately NOT compared against what `last`
 * had -- it is required to be set on `current` as an independent
 * corroborating signal, per the policy decided in implementation-
 * plan.md: a set bit with no other change means "provably unchanged
 * since some archiver's run"; a clear bit means "examine", regardless
 * of what any other metadata says, since the filesystem clears it on
 * every write (dos/dos.h FIBF_ARCHIVE semantics) and AmiSnap does not
 * set it by default. Every other field mismatch also forces
 * "examine" -- content hashes are never compared here, by design:
 * this is the metadata-first fast path, not a fallback content check
 * (that is paranoid verify mode, phase 2). */
int amisnap_entry_unchanged(const amisnap_entry_meta *last, const amisnap_entry_meta *current);

#endif /* AMISNAP_BASE_H */
