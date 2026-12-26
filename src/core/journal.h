/* journal.h -- the note a restore leaves in its destination while it is at
 * work: what was asked for. If it is still there, that restore was cut off.
 *
 * It says nothing about how far it got. Whoever finishes the job looks at
 * the files themselves (restore.h's `is_there`), which also finds one that a
 * power failure left half written. */
#ifndef AMISNAP_JOURNAL_H
#define AMISNAP_JOURNAL_H

#include <stddef.h>
#include <stdint.h>

#include "tlv.h"

/* Where restore.c works, in the destination's root, and the note in it. */
#define AMISNAP_RESTORE_STAGING "amisnap-restore.tmp"
#define AMISNAP_JOURNAL_KEY     AMISNAP_RESTORE_STAGING "/journal"

typedef struct {
    char snapid[17];
    int with_delete;
    int keep_old; /* undo.h */
    char *subtree; /* NULL = everything; malloc()ed by decode */
} amisnap_journal;

/* Text, for a person to read as well. */
int amisnap_journal_encode(const amisnap_journal *j, amisnap_buf *out);

/* Returns AMISNAP_OK, AMISNAP_ERR_NOMEM, or AMISNAP_ERR_MALFORMED if it is
 * damaged, cut short, or from a version that says more than this one knows. */
int amisnap_journal_decode(const uint8_t *data, size_t len, amisnap_journal *out);
void amisnap_journal_free(amisnap_journal *j);

int amisnap_journal_same(const amisnap_journal *a, const amisnap_journal *b);

/* Is `path`, relative to a destination, restore.c's directory or in it? */
int amisnap_journal_is_staging(const char *path, size_t len);

#endif /* AMISNAP_JOURNAL_H */
