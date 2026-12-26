/* restore_link.h -- makes the soft and hard links of a restored snapshot. */
#ifndef AMISNAP_RESTORE_LINK_H
#define AMISNAP_RESTORE_LINK_H

#include "meta.h"

#define AMISNAP_LINK_FAILED 0
#define AMISNAP_LINK_MADE   1
#define AMISNAP_LINK_COPIED 2

/* Instead of deleting what has the link's name: `fn` gets it out of the way,
 * or returns 0 with IoErr() set. Nothing being there is fine. */
typedef struct {
    int (*fn)(void *user);
    void *user;
} amisnap_link_clear;

/* Makes the link `entry` under `dest_root`, replacing what has its name. The
 * target of a hard link must be there already. If the filesystem has no hard
 * links, a link to a file becomes a copy of that file (AMISNAP_LINK_COPIED);
 * nothing can stand in for the other kinds.
 *
 * On failure *err is the IoErr(). What had the name is still there, unless it
 * could be deleted but the link then not made. `clear` may be NULL.
 *
 * A soft link has no protection, comment or date of its own that could be
 * set, and those of a hard link are its target's. */
int amisnap_restore_link(const char *dest_root, const amisnap_entry_meta *entry,
                          const amisnap_link_clear *clear, long *err);

#endif /* AMISNAP_RESTORE_LINK_H */
