/* plan.h -- what a restore would do to its destination, worked out before
 * anything is written: one step per entry, and the space needed.
 *
 * Portable: the caller says what is at the destination. */
#ifndef AMISNAP_PLAN_H
#define AMISNAP_PLAN_H

#include <stddef.h>
#include <stdint.h>

#include "compare.h"
#include "meta.h"

/* What has an entry's path now. */
typedef struct {
    int present;
    int is_dir;
    uint64_t size;
    uint32_t prot;
    uint32_t date_days, date_mins, date_ticks;
    const uint8_t *comment;
    size_t comment_len;
    int has_owner; /* not looked at by amisnap_plan_diff() */
    uint16_t uid, gid;
} amisnap_plan_old;

typedef enum {
    AMISNAP_PLAN_NEW,
    AMISNAP_PLAN_CHANGE, /* there, and differs as `diff` says */
    AMISNAP_PLAN_SAME,   /* looks the same; a file is written again all the same */
    AMISNAP_PLAN_LINK,
    AMISNAP_PLAN_BLOCKED /* a file where a directory must go, or the reverse */
} amisnap_plan_action;

typedef struct {
    amisnap_plan_action action;
    unsigned diff;
    int name_cut; /* the entry's own name is longer than name_max */
} amisnap_plan_step;

typedef struct {
    uint32_t block_size; /* see amisnap_plan_init() */
    uint32_t refs;
    size_t name_max;
    int64_t net, peak; /* blocks; may go below 0 */
    size_t dirs, files, links;
    size_t new_files, changed_files, same_files, new_dirs, blocked, names_cut;
    uint64_t bytes;
    int skip_same; /* set after init: what looks the same may not be written */
    int keep_old;  /* set after init: what is replaced stays (undo.h) */
    int resumed;   /* set after init: with keep_old, the list may be there already */
    uint64_t list_bytes; /* roughly: undo.h's list */
} amisnap_plan;

/* AMISNAP_DIFF_* between a file or directory and what is there now. */
unsigned amisnap_plan_diff(const amisnap_entry_meta *entry, const amisnap_plan_old *old);

/* `block_size`: data bytes in a block of an OFS or FFS volume, whose use of
 * blocks is known exactly: tried on Kickstart 3.1, a file takes its data
 * blocks, a header, and one more for each full 72 data blocks that others
 * follow (72 for 512 byte blocks); directories and links take one. 0 for any
 * other filesystem: bytes are counted, which is the least it can need.
 *
 * `name_max`: longest name there, 0 if unknown. */
void amisnap_plan_init(amisnap_plan *p, uint32_t block_size, size_t name_max);

/* The next entry, in the order they will be restored. A file is written
 * under another name before the old one goes, so for a moment both are
 * there: that decides how much space is needed. */
amisnap_plan_step amisnap_plan_add(amisnap_plan *p, const amisnap_entry_meta *entry,
                                    const amisnap_plan_old *old);

/* A directory that has to be made though it is no entry. */
void amisnap_plan_add_dir(amisnap_plan *p);

/* Bytes that must be free. Never too many, so a volume with less is
 * certainly too full. */
uint64_t amisnap_plan_need(const amisnap_plan *p);

#endif /* AMISNAP_PLAN_H */
