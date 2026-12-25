/* compare.h -- what differs between a snapshot and something newer: the
 * files on the disk (as scan.c lists them) or a second snapshot. Both sides
 * come in amisnap_path_cmp() order, so neither is held in memory. */
#ifndef AMISNAP_COMPARE_H
#define AMISNAP_COMPARE_H

#include <stddef.h>
#include <stdint.h>

#include "base.h"
#include "exclude.h"
#include "meta.h"

/* What is different about a path both sides have. */
#define AMISNAP_DIFF_SIZE    1
#define AMISNAP_DIFF_DATE    2
#define AMISNAP_DIFF_PROT    4  /* the archive bit doesn't count */
#define AMISNAP_DIFF_COMMENT 8
#define AMISNAP_DIFF_OWNER   16 /* only if both sides know it */
#define AMISNAP_DIFF_LINK    32 /* leads elsewhere */
#define AMISNAP_DIFF_TYPE    64
#define AMISNAP_DIFF_CONTENT 128 /* always set along with SIZE */
#define AMISNAP_DIFF_UNREAD  256 /* the contents could not be compared */

/* Any of these makes it "changed"; without them only its metadata is. */
#define AMISNAP_DIFF_REAL (AMISNAP_DIFF_LINK | AMISNAP_DIFF_TYPE | AMISNAP_DIFF_CONTENT)

typedef struct {
    /* `was` NULL: added. `is` NULL: removed. Neither: `diff` says what.
     * Not called for what is the same, nor for a directory or link of which
     * only the date is different: a directory's is whenever something in it
     * comes or goes, and a restored link's always. Returns 0 to go on. */
    int (*report)(void *user, const amisnap_entry_meta *was, const amisnap_entry_meta *is, unsigned diff);

    /* Does the file `is` still have the contents of `was`? They have the
     * same size. Returns 1, 0, AMISNAP_COMPARE_UNREAD, or an error < 0 to
     * stop. NULL: `is` comes with its content refs. */
    int (*same_content)(void *user, const amisnap_entry_meta *was, const amisnap_entry_meta *is);
    void *user;

    int full; /* read files that look unchanged as well */

    /* "" = everything. Without regard to case, like the filesystem. */
    const uint8_t *subtree;
    size_t subtree_len;

    /* The rules either side was made with, or NULL. What one side has and
     * the other's rules leave out is neither added nor removed. */
    const amisnap_exclude_list *was_rules, *is_rules;
} amisnap_compare_options;

#define AMISNAP_COMPARE_UNREAD 2

typedef struct {
    amisnap_base *was;
    const amisnap_compare_options *opts;
    unsigned long seen; /* paths in the subtree, on either side */
    unsigned long added, removed, changed, metadata, same;
    unsigned long only_dates;  /* directories and links of which only the date differs */
    unsigned long left_out;   /* see was_rules */
    unsigned long unread;     /* files and directories that couldn't be */
} amisnap_compare;

/* `was` is freshly opened. Both must stay where they are. */
void amisnap_compare_init(amisnap_compare *c, amisnap_base *was, const amisnap_compare_options *opts);

/* The newer side's entries, one by one, in order. Returns AMISNAP_OK, an
 * error, or what `report` returned. */
int amisnap_compare_entry(amisnap_compare *c, const amisnap_entry_meta *is);

/* In place of entries: `path` (reported already, if a directory) or what is
 * below it can't be read, so nothing is known about them. */
int amisnap_compare_unread(amisnap_compare *c, const uint8_t *path, size_t len);

/* After the last entry. Everything reported before came from a manifest that
 * was not yet checked: it is only good if this returns AMISNAP_OK. */
int amisnap_compare_finish(amisnap_compare *c);

/* Can there be anything of the subtree at or below directory `path`? */
int amisnap_compare_wants(const amisnap_compare *c, const uint8_t *path, size_t len);

/* Reads a file and compares it with the content refs of `was`. `read` is as
 * for amisnap_repo_writer_file_chunked(). Returns 1, 0 or an error < 0. */
int amisnap_compare_data(const amisnap_entry_meta *was, uint8_t *buf, size_t cap,
                          int (*read)(void *user, void *buf, size_t want, size_t *got), void *user);

#endif /* AMISNAP_COMPARE_H */
