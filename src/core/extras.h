/* extras.h -- what is in a restore's destination but not in the snapshot:
 * what RESTORE DELETE deletes. Held in memory, since it is listed before
 * anything is written and only deleted after everything is.
 *
 * A path is only here because no path of the snapshot has the same bytes.
 * To the filesystem two different spellings can still be one file, so every
 * path that is restored must be passed to amisnap_extras_spare() before
 * anything is deleted. */
#ifndef AMISNAP_EXTRAS_H
#define AMISNAP_EXTRAS_H

#include <stddef.h>
#include <stdint.h>

#include "meta.h"

typedef enum {
    AMISNAP_EXTRA_DELETE,
    AMISNAP_EXTRA_SAME, /* a restored path, spelt differently */
    AMISNAP_EXTRA_KEEP  /* may be one, or its contents may be of use: don't delete */
} amisnap_extra_fate;

typedef struct amisnap_extra {
    struct amisnap_extra *next; /* with the same hash */
    uint32_t hash;
    amisnap_extra_fate fate;
    uint8_t type;
    uint64_t size;
    uint32_t date_days, date_mins, date_ticks;
    size_t path_len;
    char path[1]; /* and a NUL */
} amisnap_extra;

typedef struct {
    amisnap_extra **list; /* in the order they were added */
    size_t count, cap;
    amisnap_extra **buckets;
    size_t bucket_count;
    size_t name_cut;   /* names are only told apart up to here */
    int cut_known;
    int has_repo;      /* one of them is a snapshot of a repository */
} amisnap_extras;

/* `name_max`: longest name the filesystem takes, cutting off the rest, or 0
 * if not known. */
void amisnap_extras_init(amisnap_extras *x, size_t name_max);
void amisnap_extras_free(amisnap_extras *x);

/* In amisnap_path_cmp() order. Returns AMISNAP_OK or AMISNAP_ERR_NOMEM. */
int amisnap_extras_add(amisnap_extras *x, const amisnap_entry_meta *entry);

/* `path` is restored: whatever may be the same to the filesystem (upper and
 * lower case, a name cut short) must stay, and the directories it is in.
 * Returns AMISNAP_OK or AMISNAP_ERR_NOMEM; then nothing may be deleted. */
int amisnap_extras_spare(amisnap_extras *x, const uint8_t *path, size_t len);

/* The snapshot is known to lack `path` or something below it, though it was
 * there: none of that may be deleted. */
void amisnap_extras_spare_below(amisnap_extras *x, const uint8_t *path, size_t len);

#endif /* AMISNAP_EXTRAS_H */
