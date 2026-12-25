/* dest.h -- looks at the place a restore is to go, without changing it. */
#ifndef AMISNAP_DEST_H
#define AMISNAP_DEST_H

#include <dos/dos.h>

#include "plan.h"

/* Lock(), shared, without a requester if the volume isn't there: it follows a
 * soft link, and that may lead anywhere. */
BPTR amisnap_quiet_lock(const char *path);

/* What is at `path`. old->comment points into `fib`, which must come from
 * AllocDosObject(). */
void amisnap_dest_look(const char *path, struct FileInfoBlock *fib, amisnap_plan_old *old);

/* Is what `path` leads to really there, under that name? Not if it is a link:
 * locking one gives what it points to. */
int amisnap_dest_is_itself(const char *path);

typedef enum {
    AMISNAP_SPACE_UNKNOWN, /* the volume gives no usable numbers */
    AMISNAP_SPACE_KNOWN,
    AMISNAP_SPACE_READONLY,
    AMISNAP_SPACE_VALIDATING
} amisnap_space_state;

typedef struct {
    amisnap_space_state state;
    uint64_t free;       /* if KNOWN */
    uint32_t block_size; /* for amisnap_plan_init() */
    size_t name_max;     /* the same; a guess for anything but a real OFS or FFS */
} amisnap_dest_space;

/* Of the volume `path` is on, or would be: it need not exist yet. */
void amisnap_dest_get_space(const char *path, amisnap_dest_space *out);

#endif /* AMISNAP_DEST_H */
