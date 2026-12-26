/* restore_delete.h -- deletes one thing a snapshot doesn't have. */
#ifndef AMISNAP_RESTORE_DELETE_H
#define AMISNAP_RESTORE_DELETE_H

#include "extras.h"
#include "undo_dest.h"

typedef enum {
    AMISNAP_DELETE_DONE, /* or it had gone already */
    AMISNAP_DELETE_CHANGED, /* not what it was when it was listed: left alone */
    AMISNAP_DELETE_FAILED
} amisnap_delete_result;

/* `x` is what is there, protected from deletion or not. A directory must be
 * empty. `keep`: only moves it aside (undo.h), or NULL. `*err` is set if it FAILED. */
amisnap_delete_result amisnap_restore_delete(const char *dest_root, const amisnap_extra *x,
                                              amisnap_undo_dest *keep, long *err);

#endif /* AMISNAP_RESTORE_DELETE_H */
