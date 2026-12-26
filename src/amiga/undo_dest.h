/* undo_dest.h -- a real destination for undo.h. */
#ifndef AMISNAP_UNDO_DEST_H
#define AMISNAP_UNDO_DEST_H

#include <dos/dos.h>

#include "undo.h"

typedef struct {
    amisnap_undo_fs fs; /* its user is this */
    const char *root;
    LONG ioerr; /* of the last call that failed */
    struct FileInfoBlock *fib;
    char *path, *path2;
} amisnap_undo_dest;

/* `root` is borrowed. Returns AMISNAP_OK or AMISNAP_ERR_NOMEM; close it
 * either way. */
int amisnap_undo_dest_open(amisnap_undo_dest *d, const char *root);
void amisnap_undo_dest_close(amisnap_undo_dest *d);

#endif /* AMISNAP_UNDO_DEST_H */
