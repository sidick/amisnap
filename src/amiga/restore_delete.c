/* restore_delete.c -- see restore_delete.h. */
#include <stdlib.h>
#include <string.h>

#include <dos/dos.h>
#include <proto/dos.h>

#include "amipath.h"
#include "dest.h"
#include "restore_delete.h"
#include "restore_meta.h"
#include "tlv.h"

#define PATH_LEN 2304

/* Is it still what was listed? A second guard, besides extras.c's, against
 * deleting something just restored: that has the snapshot's spelling. */
static int unchanged(const char *path, const amisnap_extra *x, struct FileInfoBlock *fib)
{
    const char *name = strrchr(x->path, '/');
    BPTR lock = amisnap_quiet_lock(path);
    int ok;

    if (!lock) return 1; /* DeleteFile() says why */
    ok = Examine(lock, fib) != 0;
    UnLock(lock);
    if (!ok) return 0;
    /* A hard link: this may be the name of what it leads to. */
    if (fib->fib_DirEntryType == ST_LINKFILE || fib->fib_DirEntryType == ST_LINKDIR) return 1;
    if (strcmp((const char *)fib->fib_FileName, name ? name + 1 : x->path) != 0) return 0;
    if (x->type == AMISNAP_ETYPE_DIR) return fib->fib_DirEntryType > 0;
    return fib->fib_DirEntryType < 0 && (uint64_t)(ULONG)fib->fib_Size == x->size &&
           (uint32_t)fib->fib_Date.ds_Days == x->date_days &&
           (uint32_t)fib->fib_Date.ds_Minute == x->date_mins &&
           (uint32_t)fib->fib_Date.ds_Tick == x->date_ticks;
}

amisnap_delete_result amisnap_restore_delete(const char *dest_root, const amisnap_extra *x,
                                              amisnap_undo_dest *keep, long *err)
{
    struct FileInfoBlock *fib = (struct FileInfoBlock *)AllocDosObject(DOS_FIB, NULL);
    char *path = (char *)malloc(PATH_LEN);
    int is_link = x->type == AMISNAP_ETYPE_SOFTLINK || x->type == AMISNAP_ETYPE_HARDLINK;
    amisnap_delete_result rc = AMISNAP_DELETE_FAILED;

    *err = ERROR_NO_FREE_STORE;
    if (!fib || !path) goto done;
    if (amisnap_join_amiga_path(dest_root, (const uint8_t *)x->path, x->path_len, path, PATH_LEN) != AMISNAP_OK) {
        *err = ERROR_LINE_TOO_LONG;
        goto done;
    }
    /* A lock follows a link, so what it leads to is all that could be seen
     * or unprotected. */
    if (!is_link && !unchanged(path, x, fib)) {
        rc = AMISNAP_DELETE_CHANGED;
        goto done;
    }
    if (keep) {
        if (amisnap_undo_aside(&keep->fs, x->path, 1) == AMISNAP_OK) rc = AMISNAP_DELETE_DONE;
        else *err = keep->ioerr;
        goto done;
    }
    if (DeleteFile((STRPTR)path) ||
        (IoErr() == ERROR_DELETE_PROTECTED && !is_link && amisnap_restore_unprotect(path) &&
         DeleteFile((STRPTR)path)) ||
        IoErr() == ERROR_OBJECT_NOT_FOUND)
        rc = AMISNAP_DELETE_DONE;
    else
        *err = IoErr();
done:
    free(path);
    if (fib) FreeDosObject(DOS_FIB, fib);
    return rc;
}
