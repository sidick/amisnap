/* restore_link.c -- see restore_link.h. */
#include <stdlib.h>
#include <string.h>

#include <dos/dos.h>
#include <dos/dosextens.h>
#include <proto/dos.h>
#include <proto/exec.h>

#include "amipath.h"
#include "restore_link.h"
#include "restore_meta.h"
#include "tlv.h"

#define PATH_LEN 2304
#define PROBE_NAME "amisnap-link.tmp"

/* `dest`: a string for a soft link, a lock for a hard one. */
static int make(const char *path, LONG dest, LONG soft, LONG *err)
{
    if (MakeLink((STRPTR)path, dest, soft)) return 1;
    *err = IoErr();
    return 0;
}

static int delete_old(const char *path)
{
    return DeleteFile((STRPTR)path) ||
           (IoErr() == ERROR_DELETE_PROTECTED && amisnap_restore_unprotect(path) && DeleteFile((STRPTR)path));
}

/* Deletes what has the name only once a link of this kind has been made next
 * to nothing else, in the root: a filesystem without links must not cost a
 * file. */
static int make_replacing(const char *dest_root, const char *path, char *scratch, LONG dest, LONG soft,
                          LONG *err)
{
    static const char probe[] = PROBE_NAME;

    if (make(path, dest, soft, err)) return 1;
    if (*err != ERROR_OBJECT_EXISTS) return 0;

    if (amisnap_join_amiga_path(dest_root, (const uint8_t *)probe, sizeof(probe) - 1, scratch, PATH_LEN) !=
        AMISNAP_OK)
        return 0;
    if (!make(scratch, dest, soft, err)) return 0;
    DeleteFile((STRPTR)scratch);
    if (!delete_old(path)) {
        *err = IoErr();
        return 0;
    }
    return make(path, dest, soft, err);
}

/* Copies the file behind `lock`, metadata included. */
static int copy_file(BPTR lock, const char *from, const char *to, char *buf, LONG *err)
{
    struct FileInfoBlock *fib = (struct FileInfoBlock *)AllocDosObject(DOS_FIB, NULL);
    BPTR in = 0, out = 0;
    LONG n = -1;
    int ok = 0;

    *err = ERROR_NO_FREE_STORE;
    if (!fib) return 0;
    if (!Examine(lock, fib)) goto fail;
    if (fib->fib_DirEntryType >= 0) { /* no copies of directories */
        *err = ERROR_OBJECT_WRONG_TYPE;
        goto done;
    }
    in = Open((STRPTR)from, MODE_OLDFILE);
    if (!in) goto fail;
    /* Never write into what is there: it may be a link to something else. */
    if (!delete_old(to) && IoErr() != ERROR_OBJECT_NOT_FOUND) goto fail;
    out = Open((STRPTR)to, MODE_NEWFILE);
    if (!out) goto fail;
    while ((n = Read(in, buf, PATH_LEN)) > 0)
        if (Write(out, buf, n) != n) { n = -1; break; }
    if (n < 0) goto fail;
    n = Close(out);
    out = 0;
    if (!n) goto fail;
    ok = 1;
    {
        amisnap_restore_meta_result totals; /* the target's were counted already */
        amisnap_entry_meta e;

        memset(&totals, 0, sizeof(totals));
        memset(&e, 0, sizeof(e));
        e.prot = (uint32_t)fib->fib_Protection;
        e.date_days = (uint32_t)fib->fib_Date.ds_Days;
        e.date_mins = (uint32_t)fib->fib_Date.ds_Minute;
        e.date_ticks = (uint32_t)fib->fib_Date.ds_Tick;
        e.comment = (const uint8_t *)fib->fib_Comment;
        e.comment_len = strlen((const char *)fib->fib_Comment);
        e.has_comment = e.comment_len > 0;
        amisnap_restore_meta_apply(to, &e, &totals);
    }
    goto done;

fail:
    *err = IoErr();
    if (out) {
        Close(out);
        out = 0;
        DeleteFile((STRPTR)to);
    }
done:
    if (in) Close(in);
    FreeDosObject(DOS_FIB, fib);
    return ok;
}

/* Lock() follows a soft link, and one to a volume that isn't there would
 * have the user asked for it. */
static BPTR quiet_lock(const char *path)
{
    struct Process *me = (struct Process *)FindTask(NULL);
    APTR window = me->pr_WindowPtr;
    BPTR lock;

    me->pr_WindowPtr = (APTR)-1;
    lock = Lock((STRPTR)path, ACCESS_READ);
    me->pr_WindowPtr = window;
    return lock;
}

static int hard_link(const char *dest_root, const char *path, const char *target, char *scratch, LONG *err)
{
    BPTR lock = Lock((STRPTR)target, ACCESS_READ), old;
    int rc = AMISNAP_LINK_FAILED;

    if (!lock) {
        *err = IoErr();
        return rc;
    }
    /* Restored here before. Replacing it could mean deleting the target. */
    old = quiet_lock(path);
    if (old) {
        if (SameLock(old, lock) == LOCK_SAME) rc = AMISNAP_LINK_MADE;
        UnLock(old);
    }
    if (rc == AMISNAP_LINK_FAILED) {
        LONG copy_err;

        if (make_replacing(dest_root, path, scratch, (LONG)lock, LINK_HARD, err)) rc = AMISNAP_LINK_MADE;
        else if (copy_file(lock, target, path, scratch, &copy_err)) rc = AMISNAP_LINK_COPIED;
        else if (copy_err != ERROR_OBJECT_WRONG_TYPE) *err = copy_err;
    }
    UnLock(lock);
    return rc;
}

int amisnap_restore_link(const char *dest_root, const amisnap_entry_meta *entry, long *err)
{
    char *buf = (char *)malloc(3 * PATH_LEN);
    char *path = buf, *target = buf + PATH_LEN, *scratch = buf + 2 * PATH_LEN;
    LONG e = 0;
    int rc = AMISNAP_LINK_FAILED;

    if (!buf) {
        *err = ERROR_NO_FREE_STORE;
        return rc;
    }
    if (amisnap_join_amiga_path(dest_root, entry->path, entry->path_len, path, PATH_LEN) != AMISNAP_OK ||
        entry->link_len >= PATH_LEN) {
        e = ERROR_LINE_TOO_LONG;
    } else if (entry->type == AMISNAP_ETYPE_SOFTLINK) {
        memcpy(target, entry->link, entry->link_len);
        target[entry->link_len] = '\0';
        if (make_replacing(dest_root, path, scratch, (LONG)target, LINK_SOFT, &e)) rc = AMISNAP_LINK_MADE;
    } else if (amisnap_join_amiga_path(dest_root, entry->link, entry->link_len, target, PATH_LEN) !=
               AMISNAP_OK) {
        e = ERROR_LINE_TOO_LONG;
    } else {
        rc = hard_link(dest_root, path, target, scratch, &e);
    }
    free(buf);
    *err = e;
    return rc;
}
