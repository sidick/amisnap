/* undo_dest.c -- see undo_dest.h. */
#include <stdlib.h>
#include <string.h>

#include <dos/dos.h>
#include <dos/dosextens.h>
#include <proto/dos.h>
#include <proto/exec.h>

#include "amipath.h"
#include "dest.h"
#include "restore_meta.h"
#include "undo_dest.h"

#define PATH_LEN 2700

static int join(amisnap_undo_dest *d, const char *path, char *out)
{
    int rc = amisnap_join_amiga_path(d->root, (const uint8_t *)path, strlen(path), out, PATH_LEN);

    if (rc != AMISNAP_OK) d->ioerr = ERROR_LINE_TOO_LONG;
    return rc;
}

static int failed(amisnap_undo_dest *d)
{
    d->ioerr = IoErr();
    return d->ioerr == ERROR_OBJECT_NOT_FOUND ? AMISNAP_ERR_NOT_FOUND : AMISNAP_ERR_IO;
}

static int is_soft_link(BPTR dir, const char *name)
{
    char text[256];
    LONG n = (LONG)ReadLink(((struct FileLock *)BADDR(dir))->fl_Task, dir, (STRPTR)name, (STRPTR)text,
                            sizeof(text));

    /* -2: a link, but its text doesn't fit. */
    return n > 0 || n == -2;
}

static int look(void *user, const char *path, amisnap_entry_meta *out)
{
    amisnap_undo_dest *d = (amisnap_undo_dest *)user;
    struct FileInfoBlock *fib = d->fib;
    BPTR dir = 0, lock, parent;
    const char *name;
    int rc = join(d, path, d->path), itself = 1;

    if (rc != AMISNAP_OK) return rc;
    memset(out, 0, sizeof(*out));
    name = (const char *)FilePart((STRPTR)d->path);
    if (path[0]) {
        size_t len = (size_t)((const char *)PathPart((STRPTR)d->path) - d->path);

        memcpy(d->path2, d->path, len);
        d->path2[len] = '\0';
        dir = amisnap_quiet_lock(d->path2);
        if (!dir) return 0;
        if (is_soft_link(dir, name)) {
            UnLock(dir);
            out->type = AMISNAP_ETYPE_SOFTLINK;
            return 1;
        }
    }
    lock = amisnap_quiet_lock(d->path);
    if (!lock) {
        LONG err = IoErr();

        if (dir) UnLock(dir);
        if (err == ERROR_OBJECT_NOT_FOUND) return 0;
        d->ioerr = err; /* in use, for one: it is there */
        return AMISNAP_ERR_IO;
    }
    if (!Examine(lock, fib)) {
        rc = failed(d);
    } else {
        rc = 1;
        if (dir) {
            parent = ParentDir(lock);
            itself = parent && SameLock(parent, dir) == LOCK_SAME &&
                     strcasecmp((const char *)fib->fib_FileName, name) == 0;
            if (parent) UnLock(parent);
        }
        out->type = fib->fib_DirEntryType == ST_LINKFILE || fib->fib_DirEntryType == ST_LINKDIR || !itself
                        ? AMISNAP_ETYPE_HARDLINK
                    : fib->fib_DirEntryType > 0 ? AMISNAP_ETYPE_DIR
                                                : AMISNAP_ETYPE_FILE;
        out->prot = (uint32_t)fib->fib_Protection;
        out->date_days = (uint32_t)fib->fib_Date.ds_Days;
        out->date_mins = (uint32_t)fib->fib_Date.ds_Minute;
        out->date_ticks = (uint32_t)fib->fib_Date.ds_Tick;
        if (fib->fib_DirEntryType < 0) out->size = (uint64_t)(ULONG)fib->fib_Size;
        out->comment = (const uint8_t *)fib->fib_Comment;
        out->comment_len = strlen((const char *)fib->fib_Comment);
        out->has_comment = out->comment_len > 0;
        if (((struct Library *)DOSBase)->lib_Version >= 39) {
            out->has_owner = 1;
            out->uid = fib->fib_OwnerUID;
            out->gid = fib->fib_OwnerGID;
        }
        if (itself) {
            out->path = (const uint8_t *)fib->fib_FileName;
            out->path_len = strlen((const char *)fib->fib_FileName);
        }
    }
    UnLock(lock);
    if (dir) UnLock(dir);
    return rc;
}

static int remove_it(void *user, const char *path)
{
    amisnap_undo_dest *d = (amisnap_undo_dest *)user;
    int rc = join(d, path, d->path);

    if (rc != AMISNAP_OK) return rc;
    /* A soft link can't be protected, so this isn't about what one leads to. */
    if (DeleteFile((STRPTR)d->path) ||
        (IoErr() == ERROR_DELETE_PROTECTED && amisnap_restore_unprotect(d->path) && DeleteFile((STRPTR)d->path)))
        return AMISNAP_OK;
    return failed(d);
}

static int move_it(void *user, const char *from, const char *to)
{
    amisnap_undo_dest *d = (amisnap_undo_dest *)user;
    int rc = join(d, from, d->path);
    BPTR lock;

    if (rc == AMISNAP_OK) rc = join(d, to, d->path2);
    if (rc != AMISNAP_OK) return rc;
    /* Rename() should refuse by itself, but not every filesystem does. */
    lock = amisnap_quiet_lock(d->path2);
    if (lock) {
        UnLock(lock);
        d->ioerr = ERROR_OBJECT_EXISTS;
        return AMISNAP_ERR_IO;
    }
    return Rename((STRPTR)d->path, (STRPTR)d->path2) ? AMISNAP_OK : failed(d);
}

static int make_dir(void *user, const char *path)
{
    amisnap_undo_dest *d = (amisnap_undo_dest *)user;
    int rc = join(d, path, d->path);
    BPTR lock;

    if (rc != AMISNAP_OK) return rc;
    lock = CreateDir((STRPTR)d->path);
    if (!lock) {
        LONG err = IoErr();
        int is_dir;

        lock = amisnap_quiet_lock(d->path);
        is_dir = lock && Examine(lock, d->fib) && d->fib->fib_DirEntryType > 0;
        if (!is_dir) {
            d->ioerr = err;
            rc = AMISNAP_ERR_IO;
        }
    }
    if (lock) UnLock(lock);
    return rc;
}

static void set_meta(void *user, const char *path, const amisnap_entry_meta *meta)
{
    amisnap_undo_dest *d = (amisnap_undo_dest *)user;
    amisnap_restore_meta_result totals;

    memset(&totals, 0, sizeof(totals));
    if (join(d, path, d->path) != AMISNAP_OK) return;
    if (!meta->has_comment) SetComment((STRPTR)d->path, (STRPTR)""); /* the restore's */
    amisnap_restore_meta_apply(d->path, meta, &totals);
}

int amisnap_undo_dest_open(amisnap_undo_dest *d, const char *root)
{
    memset(d, 0, sizeof(*d));
    d->fs.user = d;
    d->fs.look = look;
    d->fs.remove = remove_it;
    d->fs.move = move_it;
    d->fs.make_dir = make_dir;
    d->fs.set_meta = set_meta;
    d->root = root;
    d->fib = (struct FileInfoBlock *)AllocDosObject(DOS_FIB, NULL);
    d->path = (char *)malloc(2 * PATH_LEN);
    if (!d->fib || !d->path) return AMISNAP_ERR_NOMEM;
    d->path2 = d->path + PATH_LEN;
    return AMISNAP_OK;
}

void amisnap_undo_dest_close(amisnap_undo_dest *d)
{
    if (d->fib) FreeDosObject(DOS_FIB, d->fib);
    free(d->path);
    d->fib = NULL;
    d->path = NULL;
}
