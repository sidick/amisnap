/* dest.c -- see dest.h. */
#include <stdlib.h>
#include <string.h>

#include <dos/dosextens.h>
#include <exec/memory.h>
#include <proto/dos.h>
#include <proto/exec.h>

#include "dest.h"

BPTR amisnap_quiet_lock(const char *path)
{
    struct Process *me = (struct Process *)FindTask(NULL);
    APTR window = me->pr_WindowPtr;
    BPTR lock;

    me->pr_WindowPtr = (APTR)-1;
    lock = Lock((STRPTR)path, ACCESS_READ);
    me->pr_WindowPtr = window;
    return lock;
}

void amisnap_dest_look(const char *path, struct FileInfoBlock *fib, amisnap_plan_old *old)
{
    BPTR lock = amisnap_quiet_lock(path);

    memset(old, 0, sizeof(*old));
    if (!lock) return;
    if (Examine(lock, fib)) {
        old->present = 1;
        old->is_dir = fib->fib_DirEntryType > 0;
        old->size = (uint64_t)(ULONG)fib->fib_Size;
        old->prot = (uint32_t)fib->fib_Protection;
        old->date_days = (uint32_t)fib->fib_Date.ds_Days;
        old->date_mins = (uint32_t)fib->fib_Date.ds_Minute;
        old->date_ticks = (uint32_t)fib->fib_Date.ds_Tick;
        old->comment = (const uint8_t *)fib->fib_Comment;
        old->comment_len = strlen((const char *)fib->fib_Comment);
        if (((struct Library *)DOSBase)->lib_Version >= 39) {
            old->has_owner = 1;
            old->uid = fib->fib_OwnerUID;
            old->gid = fib->fib_OwnerGID;
        }
    }
    UnLock(lock);
}

/* A lock on `path`, or on the nearest thing above it that is there. */
int amisnap_dest_is_itself(const char *path)
{
    const char *name = (const char *)FilePart((STRPTR)path);
    size_t dir_len = (size_t)((const char *)PathPart((STRPTR)path) - path);
    struct FileInfoBlock *fib = (struct FileInfoBlock *)AllocDosObject(DOS_FIB, NULL);
    char *dir = (char *)malloc(dir_len + 1);
    BPTR lock = 0, in = 0, parent = 0;
    int same = 0;

    if (fib && dir) {
        memcpy(dir, path, dir_len);
        dir[dir_len] = '\0';
        lock = amisnap_quiet_lock(path);
        in = amisnap_quiet_lock(dir);
        if (lock) parent = ParentDir(lock);
        same = in && parent && SameLock(in, parent) == LOCK_SAME && Examine(lock, fib) &&
               strcasecmp((const char *)fib->fib_FileName, name) == 0;
    }
    if (parent) UnLock(parent);
    if (in) UnLock(in);
    if (lock) UnLock(lock);
    free(dir);
    if (fib) FreeDosObject(DOS_FIB, fib);
    return same;
}

static BPTR lock_nearest(const char *path)
{
    size_t len = strlen(path);
    char *p = (char *)malloc(len + 1);
    BPTR lock = 0;

    if (!p) return 0;
    memcpy(p, path, len + 1);
    for (;;) {
        lock = Lock((STRPTR)p, ACCESS_READ);
        if (lock || len == 0 || p[len - 1] == ':') break;
        while (len > 0 && p[len - 1] == '/') len--;
        while (len > 0 && p[len - 1] != '/' && p[len - 1] != ':') len--;
        while (len > 1 && p[len - 1] == '/' && p[len - 2] != '/' && p[len - 2] != ':') len--;
        p[len] = '\0'; /* "" in the end: the current directory */
    }
    free(p);
    return lock;
}

void amisnap_dest_get_space(const char *path, amisnap_dest_space *out)
{
    /* AllocMem(): Info() wants it longword aligned. */
    struct InfoData *id = (struct InfoData *)AllocMem(sizeof(*id), MEMF_PUBLIC | MEMF_CLEAR);
    BPTR lock = id ? lock_nearest(path) : 0;

    memset(out, 0, sizeof(*out));
    if (lock && Info(lock, id)) {
        ULONG blocks = (ULONG)id->id_NumBlocks, used = (ULONG)id->id_NumBlocksUsed;
        ULONG size = (ULONG)id->id_BytesPerBlock;
        ULONG version = (ULONG)id->id_DiskType - 0x444F5300UL; /* DOS\0 */
        /* Others say DOS\1 too, a host directory with 16KB "blocks" for one. */
        int real = version < 8 && size >= 488 && size <= 1024;

        if (real) out->name_max = version < 6 ? 30 : 107;

        if (((struct FileLock *)BADDR(lock))->fl_Task == DeviceProc((STRPTR)"RAM:")) {
            /* Up to 3.1 it always says it is full. */
            out->state = AMISNAP_SPACE_KNOWN;
            out->free = AvailMem(MEMF_ANY);
        } else if (id->id_DiskState == ID_WRITE_PROTECTED) {
            out->state = AMISNAP_SPACE_READONLY;
        } else if (id->id_DiskState == ID_VALIDATING) {
            out->state = AMISNAP_SPACE_VALIDATING;
        } else if (blocks > 0 && used <= blocks && size > 0) {
            out->state = AMISNAP_SPACE_KNOWN;
            out->free = (uint64_t)(blocks - used) * size;
            if (real) out->block_size = (uint32_t)size;
        }
    }
    if (lock) UnLock(lock);
    if (id) FreeMem(id, sizeof(*id));
}
