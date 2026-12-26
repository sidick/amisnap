/* restore_meta.c -- see restore_meta.h. */
#include <string.h>

#include <dos/dos.h>
#include <dos/dosextens.h>
#include <proto/dos.h>

#include "amipath.h"
#include "restore_meta.h"

/* SetComment()'s own autodoc: "a pointer to a null-terminated string
 * of up to 80 characters" -- matches FileInfoBlock's fib_Comment
 * TEXT[80]. A comment this module can't fit is a reported degradation
 * (comment_failed++), never a silent truncation. */
#define COMMENT_BUF_LEN 81

static void apply_comment(const char *path, const amisnap_entry_meta *entry,
                           amisnap_restore_meta_result *result)
{
    char buf[COMMENT_BUF_LEN];

    if (!entry->has_comment)
        return;

    if (entry->comment_len + 1 > COMMENT_BUF_LEN) {
        result->comment_failed++;
        return;
    }

    memcpy(buf, entry->comment, entry->comment_len);
    buf[entry->comment_len] = '\0';

    if (SetComment((STRPTR)path, (STRPTR)buf))
        result->comment_ok++;
    else
        result->comment_failed++;
}

static void apply_date(const char *path, const amisnap_entry_meta *entry,
                        amisnap_restore_meta_result *result)
{
    struct DateStamp ds;

    ds.ds_Days = (LONG)entry->date_days;
    ds.ds_Minute = (LONG)entry->date_mins;
    ds.ds_Tick = (LONG)entry->date_ticks;

    /* A documented, EXPECTED failure on OFS/FFS's root directory
     * (SetFileDate()'s own autodoc) counts as date_failed like any
     * other -- restore_meta.h's caller-facing contract already treats
     * every field as best-effort, so this needs no special case here. */
    if (SetFileDate((STRPTR)path, &ds))
        result->date_ok++;
    else
        result->date_failed++;
}

static void apply_owner(const char *path, const amisnap_entry_meta *entry,
                         amisnap_restore_meta_result *result)
{
    LONG owner_info;

    if (!entry->has_owner)
        return;

    /* SetOwner()'s own autodoc: uid in bits 31-16, gid in bits 15-0.
     * Safe to call unconditionally even pre-V39 -- see restore_meta.h's
     * own header comment on why this specific V39 function is an
     * exception to the general "must version-gate" policy. */
    owner_info = (LONG)(((ULONG)entry->uid << 16) | (ULONG)entry->gid);

    if (SetOwner((STRPTR)path, owner_info))
        result->owner_ok++;
    else
        result->owner_failed++;
}

static void apply_protection(const char *path, const amisnap_entry_meta *entry,
                              amisnap_restore_meta_result *result)
{
    if (SetProtection((STRPTR)path, (LONG)entry->prot))
        result->prot_ok++;
    else
        result->prot_failed++;
}

void amisnap_restore_meta_apply(const char *path, const amisnap_entry_meta *entry,
                                 amisnap_restore_meta_result *result)
{
    apply_comment(path, entry, result);
    apply_date(path, entry, result);
    apply_owner(path, entry, result);
    apply_protection(path, entry, result); /* last -- see restore_meta.h */
}

/* dest_root + entry path -- generous, matching scan.c/restore.c's own
 * fixed-path-buffer convention; not shared with either (this module
 * has no reason to depend on scan.h just for one constant). */
#define RESTORE_META_PATH_BUF_LEN 2304

void amisnap_restore_meta_on_entry(void *user, const amisnap_entry_meta *entry)
{
    amisnap_restore_meta_ctx *ctx = (amisnap_restore_meta_ctx *)user;
    char path[RESTORE_META_PATH_BUF_LEN];
    int rc;

    rc = amisnap_join_amiga_path(ctx->dest_root, entry->path, entry->path_len,
                                  path, sizeof(path));
    if (rc != AMISNAP_OK) {
        /* Astronomically unlikely (format.md's own Limits section:
         * paths anywhere near this size are unreachable from a real
         * filesystem) but must degrade explicitly, not overflow the
         * buffer -- there is no single "path too long" counter in
         * amisnap_restore_meta_result, so this is recorded as a
         * failure on every field that would otherwise have been
         * attempted, an honest if blunt signal that something here
         * was skipped rather than silence. */
        ctx->totals.prot_failed++;
        if (entry->has_comment) ctx->totals.comment_failed++;
        ctx->totals.date_failed++;
        if (entry->has_owner) ctx->totals.owner_failed++;
        return;
    }

    amisnap_restore_meta_apply(path, entry, &ctx->totals);
}

int amisnap_restore_unprotect(const char *path)
{
    struct FileInfoBlock *fib = (struct FileInfoBlock *)AllocDosObject(DOS_FIB, NULL);
    BPTR lock = fib ? Lock((STRPTR)path, ACCESS_READ) : 0;
    int done = lock && Examine(lock, fib) && (fib->fib_Protection & FIBF_DELETE);

    if (lock) UnLock(lock);
    if (done) done = SetProtection((STRPTR)path, fib->fib_Protection & ~FIBF_DELETE) != 0;
    if (fib) FreeDosObject(DOS_FIB, fib);
    return done;
}

/* Deletes `path` if it is a link. Only the directory it is in tells that:
 * locking a link gives what it points to. */
static int delete_link(const char *path)
{
    const char *name = (const char *)FilePart((STRPTR)path);
    size_t dir_len = (size_t)((const char *)PathPart((STRPTR)path) - path);
    char dir[RESTORE_META_PATH_BUF_LEN];
    struct FileInfoBlock *fib;
    BPTR lock;
    int is_link = 0;

    if (dir_len >= sizeof(dir)) return 0;
    memcpy(dir, path, dir_len);
    dir[dir_len] = '\0';
    fib = (struct FileInfoBlock *)AllocDosObject(DOS_FIB, NULL);
    lock = fib ? Lock((STRPTR)dir, ACCESS_READ) : 0;
    if (lock && Examine(lock, fib)) {
        while (ExNext(lock, fib)) {
            if (strcasecmp((const char *)fib->fib_FileName, name) != 0) continue;
            is_link = fib->fib_DirEntryType == ST_SOFTLINK || fib->fib_DirEntryType == ST_LINKFILE ||
                      fib->fib_DirEntryType == ST_LINKDIR;
            break;
        }
    }
    if (lock) UnLock(lock);
    if (fib) FreeDosObject(DOS_FIB, fib);
    return is_link && DeleteFile((STRPTR)path) != 0;
}

int amisnap_restore_meta_unprotect(void *user, const amisnap_entry_meta *entry)
{
    amisnap_restore_meta_ctx *ctx = (amisnap_restore_meta_ctx *)user;
    char path[RESTORE_META_PATH_BUF_LEN];

    return amisnap_join_amiga_path(ctx->dest_root, entry->path, entry->path_len, path, sizeof(path)) ==
               AMISNAP_OK &&
           ((!ctx->keep_links && delete_link(path)) || amisnap_restore_unprotect(path));
}
