/* scan.c -- see scan.h. Every struct field, constant, and version
 * floor cited below was checked against the real NDK headers bundled
 * in ghcr.io/sidick/amiga-dev before being used here (house rule 6):
 *
 *   dos/exall.h    ExAllData/ExAllControl fields, ED_* values, the
 *                  documented V37-vs-V39 ED_OWNER/ERROR_BAD_NUMBER
 *                  fallback contract
 *   dos/dosextens.h ST_ROOT=1, ST_USERDIR=2, ST_SOFTLINK=3 ("looks
 *                  like dir, but may point to a file!" -- positive,
 *                  NOT distinguishable from a plain directory by sign
 *                  alone), ST_LINKDIR=4, ST_FILE=-3, ST_LINKFILE=-4
 *   dos/dos.h      FileInfoBlock/InfoData layout, FIBB_ARCHIVE=4 (so
 *                  FIBF_ARCHIVE=0x10, confirming base.h's constant),
 *                  ACCESS_READ=-2, ERROR_BAD_NUMBER=115,
 *                  ERROR_NO_MORE_ENTRIES=232
 *   dos.doc        AllocDosObject/ExAll/Examine/Info/Lock autodoc
 *                  entries -- calling conventions, the documented
 *                  "process entries even on the final (more==FALSE)
 *                  call" behavior, and that ED_OWNER support is
 *                  negotiated once (BAD_NUMBER means retry the WHOLE
 *                  call with ED_COMMENT), not probed per entry
 *
 * Two real bugs found live under Copperline (item 8's on-target
 * harness, 2026-08-12), both invisible under vamos because that code
 * path needs ExAll -- which vamos can't run at all, so recursion was
 * never reached there: (1) recursing into a child directory Lock()ed
 * the manifest-RELATIVE path directly (e.g. "Sub"), which resolves
 * relative to the calling process's own current directory, not the
 * volume being scanned -- failed with IoErr 209 the moment a source
 * tree had any subdirectory at all; fixed by threading the volume
 * root path down through scan_dir()/process_entry() so Lock() gets a
 * real absolute path (amisnap_join_amiga_path(), src/amiga/amipath.h),
 * while path_buf stays purely the relative path used for REC_ENTRY.
 * (2) That join itself was wrong too: an unverified assumption (three
 * places in the codebase, all saying "unconditional '/' separator is
 * harmless even after a trailing ':'") turned out false --
 * "Source:/Sub" also fails to Lock() with IoErr 209; only "Source:Sub"
 * (no slash) works. amipath.h's shared helper fixes this once instead
 * of patching three call sites independently. A single-directory (no
 * subdirectories) source tree would never have exercised either bug
 * -- worth remembering when deciding how "smoke" a smoke test needs
 * to be.
 */
#include <stdlib.h>
#include <string.h>

#include <dos/dos.h>
#include <dos/dosextens.h>
#include <dos/exall.h>
#include <exec/memory.h>
#include <proto/dos.h>
#include <proto/exec.h>

#include "amipath.h"
#include "listsort.h"
#include "scan.h"

/* Heap-allocated per directory level (not stack-local): a recursive
 * scan's stack depth is bounded by tree depth, and putting a 4KB
 * buffer in every stack frame would fight directly against
 * stackswap.c's fixed 32KB budget on a deeply nested tree. AllocMem/
 * FreeMem per directory costs a little, but real Amiga directory
 * trees are rarely so deep that this matters, and it removes the
 * tension entirely rather than picking an arbitrary "small enough"
 * per-frame size. */
#define SCAN_BUFFER_SIZE 4096

static uint8_t amisnap_etype_from_st(LONG st_type)
{
    switch (st_type) {
    case ST_ROOT:
    case ST_USERDIR:
        return AMISNAP_ETYPE_DIR;
    case ST_SOFTLINK:
        return AMISNAP_ETYPE_SOFTLINK;
    case ST_LINKDIR:
    case ST_LINKFILE:
        return AMISNAP_ETYPE_HARDLINK;
    case ST_FILE:
    default:
        /* ST_PIPEFILE and anything else unrecognised: treat as a
         * plain file rather than refuse the whole scan -- restore
         * doesn't need to reproduce an ephemeral OS object faithfully,
         * and a real directory listing should never actually contain
         * one anyway. */
        return AMISNAP_ETYPE_FILE;
    }
}

static int path_push(char *buf, size_t cap, size_t base_len, const char *name,
                      size_t *out_len)
{
    size_t namelen = strlen(name);
    size_t total = base_len + (base_len > 0 ? 1 : 0) + namelen;

    if (total + 1 > cap)
        return AMISNAP_ERR_TOO_LONG;

    if (base_len > 0)
        buf[base_len] = '/';
    memcpy(buf + base_len + (base_len > 0 ? 1 : 0), name, namelen + 1);
    *out_len = total;
    return AMISNAP_OK;
}

typedef struct {
    const char *root_path;
    const char *root_name; /* root_path as NameFromLock() has it, or NULL */
    char *path_buf;        /* the current path, relative to the root */
    const amisnap_scan_visitor *visitor;
    const amisnap_exclude_list *exclude;
    amisnap_scan_caps *caps;
    amisnap_scan_result *result;
} scan_ctx;

static int scan_dir(scan_ctx *ctx, BPTR lock, size_t path_len, LONG type);

/* Much more than any filesystem stores: the 3.1 FFS doesn't look at the
 * size it is given and writes the whole text. */
#define LINK_BUF_LEN 4096

static int link_skipped(scan_ctx *ctx, const amisnap_entry_meta *entry, LONG err)
{
    ctx->result->links_skipped++;
    return ctx->visitor->on_link_skipped
               ? ctx->visitor->on_link_skipped(ctx->visitor->user, ctx->path_buf, entry->path_len, err)
               : 0;
}

static int link_emit(scan_ctx *ctx, amisnap_entry_meta *entry, const char *target)
{
    entry->has_link = 1;
    entry->link = (const uint8_t *)target;
    entry->link_len = strlen(target);
    ctx->result->links_seen++;
    return ctx->visitor->on_entry(ctx->visitor->user, entry);
}

/* The part of `name` below the root, or NULL if it isn't there. Both come
 * from NameFromLock(), so they are spelt the same. */
static const char *below_root(const char *root_name, const char *name)
{
    size_t n;

    if (!root_name) return NULL;
    n = strlen(root_name);
    if (strncmp(name, root_name, n) != 0) return NULL;
    if (n > 0 && root_name[n - 1] == ':') return name + n;
    if (name[n] == '\0') return name + n;
    return name[n] == '/' ? name + n + 1 : NULL;
}

static int process_hard_link(scan_ctx *ctx, const struct ExAllData *ead, amisnap_entry_meta *entry,
                              char *buf)
{
    int is_dir = ead->ed_Type == ST_LINKDIR;
    const char *target;
    struct FileInfoBlock *fib;
    LONG err = 0;
    BPTR lock;
    int rc;

    rc = amisnap_join_amiga_path(ctx->root_path, entry->path, entry->path_len, buf, LINK_BUF_LEN);
    if (rc != AMISNAP_OK) return rc;
    lock = Lock((STRPTR)buf, ACCESS_READ);
    if (!lock) return link_skipped(ctx, entry, IoErr());

    target = NameFromLock(lock, (STRPTR)buf, LINK_BUF_LEN) ? below_root(ctx->root_name, buf) : NULL;
    if (target && strcmp(target, ctx->path_buf) != 0 &&
        !(target[0] && amisnap_exclude_match_below(ctx->exclude, target, strlen(target), 0, is_dir))) {
        UnLock(lock);
        return link_emit(ctx, entry, target);
    }
    if (is_dir) {
        UnLock(lock);
        return link_skipped(ctx, entry, 0);
    }

    /* A file, then. ExAll() leaves out the comment of a hard link. */
    fib = (struct FileInfoBlock *)AllocDosObject(DOS_FIB, NULL);
    if (!fib || !Examine(lock, fib)) err = fib ? IoErr() : ERROR_NO_FREE_STORE;
    UnLock(lock);
    if (err) {
        rc = link_skipped(ctx, entry, err);
    } else {
        entry->type = AMISNAP_ETYPE_FILE;
        entry->has_size = 1;
        entry->size = (uint64_t)(ULONG)fib->fib_Size;
        entry->comment_len = strlen((const char *)fib->fib_Comment);
        entry->comment = (const uint8_t *)fib->fib_Comment;
        entry->has_comment = entry->comment_len > 0;
        ctx->result->files_seen++;
        ctx->result->links_as_files++;
        rc = ctx->visitor->on_entry(ctx->visitor->user, entry);
    }
    if (fib) FreeDosObject(DOS_FIB, fib);
    return rc;
}

static int process_link(scan_ctx *ctx, BPTR dir, const struct ExAllData *ead, amisnap_entry_meta *entry)
{
    char *buf = (char *)malloc(LINK_BUF_LEN);
    int rc;

    if (!buf) return AMISNAP_ERR_NOMEM;
    if (ead->ed_Type == ST_SOFTLINK) {
        struct MsgPort *port = ((struct FileLock *)BADDR(dir))->fl_Task;

        /* > 0: the length. Failure is 0 or below, whatever the autodoc's
         * BOOL says (AmigaDOS Manual, "ReadLink"). */
        if ((LONG)ReadLink(port, dir, ead->ed_Name, (STRPTR)buf, LINK_BUF_LEN) > 0)
            rc = link_emit(ctx, entry, buf);
        else
            rc = link_skipped(ctx, entry, IoErr());
    } else {
        rc = process_hard_link(ctx, ead, entry, buf);
    }
    free(buf);
    return rc;
}

static int process_entry(scan_ctx *ctx, BPTR dir, struct ExAllData *ead, LONG type, size_t base_len)
{
    const amisnap_scan_visitor *visitor = ctx->visitor;
    const amisnap_exclude_list *exclude = ctx->exclude;
    amisnap_scan_caps *caps = ctx->caps;
    amisnap_scan_result *result = ctx->result;
    const char *root_path = ctx->root_path;
    char *path_buf = ctx->path_buf;
    amisnap_entry_meta entry;
    size_t child_len;
    size_t namelen;
    int rc;

    /* ed_Name/ed_Comment/fib_Comment are STRPTR/TEXT* -- unsigned char*
     * on this target, per libnix's own headers, so libnix's own
     * strlen() (const char*) needs an explicit cast at every use;
     * caught by -Werror on the real cross-build, not visible from a
     * host-only build. */
    namelen = strlen((const char *)ead->ed_Name);
    if (namelen > caps->maxnamelen)
        caps->maxnamelen = (uint16_t)(namelen > 0xFFFFu ? 0xFFFFu : namelen);

    rc = path_push(path_buf, AMISNAP_SCAN_PATH_BUF_LEN, base_len, (const char *)ead->ed_Name, &child_len);
    if (rc != AMISNAP_OK)
        return rc;

    memset(&entry, 0, sizeof(entry));
    entry.path = (const uint8_t *)path_buf;
    entry.path_len = child_len;
    entry.type = amisnap_etype_from_st(ead->ed_Type);
    entry.prot = (uint32_t)ead->ed_Prot;
    entry.date_days = (uint32_t)ead->ed_Days;
    entry.date_mins = (uint32_t)ead->ed_Mins;
    entry.date_ticks = (uint32_t)ead->ed_Ticks;

    if (type >= ED_COMMENT && ead->ed_Comment && ead->ed_Comment[0] != '\0') {
        entry.has_comment = 1;
        entry.comment = (const uint8_t *)ead->ed_Comment;
        entry.comment_len = strlen((const char *)ead->ed_Comment);
    }
    if (type >= ED_OWNER && caps->owner_supported) {
        entry.has_owner = 1;
        entry.uid = ead->ed_OwnerUID;
        entry.gid = ead->ed_OwnerGID;
    }

    if (visitor->wants && !visitor->wants(visitor->user, path_buf, child_len))
        return 0;

    if (exclude && amisnap_exclude_match(exclude, path_buf, child_len,
                                          entry.type == AMISNAP_ETYPE_DIR)) {
        if (entry.type == AMISNAP_ETYPE_DIR)
            result->dirs_excluded++;
        else
            result->files_excluded++;
        return 0;
    }

    if (entry.type == AMISNAP_ETYPE_SOFTLINK || entry.type == AMISNAP_ETYPE_HARDLINK)
        return process_link(ctx, dir, ead, &entry);

    if (entry.type == AMISNAP_ETYPE_DIR) {
        BPTR child_lock;
        int abort_rc;
        /* Heap, NOT a (AMISNAP_SCAN_PATH_BUF_LEN + 256) stack array:
         * this recurses once per directory level (process_entry ->
         * scan_dir -> process_entry) against the fixed 32KB swap stack
         * (stackswap.h), and a ~2.3KB buffer live across the recursive
         * scan_dir call would overflow it about a dozen levels deep --
         * silent corruption on Amiga (no guard page), the very budget
         * scan_dir's own ExAll buffer is heap-allocated to protect.
         * Freed before recursing (child_lock already holds the dir, so
         * lock_path isn't needed during the walk), so peak heap is one
         * buffer, not one per level. */
        char *lock_path = (char *)malloc(AMISNAP_SCAN_PATH_BUF_LEN + 256);

        if (!lock_path)
            return AMISNAP_ERR_NOMEM;

        result->dirs_seen++;
        rc = visitor->on_entry(visitor->user, &entry);
        if (rc != 0) {
            free(lock_path);
            return rc;
        }

        rc = amisnap_join_amiga_path(root_path, (const uint8_t *)path_buf, strlen(path_buf),
                                      lock_path, AMISNAP_SCAN_PATH_BUF_LEN + 256);
        if (rc != AMISNAP_OK) {
            free(lock_path);
            return rc;
        }

        child_lock = Lock((STRPTR)lock_path, ACCESS_READ);
        if (!child_lock) {
            LONG err = IoErr();

            free(lock_path);
            /* The directory existed moments ago (this parent's own
             * ExAll() just listed it) and its own metadata is already
             * emitted above -- a Lock() failure here is a real-world
             * race (deleted mid-backup, a removable/network volume
             * dropping out), not a reason to abort everything else
             * still to be scanned. Skipped, counted, never silent. */
            result->dirs_failed++;
            return visitor->on_dir_failed
                       ? visitor->on_dir_failed(visitor->user, path_buf, child_len, err)
                       : 0;
        }
        free(lock_path);

        abort_rc = scan_dir(ctx, child_lock, child_len, type);
        UnLock(child_lock);
        return abort_rc;
    }

    /* AMISNAP_ETYPE_FILE (or an unrecognised ST_ value folded into it
     * by amisnap_etype_from_st()) -- content is the caller's job (this
     * module captures metadata only, per scan.h's own header comment),
     * so it stays unset. The size is what the directory entry said at
     * scan time: enough to compare against a previous snapshot, but a
     * caller that reads the file must record the size it really read.
     * ed_Size is ULONG and part of every type >= ED_SIZE. */
    entry.has_size = 1;
    entry.size = (uint64_t)ead->ed_Size;
    result->files_seen++;
    return visitor->on_entry(visitor->user, &entry);
}

/* One ExAll() buffer. A directory's buffers are all kept until it is
 * done: ExAll() returns entries in no useful order, and the ExAllData in
 * them are sorted in place. */
typedef struct scan_buffer {
    struct scan_buffer *next;
    ULONG data[(SCAN_BUFFER_SIZE - sizeof(struct scan_buffer *)) / sizeof(ULONG)];
} scan_buffer;

static int ead_name_cmp(const void *a, const void *b)
{
    const char *na = (const char *)((const struct ExAllData *)a)->ed_Name;
    const char *nb = (const char *)((const struct ExAllData *)b)->ed_Name;

    return amisnap_path_cmp((const uint8_t *)na, strlen(na), (const uint8_t *)nb, strlen(nb));
}

/* Reads the whole of `lock` into *buffers (freed by the caller, also after
 * a failure) and sets *head to its entries, unsorted. *type drops from
 * ED_OWNER to ED_COMMENT if owners aren't supported. */
static int read_dir(BPTR lock, LONG *type, scan_buffer **buffers, struct ExAllData **head)
{
    struct ExAllControl *eac;
    struct ExAllData **tail = head;
    LONG more = 0;
    int rc = AMISNAP_OK;

    *head = NULL;
    eac = (struct ExAllControl *)AllocDosObject(DOS_EXALLCONTROL, NULL);
    if (!eac)
        return AMISNAP_ERR_NOMEM;
    eac->eac_MatchString = NULL;
    eac->eac_MatchFunc = NULL;
    eac->eac_LastKey = 0;

    do {
        scan_buffer *b = (scan_buffer *)AllocMem(sizeof(*b), MEMF_ANY);
        struct ExAllData *ead;

        if (!b) {
            rc = AMISNAP_ERR_NOMEM;
            break;
        }
        b->next = *buffers;
        *buffers = b;
        ead = (struct ExAllData *)b->data;

        more = ExAll(lock, ead, sizeof(b->data), *type, eac);
        if (!more && IoErr() == ERROR_BAD_NUMBER && *type == ED_OWNER) {
            /* exall.h's own documented contract: a V37 dos.library or
             * filesystem rejects ED_OWNER outright -- retry the whole
             * call with ED_COMMENT rather than treating this as a
             * per-entry failure. */
            *type = ED_COMMENT;
            eac->eac_LastKey = 0;
            more = ExAll(lock, ead, sizeof(b->data), *type, eac);
        }
        if (!more && IoErr() != ERROR_NO_MORE_ENTRIES) {
            rc = AMISNAP_ERR_IO;
            break;
        }
        if (eac->eac_Entries > 0) {
            *tail = ead;
            while (ead->ed_Next) ead = ead->ed_Next;
            tail = &ead->ed_Next;
        }
    } while (more);

    /* Out of memory partway: "if non-zero is returned, you MUST call
     * ExAll again until it returns FALSE" (ExAllEnd() is V39). */
    while (more && *buffers)
        more = ExAll(lock, (struct ExAllData *)(*buffers)->data, sizeof((*buffers)->data), *type, eac);
    FreeDosObject(DOS_EXALLCONTROL, eac);
    return rc;
}

static int scan_dir(scan_ctx *ctx, BPTR lock, size_t path_len, LONG type)
{
    scan_buffer *buffers = NULL;
    struct ExAllData *ead;
    int rc;

    rc = read_dir(lock, &type, &buffers, &ead);
    if (type == ED_OWNER)
        ctx->caps->owner_supported = 1;

    if (rc == AMISNAP_OK)
        ead = (struct ExAllData *)amisnap_list_sort(ead, ead_name_cmp);
    for (; rc == AMISNAP_OK && ead; ead = ead->ed_Next)
        rc = process_entry(ctx, lock, ead, type, path_len);

    while (buffers) {
        scan_buffer *next = buffers->next;
        FreeMem(buffers, sizeof(*buffers));
        buffers = next;
    }
    return rc;
}

int amisnap_scan_dostype(const char *root_path, uint32_t *dostype)
{
    BPTR lock;
    struct InfoData *id; /* AllocMem, NOT a stack struct: Info()'s own
                          * SPECIAL NOTE says "InfoData structure must
                          * be longword aligned" -- same m68k-stack-is-
                          * only-2-byte-aligned hazard as the FIB below.
                          * There's no DOS_* AllocDosObject type for
                          * InfoData, but Exec's AllocMem is documented
                          * to always return long-word-aligned storage,
                          * which satisfies this just as well. */

    *dostype = 0;
    lock = Lock((STRPTR)root_path, ACCESS_READ);
    if (!lock)
        return AMISNAP_ERR_IO;
    id = (struct InfoData *)AllocMem(sizeof(struct InfoData), MEMF_PUBLIC | MEMF_CLEAR);
    if (id && Info(lock, id))
        *dostype = (uint32_t)id->id_DiskType;
    if (id) FreeMem(id, sizeof(struct InfoData));
    UnLock(lock);
    return id ? AMISNAP_OK : AMISNAP_ERR_NOMEM;
}

int amisnap_scan_volume(const char *root_path, const amisnap_scan_visitor *visitor,
                         const amisnap_exclude_list *exclude,
                         amisnap_scan_caps *caps, amisnap_scan_result *result)
{
    BPTR root_lock;
    struct FileInfoBlock *fib; /* AllocDosObject(DOS_FIB), NOT a stack
                                * struct: Examine() hands the FIB to the
                                * handler as a BPTR (addr >> 2), so it
                                * MUST be longword-aligned (dos.doc's own
                                * Examine SPECIAL NOTE). m68k gcc's ABI
                                * only 2-byte-aligns a struct on the
                                * stack, so a stack FIB at an address == 2
                                * (mod 4) loses its low bits and the
                                * filesystem writes the 260-byte FIB two
                                * bytes early, clobbering the stack --
                                * intermittent, layout-dependent
                                * corruption. AllocDosObject guarantees
                                * the alignment, its documented purpose. */
    amisnap_entry_meta entry;
    int rc;

    memset(caps, 0, sizeof(*caps));
    memset(result, 0, sizeof(*result));

    root_lock = Lock((STRPTR)root_path, ACCESS_READ);
    if (!root_lock)
        return AMISNAP_ERR_IO;

    fib = (struct FileInfoBlock *)AllocDosObject(DOS_FIB, NULL);
    if (!fib) {
        UnLock(root_lock);
        return AMISNAP_ERR_NOMEM;
    }

    /* The root's own metadata: nothing else will emit it, since
     * nothing enumerates the root as a child of anything within this
     * scan (format.md E_PATH: "Empty = the root itself"). */
    if (!Examine(root_lock, fib)) {
        FreeDosObject(DOS_FIB, fib);
        UnLock(root_lock);
        return AMISNAP_ERR_IO;
    }

    memset(&entry, 0, sizeof(entry));
    entry.path = (const uint8_t *)"";
    entry.path_len = 0;
    entry.type = AMISNAP_ETYPE_DIR;
    entry.prot = (uint32_t)fib->fib_Protection;
    entry.date_days = (uint32_t)fib->fib_Date.ds_Days;
    entry.date_mins = (uint32_t)fib->fib_Date.ds_Minute;
    entry.date_ticks = (uint32_t)fib->fib_Date.ds_Tick;
    if (fib->fib_Comment[0] != '\0') {
        entry.has_comment = 1;
        entry.comment = (const uint8_t *)fib->fib_Comment;
        entry.comment_len = strlen((const char *)fib->fib_Comment);
    }
    /* Owner support isn't known yet at this point (it's negotiated
     * inside scan_dir(), which hasn't run for this volume yet) -- the
     * root entry's owner is therefore captured as unsupported here.
     * This is a known, minor gap (the root directory's own owner
     * fields, specifically, never get populated even on a V39+
     * owner-supporting volume) rather than restructuring the
     * negotiation to run twice; tracked for a follow-up rather than
     * silently accepted as permanent. */

    result->dirs_seen++;
    rc = visitor->on_entry(visitor->user, &entry);
    /* entry.comment borrowed into fib->fib_Comment above, so the FIB
     * had to stay alive across on_entry -- done with it now, and
     * scan_dir below uses ExAll (its own buffer), never this FIB. */
    FreeDosObject(DOS_FIB, fib);
    if (rc != 0) {
        UnLock(root_lock);
        return rc;
    }

    {
        char path_buf[AMISNAP_SCAN_PATH_BUF_LEN];
        char *root_name = (char *)malloc(AMISNAP_SCAN_PATH_BUF_LEN);
        scan_ctx ctx;

        path_buf[0] = '\0';
        ctx.root_path = root_path;
        ctx.root_name = root_name && NameFromLock(root_lock, (STRPTR)root_name, AMISNAP_SCAN_PATH_BUF_LEN)
                            ? root_name : NULL;
        ctx.path_buf = path_buf;
        ctx.visitor = visitor;
        ctx.exclude = exclude;
        ctx.caps = caps;
        ctx.result = result;
        rc = scan_dir(&ctx, root_lock, 0, ED_OWNER);
        free(root_name);
    }

    UnLock(root_lock);
    return rc;
}
