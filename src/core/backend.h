/* backend.h -- the storage abstraction docs/format.md's repository
 * layout sits on top of ("the backend API maps them to a directory
 * tree, WebDAV collection, or S3 key prefix identically"). One vtable
 * (amisnap_backend_ops) plus an opaque context; repo.c is written
 * entirely against this interface and never knows which concrete
 * backend it's talking to.
 *
 * Keys are backend-relative paths using '/' as the component
 * separator, exactly as format.md's "Repository layout" writes them
 * (e.g. "objects/ab/<hex64>", "snapshots/<snapid>.mf") -- never an
 * absolute filesystem path, and never containing the backend's own
 * root.
 */
#ifndef AMISNAP_BACKEND_H
#define AMISNAP_BACKEND_H

#include <stddef.h>

#include "tlv.h"

typedef struct amisnap_backend amisnap_backend;

typedef struct {
    /* Atomic-on-success write of `len` bytes to `key`, creating any
     * missing parent "directories" as needed. A reader must never
     * observe a partial write -- format.md "Backends MUST provide
     * atomic-on-success finalize". Overwriting an existing key is
     * legal (repo.c relies on this being harmless when the bytes are
     * identical, e.g. re-committing after a retry) but callers that
     * want the "never rewritten" dedup guarantee check `exists` first
     * (format.md "Content objects"). Returns AMISNAP_OK or a negative
     * AMISNAP_ERR_* code. */
    int (*put)(amisnap_backend *be, const char *key, const void *data, size_t len);

    /* Reads the whole object at `key` into a fresh buffer at *out
     * (caller owns it: amisnap_buf_free() when done). Returns
     * AMISNAP_OK, AMISNAP_ERR_NOT_FOUND, or another error; *out is
     * untouched on error. */
    int (*get)(amisnap_backend *be, const char *key, amisnap_buf *out);

    /* Returns 1 if `key` exists, 0 if it does not, or a negative
     * AMISNAP_ERR_* code on an I/O failure (distinct from "does not
     * exist" -- callers must not conflate the two). */
    int (*exists)(amisnap_backend *be, const char *key);

    /* Lists the immediate children of `prefix` -- one level, not
     * recursive (matches how snapshots/ and each objects/<hh>/ fan-out
     * bucket are enumerated) -- via `cb(user, name)` once per entry,
     * `name` being just the final path component, not the full key.
     * A prefix that doesn't exist at all lists as empty (AMISNAP_OK,
     * zero callbacks), not an error -- an uninitialized objects/
     * fan-out bucket is a normal, expected state. */
    int (*list)(amisnap_backend *be, const char *prefix,
                void (*cb)(void *user, const char *name), void *user);

    /* Returns AMISNAP_OK or AMISNAP_ERR_NOT_FOUND/other error. */
    int (*remove)(amisnap_backend *be, const char *key);

    /* Ensures `key` exists as an addressable "container" -- restore's
     * only use for this (implementation-plan.md Phase 1 item 5): an
     * empty directory entry has no file content to `put`, so nothing
     * else would ever cause it to exist at the destination. Named
     * after WebDAV's MKCOL, which is the one real-directory backend
     * among the three tiers (S3 has no directories at all -- a
     * concept that doesn't exist to create -- so an S3 backend's
     * mkcol is a harmless no-op; a directory backend does a real
     * mkdir). Idempotent: succeeds whether or not the container
     * already existed. Returns AMISNAP_OK or a negative AMISNAP_ERR_*
     * code. */
    int (*mkcol)(amisnap_backend *be, const char *key);

    /* Streaming counterpart to `put`, for callers reassembling a large
     * object (restore.c, from a chunked entry's multiple E_CONTENT
     * refs) without ever holding the whole thing in memory at once --
     * put()'s own single-buffer contract is exactly what
     * amisnap_repo_writer_file_chunked() was written to avoid on the
     * write side, and restore needs the same treatment on the read
     * side. Same atomic-on-success guarantee as `put`: nothing
     * observable at `key` until put_finish() succeeds.
     *
     * put_begin() opens `key` for writing and returns an opaque handle
     * via *handle_out. put_append() may be called any number of times;
     * each call's bytes are appended in call order. put_finish()
     * commits and frees the handle. put_abort() discards whatever was
     * written and frees the handle -- callers must call exactly one of
     * finish/abort per successful begin(), never both, and never use
     * the handle again afterward. */
    int (*put_begin)(amisnap_backend *be, const char *key, void **handle_out);
    int (*put_append)(amisnap_backend *be, void *handle, const void *data, size_t len);
    int (*put_finish)(amisnap_backend *be, void *handle);
    void (*put_abort)(amisnap_backend *be, void *handle);

    /* 1 if a put_begin() handle may be left alone for hours. Not so over a
     * network: a server drops an upload that stalls. */
    int put_may_wait;

    /* Streaming counterpart to `get`. get_begin() returns
     * AMISNAP_ERR_NOT_FOUND for a missing key. get_read() fills `dst` with
     * `want` bytes, fewer only at the end of the object. get_end() frees
     * the handle, at any point. Any time may pass between calls, and other
     * operations may be made on the backend, except changing `key`. */
    int (*get_begin)(amisnap_backend *be, const char *key, void **handle_out);
    int (*get_read)(amisnap_backend *be, void *handle, void *dst, size_t want, size_t *got);
    void (*get_end)(amisnap_backend *be, void *handle);

    void (*close)(amisnap_backend *be);
} amisnap_backend_ops;

struct amisnap_backend {
    const amisnap_backend_ops *ops;
    void *ctx;
    /* Top-level directory where uploads wait until they are whole, for the
     * backends that need one. "tmp" unless changed; borrowed. */
    const char *staging;
};

/* If set and it returns nonzero, whatever moves data or asks for something
 * returns AMISNAP_ERR_ABORTED instead: how Ctrl-C stops a command, wherever
 * it is. It must keep saying so once it has. Removing, finishing and
 * discarding still work, to clean up. */
extern int (*amisnap_backend_break)(void *user);

#define AMISNAP_BACKEND_POLL() \
    do { if (amisnap_backend_break && amisnap_backend_break(NULL)) return AMISNAP_ERR_ABORTED; } while (0)

static inline int amisnap_backend_put(amisnap_backend *be, const char *key,
                                       const void *data, size_t len)
{
    AMISNAP_BACKEND_POLL();
    return be->ops->put(be, key, data, len);
}

static inline int amisnap_backend_get(amisnap_backend *be, const char *key, amisnap_buf *out)
{
    AMISNAP_BACKEND_POLL();
    return be->ops->get(be, key, out);
}

static inline int amisnap_backend_exists(amisnap_backend *be, const char *key)
{
    AMISNAP_BACKEND_POLL();
    return be->ops->exists(be, key);
}

static inline int amisnap_backend_list(amisnap_backend *be, const char *prefix,
                                        void (*cb)(void *user, const char *name), void *user)
{
    AMISNAP_BACKEND_POLL();
    return be->ops->list(be, prefix, cb, user);
}

static inline int amisnap_backend_remove(amisnap_backend *be, const char *key)
{
    return be->ops->remove(be, key);
}

static inline int amisnap_backend_mkcol(amisnap_backend *be, const char *key)
{
    AMISNAP_BACKEND_POLL();
    return be->ops->mkcol(be, key);
}

static inline void amisnap_backend_close(amisnap_backend *be)
{
    if (be->ops->close)
        be->ops->close(be);
}

static inline int amisnap_backend_put_begin(amisnap_backend *be, const char *key, void **handle_out)
{
    AMISNAP_BACKEND_POLL();
    return be->ops->put_begin(be, key, handle_out);
}

static inline int amisnap_backend_put_append(amisnap_backend *be, void *handle,
                                              const void *data, size_t len)
{
    AMISNAP_BACKEND_POLL();
    return be->ops->put_append(be, handle, data, len);
}

static inline int amisnap_backend_put_finish(amisnap_backend *be, void *handle)
{
    return be->ops->put_finish(be, handle);
}

static inline void amisnap_backend_put_abort(amisnap_backend *be, void *handle)
{
    be->ops->put_abort(be, handle);
}

static inline int amisnap_backend_get_begin(amisnap_backend *be, const char *key, void **handle_out)
{
    AMISNAP_BACKEND_POLL();
    return be->ops->get_begin(be, key, handle_out);
}

static inline int amisnap_backend_get_read(amisnap_backend *be, void *handle, void *dst,
                                            size_t want, size_t *got)
{
    AMISNAP_BACKEND_POLL();
    return be->ops->get_read(be, handle, dst, want, got);
}

static inline void amisnap_backend_get_end(amisnap_backend *be, void *handle)
{
    be->ops->get_end(be, handle);
}

#endif /* AMISNAP_BACKEND_H */
