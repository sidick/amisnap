/* repo.h -- the snapshot write path: turns metadata + raw file bytes
 * into a committed repository snapshot over an amisnap_backend,
 * implementing docs/format.md's "Snapshot commit protocol" (content
 * objects first, manifest rename last) and content-addressed dedup
 * ("Objects already present are never rewritten").
 *
 * A thin layer over manifest.h's writer: this module's only added
 * value is (1) hashing file content and turning it into E_CONTENT refs
 * + backend objects, and (2) the snapshot id / commit-to-`snapshots/`
 * step. Directory/link entries, which have no content to hash, forward
 * straight to the manifest writer.
 *
 * Encryption (docs/format.md "Encryption (CIPHER 1)"): every entry
 * point here takes an `amisnap_repo_subkeys *` -- NULL for a CIPHER 0
 * repository (unchanged behavior), or a real one (from
 * amisnap_repo_derive_subkeys(), repo_crypto.h) to encrypt objects/
 * manifests on write and decrypt+verify them on read. This module
 * still has no opinion on where that repository key comes from --
 * generating it (real entropy) and wrapping it under a passphrase are
 * repo_header.h/entropy.h's job, not this one's; repo.c only ever
 * consumes already-derived subkeys.
 *
 * Repository-level state (amisnap.repo / REC_REPO: REPO_ID, CIPHER,
 * CHUNK_SIZE, KDF, WRAPPED_KEY, FORMAT_APP) is still out of scope
 * here -- reading/writing amisnap.repo itself is repo_header.h; this
 * module doesn't touch it. Whatever opens a repository is responsible
 * for reading amisnap.repo, unwrapping the key if CIPHER != 0, and
 * handing the resulting subkeys to the functions below.
 */
#ifndef AMISNAP_REPO_H
#define AMISNAP_REPO_H

#include <stddef.h>
#include <stdint.h>

#include "backend.h"
#include "manifest.h"
#include "repo_crypto.h"
#include "repo_header.h"
#include "repo_manifest.h"

/* "objects/" + 2 fan-out chars + "/" + 64 hex + NUL, generous. */
#define AMISNAP_OBJECT_KEY_LEN 80

/* format.md "Content objects": objects/<hh>/<hex64>, the fan-out
 * bucket being the first two hex characters. Shared by the writer,
 * restore.c, and verify -- implemented exactly once. */
void amisnap_repo_object_key(const uint8_t hash[32], char out[AMISNAP_OBJECT_KEY_LEN]);

/* Fetches content object `ref` from `repo`, decrypts it if `subkeys`
 * is non-NULL, decodes the compression frame if `objcomp` is
 * AMISNAP_OBJCOMP_FRAMED (compress.h; decrypt-then-decompress, the
 * inverse of the writer's compress-then-encrypt), and verifies the
 * resulting content against `ref->hash` -- every caller needs
 * fetch+decrypt+decode+verify together (format.md's disaster-recovery
 * procedure: "verifying each against its name"), so this does all of
 * it in one call rather than making restore.c and verify's own
 * full-mode duplicate the sequence. `objcomp` comes from the
 * repository header (repo_header.h; a repository with no amisnap.repo
 * is RAW). `out` receives the content (caller amisnap_buf_free()s
 * it). Returns AMISNAP_OK, AMISNAP_ERR_NOT_FOUND,
 * AMISNAP_ERR_MALFORMED (stored size impossible for `ref->size` given
 * the encryption/frame overheads, or a frame that doesn't decode),
 * AMISNAP_ERR_CRITICAL_TAG (frame names an unimplemented compression
 * alg), AMISNAP_ERR_HASH_MISMATCH (MAC or content hash mismatch), or
 * another backend error. */
int amisnap_repo_fetch_object(amisnap_backend *repo, const amisnap_repo_subkeys *subkeys,
                               uint8_t objcomp, const amisnap_content_ref *ref,
                               amisnap_buf *out);

/* Given the raw bytes of a manifest file as fetched from the backend
 * (snapshots/<snapid>.mf), returns its plaintext body via
 * `plaintext_out` (caller amisnap_buf_free()s it) -- decrypting first
 * if the common header's flags bit 0 is set (format.md "Encryption
 * ... Manifests"). `subkeys` may be NULL only if the manifest turns
 * out not to be encrypted; a NULL `subkeys` against an encrypted
 * manifest returns AMISNAP_ERR_MISSING_FIELD. `snapid` (the
 * 16 characters of the manifest's own file name) must match the one inside
 * an encrypted manifest, else AMISNAP_ERR_MALFORMED. The returned buffer always has
 * flags=0 in its own 8-byte header regardless of whether decryption
 * happened, so amisnap_manifest_decode() and everything built on it
 * never need to know CIPHER was involved. */
int amisnap_repo_open_manifest(const amisnap_repo_subkeys *subkeys, const char *snapid,
                                const uint8_t *raw, size_t rawlen, amisnap_buf *plaintext_out);

typedef struct {
    amisnap_backend *be;
    amisnap_manifest_writer mw;
    amisnap_manifest_out out;
    char snapid[17];                       /* chosen by amisnap_repo_writer_snap() */
    uint8_t salt[16];
    int have_salt, have_snap;
    const amisnap_repo_subkeys *subkeys;   /* NULL = CIPHER 0 (plaintext) */
    uint8_t objcomp;                       /* AMISNAP_OBJCOMP_*: from the repo header */
    uint8_t comp_alg;                      /* AMISNAP_COMP_*: preference when FRAMED */
} amisnap_repo_writer;

/* `be` is borrowed -- the writer never opens or closes it. `subkeys`
 * is also borrowed (must outlive the writer) and may be NULL for a
 * CIPHER 0 repository; when non-NULL, every object
 * amisnap_repo_writer_file[_chunked]() writes and the manifest
 * amisnap_repo_writer_finish() commits are encrypted per
 * docs/format.md's Encryption section. */
void amisnap_repo_writer_init(amisnap_repo_writer *rw, amisnap_backend *be,
                               const amisnap_repo_subkeys *subkeys);
void amisnap_repo_writer_free(amisnap_repo_writer *rw);

/* Switches this writer to framed objects (a repository whose header
 * says OBJCOMP=1 -- the caller reads amisnap.repo and calls this
 * accordingly; the default after init is RAW, matching a repository
 * with no header at all). `comp_alg` is the *preference*
 * (AMISNAP_COMP_LZ4/ZLIB/STORED, compress.h): every object is framed,
 * but incompressible ones fall back to stored inside the frame. All
 * objects in a framed repository must be framed -- a frame is how a
 * dedup hit from a later snapshot knows the object's encoding -- so
 * this must be called before the first file is written, not
 * mid-snapshot. */
void amisnap_repo_writer_set_compression(amisnap_repo_writer *rw, uint8_t comp_alg);

/* 16 fresh random bytes, required before amisnap_repo_writer_snap() when
 * writing with `subkeys`: the manifest's nonce comes from them. */
void amisnap_repo_writer_set_salt(amisnap_repo_writer *rw, const uint8_t salt[16]);

/* Chooses the snapshot's id and starts its manifest; the repository must
 * be locked from here to amisnap_repo_writer_finish().
 *
 * The id is the creation DateStamp (format.md "<snapid>": days:u32.
 * mins:u16.ticks:u16 as 16 lower-case hex characters), or the one just
 * after the greatest existing id if that is not lower (same tick, or the
 * clock went backwards), so ids always sort in commit order. */
int amisnap_repo_writer_snap(amisnap_repo_writer *rw, const amisnap_snap_meta *snap);

int amisnap_repo_writer_volume(amisnap_repo_writer *rw, const amisnap_volume_meta *vol);
int amisnap_repo_writer_volume_end(amisnap_repo_writer *rw, uint16_t maxnamelen, uint16_t caps_flags,
                                    const amisnap_buf *missed);

/* Writes `data`/`len` as a content object (its BLAKE2s-256 becomes the
 * object key under objects/<hh>/<hex64>), skipping the backend write
 * entirely if that object already exists (dedup), then adds a
 * REC_ENTRY for it. `entry->type` must be AMISNAP_ETYPE_FILE;
 * entry->has_size/size/content/content_count are overwritten by this
 * call (the caller sets every other field: path, prot, date, comment,
 * owner, xhash). For a zero-length file pass data=NULL, len=0 -- no
 * object is written, matching format.md's E_SIZE=0/no-refs case.
 * Returns AMISNAP_OK or a negative AMISNAP_ERR_* code (from the
 * backend, or AMISNAP_ERR_TOO_LONG from an oversized path/comment --
 * see meta.h). */
int amisnap_repo_writer_file(amisnap_repo_writer *rw, amisnap_entry_meta *entry,
                              const void *data, size_t len);

/* Files at or under this size go through amisnap_repo_writer_file()
 * (one object, read whole into memory); files over it use
 * amisnap_repo_writer_file_chunked() below instead, which never needs
 * more than one chunk's worth of memory at a time regardless of the
 * file's total size.
 *
 * 256 KiB, not format.md's own originally-documented 8 MiB default --
 * corrected after real testing, not by inspection: an 8 MiB chunk
 * buffer failed to allocate even at 8 MiB of fast RAM (Zorro II's own
 * ceiling) under Copperline, confirmed via AMISNAP_ERR_NOMEM, not
 * merely suspected. Whatever else is resident (AmiSnap itself, the
 * OS, ExAll buffers, the growable content-ref array) needs headroom
 * too, and the whole point of chunking is bounding memory for the
 * *common*, resource-constrained case -- a well-equipped 68020+
 * system with real 32-bit fast RAM can supply far more than this if
 * it ever needs to, but the default has to work on a modest one
 * first. format.md's own CHUNK_SIZE field stays "informational; refs
 * are self-describing" either way -- this is a real, not merely
 * documented, corrected default. */
#define AMISNAP_DEFAULT_CHUNK_SIZE (256u * 1024u)

/* Streaming counterpart to amisnap_repo_writer_file(), for files too
 * large to read into memory whole -- a real constraint on a real
 * Amiga's RAM budget, not just a future optimisation. The caller
 * supplies `total_size` up front and a `read_fn` callback this
 * function calls repeatedly, each time asking for up to `chunk_size`
 * bytes at once (into a `chunk_size`-byte buffer this function
 * allocates and frees itself, never the whole file): `read_fn(ctx,
 * buf, want, *got)` must fill `buf` with exactly `want` bytes unless
 * it's the final read, when returning fewer bytes (via *got) signals
 * EOF; a negative AMISNAP_ERR_* return from `read_fn` aborts the whole
 * call with that error. Each chunk becomes its own independently
 * content-addressed, independently deduped object (format.md
 * E_CONTENT: "several = fixed-size chunks") -- concatenating them in
 * order reconstructs the file, exactly like restore.c already expects
 * for any entry with more than one content ref.
 *
 * E_XHASH is computed via xxhash32.h's streaming API across every
 * chunk read as it's read, covering the whole logical file with one
 * value, not per chunk, per format.md's own definition of that field.
 *
 * entry->has_size/size/content/content_count/has_xhash/xhash are all
 * overwritten by this call, same contract as amisnap_repo_writer_
 * file(). Returns AMISNAP_OK or a negative AMISNAP_ERR_* code (from
 * the backend, `read_fn`, or AMISNAP_ERR_NOMEM if the chunk buffer or
 * the growable ref array can't be allocated). */
int amisnap_repo_writer_file_chunked(amisnap_repo_writer *rw, amisnap_entry_meta *entry,
                                      uint64_t total_size, size_t chunk_size,
                                      int (*read_fn)(void *ctx, void *buf, size_t want, size_t *got),
                                      void *ctx);

/* For directories and links, which carry no content -- forwards
 * directly to the manifest writer. */
int amisnap_repo_writer_entry(amisnap_repo_writer *rw, const amisnap_entry_meta *entry);

/* Encodes a DateStamp as a snapid (format.md "<snapid>"). */
void amisnap_repo_snapid_encode(uint32_t days, uint16_t mins, uint16_t ticks, char out[17]);

/* Commits: finishes the manifest (REC_END + self-hash, per manifest.h) and
 * makes it appear as snapshots/<snapid>.mf. Copies the id into snapid_out
 * (a 17-byte buffer: 16 hex characters + NUL). Returns
 * AMISNAP_ERR_MISSING_FIELD if amisnap_repo_writer_snap() was never
 * called, or propagates any writer/backend error. */
int amisnap_repo_writer_finish(amisnap_repo_writer *rw, char snapid_out[17]);

/* Enumerates every successfully-committed snapshot in the repository
 * (format.md "Snapshot commit protocol": nothing partially written is
 * ever visible under snapshots/, so this never sees a half-written
 * manifest), calling cb(user, snapid) once per snapshot with a 16-hex-
 * character, NUL-terminated id (valid only during that call). Order
 * matches whatever the backend's list() returns (a directory backend
 * is not necessarily sorted) -- format.md's snapid design makes a
 * caller-side lexicographic sort equivalent to chronological order if
 * that's wanted. A listed name not shaped like "<16 hex>.mf" (a stray
 * tmp/ leftover, a foreign file) is silently skipped -- this is a
 * best-effort listing, not a repository integrity check. Returns
 * AMISNAP_OK (including when there are zero snapshots) or a negative
 * AMISNAP_ERR_* code from the backend. */
int amisnap_repo_list_snapshots(amisnap_backend *be,
                                 void (*cb)(void *user, const char *snapid), void *user);

typedef struct {
    size_t objects_checked;   /* one count per E_CONTENT ref occurrence, not
                                * per unique object -- see amisnap_verify_manifest's
                                * own doc comment on why that's not a bug */
    size_t objects_missing;
    size_t objects_unsupported; /* FULL mode only: packed in a way this version doesn't know */
    size_t objects_corrupt;   /* FULL mode only: content read but hash mismatched */
} amisnap_verify_result;

/* format.md "Operations (v1)" verify: structural always (every
 * E_CONTENT ref's object exists in `repo`, size matches, checked via
 * amisnap_backend_exists() -- no content read), `full` additionally
 * re-reads and re-hashes every object's actual bytes against its
 * declared BLAKE2s-256 (catching bit-rot/corruption that mere
 * presence can't). The manifest itself is decoded via
 * amisnap_manifest_decode(), whose own END_HASH self-check already
 * covers the manifest file's own structural integrity -- a manifest
 * that doesn't decode fails this call outright (its own AMISNAP_ERR_*
 * code is returned) rather than reporting a partial result.
 *
 * Every content-ref *occurrence* is checked, not every unique object
 * once -- a file referenced by dedup from ten entries is checked ten
 * times. This is correct (never gives a false pass) but not maximally
 * efficient; a unique-object-set optimisation is deferred to land
 * alongside prune's own object enumeration (phase 2), not promised
 * here. Returns AMISNAP_OK once verification has run to completion
 * (check *result for the actual findings) or a manifest-decode error
 * if the manifest itself never validated.
 *
 * `manifest_data`/`manifest_len` are the raw manifest FILE bytes (as
 * fetched from the backend, still carrying the common header) --
 * decrypted internally via amisnap_repo_open_manifest() using
 * `subkeys`/`snapid` when the manifest turns out to be encrypted;
 * pass subkeys=NULL, snapid=NULL for a CIPHER 0 repository.
 * `objcomp` is the repository header's object encoding, forwarded to
 * amisnap_repo_fetch_object() in FULL mode (structural mode never
 * reads content, so framing doesn't change it). */
int amisnap_verify_manifest(amisnap_backend *repo, const amisnap_repo_subkeys *subkeys,
                             uint8_t objcomp, const char *snapid,
                             const uint8_t *manifest_data, size_t manifest_len,
                             int full, amisnap_verify_result *result);

/* The same, reading the manifest from `repo` as a stream. */
int amisnap_verify_snapshot(amisnap_backend *repo, const amisnap_repo_subkeys *subkeys,
                             uint8_t objcomp, const char *snapid, int full,
                             amisnap_verify_result *result);

/* --- Repository-wide write lock --- */

/* A bare top-level key, sibling to "amisnap.repo" -- not under tmp/,
 * since prune.c's own sweep treats everything there as orphaned
 * crash leftovers and deletes it unconditionally during a run (a
 * PRUNE holding its own lock there would delete it out from under
 * itself partway through its own sweep). */
#define AMISNAP_REPO_LOCK_KEY "amisnap.lock"

/* SNAPSHOT and PRUNE both acquire this before doing any real work and
 * release it when done (success or failure) -- mutually exclusive
 * against each other, and against a second instance of either: a
 * PRUNE sweep's mark phase only ever sees *committed* manifests, so a
 * concurrent SNAPSHOT writing new content objects (not yet referenced
 * by any committed manifest, since format.md's commit protocol writes
 * the manifest last) looks indistinguishable from garbage and gets
 * swept -- the exact race this lock exists to prevent.
 *
 * This is a best-effort convention, not a true atomic lock:
 * backend.h has no compare-and-swap or create-if-not-exists primitive
 * that works identically across backend_dir/webdav/s3, so acquire is
 * check-then-act (amisnap_backend_exists() then amisnap_backend_put())
 * with a real, if narrow, TOCTOU window between the two. Acceptable
 * for this tool's actual threat model -- one operator accidentally
 * running SNAPSHOT and PRUNE from two Shells at once, not a hostile
 * or high-frequency-contention environment -- and a large
 * improvement over no protection at all. A lock left behind by a
 * crashed or killed process is not auto-expired (no staleness
 * heuristic is attempted): it is reported via AMISNAP_ERR_LOCKED and
 * left for the user to remove by hand (`REMOVE REPO:amisnap.lock` or
 * equivalent) once they've confirmed nothing is actually still
 * running, consistent with this codebase's "fail loudly, never guess"
 * convention.
 *
 * `label` is a short free-text marker (e.g. "SNAPSHOT", "PRUNE")
 * stored as the lock object's content, purely to help a human who
 * finds a stale lock understand what was running. Returns AMISNAP_OK,
 * AMISNAP_ERR_LOCKED if already held, or a backend error. */
int amisnap_repo_lock_acquire(amisnap_backend *repo, const char *label);

/* Releases a lock this process acquired. Idempotent: removing an
 * already-absent lock (e.g. a second release after the first
 * succeeded) returns AMISNAP_OK, not an error -- a caller's cleanup
 * path calling this unconditionally on every exit must not itself
 * fail just because there was nothing to release. */
int amisnap_repo_lock_release(amisnap_backend *repo);

#endif /* AMISNAP_REPO_H */
