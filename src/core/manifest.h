/* manifest.h -- docs/format.md's manifest file (`snapshots/<snapid>.mf`):
 * REC_SNAP, REC_VOLUME, the REC_ENTRY sequence meta.c already encodes/
 * decodes, and REC_END with its truncation tripwire and self-hash.
 *
 * The writer is a simple streaming builder (snap, then volume+entries
 * per volume, then finish) matching the manifest's own required record
 * order (format.md "Manifest": REC_SNAP first, REC_END last). The
 * reader is a visitor: manifests can hold an unbounded number of
 * volumes and entries, so decode calls back into caller-supplied
 * functions rather than returning an array.
 */
#ifndef AMISNAP_MANIFEST_H
#define AMISNAP_MANIFEST_H

#include <stddef.h>
#include <stdint.h>

#include "blake2s.h"
#include "exclude.h"
#include "meta.h"
#include "tlv.h"

typedef struct {
    uint32_t created_days, created_mins, created_ticks;

    int has_hostname;
    const uint8_t *hostname;
    size_t hostname_len;

    int has_toolver;
    const uint8_t *toolver;
    size_t toolver_len;

    int has_comment;
    const uint8_t *comment;
    size_t comment_len;

    uint8_t order; /* AMISNAP_ORDER_*: what the writer promises about entries */
} amisnap_snap_meta;

#define AMISNAP_ORDER_NONE 0u
#define AMISNAP_ORDER_TREE 1u /* ascending by amisnap_path_cmp() */

/* VOL_CAPS flags (format.md REC_VOLUME table). */
#define AMISNAP_VOLCAP_OWNER    0x0001u
#define AMISNAP_VOLCAP_COMMENT  0x0002u

typedef struct {
    const uint8_t *vol_root;
    size_t vol_root_len;

    int has_name;
    const uint8_t *name;
    size_t name_len;

    int has_dostype;
    uint32_t dostype;

    int has_created;
    uint32_t created_days, created_mins, created_ticks;

    int has_caps;
    uint16_t maxnamelen;
    uint16_t caps_flags;

    /* VOL_EXCLUDE. 0 = not recorded, which is not the same as no rules. */
    int has_exclude;
    const amisnap_exclude_list *exclude; /* writing: NULL = no rules */
    size_t exclude_count;                /* reading: how many */
    const uint8_t *body;                 /* reading: for amisnap_manifest_exclude() */
    size_t body_len;
} amisnap_volume_meta;

/* The rules of a volume just read, as a copy; free it. None if there is no
 * VOL_EXCLUDE. Returns AMISNAP_OK or AMISNAP_ERR_NOMEM. */
int amisnap_manifest_exclude(const amisnap_volume_meta *vol, amisnap_exclude_list *out);

/* --- Writer --- */

/* Takes the next `len` bytes of the manifest. */
typedef int (*amisnap_manifest_write_fn)(void *user, const void *data, size_t len);

typedef struct {
    amisnap_buf body;   /* what `write` hasn't had yet; all of it if there is none */
    amisnap_manifest_write_fn write;
    void *user;
    amisnap_blake2s_ctx hash; /* of what `write` has had */
    size_t entry_count;
    int have_snap;
    int error;          /* sticky: once non-zero, further calls are no-ops
                          * that return it unchanged; amisnap_manifest_
                          * writer_finish() reports it too. */
} amisnap_manifest_writer;

void amisnap_manifest_writer_init(amisnap_manifest_writer *w);
/* Hands the manifest to `write` in pieces as it grows. */
void amisnap_manifest_writer_init_stream(amisnap_manifest_writer *w,
                                          amisnap_manifest_write_fn write, void *user);
void amisnap_manifest_writer_free(amisnap_manifest_writer *w);

/* Call exactly once, before any volume/entry (format.md "Manifest":
 * REC_SNAP is always the first record) -- calling volume/entry first
 * is rejected with AMISNAP_ERR_MISSING_FIELD, and calling snap twice
 * with AMISNAP_ERR_MALFORMED, so a writer used correctly cannot
 * produce a manifest decode would reject for record ordering. */
int amisnap_manifest_writer_snap(amisnap_manifest_writer *w, const amisnap_snap_meta *snap);

int amisnap_manifest_writer_volume(amisnap_manifest_writer *w, const amisnap_volume_meta *vol);

/* Optional, after a volume's last entry (REC_VOLEND): its capabilities,
 * which are only known once it has been scanned. Leave
 * amisnap_volume_meta.has_caps 0 when using this. `missed`: VOL_MISSED, each
 * path followed by a NUL; NULL if not known. */
int amisnap_manifest_writer_volume_end(amisnap_manifest_writer *w, uint16_t maxnamelen,
                                        uint16_t caps_flags, const amisnap_buf *missed);

/* Wraps meta.h's REC_ENTRY codec; same error contract as
 * amisnap_meta_encode_entry (AMISNAP_ERR_TOO_LONG on an oversized
 * path/comment/link -- the caller must fail that entry, per format.md
 * "Limits", not retry into the same writer). */
int amisnap_manifest_writer_entry(amisnap_manifest_writer *w, const amisnap_entry_meta *entry);

/* Adds REC_END (entry count + a BLAKE2s-256 self-hash over everything
 * before it). The manifest is then at *out (caller owns it:
 * amisnap_buf_free() when done), or, when streaming, has all been written
 * and `out` is not used.
 * Returns AMISNAP_ERR_MISSING_FIELD if amisnap_manifest_writer_snap()
 * was never called, or propagates any earlier latched failure.
 * `snapid` (16 characters) goes into END_SNAPID. */
int amisnap_manifest_writer_finish(amisnap_manifest_writer *w, const char *snapid,
                                    amisnap_buf *out);

/* Returns AMISNAP_OK if the manifest's END_SNAPID is `snapid`,
 * AMISNAP_ERR_MISSING_FIELD if it has none, AMISNAP_ERR_MALFORMED if it
 * is another. Checks nothing else. */
int amisnap_manifest_check_snapid(const uint8_t *data, size_t len, const char *snapid);

/* --- Reader (visitor) --- */

/* Each callback returns 0 to keep decoding, or a nonzero value
 * (conventionally a negative AMISNAP_ERR_* code, though decode never
 * interprets it -- just propagates it) to abort immediately: decode
 * stops calling back and amisnap_manifest_decode() returns exactly
 * that value. Needed for consumers like restore.c, where continuing
 * to process entries after a fatal error (a corrupt object, an I/O
 * failure) would just be pointless extra work on data already known
 * bad -- a callback that never needs to abort (e.g. verify, which
 * deliberately wants a full report even after finding corruption)
 * simply always returns 0. */
typedef struct {
    void *user;
    int (*on_snap)(void *user, const amisnap_snap_meta *snap);
    int (*on_volume)(void *user, const amisnap_volume_meta *vol);
    int (*on_entry)(void *user, const amisnap_entry_meta *entry);
    int (*on_volume_end)(void *user, uint16_t maxnamelen, uint16_t caps_flags);
} amisnap_manifest_visitor;

/* Parses and validates a complete manifest buffer: common header
 * (magic/ftype/version), REC_SNAP first, then any mix of REC_VOLUME/
 * REC_ENTRY, then REC_END last with END_COUNT matching the number of
 * REC_ENTRY records actually seen and END_HASH matching a fresh
 * BLAKE2s-256 over every byte before it.
 *
 * All borrowed pointers handed to the visitor point into `data` and
 * are valid only during that callback (E_CONTENT refs point into a
 * scratch array manifest.c grows as needed, sized per-entry from that
 * entry's own record length -- not a fixed cap -- so a file chunked
 * into arbitrarily many E_CONTENT refs decodes correctly; see
 * manifest.c's amisnap_manifest_decode() for why that bound is safe).
 *
 * Returns AMISNAP_OK, a callback's own nonzero abort value (see
 * amisnap_manifest_visitor above), or: AMISNAP_ERR_TRUNCATED/MALFORMED
 * on a corrupt header or record framing; AMISNAP_ERR_CRITICAL_TAG on an
 * unrecognised critical record or field tag; AMISNAP_ERR_MISSING_FIELD
 * if REC_SNAP is absent/not first, or REC_END is absent (a manifest
 * without a valid REC_END is not a snapshot -- format.md); AMISNAP_
 * ERR_HASH_MISMATCH if END_HASH doesn't match. A manifest failing any
 * of these MUST be treated as absent/corrupt, never partially trusted. */
int amisnap_manifest_decode(const uint8_t *data, size_t len, const amisnap_manifest_visitor *visitor);

/* --- Reader (stream) --- */

enum { AMISNAP_MREC_SNAP = 1, AMISNAP_MREC_VOLUME, AMISNAP_MREC_ENTRY, AMISNAP_MREC_CAPS };

/* One record. Its pointers are valid until the next one is read. */
typedef struct {
    int kind; /* AMISNAP_MREC_* */
    union {
        amisnap_snap_meta snap;
        amisnap_volume_meta volume;
        amisnap_entry_meta entry;
        struct {
            uint16_t maxnamelen, flags;
            int has_missed;
            const uint8_t *body; /* for amisnap_manifest_missed() */
            size_t body_len;
        } caps;
    } u;
} amisnap_manifest_record;

/* Calls `visit` for each VOL_MISSED of a record's caps.body. */
int amisnap_manifest_missed(const uint8_t *body, size_t len,
                             void (*visit)(void *user, const uint8_t *path, size_t path_len), void *user);

/* Fills `dst` with `want` bytes, fewer only at the end. */
typedef int (*amisnap_manifest_read_fn)(void *user, void *dst, size_t want, size_t *got);

typedef struct {
    amisnap_manifest_read_fn read; /* NULL: all of it is at `data` already */
    void *user;
    const uint8_t *data;
    size_t pos, len;
    uint8_t *owned;                /* == data when `read` is used */
    size_t cap;
    amisnap_content_ref *refs;
    size_t refs_cap;
    amisnap_blake2s_ctx hash;
    size_t entry_count;
    char end_snapid[17];           /* END_SNAPID, "" if absent, once at the end */
    int eof, started, seen_snap, seen_end, done, result;
} amisnap_manifest_reader;

void amisnap_manifest_reader_init(amisnap_manifest_reader *r, amisnap_manifest_read_fn read,
                                   void *user);
void amisnap_manifest_reader_free(amisnap_manifest_reader *r);

/* Returns 1 with *rec set, 0 at the end of a manifest that passed all of
 * amisnap_manifest_decode()'s checks, or an error (which then repeats).
 * END_HASH comes last, so records are handed out before it is checked. */
int amisnap_manifest_reader_next(amisnap_manifest_reader *r, amisnap_manifest_record *rec);

/* Calls the visitor's callback for `rec`, if it has one. */
int amisnap_manifest_visit_record(const amisnap_manifest_visitor *v,
                                   const amisnap_manifest_record *rec);

#endif /* AMISNAP_MANIFEST_H */
