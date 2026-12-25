/* tlv.h -- the big-endian TLV primitives docs/format.md's "Conventions"
 * and "TLV encoding" sections define: a growable write buffer, a
 * read cursor over a borrowed byte range, and the scalar/string
 * codecs every record type (meta.c's REC_ENTRY today; manifest.c's
 * REC_SNAP/REC_VOLUME/REC_END later) builds on. Shared here so the
 * framing is implemented exactly once.
 *
 * The read side never copies: amisnap_cursor_field() and
 * amisnap_decode_string() hand back pointers into the caller's own
 * buffer. Callers that need to keep a decoded value past the buffer's
 * lifetime must copy it themselves.
 */
#ifndef AMISNAP_TLV_H
#define AMISNAP_TLV_H

#include <stddef.h>
#include <stdint.h>

/* Shared error codes -- returned (negated as needed) by every codec
 * built on this file, not just the ones defined here. */
#define AMISNAP_OK                   0
#define AMISNAP_ERR_TRUNCATED       -1  /* buffer ends mid-field */
#define AMISNAP_ERR_CRITICAL_TAG    -2  /* unknown tag with 0x8000 set (format.md "TLV encoding") */
#define AMISNAP_ERR_MALFORMED       -3  /* a field's own length/content contract is broken */
#define AMISNAP_ERR_TOO_LONG        -4  /* a string exceeds 65535 bytes (format.md "Limits") */
#define AMISNAP_ERR_MISSING_FIELD   -5  /* a critical field required by the record was absent */
#define AMISNAP_ERR_NOMEM           -6
#define AMISNAP_ERR_HASH_MISMATCH   -7  /* END_HASH doesn't match the manifest bytes it covers */
#define AMISNAP_ERR_IO              -8  /* a backend I/O primitive (open/write/rename/mkdir/...) failed */
#define AMISNAP_ERR_NOT_FOUND       -9  /* a backend get/remove target does not exist */
#define AMISNAP_ERR_UNSAFE_PATH     -10 /* E_PATH has an empty component (leading/doubled/
                                          * trailing '/') or embeds ':' -- would escape the
                                          * restore destination if used as-is */
#define AMISNAP_ERR_ABORTED         -11 /* the caller's own should_abort/break-signal check
                                          * requested an early, clean stop */
#define AMISNAP_ERR_PROTECTED       -13 /* a snapshot to be deleted has a .keep marker */
#define AMISNAP_ERR_LOCKED          -12 /* amisnap_repo_lock_acquire(): another SNAPSHOT or
                                          * PRUNE already holds the repository lock */

/* A tag's high bit (0x8000) marks it critical -- format.md "TLV encoding". */
#define AMISNAP_TAG_CRITICAL 0x8000u

/* --- Big-endian scalar packing, used directly by composite fields
 * (E_DATE, E_OWNER, E_CONTENT) whose value is several packed scalars,
 * not one TLV-wrapped field each. --- */
void amisnap_put_be16(uint8_t *p, uint16_t v);
void amisnap_put_be32(uint8_t *p, uint32_t v);
void amisnap_put_be64(uint8_t *p, uint64_t v);
uint16_t amisnap_get_be16(const uint8_t *p);
uint32_t amisnap_get_be32(const uint8_t *p);
uint64_t amisnap_get_be64(const uint8_t *p);

/* --- Growable write buffer --- */
typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
} amisnap_buf;

void amisnap_buf_init(amisnap_buf *b);
void amisnap_buf_free(amisnap_buf *b);

/* Appends raw bytes, growing as needed. Returns 0 on success,
 * AMISNAP_ERR_NOMEM if realloc() failed (the buffer is left in its
 * last valid state, unchanged by the failed append). */
int amisnap_buf_bytes(amisnap_buf *b, const void *p, size_t n);

/* Appends one TLV field: tag (u16) + length (u32) + value (valuelen
 * bytes) -- the raw framing, for values the caller has already
 * assembled (composite fixed-layout fields). */
int amisnap_buf_field(amisnap_buf *b, uint16_t tag, const void *value, size_t valuelen);

/* Convenience wrappers for the common single-scalar field shapes. */
int amisnap_buf_field_u8(amisnap_buf *b, uint16_t tag, uint8_t v);
int amisnap_buf_field_u16(amisnap_buf *b, uint16_t tag, uint16_t v);
int amisnap_buf_field_u32(amisnap_buf *b, uint16_t tag, uint32_t v);
int amisnap_buf_field_u64(amisnap_buf *b, uint16_t tag, uint64_t v);

/* Appends a field whose value is the string primitive (u16 length +
 * bytes -- format.md "Conventions"). Returns AMISNAP_ERR_TOO_LONG
 * without modifying b if len > 65535. */
int amisnap_buf_field_string(amisnap_buf *b, uint16_t tag, const void *p, size_t len);

/* --- Common file header (format.md "Common file header") ---
 * magic(4="ASNP") + ftype(u8) + version(u8) + flags(u16) = 8 bytes,
 * shared by every structured repository file (the manifest today; the
 * repository header once repo.c lands). */
#define AMISNAP_FORMAT_VERSION 1u
#define AMISNAP_FTYPE_REPO     1u
#define AMISNAP_FTYPE_MANIFEST 2u

int amisnap_write_header(amisnap_buf *b, uint8_t ftype, uint16_t flags);

/* Validates magic, `ftype` (must equal expect_ftype), and version
 * (must equal AMISNAP_FORMAT_VERSION -- format.md: "A reader MUST
 * refuse a file whose version it does not implement"). On success,
 * *flags_out and *body_start (always 8) are set. Returns
 * AMISNAP_ERR_TRUNCATED if len < 8, AMISNAP_ERR_MALFORMED on a magic/
 * ftype/version mismatch. */
int amisnap_read_header(const uint8_t *data, size_t len, uint8_t expect_ftype,
                         uint16_t *flags_out, size_t *body_start);

/* --- Read cursor over a borrowed byte range --- */
typedef struct {
    const uint8_t *data;
    size_t len;
    size_t pos;
} amisnap_cursor;

void amisnap_cursor_init(amisnap_cursor *c, const uint8_t *data, size_t len);

/* Reads the next field. *value and *valuelen borrow into c's own
 * buffer. Returns 1 with a field populated, 0 at a clean end (pos ==
 * len exactly, nothing left to read), or AMISNAP_ERR_TRUNCATED if the
 * buffer ends mid-header or mid-value. */
int amisnap_cursor_field(amisnap_cursor *c, uint16_t *tag, const uint8_t **value, size_t *valuelen);

/* Decodes a string primitive out of a field's value. Returns 0 and
 * borrows *str and *strlen into value on success; AMISNAP_ERR_MALFORMED if
 * value is shorter than its own declared length prefix, or if bytes
 * remain after the string (a string field's value must be exactly the
 * u16 prefix plus that many bytes, nothing more). */
int amisnap_decode_string(const uint8_t *value, size_t valuelen,
                           const uint8_t **str, size_t *strlen);

/* Fixed-width scalar decode: AMISNAP_ERR_MALFORMED if valuelen doesn't
 * exactly match the expected width. */
int amisnap_decode_u8(const uint8_t *value, size_t valuelen, uint8_t *out);
int amisnap_decode_u16(const uint8_t *value, size_t valuelen, uint16_t *out);
int amisnap_decode_u32(const uint8_t *value, size_t valuelen, uint32_t *out);
int amisnap_decode_u64(const uint8_t *value, size_t valuelen, uint64_t *out);

#endif /* AMISNAP_TLV_H */
