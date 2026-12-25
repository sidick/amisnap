/* manifest.c -- see manifest.h. Record/field tags mirror docs/format.md's
 * "Manifest" section exactly; keep the two in sync when either changes. */
#include <stdlib.h>
#include <string.h>

#include "blake2s.h"
#include "manifest.h"

#define REC_SNAP_TAG   0x8002u
#define REC_VOLUME_TAG 0x8003u
#define REC_END_TAG    0x8005u
#define REC_VOLEND_TAG 0x0006u

#define TAG_CREATED    0x8020u
#define TAG_HOSTNAME   0x0021u
#define TAG_TOOLVER    0x0022u
#define TAG_SNAP_COMMENT 0x0023u
#define TAG_ORDER 0x0024u

#define TAG_VOL_ROOT    0x8030u
#define TAG_VOL_EXCLUDE 0x0035u
#define TAG_VOL_MISSED  0x0036u
#define TAG_VOL_NAME    0x0031u
#define TAG_VOL_DOSTYPE 0x0032u
#define TAG_VOL_CREATED 0x0033u
#define TAG_VOL_CAPS    0x0034u

#define TAG_END_COUNT 0x8050u
#define TAG_END_HASH  0x8051u
#define TAG_END_SNAPID 0x8052u

/* ---------------------------------------------------------------- writer */

void amisnap_manifest_writer_init_stream(amisnap_manifest_writer *w,
                                          amisnap_manifest_write_fn write, void *user)
{
    memset(w, 0, sizeof(*w));
    amisnap_buf_init(&w->body);
    w->write = write;
    w->user = user;
    amisnap_blake2s_init(&w->hash, 32);
}

void amisnap_manifest_writer_init(amisnap_manifest_writer *w)
{
    amisnap_manifest_writer_init_stream(w, NULL, NULL);
}

#define WRITER_FLUSH (16u * 1024u)

/* After each record: passes the buffer on once it is worth it. */
static int writer_flush(amisnap_manifest_writer *w, size_t at_least)
{
    if (!w->write || w->body.len < at_least) return AMISNAP_OK;
    amisnap_blake2s_update(&w->hash, w->body.data, w->body.len);
    w->error = w->write(w->user, w->body.data, w->body.len);
    w->body.len = 0;
    return w->error;
}

void amisnap_manifest_writer_free(amisnap_manifest_writer *w)
{
    amisnap_buf_free(&w->body);
}

static int encode_snap_body(amisnap_buf *body, const amisnap_snap_meta *snap)
{
    uint8_t datebuf[12];
    int rc;

    if ((snap->has_hostname && snap->hostname_len > 0xFFFFu) ||
        (snap->has_toolver && snap->toolver_len > 0xFFFFu) ||
        (snap->has_comment && snap->comment_len > 0xFFFFu))
        return AMISNAP_ERR_TOO_LONG;

    amisnap_put_be32(datebuf, snap->created_days);
    amisnap_put_be32(datebuf + 4, snap->created_mins);
    amisnap_put_be32(datebuf + 8, snap->created_ticks);
    rc = amisnap_buf_field(body, TAG_CREATED, datebuf, sizeof(datebuf));
    if (rc != AMISNAP_OK) return rc;

    if (snap->has_hostname) {
        rc = amisnap_buf_field_string(body, TAG_HOSTNAME, snap->hostname, snap->hostname_len);
        if (rc != AMISNAP_OK) return rc;
    }
    if (snap->has_toolver) {
        rc = amisnap_buf_field_string(body, TAG_TOOLVER, snap->toolver, snap->toolver_len);
        if (rc != AMISNAP_OK) return rc;
    }
    if (snap->has_comment) {
        rc = amisnap_buf_field_string(body, TAG_SNAP_COMMENT, snap->comment, snap->comment_len);
        if (rc != AMISNAP_OK) return rc;
    }
    if (snap->order != AMISNAP_ORDER_NONE) {
        rc = amisnap_buf_field(body, TAG_ORDER, &snap->order, 1);
        if (rc != AMISNAP_OK) return rc;
    }
    return AMISNAP_OK;
}

int amisnap_manifest_writer_snap(amisnap_manifest_writer *w, const amisnap_snap_meta *snap)
{
    amisnap_buf body;
    int rc;

    if (w->error != AMISNAP_OK) return w->error;
    if (w->have_snap) { w->error = AMISNAP_ERR_MALFORMED; return w->error; }

    amisnap_buf_init(&body);
    rc = amisnap_write_header(&w->body, AMISNAP_FTYPE_MANIFEST, 0);
    if (rc == AMISNAP_OK)
        rc = encode_snap_body(&body, snap);
    if (rc == AMISNAP_OK)
        rc = amisnap_buf_field(&w->body, REC_SNAP_TAG, body.data, body.len);
    amisnap_buf_free(&body);

    if (rc != AMISNAP_OK) { w->error = rc; return rc; }
    w->have_snap = 1;
    return AMISNAP_OK;
}

static int encode_caps(amisnap_buf *body, uint16_t maxnamelen, uint16_t caps_flags)
{
    uint8_t capsbuf[4];

    amisnap_put_be16(capsbuf, maxnamelen);
    amisnap_put_be16(capsbuf + 2, caps_flags);
    return amisnap_buf_field(body, TAG_VOL_CAPS, capsbuf, sizeof(capsbuf));
}

/* One field per rule; a single empty one says there were none. */
static int encode_exclude(amisnap_buf *body, const amisnap_exclude_list *ex)
{
    size_t i;
    int rc;

    if (!ex || ex->count == 0)
        return amisnap_buf_field_string(body, TAG_VOL_EXCLUDE, (const uint8_t *)"", 0);
    for (i = 0; i < ex->count; i++) {
        const amisnap_exclude_pattern *p = &ex->patterns[i];
        amisnap_buf rule;

        amisnap_buf_init(&rule);
        /* An interior '/' anchors it as well; without one it needs this. */
        rc = p->anchored && !memchr(p->text, '/', p->len) ? amisnap_buf_bytes(&rule, "/", 1) : AMISNAP_OK;
        if (rc == AMISNAP_OK) rc = amisnap_buf_bytes(&rule, p->text, p->len);
        if (rc == AMISNAP_OK && p->dir_only) rc = amisnap_buf_bytes(&rule, "/", 1);
        if (rc == AMISNAP_OK && rule.len > 0xFFFFu) rc = AMISNAP_ERR_TOO_LONG;
        if (rc == AMISNAP_OK) rc = amisnap_buf_field_string(body, TAG_VOL_EXCLUDE, rule.data, rule.len);
        amisnap_buf_free(&rule);
        if (rc != AMISNAP_OK) return rc;
    }
    return AMISNAP_OK;
}

static int encode_volume_body(amisnap_buf *body, const amisnap_volume_meta *vol)
{
    int rc;

    if (vol->vol_root_len > 0xFFFFu) return AMISNAP_ERR_TOO_LONG;
    if (vol->has_name && vol->name_len > 0xFFFFu) return AMISNAP_ERR_TOO_LONG;

    rc = amisnap_buf_field_string(body, TAG_VOL_ROOT, vol->vol_root, vol->vol_root_len);
    if (rc != AMISNAP_OK) return rc;

    if (vol->has_name) {
        rc = amisnap_buf_field_string(body, TAG_VOL_NAME, vol->name, vol->name_len);
        if (rc != AMISNAP_OK) return rc;
    }
    if (vol->has_dostype) {
        rc = amisnap_buf_field_u32(body, TAG_VOL_DOSTYPE, vol->dostype);
        if (rc != AMISNAP_OK) return rc;
    }
    if (vol->has_created) {
        uint8_t datebuf[12];
        amisnap_put_be32(datebuf, vol->created_days);
        amisnap_put_be32(datebuf + 4, vol->created_mins);
        amisnap_put_be32(datebuf + 8, vol->created_ticks);
        rc = amisnap_buf_field(body, TAG_VOL_CREATED, datebuf, sizeof(datebuf));
        if (rc != AMISNAP_OK) return rc;
    }
    if (vol->has_exclude) {
        rc = encode_exclude(body, vol->exclude);
        if (rc != AMISNAP_OK) return rc;
    }
    if (vol->has_caps)
        return encode_caps(body, vol->maxnamelen, vol->caps_flags);
    return AMISNAP_OK;
}

int amisnap_manifest_writer_volume(amisnap_manifest_writer *w, const amisnap_volume_meta *vol)
{
    amisnap_buf body;
    int rc;

    if (w->error != AMISNAP_OK) return w->error;
    if (!w->have_snap) { w->error = AMISNAP_ERR_MISSING_FIELD; return w->error; }

    amisnap_buf_init(&body);
    rc = encode_volume_body(&body, vol);
    if (rc == AMISNAP_OK)
        rc = amisnap_buf_field(&w->body, REC_VOLUME_TAG, body.data, body.len);
    amisnap_buf_free(&body);

    if (rc != AMISNAP_OK) { w->error = rc; return rc; }
    return writer_flush(w, WRITER_FLUSH);
}

int amisnap_manifest_writer_volume_end(amisnap_manifest_writer *w, uint16_t maxnamelen,
                                        uint16_t caps_flags, const amisnap_buf *missed)
{
    amisnap_buf body;
    size_t pos = 0;
    int rc;

    if (w->error != AMISNAP_OK) return w->error;
    if (!w->have_snap) { w->error = AMISNAP_ERR_MISSING_FIELD; return w->error; }

    amisnap_buf_init(&body);
    rc = encode_caps(&body, maxnamelen, caps_flags);
    if (rc == AMISNAP_OK && missed && missed->len == 0)
        rc = amisnap_buf_field_string(&body, TAG_VOL_MISSED, (const uint8_t *)"", 0);
    while (rc == AMISNAP_OK && missed && pos < missed->len) {
        size_t len = strlen((const char *)missed->data + pos);

        rc = amisnap_buf_field_string(&body, TAG_VOL_MISSED, missed->data + pos, len);
        pos += len + 1;
    }
    if (rc == AMISNAP_OK)
        rc = amisnap_buf_field(&w->body, REC_VOLEND_TAG, body.data, body.len);
    amisnap_buf_free(&body);
    if (rc != AMISNAP_OK) w->error = rc;
    return rc;
}

int amisnap_manifest_writer_entry(amisnap_manifest_writer *w, const amisnap_entry_meta *entry)
{
    int rc;

    if (w->error != AMISNAP_OK) return w->error;
    if (!w->have_snap) { w->error = AMISNAP_ERR_MISSING_FIELD; return w->error; }

    rc = amisnap_meta_encode_entry(&w->body, entry);
    if (rc != AMISNAP_OK) { w->error = rc; return rc; }

    w->entry_count++;
    return writer_flush(w, WRITER_FLUSH);
}

int amisnap_manifest_writer_finish(amisnap_manifest_writer *w, const char *snapid,
                                    amisnap_buf *out)
{
    uint8_t countbuf[4], end_hash[32];
    amisnap_buf endbody;
    int rc;

    if (w->error != AMISNAP_OK) return w->error;
    if (!w->have_snap) return AMISNAP_ERR_MISSING_FIELD;

    /* The hash covers everything before REC_END. */
    rc = writer_flush(w, 1);
    if (rc != AMISNAP_OK) return rc;
    amisnap_blake2s_update(&w->hash, w->body.data, w->body.len);
    amisnap_blake2s_final(&w->hash, end_hash);
    amisnap_put_be32(countbuf, (uint32_t)w->entry_count);

    amisnap_buf_init(&endbody);
    rc = amisnap_buf_field(&endbody, TAG_END_COUNT, countbuf, sizeof(countbuf));
    if (rc == AMISNAP_OK)
        rc = amisnap_buf_field(&endbody, TAG_END_HASH, end_hash, sizeof(end_hash));
    if (rc == AMISNAP_OK)
        rc = amisnap_buf_field(&endbody, TAG_END_SNAPID, snapid, 16);
    if (rc == AMISNAP_OK)
        rc = amisnap_buf_field(&w->body, REC_END_TAG, endbody.data, endbody.len);
    amisnap_buf_free(&endbody);
    if (rc == AMISNAP_OK) {
        if (w->write) {
            rc = w->write(w->user, w->body.data, w->body.len);
        } else {
            *out = w->body;
            amisnap_buf_init(&w->body);
        }
    }
    w->error = rc != AMISNAP_OK ? rc : AMISNAP_ERR_MALFORMED; /* nothing may follow */
    return rc;
}

/* ---------------------------------------------------------------- reader */

static int decode_snap(const uint8_t *value, size_t valuelen, amisnap_snap_meta *out)
{
    amisnap_cursor c;
    uint16_t tag;
    const uint8_t *fval;
    size_t flen;
    int rc;
    int have_created = 0;

    memset(out, 0, sizeof(*out));
    amisnap_cursor_init(&c, value, valuelen);

    while ((rc = amisnap_cursor_field(&c, &tag, &fval, &flen)) == 1) {
        switch (tag) {
        case TAG_CREATED:
            if (flen != 12) return AMISNAP_ERR_MALFORMED;
            out->created_days = amisnap_get_be32(fval);
            out->created_mins = amisnap_get_be32(fval + 4);
            out->created_ticks = amisnap_get_be32(fval + 8);
            have_created = 1;
            break;
        case TAG_HOSTNAME:
            rc = amisnap_decode_string(fval, flen, &out->hostname, &out->hostname_len);
            if (rc != AMISNAP_OK) return rc;
            out->has_hostname = 1;
            break;
        case TAG_TOOLVER:
            rc = amisnap_decode_string(fval, flen, &out->toolver, &out->toolver_len);
            if (rc != AMISNAP_OK) return rc;
            out->has_toolver = 1;
            break;
        case TAG_SNAP_COMMENT:
            rc = amisnap_decode_string(fval, flen, &out->comment, &out->comment_len);
            if (rc != AMISNAP_OK) return rc;
            out->has_comment = 1;
            break;
        case TAG_ORDER:
            if (flen != 1) return AMISNAP_ERR_MALFORMED;
            out->order = fval[0];
            break;
        default:
            if (tag & AMISNAP_TAG_CRITICAL) return AMISNAP_ERR_CRITICAL_TAG;
            break;
        }
    }
    if (rc != 0) return rc;
    if (!have_created) return AMISNAP_ERR_MISSING_FIELD;
    return AMISNAP_OK;
}

static int decode_volume(const uint8_t *value, size_t valuelen, amisnap_volume_meta *out)
{
    amisnap_cursor c;
    uint16_t tag;
    const uint8_t *fval;
    size_t flen;
    int rc;
    int have_root = 0;

    memset(out, 0, sizeof(*out));
    out->body = value;
    out->body_len = valuelen;
    amisnap_cursor_init(&c, value, valuelen);

    while ((rc = amisnap_cursor_field(&c, &tag, &fval, &flen)) == 1) {
        switch (tag) {
        case TAG_VOL_ROOT:
            rc = amisnap_decode_string(fval, flen, &out->vol_root, &out->vol_root_len);
            if (rc != AMISNAP_OK) return rc;
            have_root = 1;
            break;
        case TAG_VOL_NAME:
            rc = amisnap_decode_string(fval, flen, &out->name, &out->name_len);
            if (rc != AMISNAP_OK) return rc;
            out->has_name = 1;
            break;
        case TAG_VOL_DOSTYPE:
            rc = amisnap_decode_u32(fval, flen, &out->dostype);
            if (rc != AMISNAP_OK) return rc;
            out->has_dostype = 1;
            break;
        case TAG_VOL_CREATED:
            if (flen != 12) return AMISNAP_ERR_MALFORMED;
            out->created_days = amisnap_get_be32(fval);
            out->created_mins = amisnap_get_be32(fval + 4);
            out->created_ticks = amisnap_get_be32(fval + 8);
            out->has_created = 1;
            break;
        case TAG_VOL_CAPS:
            if (flen != 4) return AMISNAP_ERR_MALFORMED;
            out->maxnamelen = amisnap_get_be16(fval);
            out->caps_flags = amisnap_get_be16(fval + 2);
            out->has_caps = 1;
            break;
        case TAG_VOL_EXCLUDE: {
            const uint8_t *rule;
            size_t rule_len;

            rc = amisnap_decode_string(fval, flen, &rule, &rule_len);
            if (rc != AMISNAP_OK) return rc;
            out->has_exclude = 1;
            if (rule_len) out->exclude_count++;
            break;
        }
        default:
            if (tag & AMISNAP_TAG_CRITICAL) return AMISNAP_ERR_CRITICAL_TAG;
            break;
        }
    }
    if (rc != 0) return rc;
    if (!have_root) return AMISNAP_ERR_MISSING_FIELD;
    return AMISNAP_OK;
}

int amisnap_manifest_exclude(const amisnap_volume_meta *vol, amisnap_exclude_list *out)
{
    amisnap_cursor c;
    uint16_t tag;
    const uint8_t *fval, *rule;
    size_t flen, len;
    char *p;
    int rc;

    memset(out, 0, sizeof(*out));
    if (vol->exclude_count == 0) return AMISNAP_OK;
    p = out->raw = (char *)malloc(vol->body_len); /* a rule's own header leaves room for its NUL */
    if (!p) return AMISNAP_ERR_NOMEM;
    amisnap_cursor_init(&c, vol->body, vol->body_len);
    while ((rc = amisnap_cursor_field(&c, &tag, &fval, &flen)) == 1) {
        if (tag != TAG_VOL_EXCLUDE) continue;
        rc = amisnap_decode_string(fval, flen, &rule, &len);
        if (rc == AMISNAP_OK && len > 0) {
            memcpy(p, rule, len);
            rc = amisnap_exclude_add(out, p, len);
            p += len + 1;
        }
        if (rc != AMISNAP_OK) break;
    }
    if (rc != AMISNAP_OK) amisnap_exclude_free(out);
    return rc;
}

static int decode_end(const uint8_t *value, size_t valuelen, uint32_t *count, uint8_t hash[32],
                      char snapid[17])
{
    amisnap_cursor c;
    uint16_t tag;
    const uint8_t *fval;
    size_t flen;
    int rc;
    int have_count = 0, have_hash = 0;

    amisnap_cursor_init(&c, value, valuelen);

    while ((rc = amisnap_cursor_field(&c, &tag, &fval, &flen)) == 1) {
        if (tag == TAG_END_COUNT) {
            rc = amisnap_decode_u32(fval, flen, count);
            if (rc != AMISNAP_OK) return rc;
            have_count = 1;
        } else if (tag == TAG_END_HASH) {
            if (flen != 32) return AMISNAP_ERR_MALFORMED;
            memcpy(hash, fval, 32);
            have_hash = 1;
        } else if (tag == TAG_END_SNAPID) {
            /* checked by whoever knows the manifest's name */
            if (flen != 16) return AMISNAP_ERR_MALFORMED;
            memcpy(snapid, fval, 16);
        } else if (tag & AMISNAP_TAG_CRITICAL) {
            return AMISNAP_ERR_CRITICAL_TAG;
        }
    }
    if (rc != 0) return rc;
    if (!have_count || !have_hash) return AMISNAP_ERR_MISSING_FIELD;
    return AMISNAP_OK;
}

void amisnap_manifest_reader_init(amisnap_manifest_reader *r, amisnap_manifest_read_fn read,
                                   void *user)
{
    memset(r, 0, sizeof(*r));
    r->read = read;
    r->user = user;
}

void amisnap_manifest_reader_free(amisnap_manifest_reader *r)
{
    free(r->owned);
    free(r->refs);
    r->owned = NULL;
    r->refs = NULL;
}

#define READER_MIN (32u * 1024u)

/* Makes `need` unconsumed bytes available at r->data + r->pos, or as many
 * as are left. The buffer grows only as bytes arrive, so a damaged length
 * can't ask for more memory than the manifest is long. */
static int reader_fill(amisnap_manifest_reader *r, size_t need)
{
    while (r->len - r->pos < need && r->read && !r->eof) {
        size_t have = r->len - r->pos, got;
        int rc;

        if (r->pos > 0) {
            memmove(r->owned, r->owned + r->pos, have);
            r->pos = 0;
            r->len = have;
        }
        if (have == r->cap) {
            size_t cap = r->cap ? r->cap * 2 : READER_MIN;
            uint8_t *grown = (uint8_t *)realloc(r->owned, cap);

            if (!grown) return AMISNAP_ERR_NOMEM;
            r->data = r->owned = grown;
            r->cap = cap;
        }
        rc = r->read(r->user, r->owned + have, r->cap - have, &got);
        if (rc != AMISNAP_OK) return rc;
        if (got < r->cap - have) r->eof = 1;
        r->len += got;
    }
    return AMISNAP_OK;
}

static int decode_volend(const uint8_t *val, size_t vlen, amisnap_manifest_record *rec)
{
    amisnap_cursor f;
    uint16_t tag;
    const uint8_t *fval;
    size_t flen;
    int rc, found = 0;

    memset(&rec->u.caps, 0, sizeof(rec->u.caps));
    rec->u.caps.body = val;
    rec->u.caps.body_len = vlen;
    amisnap_cursor_init(&f, val, vlen);
    while ((rc = amisnap_cursor_field(&f, &tag, &fval, &flen)) == 1) {
        if (tag == TAG_VOL_CAPS) {
            if (flen != 4) return AMISNAP_ERR_MALFORMED;
            rec->u.caps.maxnamelen = amisnap_get_be16(fval);
            rec->u.caps.flags = amisnap_get_be16(fval + 2);
            found = 1;
        } else if (tag == TAG_VOL_MISSED) {
            const uint8_t *path;
            size_t len;

            rc = amisnap_decode_string(fval, flen, &path, &len);
            if (rc != AMISNAP_OK) return rc;
            rec->u.caps.has_missed = found = 1;
        } else if (tag & AMISNAP_TAG_CRITICAL) {
            return AMISNAP_ERR_CRITICAL_TAG;
        }
    }
    return rc < 0 ? rc : found;
}

int amisnap_manifest_missed(const uint8_t *body, size_t len,
                             void (*visit)(void *user, const uint8_t *path, size_t path_len), void *user)
{
    amisnap_cursor f;
    uint16_t tag;
    const uint8_t *fval, *path;
    size_t flen, path_len;
    int rc;

    amisnap_cursor_init(&f, body, len);
    while ((rc = amisnap_cursor_field(&f, &tag, &fval, &flen)) == 1) {
        if (tag != TAG_VOL_MISSED) continue;
        rc = amisnap_decode_string(fval, flen, &path, &path_len);
        if (rc != AMISNAP_OK) return rc;
        if (path_len > 0) visit(user, path, path_len);
    }
    return rc;
}

static int reader_start(amisnap_manifest_reader *r)
{
    uint16_t flags;
    size_t body;
    int rc = reader_fill(r, 8);

    if (rc != AMISNAP_OK) return rc;
    rc = amisnap_read_header(r->data + r->pos, r->len - r->pos, AMISNAP_FTYPE_MANIFEST, &flags, &body);
    if (rc != AMISNAP_OK) return rc;
    amisnap_blake2s_init(&r->hash, 32);
    amisnap_blake2s_update(&r->hash, r->data + r->pos, body);
    r->pos += body;
    r->started = 1;
    return AMISNAP_OK;
}

static int reader_next(amisnap_manifest_reader *r, amisnap_manifest_record *rec)
{
    int rc;

    if (!r->started && (rc = reader_start(r)) != AMISNAP_OK) return rc;

    for (;;) {
        amisnap_cursor c;
        uint16_t tag;
        const uint8_t *val;
        size_t vlen;

        rc = reader_fill(r, 6);
        if (rc != AMISNAP_OK) return rc;
        if (r->len == r->pos) break;
        if (r->seen_end) return AMISNAP_ERR_MALFORMED; /* nothing may follow REC_END */
        if (r->len - r->pos >= 6) {
            uint32_t n = amisnap_get_be32(r->data + r->pos + 2);

            if (n > 0xFFFFFFFFu - 6) return AMISNAP_ERR_TRUNCATED; /* 32-bit size_t */
            rc = reader_fill(r, 6 + (size_t)n);
            if (rc != AMISNAP_OK) return rc;
        }
        amisnap_cursor_init(&c, r->data + r->pos, r->len - r->pos);
        rc = amisnap_cursor_field(&c, &tag, &val, &vlen);
        if (rc < 0) return rc;

        if (!r->seen_snap && tag != REC_SNAP_TAG) return AMISNAP_ERR_MISSING_FIELD;
        if (tag != REC_END_TAG)
            amisnap_blake2s_update(&r->hash, r->data + r->pos, c.pos);
        r->pos += c.pos;

        switch (tag) {
        case REC_SNAP_TAG:
            if (r->seen_snap) return AMISNAP_ERR_MALFORMED;
            rc = decode_snap(val, vlen, &rec->u.snap);
            if (rc != AMISNAP_OK) return rc;
            r->seen_snap = 1;
            rec->kind = AMISNAP_MREC_SNAP;
            return 1;
        case REC_VOLUME_TAG:
            rc = decode_volume(val, vlen, &rec->u.volume);
            if (rc != AMISNAP_OK) return rc;
            rec->kind = AMISNAP_MREC_VOLUME;
            return 1;
        case AMISNAP_REC_ENTRY_TAG: {
            /* Each E_CONTENT takes 46 bytes, so this record can't hold more
             * than that many: a bound, and no fixed limit on a file's size. */
            size_t need = vlen / 46 + 1;

            if (need > r->refs_cap) {
                amisnap_content_ref *grown =
                    (amisnap_content_ref *)realloc(r->refs, need * sizeof(*grown));
                if (!grown) return AMISNAP_ERR_NOMEM;
                r->refs = grown;
                r->refs_cap = need;
            }
            rc = amisnap_meta_decode_entry(val, vlen, &rec->u.entry, r->refs, r->refs_cap);
            if (rc != AMISNAP_OK) return rc;
            r->entry_count++;
            rec->kind = AMISNAP_MREC_ENTRY;
            return 1;
        }
        case REC_VOLEND_TAG:
            rc = decode_volend(val, vlen, rec);
            if (rc < 0) return rc;
            if (rc == 0) break;
            rec->kind = AMISNAP_MREC_CAPS;
            return 1;
        case REC_END_TAG: {
            uint32_t count;
            uint8_t want[32], got[32];

            rc = decode_end(val, vlen, &count, want, r->end_snapid);
            if (rc != AMISNAP_OK) return rc;
            if (count != (uint32_t)r->entry_count) return AMISNAP_ERR_MALFORMED;
            amisnap_blake2s_final(&r->hash, got);
            if (memcmp(got, want, 32) != 0) return AMISNAP_ERR_HASH_MISMATCH;
            r->seen_end = 1;
            break;
        }
        default:
            if (tag & AMISNAP_TAG_CRITICAL) return AMISNAP_ERR_CRITICAL_TAG;
            break;
        }
    }
    return r->seen_snap && r->seen_end ? 0 : AMISNAP_ERR_MISSING_FIELD;
}

int amisnap_manifest_reader_next(amisnap_manifest_reader *r, amisnap_manifest_record *rec)
{
    if (!r->done) {
        int rc = reader_next(r, rec);

        if (rc == 1) return 1;
        r->done = 1;
        r->result = rc;
    }
    return r->result;
}

int amisnap_manifest_visit_record(const amisnap_manifest_visitor *v,
                                   const amisnap_manifest_record *rec)
{
    switch (rec->kind) {
    case AMISNAP_MREC_SNAP:   return v->on_snap ? v->on_snap(v->user, &rec->u.snap) : 0;
    case AMISNAP_MREC_VOLUME: return v->on_volume ? v->on_volume(v->user, &rec->u.volume) : 0;
    case AMISNAP_MREC_ENTRY:  return v->on_entry ? v->on_entry(v->user, &rec->u.entry) : 0;
    case AMISNAP_MREC_CAPS:   return v->on_volume_end ? v->on_volume_end(v->user, rec->u.caps.maxnamelen,
                                                                          rec->u.caps.flags) : 0;
    }
    return 0;
}

int amisnap_manifest_decode(const uint8_t *data, size_t len, const amisnap_manifest_visitor *visitor)
{
    amisnap_manifest_reader r;
    amisnap_manifest_record rec;
    int rc;

    amisnap_manifest_reader_init(&r, NULL, NULL);
    r.data = data;
    r.len = len;
    while ((rc = amisnap_manifest_reader_next(&r, &rec)) == 1) {
        rc = amisnap_manifest_visit_record(visitor, &rec);
        if (rc != 0) break;
    }
    amisnap_manifest_reader_free(&r);
    return rc;
}

int amisnap_manifest_check_snapid(const uint8_t *data, size_t len, const char *snapid)
{
    amisnap_cursor c, end;
    uint16_t flags, tag;
    const uint8_t *val;
    size_t body_start, vlen;
    int rc;

    rc = amisnap_read_header(data, len, AMISNAP_FTYPE_MANIFEST, &flags, &body_start);
    if (rc != AMISNAP_OK) return rc;

    amisnap_cursor_init(&c, data + body_start, len - body_start);
    while ((rc = amisnap_cursor_field(&c, &tag, &val, &vlen)) == 1) {
        if (tag != REC_END_TAG) continue;
        amisnap_cursor_init(&end, val, vlen);
        while ((rc = amisnap_cursor_field(&end, &tag, &val, &vlen)) == 1)
            if (tag == TAG_END_SNAPID)
                return vlen == 16 && memcmp(val, snapid, 16) == 0 ? AMISNAP_OK
                                                                  : AMISNAP_ERR_MALFORMED;
        break;
    }
    return rc < 0 ? rc : AMISNAP_ERR_MISSING_FIELD;
}
