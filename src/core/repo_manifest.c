/* repo_manifest.c -- see repo_manifest.h. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "chacha20.h"
#include "repo_manifest.h"

#define HOLD AMISNAP_REPO_MAC_SIZE

/* Every read of the file goes through here. The same data makes both passes
 * ask for the same lengths. */
static int read_raw(amisnap_repo_manifest *m, void *dst, size_t want, size_t *got)
{
    amisnap_manifest_pins *p = m->pins;
    uint8_t digest[32];
    int rc = amisnap_backend_get_read(m->be, m->handle, dst, want, got);

    if (rc != AMISNAP_OK || !p) return rc;
    amisnap_blake2s256(dst, *got, digest);
    if (p->compare) {
        if (p->pos == p->count || memcmp(p->digest[p->pos], digest, sizeof(p->digest[0])) != 0)
            return AMISNAP_ERR_HASH_MISMATCH;
        p->pos++;
        return AMISNAP_OK;
    }
    if (p->count == p->cap) {
        size_t cap = p->cap ? p->cap * 2 : 32;
        void *grown = realloc(p->digest, cap * sizeof(p->digest[0]));

        if (!grown) return AMISNAP_ERR_NOMEM;
        p->digest = (uint8_t (*)[16])grown;
        p->cap = cap;
    }
    memcpy(p->digest[p->count++], digest, sizeof(p->digest[0]));
    return AMISNAP_OK;
}

void amisnap_manifest_pins_free(amisnap_manifest_pins *pins)
{
    free(pins->digest);
    memset(pins, 0, sizeof(*pins));
}

/* Refills m->block with decrypted bytes. None and AMISNAP_OK: the end, and
 * the MAC was right. */
static int next_block(amisnap_repo_manifest *m)
{
    size_t got, n;
    int rc;

    /* The held-back bytes start right after the last ciphertext. */
    memmove(m->block, m->block + m->plain_len, m->have);
    m->plain_pos = m->plain_len = 0;
    if (m->finished) return AMISNAP_OK;

    rc = read_raw(m, m->block + m->have, AMISNAP_MANIFEST_BLOCK + HOLD - m->have, &got);
    if (rc != AMISNAP_OK) return rc;
    if (got < AMISNAP_MANIFEST_BLOCK + HOLD - m->have) m->finished = 1;
    m->have += got;
    if (m->have < HOLD) return AMISNAP_ERR_TRUNCATED;

    /* A full block, or everything that was left: a whole number of ChaCha20
     * blocks except at the very end. */
    n = m->have - HOLD;
    amisnap_blake2s_update(&m->mac, m->block, n);
    if (m->finished) {
        uint8_t full[32], diff = 0;
        size_t i;

        amisnap_blake2s_final(&m->mac, full);
        for (i = 0; i < HOLD; i++) diff |= (uint8_t)(full[i] ^ m->block[n + i]);
        if (diff) return AMISNAP_ERR_HASH_MISMATCH;
    }
    amisnap_chacha20_xor(m->subkeys->manifest.enc, m->nonce, m->counter, m->block, m->block, n);
    m->counter += (uint32_t)(n / 64);
    m->plain_len = n;
    m->have = HOLD;
    return AMISNAP_OK;
}

static int read_plain(void *user, void *dst_v, size_t want, size_t *got)
{
    amisnap_repo_manifest *m = (amisnap_repo_manifest *)user;
    uint8_t *dst = (uint8_t *)dst_v;
    size_t n;
    int rc;

    *got = n = m->head_left < want ? m->head_left : want;
    memcpy(dst, m->head + sizeof(m->head) - m->head_left, n);
    m->head_left -= n;

    if (!m->subkeys) {
        rc = read_raw(m, dst + n, want - n, got);
        *got += n;
        return rc;
    }
    while (*got < want) {
        if (m->plain_pos == m->plain_len) {
            rc = next_block(m);
            if (rc != AMISNAP_OK) return rc;
            if (m->plain_len == 0) break;
        }
        n = m->plain_len - m->plain_pos;
        if (n > want - *got) n = want - *got;
        memcpy(dst + *got, m->block + m->plain_pos, n);
        m->plain_pos += n;
        *got += n;
    }
    return AMISNAP_OK;
}

int amisnap_repo_manifest_begin(amisnap_repo_manifest *m, amisnap_backend *be,
                                 const amisnap_repo_subkeys *subkeys, const char *snapid)
{
    return amisnap_repo_manifest_begin_pinned(m, be, subkeys, snapid, NULL);
}

int amisnap_repo_manifest_begin_pinned(amisnap_repo_manifest *m, amisnap_backend *be,
                                        const amisnap_repo_subkeys *subkeys, const char *snapid,
                                        amisnap_manifest_pins *pins)
{
    char key[40];
    uint16_t flags;
    size_t got, body;
    int rc;

    memset(m, 0, sizeof(*m));
    m->be = be;
    m->subkeys = subkeys;
    m->pins = pins;
    if (pins) pins->pos = 0;
    snprintf(m->snapid, sizeof(m->snapid), "%s", snapid);
    snprintf(key, sizeof(key), "snapshots/%s.mf", m->snapid);

    rc = amisnap_backend_get_begin(be, key, &m->handle);
    if (rc != AMISNAP_OK) return rc;
    amisnap_manifest_reader_init(&m->rd, read_plain, m);

    rc = read_raw(m, m->head, sizeof(m->head), &got);
    if (rc == AMISNAP_OK)
        rc = amisnap_read_header(m->head, got, AMISNAP_FTYPE_MANIFEST, &flags, &body);
    if (rc == AMISNAP_OK) {
        /* See amisnap_repo_open_manifest(): accepting a plain manifest in an
         * encrypted repository would accept a forged one. */
        if ((flags & 1u) != (subkeys ? 1u : 0u)) rc = AMISNAP_ERR_MISSING_FIELD;
        m->head_left = sizeof(m->head);
    }
    if (rc == AMISNAP_OK && subkeys) {
        m->head[6] = m->head[7] = 0; /* END_HASH is over a header with flags 0 */
        m->block = (uint8_t *)malloc(AMISNAP_MANIFEST_BLOCK + HOLD);
        if (!m->block) rc = AMISNAP_ERR_NOMEM;
        if (rc == AMISNAP_OK)
            rc = read_raw(m, m->nonce, sizeof(m->nonce), &got);
        if (rc == AMISNAP_OK && got < sizeof(m->nonce)) rc = AMISNAP_ERR_TRUNCATED;
        amisnap_blake2s_init_key(&m->mac, 32, subkeys->manifest.mac, AMISNAP_REPO_KEY_SIZE);
        amisnap_blake2s_update(&m->mac, m->nonce, sizeof(m->nonce));
    }
    if (rc != AMISNAP_OK) amisnap_repo_manifest_end(m);
    return rc;
}

int amisnap_repo_manifest_next(amisnap_repo_manifest *m, amisnap_manifest_record *rec)
{
    int rc = amisnap_manifest_reader_next(&m->rd, rec);

    /* The MAC says it is genuine, not that it is this one. */
    if (rc == 0 && m->subkeys) {
        if (!m->rd.end_snapid[0]) return AMISNAP_ERR_MISSING_FIELD;
        if (memcmp(m->rd.end_snapid, m->snapid, 16) != 0) return AMISNAP_ERR_MALFORMED;
    }
    return rc;
}

void amisnap_repo_manifest_end(amisnap_repo_manifest *m)
{
    amisnap_manifest_reader_free(&m->rd);
    if (m->handle) amisnap_backend_get_end(m->be, m->handle);
    m->handle = NULL;
    free(m->block);
    m->block = NULL;
}

int amisnap_repo_manifest_visit(amisnap_backend *be, const amisnap_repo_subkeys *subkeys,
                                 const char *snapid, const amisnap_manifest_visitor *visitor)
{
    amisnap_repo_manifest m;
    amisnap_manifest_record rec;
    int rc = amisnap_repo_manifest_begin(&m, be, subkeys, snapid);

    if (rc != AMISNAP_OK) return rc;
    while ((rc = amisnap_repo_manifest_next(&m, &rec)) == 1) {
        rc = amisnap_manifest_visit_record(visitor, &rec);
        if (rc != 0) break;
    }
    amisnap_repo_manifest_end(&m);
    return rc;
}

/* ------------------------------------------------------------- writing */

static int emit(amisnap_manifest_out *o, const void *data, size_t len)
{
    amisnap_manifest_piece *p;

    if (o->handle) return amisnap_backend_put_append(o->be, o->handle, data, len);
    if (len == 0) return AMISNAP_OK;
    p = (amisnap_manifest_piece *)malloc(sizeof(*p) + len);
    if (!p) return AMISNAP_ERR_NOMEM;
    p->next = NULL;
    p->len = len;
    memcpy(p->data, data, len);
    if (o->last) o->last->next = p; else o->first = p;
    o->last = p;
    return AMISNAP_OK;
}

static int emit_block(amisnap_manifest_out *o)
{
    amisnap_chacha20_xor(o->subkeys->manifest.enc, o->nonce, o->counter, o->block, o->block, o->have);
    amisnap_blake2s_update(&o->mac, o->block, o->have);
    o->counter += (uint32_t)(o->have / 64);
    {
        int rc = emit(o, o->block, o->have);
        o->have = 0;
        return rc;
    }
}

int amisnap_manifest_out_begin(amisnap_manifest_out *o, amisnap_backend *be,
                                const amisnap_repo_subkeys *subkeys, const uint8_t *salt,
                                const char *snapid)
{
    int rc = AMISNAP_OK;

    memset(o, 0, sizeof(*o));
    o->be = be;
    o->subkeys = subkeys;
    snprintf(o->key, sizeof(o->key), "snapshots/%s.mf", snapid);
    if (subkeys && !salt) return AMISNAP_ERR_MISSING_FIELD;

    if (be->ops->put_may_wait) {
        rc = amisnap_backend_put_begin(be, o->key, &o->handle);
        if (rc != AMISNAP_OK) { o->handle = NULL; return rc; }
    }
    if (subkeys) {
        amisnap_buf head;

        /* The plain header passes through END_HASH only; the file gets its
         * own, with flags bit 0 set, and then the nonce. */
        o->skip = 8;
        amisnap_repo_manifest_nonce(subkeys->manifest.nonce, salt, (const uint8_t *)snapid, o->nonce);
        amisnap_blake2s_init_key(&o->mac, 32, subkeys->manifest.mac, AMISNAP_REPO_KEY_SIZE);
        amisnap_blake2s_update(&o->mac, o->nonce, sizeof(o->nonce));
        o->block = (uint8_t *)malloc(AMISNAP_MANIFEST_BLOCK);
        amisnap_buf_init(&head);
        rc = o->block ? amisnap_write_header(&head, AMISNAP_FTYPE_MANIFEST, 1) : AMISNAP_ERR_NOMEM;
        if (rc == AMISNAP_OK) rc = amisnap_buf_bytes(&head, o->nonce, sizeof(o->nonce));
        if (rc == AMISNAP_OK) rc = emit(o, head.data, head.len);
        amisnap_buf_free(&head);
        if (rc != AMISNAP_OK) amisnap_manifest_out_abort(o);
    }
    return rc;
}

int amisnap_manifest_out_write(void *user, const void *data_v, size_t len)
{
    amisnap_manifest_out *o = (amisnap_manifest_out *)user;
    const uint8_t *data = (const uint8_t *)data_v;
    size_t n;

    if (!o->subkeys) return emit(o, data, len);

    n = o->skip < len ? o->skip : len;
    o->skip -= n;
    data += n;
    len -= n;
    while (len > 0) {
        n = AMISNAP_MANIFEST_BLOCK - o->have;
        if (n > len) n = len;
        memcpy(o->block + o->have, data, n);
        o->have += n;
        data += n;
        len -= n;
        if (o->have == AMISNAP_MANIFEST_BLOCK) {
            int rc = emit_block(o);
            if (rc != AMISNAP_OK) return rc;
        }
    }
    return AMISNAP_OK;
}

int amisnap_manifest_out_finish(amisnap_manifest_out *o)
{
    int rc = AMISNAP_OK;

    if (o->subkeys) {
        uint8_t full[32];

        rc = emit_block(o);
        amisnap_blake2s_final(&o->mac, full);
        if (rc == AMISNAP_OK) rc = emit(o, full, AMISNAP_REPO_MAC_SIZE);
    }
    if (rc == AMISNAP_OK && !o->handle) {
        rc = amisnap_backend_put_begin(o->be, o->key, &o->handle);
        if (rc != AMISNAP_OK) o->handle = NULL;
        while (rc == AMISNAP_OK && o->first) {
            amisnap_manifest_piece *p = o->first;

            rc = amisnap_backend_put_append(o->be, o->handle, p->data, p->len);
            o->first = p->next; /* freed as it goes: S3 collects its own copy */
            free(p);
        }
    }
    if (rc == AMISNAP_OK) {
        rc = amisnap_backend_put_finish(o->be, o->handle);
        o->handle = NULL; /* consumed, whatever the result */
    }
    amisnap_manifest_out_abort(o);
    return rc;
}

void amisnap_manifest_out_abort(amisnap_manifest_out *o)
{
    if (o->handle) amisnap_backend_put_abort(o->be, o->handle);
    o->handle = NULL;
    while (o->first) {
        amisnap_manifest_piece *p = o->first;
        o->first = p->next;
        free(p);
    }
    o->last = NULL;
    free(o->block);
    o->block = NULL;
}
