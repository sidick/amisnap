/* base.c -- see base.h. */
#include <stdlib.h>
#include <string.h>

#include "base.h"

static size_t trim_slash(const uint8_t *s, size_t len)
{
    if (len > 1 && s[len - 1] == '/' && s[len - 2] != '/' && s[len - 2] != ':')
        return len - 1;
    return len;
}

int amisnap_same_source(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen)
{
    size_t i;

    alen = trim_slash(a, alen);
    blen = trim_slash(b, blen);
    if (alen != blen)
        return 0;
    for (i = 0; i < alen; i++) {
        uint8_t ca = (a[i] >= 'a' && a[i] <= 'z') ? (uint8_t)(a[i] - 32) : a[i];
        uint8_t cb = (b[i] >= 'a' && b[i] <= 'z') ? (uint8_t)(b[i] - 32) : b[i];
        if (ca != cb) return 0;
    }
    return 1;
}

int amisnap_base_open(amisnap_base *b, amisnap_backend *be, const amisnap_repo_subkeys *subkeys,
                       const char *snapid, const char *source)
{
    int rc, order = AMISNAP_ORDER_NONE;

    memset(b, 0, sizeof(*b));
    rc = amisnap_repo_manifest_begin(&b->m, be, subkeys, snapid);
    if (rc != AMISNAP_OK) return rc;

    while ((rc = amisnap_repo_manifest_next(&b->m, &b->rec)) == 1) {
        if (b->rec.kind == AMISNAP_MREC_SNAP) {
            order = b->rec.u.snap.order;
        } else if (b->rec.kind == AMISNAP_MREC_VOLUME) {
            const amisnap_volume_meta *v = &b->rec.u.volume;

            if (source && !amisnap_same_source((const uint8_t *)source, strlen(source),
                                     v->vol_root, v->vol_root_len))
                rc = AMISNAP_BASE_OTHER_SOURCE;
            else
                rc = order == AMISNAP_ORDER_TREE ? AMISNAP_OK : AMISNAP_BASE_UNSORTED;
            if (rc == AMISNAP_OK) return AMISNAP_OK;
            break;
        } else {
            rc = AMISNAP_ERR_MALFORMED;
            break;
        }
    }
    amisnap_base_close(b);
    return rc == 0 ? AMISNAP_ERR_NOT_FOUND : rc; /* 0: a manifest without a volume */
}

void amisnap_base_close(amisnap_base *b)
{
    amisnap_repo_manifest_end(&b->m);
    free(b->last);
    amisnap_buf_free(&b->missed);
    b->last = NULL;
    b->have = 0;
    b->at_end = 1;
}

/* After every record read. */
static void keep_missed(amisnap_base *b)
{
    if (b->rec.kind != AMISNAP_MREC_CAPS || !b->rec.u.caps.has_missed || b->has_missed) return;
    b->has_missed = 1;
    b->error = amisnap_buf_bytes(&b->missed, b->rec.u.caps.body, b->rec.u.caps.body_len);
}

/* Moves to the next entry of the first volume. */
static void advance(amisnap_base *b)
{
    int rc;

    b->have = b->yielded = 0;
    while (!b->at_end && !b->error) {
        const amisnap_entry_meta *e = &b->rec.u.entry;

        rc = amisnap_repo_manifest_next(&b->m, &b->rec);
        if (rc < 0) b->error = rc;
        if (rc == 0) b->complete = 1;
        if (rc <= 0 || b->rec.kind == AMISNAP_MREC_VOLUME) b->at_end = 1;
        else keep_missed(b);
        if (b->at_end || b->rec.kind != AMISNAP_MREC_ENTRY) continue;

        if (b->last && amisnap_path_cmp(b->last, b->last_len, e->path, e->path_len) >= 0) {
            b->error = AMISNAP_ERR_MALFORMED; /* not in the order it declares */
            return;
        }
        if (!b->last || e->path_len > b->last_cap) {
            uint8_t *grown = (uint8_t *)realloc(b->last, e->path_len + 128);

            if (!grown) { b->error = AMISNAP_ERR_NOMEM; return; }
            b->last = grown;
            b->last_cap = e->path_len + 128;
        }
        memcpy(b->last, e->path, e->path_len);
        b->last_len = e->path_len;
        b->have = 1;
        return;
    }
}

const amisnap_entry_meta *amisnap_base_find(amisnap_base *b, const uint8_t *path, size_t len)
{
    const amisnap_entry_meta *e = &b->rec.u.entry;

    if (!b->have) advance(b);
    while (b->have) {
        int c = amisnap_path_cmp(e->path, e->path_len, path, len);

        if (c == 0) {
            b->yielded = 1;
            return e;
        }
        if (c > 0) return NULL;
        advance(b);
    }
    return NULL;
}

static int is_below(const amisnap_entry_meta *e, const uint8_t *dir, size_t dir_len)
{
    if (dir_len == 0) return e->path_len > 0;
    return e->path_len > dir_len && e->path[dir_len] == '/' && memcmp(e->path, dir, dir_len) == 0;
}

const amisnap_entry_meta *amisnap_base_next_below(amisnap_base *b, const uint8_t *dir, size_t len)
{
    const amisnap_entry_meta *e = &b->rec.u.entry;

    if (!b->have || b->yielded) advance(b);
    while (b->have && amisnap_path_cmp(e->path, e->path_len, dir, len) <= 0)
        advance(b);
    if (!b->have || !is_below(e, dir, len)) return NULL;
    b->yielded = 1;
    return e;
}

const amisnap_entry_meta *amisnap_base_next_before(amisnap_base *b, const uint8_t *path, size_t len)
{
    const amisnap_entry_meta *e = &b->rec.u.entry;

    if (!b->have || b->yielded) advance(b);
    if (!b->have || (path && amisnap_path_cmp(e->path, e->path_len, path, len) >= 0)) return NULL;
    b->yielded = 1;
    return e;
}

int amisnap_base_finish(amisnap_base *b)
{
    int rc;

    b->have = 0;
    while (!b->complete && !b->error) {
        rc = amisnap_repo_manifest_next(&b->m, &b->rec);
        if (rc < 0) b->error = rc;
        if (rc == 0) b->complete = 1;
        if (rc == 1 && !b->at_end) keep_missed(b);
    }
    return b->error;
}

int amisnap_entry_unchanged(const amisnap_entry_meta *last, const amisnap_entry_meta *current)
{
    uint32_t last_prot, cur_prot;

    if (!last)
        return 0;

    if (last->type != current->type)
        return 0;

    if (!(current->prot & AMISNAP_FIBF_ARCHIVE))
        return 0;

    last_prot = last->prot & ~AMISNAP_FIBF_ARCHIVE;
    cur_prot  = current->prot & ~AMISNAP_FIBF_ARCHIVE;
    if (last_prot != cur_prot)
        return 0;

    if (last->date_days != current->date_days ||
        last->date_mins != current->date_mins ||
        last->date_ticks != current->date_ticks)
        return 0;

    if (last->has_comment != current->has_comment)
        return 0;
    if (last->has_comment &&
        (last->comment_len != current->comment_len ||
         memcmp(last->comment, current->comment, last->comment_len) != 0))
        return 0;

    if (last->has_owner != current->has_owner)
        return 0;
    if (last->has_owner && (last->uid != current->uid || last->gid != current->gid))
        return 0;

    switch (current->type) {
    case AMISNAP_ETYPE_FILE:
        if (last->has_size != current->has_size)
            return 0;
        if (last->has_size && last->size != current->size)
            return 0;
        break;
    case AMISNAP_ETYPE_SOFTLINK:
    case AMISNAP_ETYPE_HARDLINK:
        if (last->has_link != current->has_link)
            return 0;
        if (last->has_link &&
            (last->link_len != current->link_len ||
             memcmp(last->link, current->link, last->link_len) != 0))
            return 0;
        break;
    default:
        break;
    }

    return 1;
}
