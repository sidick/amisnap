/* compare.c -- see compare.h. */
#include <string.h>

#include "blake2s.h"
#include "compare.h"

void amisnap_compare_init(amisnap_compare *c, amisnap_base *was, const amisnap_compare_options *opts)
{
    memset(c, 0, sizeof(*c));
    c->was = was;
    c->opts = opts;
}

static uint8_t fold(uint8_t ch)
{
    return ch >= 'a' && ch <= 'z' ? (uint8_t)(ch - 32) : ch;
}

/* Is `path` at or below `dir`? */
static int is_in(const uint8_t *path, size_t len, const uint8_t *dir, size_t dir_len)
{
    size_t i;

    if (dir_len == 0) return 1;
    if (len < dir_len || (len > dir_len && path[dir_len] != '/')) return 0;
    for (i = 0; i < dir_len; i++)
        if (fold(path[i]) != fold(dir[i])) return 0;
    return 1;
}

int amisnap_compare_wants(const amisnap_compare *c, const uint8_t *path, size_t len)
{
    return is_in(path, len, c->opts->subtree, c->opts->subtree_len) ||
           is_in(c->opts->subtree, c->opts->subtree_len, path, len);
}

static int left_out(const amisnap_exclude_list *rules, const amisnap_entry_meta *e)
{
    return rules && e->path_len > 0 &&
           amisnap_exclude_match_below(rules, (const char *)e->path, e->path_len, 0,
                                       e->type == AMISNAP_ETYPE_DIR);
}

static int one_side(amisnap_compare *c, const amisnap_entry_meta *was, const amisnap_entry_meta *is)
{
    const amisnap_entry_meta *e = was ? was : is;

    if (!is_in(e->path, e->path_len, c->opts->subtree, c->opts->subtree_len)) return AMISNAP_OK;
    c->seen++;
    if (left_out(was ? c->opts->is_rules : c->opts->was_rules, e)) {
        c->left_out++;
        return AMISNAP_OK;
    }
    if (was) c->removed++;
    else c->added++;
    return c->opts->report(c->opts->user, was, is, 0);
}

/* Everything `was` has before `path` (NULL: at all) is not in `is`. */
static int removed_before(amisnap_compare *c, const uint8_t *path, size_t len)
{
    const amisnap_entry_meta *e;
    int rc;

    while ((e = amisnap_base_next_before(c->was, path, len)) != NULL) {
        rc = one_side(c, e, NULL);
        if (rc != AMISNAP_OK) return rc;
    }
    return c->was->error;
}

static int same_text(int has_a, const uint8_t *a, size_t alen, int has_b, const uint8_t *b, size_t blen)
{
    if (!has_a) alen = 0;
    if (!has_b) blen = 0;
    return alen == blen && (alen == 0 || memcmp(a, b, alen) == 0);
}

static int same_refs(const amisnap_entry_meta *a, const amisnap_entry_meta *b)
{
    size_t i;

    if (a->content_count != b->content_count) return 0;
    for (i = 0; i < a->content_count; i++)
        if (a->content[i].size != b->content[i].size ||
            memcmp(a->content[i].hash, b->content[i].hash, 32) != 0) return 0;
    return 1;
}

static unsigned diff_of(const amisnap_entry_meta *was, const amisnap_entry_meta *is)
{
    unsigned diff = 0;

    if (was->date_days != is->date_days || was->date_mins != is->date_mins || was->date_ticks != is->date_ticks)
        diff |= AMISNAP_DIFF_DATE;
    if ((was->prot ^ is->prot) & ~(uint32_t)AMISNAP_FIBF_ARCHIVE) diff |= AMISNAP_DIFF_PROT;
    if (!same_text(was->has_comment, was->comment, was->comment_len, is->has_comment, is->comment, is->comment_len))
        diff |= AMISNAP_DIFF_COMMENT;
    if (was->has_owner && is->has_owner && (was->uid != is->uid || was->gid != is->gid))
        diff |= AMISNAP_DIFF_OWNER;
    if (was->type != is->type) return diff | AMISNAP_DIFF_TYPE;
    if (!same_text(was->has_link, was->link, was->link_len, is->has_link, is->link, is->link_len))
        diff |= AMISNAP_DIFF_LINK;
    if (was->type == AMISNAP_ETYPE_FILE && was->size != is->size)
        diff |= AMISNAP_DIFF_SIZE | AMISNAP_DIFF_CONTENT;
    return diff;
}

int amisnap_compare_entry(amisnap_compare *c, const amisnap_entry_meta *is)
{
    const amisnap_entry_meta *was;
    unsigned diff;
    int rc = removed_before(c, is->path, is->path_len);

    if (rc != AMISNAP_OK) return rc;
    was = amisnap_base_find(c->was, is->path, is->path_len);
    if (c->was->error) return c->was->error;
    if (!was) return one_side(c, NULL, is);
    if (!is_in(is->path, is->path_len, c->opts->subtree, c->opts->subtree_len)) return AMISNAP_OK;
    c->seen++;

    diff = diff_of(was, is);
    if (is->type == AMISNAP_ETYPE_FILE && !(diff & AMISNAP_DIFF_REAL)) {
        rc = 1;
        if (!c->opts->same_content)
            rc = same_refs(was, is);
        else if (diff || c->opts->full || !(is->prot & AMISNAP_FIBF_ARCHIVE)) /* as SNAPSHOT would read it */
            rc = c->opts->same_content(c->opts->user, was, is);
        if (rc < 0) return rc;
        if (rc == 0) diff |= AMISNAP_DIFF_CONTENT;
        if (rc == AMISNAP_COMPARE_UNREAD) {
            diff |= AMISNAP_DIFF_UNREAD;
            c->unread++;
        }
    }

    if (diff == 0) {
        c->same++;
        return AMISNAP_OK;
    }
    if (diff == AMISNAP_DIFF_DATE && is->type != AMISNAP_ETYPE_FILE) {
        c->only_dates++;
        return AMISNAP_OK;
    }
    if (diff & AMISNAP_DIFF_REAL) c->changed++;
    else if (diff & ~(unsigned)AMISNAP_DIFF_UNREAD) c->metadata++;
    return c->opts->report(c->opts->user, was, is, diff);
}

int amisnap_compare_unread(amisnap_compare *c, const uint8_t *path, size_t len)
{
    int rc = removed_before(c, path, len);

    if (rc != AMISNAP_OK) return rc;
    amisnap_base_find(c->was, path, len);
    while (amisnap_base_next_below(c->was, path, len))
        ;
    if (is_in(path, len, c->opts->subtree, c->opts->subtree_len)) {
        c->seen++;
        c->unread++;
    }
    return c->was->error;
}

int amisnap_compare_finish(amisnap_compare *c)
{
    int rc = removed_before(c, NULL, 0);

    return rc == AMISNAP_OK ? amisnap_base_finish(c->was) : rc;
}

int amisnap_compare_data(const amisnap_entry_meta *was, uint8_t *buf, size_t cap,
                          int (*read)(void *user, void *buf, size_t want, size_t *got), void *user)
{
    amisnap_blake2s_ctx ctx;
    uint8_t hash[32];
    size_t i, got;
    int rc;

    for (i = 0; i < was->content_count; i++) {
        uint64_t left = was->content[i].size;

        amisnap_blake2s_init(&ctx, sizeof(hash));
        while (left > 0) {
            got = 0;
            rc = read(user, buf, left < cap ? (size_t)left : cap, &got);
            if (rc != AMISNAP_OK) return rc;
            if (got == 0) return 0; /* it got shorter */
            amisnap_blake2s_update(&ctx, buf, got);
            left -= got;
        }
        amisnap_blake2s_final(&ctx, hash);
        if (memcmp(hash, was->content[i].hash, sizeof(hash)) != 0) return 0;
    }
    got = 0;
    rc = read(user, buf, 1, &got);
    if (rc != AMISNAP_OK) return rc;
    return got == 0;
}
