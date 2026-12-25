/* extras.c -- see extras.h. */
#include <stdlib.h>
#include <string.h>

#include "extras.h"
#include "tlv.h"

/* Every AmigaOS filesystem takes at least this. */
#define NAME_SURE 30

void amisnap_extras_init(amisnap_extras *x, size_t name_max)
{
    memset(x, 0, sizeof(*x));
    x->name_cut = name_max ? name_max : NAME_SURE;
    x->cut_known = name_max != 0;
}

void amisnap_extras_free(amisnap_extras *x)
{
    size_t i;

    for (i = 0; i < x->count; i++) free(x->list[i]);
    free(x->list);
    free(x->buckets);
    x->list = x->buckets = NULL;
    x->count = x->cap = x->bucket_count = 0;
}

/* Latin 1, as the international filesystems do it. The others tell more
 * names apart: then something is kept that need not be. */
static uint8_t fold(uint8_t c)
{
    return (c >= 'a' && c <= 'z') || (c >= 0xE0 && c <= 0xFE && c != 0xF7) ? (uint8_t)(c - 32) : c;
}

/* The next character of `path` as the filesystem may see it, 0 at the end. */
static uint8_t next_char(const uint8_t *path, size_t len, size_t *pos, size_t *in_name, size_t cut)
{
    while (*pos < len) {
        uint8_t c = path[(*pos)++];

        if (c == '/') *in_name = 0;
        else if ((*in_name)++ >= cut) continue;
        return fold(c);
    }
    return 0;
}

static uint32_t hash_of(const uint8_t *path, size_t len, size_t cut)
{
    uint32_t h = 2166136261u;
    size_t pos = 0, in_name = 0;
    uint8_t c;

    while ((c = next_char(path, len, &pos, &in_name, cut)) != 0) h = (h ^ c) * 16777619u;
    return h;
}

/* Is `a` the same as `b`, or with `below` something in it? */
static int alike(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen, size_t cut, int below)
{
    size_t apos = 0, bpos = 0, ain = 0, bin = 0;

    for (;;) {
        uint8_t ca = next_char(a, alen, &apos, &ain, cut), cb = next_char(b, blen, &bpos, &bin, cut);

        if (cb == 0) return ca == 0 || (below && (ca == '/' || blen == 0));
        if (ca != cb) return 0;
    }
}

static int is_snapshot(const char *path, size_t len)
{
    static const char dir[] = "snapshots/";
    size_t i;

    if (len < 29 || (len > 29 && path[len - 30] != '/')) return 0;
    path += len - 29;
    for (i = 0; i < 10; i++)
        if (fold((uint8_t)path[i]) != fold((uint8_t)dir[i])) return 0;
    for (; i < 26; i++) {
        uint8_t c = fold((uint8_t)path[i]);
        if (!(c >= '0' && c <= '9') && !(c >= 'A' && c <= 'F')) return 0;
    }
    return path[26] == '.' && fold((uint8_t)path[27]) == 'M' && fold((uint8_t)path[28]) == 'F';
}

int amisnap_extras_add(amisnap_extras *x, const amisnap_entry_meta *entry)
{
    amisnap_extra *e;

    if (x->count == x->cap) {
        size_t cap = x->cap ? x->cap * 2 : 64;
        amisnap_extra **grown = (amisnap_extra **)realloc(x->list, cap * sizeof(*grown));

        if (!grown) return AMISNAP_ERR_NOMEM;
        x->list = grown;
        x->cap = cap;
    }
    e = (amisnap_extra *)calloc(1, sizeof(*e) + entry->path_len);
    if (!e) return AMISNAP_ERR_NOMEM;
    e->type = entry->type;
    e->size = entry->type == AMISNAP_ETYPE_FILE ? entry->size : 0;
    e->date_days = entry->date_days;
    e->date_mins = entry->date_mins;
    e->date_ticks = entry->date_ticks;
    e->path_len = entry->path_len;
    memcpy(e->path, entry->path, entry->path_len);
    e->hash = hash_of(entry->path, entry->path_len, x->name_cut);
    if (is_snapshot(e->path, e->path_len)) x->has_repo = 1;
    x->list[x->count++] = e;
    free(x->buckets); /* made again when needed */
    x->buckets = NULL;
    return AMISNAP_OK;
}

static int index_all(amisnap_extras *x)
{
    size_t n = 64, i;

    if (x->buckets || x->count == 0) return AMISNAP_OK;
    while (n < x->count) n *= 2;
    x->buckets = (amisnap_extra **)calloc(n, sizeof(*x->buckets));
    if (!x->buckets) return AMISNAP_ERR_NOMEM;
    x->bucket_count = n;
    for (i = 0; i < x->count; i++) {
        amisnap_extra **b = &x->buckets[x->list[i]->hash & (n - 1)];

        x->list[i]->next = *b;
        *b = x->list[i];
    }
    return AMISNAP_OK;
}

static void spare(amisnap_extras *x, const uint8_t *path, size_t len)
{
    uint32_t h = hash_of(path, len, x->name_cut);
    amisnap_extra *e;

    for (e = x->buckets[h & (x->bucket_count - 1)]; e; e = e->next) {
        const uint8_t *p = (const uint8_t *)e->path;

        if (e->hash != h || e->fate == AMISNAP_EXTRA_SAME || !alike(p, e->path_len, path, len, x->name_cut, 0))
            continue;
        /* Only alike up to a guess at the longest name: leave it, but say so. */
        e->fate = x->cut_known || alike(p, e->path_len, path, len, (size_t)-1, 0) ? AMISNAP_EXTRA_SAME
                                                                                  : AMISNAP_EXTRA_KEEP;
    }
}

/* What is kept keeps the directories around it. */
static void keep_parents(amisnap_extras *x, const char *path, size_t len)
{
    for (;;) {
        amisnap_extra *e;
        uint32_t h;

        while (len > 0 && path[len - 1] != '/') len--;
        if (len == 0) return;
        len--;
        h = hash_of((const uint8_t *)path, len, x->name_cut);
        for (e = x->buckets[h & (x->bucket_count - 1)]; e; e = e->next)
            if (e->fate == AMISNAP_EXTRA_DELETE && e->path_len == len && memcmp(e->path, path, len) == 0)
                e->fate = AMISNAP_EXTRA_KEEP;
    }
}

int amisnap_extras_spare(amisnap_extras *x, const uint8_t *path, size_t len)
{
    int rc = index_all(x);

    if (rc != AMISNAP_OK || x->count == 0) return rc;
    spare(x, path, len);
    /* A restored path's own directories are restored paths as well. */
    return AMISNAP_OK;
}

void amisnap_extras_spare_below(amisnap_extras *x, const uint8_t *path, size_t len)
{
    size_t i;

    for (i = 0; i < x->count; i++) {
        amisnap_extra *e = x->list[i];

        if (e->fate != AMISNAP_EXTRA_DELETE ||
            !alike((const uint8_t *)e->path, e->path_len, path, len, x->name_cut, 1))
            continue;
        e->fate = AMISNAP_EXTRA_KEEP;
        if (index_all(x) == AMISNAP_OK) keep_parents(x, e->path, e->path_len);
    }
}
