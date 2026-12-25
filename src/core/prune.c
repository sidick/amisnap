/* prune.c -- see prune.h. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "manifest.h"
#include "prune.h"
#include "base.h"
#include "repo.h"
#include "repo_manifest.h"

#define SNAPID_KEY_LEN 32   /* "snapshots/" + 16 + ".mf" + NUL, generous */

/* OFS and FFS silently cut a file name at 30 characters, and list it back
 * that way: 120 bits of the hash, still unique. Nothing shorter can be an
 * object of ours. */
#define MIN_OBJECT_NAME 30
#define KEY_BYTES (MIN_OBJECT_NAME / 2)

/* The marked objects, each once however many snapshots refer to it: a hash
 * table of the part of the hash that every object's name has. */
typedef struct {
    uint8_t (*slots)[KEY_BYTES + 1]; /* the last byte is 1 if in use */
    size_t count, cap;               /* cap is a power of two, or 0 */
} hashset;

/* The slot that holds `key`, or the free one where it belongs. There is
 * always a free one. */
static uint8_t *hashset_slot(const hashset *hs, const uint8_t *key)
{
    size_t i = amisnap_get_be32(key) & (hs->cap - 1);

    while (hs->slots[i][KEY_BYTES] && memcmp(hs->slots[i], key, KEY_BYTES) != 0)
        i = (i + 1) & (hs->cap - 1);
    return hs->slots[i];
}

static int hashset_add(hashset *hs, const uint8_t hash[32])
{
    uint8_t *slot;

    if (hs->count >= hs->cap / 4 * 3) {
        hashset grown;
        size_t i;

        grown.cap = hs->cap ? hs->cap * 2 : 256;
        grown.count = hs->count;
        grown.slots = (uint8_t (*)[KEY_BYTES + 1])calloc(grown.cap, sizeof(*grown.slots));
        if (!grown.slots) return AMISNAP_ERR_NOMEM;
        for (i = 0; i < hs->cap; i++)
            if (hs->slots[i][KEY_BYTES])
                memcpy(hashset_slot(&grown, hs->slots[i]), hs->slots[i], sizeof(*hs->slots));
        free(hs->slots);
        *hs = grown;
    }
    slot = hashset_slot(hs, hash);
    if (!slot[KEY_BYTES]) {
        memcpy(slot, hash, KEY_BYTES);
        slot[KEY_BYTES] = 1;
        hs->count++;
    }
    return AMISNAP_OK;
}

/* May the sweep delete objects/<hh>/<name>? Only if it is an object name,
 * full or cut short, of no marked object. Anything else is not ours, or
 * not understood, and stays. */
static int is_garbage_object(const hashset *hs, const char *name)
{
    uint8_t key[KEY_BYTES];
    size_t len = strlen(name), i;

    if (len < MIN_OBJECT_NAME || len > 64)
        return 0;
    memset(key, 0, sizeof(key));
    for (i = 0; i < len; i++) {
        char c = name[i];
        int digit;

        if (c >= '0' && c <= '9') digit = c - '0';
        else if (c >= 'a' && c <= 'f') digit = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') digit = c - 'A' + 10; /* case-folding filesystem */
        else return 0;
        if (i < MIN_OBJECT_NAME)
            key[i / 2] = (uint8_t)(key[i / 2] << 4 | digit);
    }
    return hs->cap == 0 || !hashset_slot(hs, key)[KEY_BYTES];
}

/* --- mark: decode every surviving manifest, collect every E_CONTENT
 * hash it references. --- */

typedef struct {
    hashset *hs;
    int status;
} mark_ctx;

static int mark_on_entry(void *user, const amisnap_entry_meta *entry)
{
    mark_ctx *mc = (mark_ctx *)user;
    size_t i;

    for (i = 0; i < entry->content_count; i++) {
        int rc = hashset_add(mc->hs, entry->content[i].hash);
        if (rc != AMISNAP_OK) { mc->status = rc; return rc; }
    }
    return 0;
}

typedef struct {
    amisnap_backend *repo;
    const amisnap_repo_subkeys *subkeys;
    hashset *hs;
    size_t seen;   /* snapshots actually visited this mark pass */
    int status;
} mark_snap_ctx;

static void mark_snap_cb(void *user, const char *snapid)
{
    mark_snap_ctx *msc = (mark_snap_ctx *)user;
    amisnap_manifest_visitor v;
    mark_ctx mc;
    int rc;

    if (msc->status != AMISNAP_OK)
        return; /* already failed elsewhere in this pass -- stop doing work */

    msc->seen++;
    mc.hs = msc->hs;
    mc.status = AMISNAP_OK;
    memset(&v, 0, sizeof(v));
    v.user = &mc;
    v.on_entry = mark_on_entry;

    rc = amisnap_repo_manifest_visit(msc->repo, msc->subkeys, snapid, &v);
    if (rc != AMISNAP_OK) msc->status = rc;
}

/* --- sweep: objects/<hh>/<hex64> not in the mark set, then all of
 * tmp/ (nothing legitimately persists there between normally-completed
 * operations -- format.md's own commit protocol). --- */

typedef struct {
    amisnap_backend *repo;
    char bucket[3];
    const hashset *hs;
    amisnap_prune_result *result;
    int status;
} sweep_obj_ctx;

static void sweep_obj_cb(void *user, const char *name)
{
    sweep_obj_ctx *soc = (sweep_obj_ctx *)user;
    char key[AMISNAP_OBJECT_KEY_LEN];
    int rc;

    if (soc->status != AMISNAP_OK) return;
    if (!is_garbage_object(soc->hs, name)) return;

    snprintf(key, sizeof(key), "objects/%s/%s", soc->bucket, name);
    rc = amisnap_backend_remove(soc->repo, key);
    if (rc == AMISNAP_OK) soc->result->objects_deleted++;
    else if (rc != AMISNAP_ERR_NOT_FOUND) soc->status = rc;
}

typedef struct {
    amisnap_backend *repo;
    const hashset *hs;
    amisnap_prune_result *result;
    int status;
} sweep_bucket_ctx;

static void sweep_bucket_cb(void *user, const char *name)
{
    sweep_bucket_ctx *sbc = (sweep_bucket_ctx *)user;
    char prefix[16];
    sweep_obj_ctx soc;
    int rc;

    if (sbc->status != AMISNAP_OK) return;
    if (strlen(name) != 2) return; /* not a real fan-out bucket -- ignore, not an error */

    snprintf(prefix, sizeof(prefix), "objects/%s", name);

    soc.repo = sbc->repo;
    memcpy(soc.bucket, name, 2);
    soc.bucket[2] = '\0';
    soc.hs = sbc->hs;
    soc.result = sbc->result;
    soc.status = AMISNAP_OK;

    rc = amisnap_backend_list(sbc->repo, prefix, sweep_obj_cb, &soc);
    if (rc != AMISNAP_OK) { sbc->status = rc; return; }
    if (soc.status != AMISNAP_OK) sbc->status = soc.status;
}

typedef struct {
    amisnap_backend *repo;
    amisnap_prune_result *result;
    int status;
} sweep_tmp_ctx;

static void sweep_tmp_cb(void *user, const char *name)
{
    sweep_tmp_ctx *stc = (sweep_tmp_ctx *)user;
    char key[280]; /* "tmp/" + longest legal name (a snapid.mf or hex64) */
    int rc;

    if (stc->status != AMISNAP_OK) return;

    snprintf(key, sizeof(key), "tmp/%s", name);
    rc = amisnap_backend_remove(stc->repo, key);
    if (rc == AMISNAP_OK) stc->result->tmp_deleted++;
    else if (rc != AMISNAP_ERR_NOT_FOUND) stc->status = rc;
}

int amisnap_prune_execute(amisnap_backend *repo, const amisnap_repo_subkeys *subkeys,
                           const char *const *delete_snapids,
                           size_t delete_count, amisnap_prune_result *result)
{
    size_t i;
    int rc;
    hashset hs;
    mark_snap_ctx msc;
    sweep_bucket_ctx sbc;
    sweep_tmp_ctx stc;

    memset(result, 0, sizeof(*result));

    /* All of them first: a refusal deletes nothing. */
    for (i = 0; i < delete_count; i++) {
        char key[SNAPID_KEY_LEN + 2];
        snprintf(key, sizeof(key), "snapshots/%s.keep", delete_snapids[i]);
        rc = amisnap_backend_exists(repo, key);
        if (rc < 0) return rc;
        if (rc) return AMISNAP_ERR_PROTECTED;
    }

    /* Step 1 (format.md "Prune"): delete target manifests -- always
     * manifest-first, before anything below ever touches objects/. */
    for (i = 0; i < delete_count; i++) {
        char key[SNAPID_KEY_LEN];
        snprintf(key, sizeof(key), "snapshots/%s.mf", delete_snapids[i]);
        rc = amisnap_backend_remove(repo, key);
        if (rc == AMISNAP_OK) result->snapshots_deleted++;
        else if (rc != AMISNAP_ERR_NOT_FOUND) return rc;
    }

    /* Step 2: mark. */
    memset(&hs, 0, sizeof(hs));
    msc.repo = repo;
    msc.subkeys = subkeys;
    msc.hs = &hs;
    msc.seen = 0;
    msc.status = AMISNAP_OK;
    rc = amisnap_repo_list_snapshots(repo, mark_snap_cb, &msc);
    if (rc == AMISNAP_OK) rc = msc.status;
    if (rc != AMISNAP_OK) { free(hs.slots); return rc; }

    /* Refuse to sweep objects/ when the mark pass saw ZERO surviving
     * snapshots and this run deleted none of its own -- because in
     * that state the sweep below would delete every object in the
     * repository, and "no snapshots" is indistinguishable from a real
     * structural anomaly the backend can silently produce: the
     * directory backend maps a MISSING snapshots/ directory to an
     * empty listing (backend_dir.c's opendir ENOENT -> AMISNAP_OK),
     * so an accidentally-removed or half-copied snapshots/ (objects/
     * present, snapshots/ not) would otherwise trigger a
     * whole-repository wipe on one prune run -- a data-loss bug fatal
     * under principle 1. A LEGITIMATE "reclaim everything" always
     * deletes >= 1 snapshot in step 1 above (KEEP_LAST=0, or SNAPID=
     * the last one), so snapshots_deleted > 0 there distinguishes it;
     * only the anomaly reaches here with both counts zero. (Garbage-
     * collecting orphaned objects from an already-empty repo is the
     * one legitimate case this refuses -- an acceptable safe-side
     * trade, and rare, since a normal run never leaves a repo with
     * objects but no snapshots.) */
    if (msc.seen == 0 && result->snapshots_deleted == 0) {
        free(hs.slots);
        return AMISNAP_ERR_MISSING_FIELD;
    }

    /* Step 3: sweep -- objects/ first, then tmp/ (order between these
     * two doesn't matter for correctness, only manifests-before-
     * objects does; tmp/ never appears in the mark set at all). */
    sbc.repo = repo;
    sbc.hs = &hs;
    sbc.result = result;
    sbc.status = AMISNAP_OK;
    rc = amisnap_backend_list(repo, "objects", sweep_bucket_cb, &sbc);
    free(hs.slots);
    if (rc == AMISNAP_OK) rc = sbc.status;
    if (rc != AMISNAP_OK) return rc;

    stc.repo = repo;
    stc.result = result;
    stc.status = AMISNAP_OK;
    rc = amisnap_backend_list(repo, "tmp", sweep_tmp_cb, &stc);
    if (rc == AMISNAP_OK) rc = stc.status;
    return rc;
}

typedef struct {
    uint8_t *root; /* owned */
    size_t root_len;
    size_t seen;
} source_group;

typedef struct {
    uint8_t *data;
    size_t len;
} root_copy;

static int copy_first_root(void *user, const amisnap_volume_meta *vol)
{
    root_copy *r = (root_copy *)user;

    if (r->data) return 0;
    r->data = (uint8_t *)malloc(vol->vol_root_len + 1);
    if (!r->data) return AMISNAP_ERR_NOMEM;
    memcpy(r->data, vol->vol_root, vol->vol_root_len);
    r->len = vol->vol_root_len;
    return 0;
}

typedef struct {
    const char (*ids)[17];
    size_t count;
    unsigned char *flags;
} keep_ctx;

static void note_keep(void *user, const char *name)
{
    keep_ctx *kc = (keep_ctx *)user;
    size_t i;

    if (strlen(name) != 21 || strcmp(name + 16, ".keep") != 0) return;
    for (i = 0; i < kc->count; i++)
        if (memcmp(kc->ids[i], name, 16) == 0) kc->flags[i] = AMISNAP_PRUNE_PROTECTED;
}

int amisnap_prune_list_protected(amisnap_backend *repo, const char (*ids)[17], size_t count,
                                  unsigned char *flags)
{
    keep_ctx kc;

    memset(flags, 0, count);
    kc.ids = ids;
    kc.count = count;
    kc.flags = flags;
    return amisnap_backend_list(repo, "snapshots", note_keep, &kc);
}

int amisnap_prune_protect(amisnap_backend *repo, const char *snapid, int protect)
{
    static const char text[] = "protected\n"; /* for whoever looks: it has no meaning */
    char key[SNAPID_KEY_LEN + 2];
    int rc;

    if (strlen(snapid) != 16 || strspn(snapid, "0123456789abcdef") != 16) return AMISNAP_ERR_MALFORMED;

    if (protect) {
        snprintf(key, sizeof(key), "snapshots/%s.mf", snapid);
        rc = amisnap_backend_exists(repo, key);
        if (rc < 0) return rc;
        if (!rc) return AMISNAP_ERR_NOT_FOUND;
    }
    snprintf(key, sizeof(key), "snapshots/%s.keep", snapid);
    rc = amisnap_backend_exists(repo, key);
    if (rc < 0) return rc;
    if ((rc != 0) == (protect != 0)) return 0;
    rc = protect ? amisnap_backend_put(repo, key, text, sizeof(text) - 1) : amisnap_backend_remove(repo, key);
    return rc == AMISNAP_OK ? 1 : rc;
}

int amisnap_prune_keep_last(amisnap_backend *repo, const amisnap_repo_subkeys *subkeys,
                             const char (*ids)[17], size_t count, size_t keep,
                             unsigned char *del, size_t *bad)
{
    source_group *groups = NULL;
    size_t ngroups = 0, i, g;
    int rc;

    *bad = count;
    rc = amisnap_prune_list_protected(repo, ids, count, del);
    if (rc == AMISNAP_OK && keep >= count) return AMISNAP_OK;
    if (rc != AMISNAP_OK) return rc;

    for (i = count; i-- > 0; ) { /* newest first */
        root_copy root;
        amisnap_manifest_visitor v;

        if (del[i] == AMISNAP_PRUNE_PROTECTED) continue; /* and doesn't count */
        if (keep == 0) {
            del[i] = AMISNAP_PRUNE_DELETE;
            continue;
        }

        memset(&root, 0, sizeof(root));
        memset(&v, 0, sizeof(v));
        v.user = &root;
        v.on_volume = copy_first_root;
        /* All of it, to be sure of a manifest that decides what is deleted. */
        rc = amisnap_repo_manifest_visit(repo, subkeys, ids[i], &v);
        if (rc == AMISNAP_OK && !root.data) rc = AMISNAP_ERR_NOT_FOUND;
        if (rc != AMISNAP_OK) { free(root.data); *bad = i; break; }

        for (g = 0; g < ngroups; g++)
            if (amisnap_same_source(groups[g].root, groups[g].root_len, root.data, root.len))
                break;
        if (g == ngroups) {
            source_group *grown = (source_group *)realloc(groups, (ngroups + 1) * sizeof(*grown));

            if (!grown) {
                free(root.data);
                rc = AMISNAP_ERR_NOMEM;
                break;
            }
            groups = grown;
            groups[g].root = root.data;
            groups[g].root_len = root.len;
            groups[g].seen = 0;
            ngroups++;
        } else {
            free(root.data);
        }
        if (++groups[g].seen > keep)
            del[i] = AMISNAP_PRUNE_DELETE;
    }

    for (g = 0; g < ngroups; g++) free(groups[g].root);
    free(groups);
    return rc;
}
