/* plan.c -- see plan.h. */
#include <string.h>

#include "base.h" /* AMISNAP_FIBF_ARCHIVE */
#include "plan.h"

void amisnap_plan_init(amisnap_plan *p, uint32_t block_size, size_t name_max)
{
    uint32_t physical = 512;

    memset(p, 0, sizeof(*p));
    p->block_size = block_size;
    p->name_max = name_max;
    while (physical < block_size) physical *= 2; /* OFS: 488 of 512 */
    p->refs = physical / 4 - 56;
    p->net = block_size ? 4 : 0; /* the drawer files are written in first, the journal, and one
                                    * that can't be used: tried on a disk filled to the last */
    p->peak = p->net;
}

static int64_t file_cost(const amisnap_plan *p, uint64_t size)
{
    uint64_t data;

    if (!p->block_size) return (int64_t)size;
    data = (size + p->block_size - 1) / p->block_size;
    return (int64_t)(data + 1 + (data ? (data - 1) / p->refs : 0));
}

static void take(amisnap_plan *p, int64_t n)
{
    p->net += n;
    if (p->net > p->peak) p->peak = p->net;
}

void amisnap_plan_add_dir(amisnap_plan *p)
{
    p->new_dirs++;
    take(p, p->block_size ? 1 : 0);
}

unsigned amisnap_plan_diff(const amisnap_entry_meta *e, const amisnap_plan_old *old)
{
    size_t comment_len = e->has_comment ? e->comment_len : 0;
    unsigned diff = 0;

    if (e->type == AMISNAP_ETYPE_FILE && e->size != old->size) diff |= AMISNAP_DIFF_SIZE;
    if (e->date_days != old->date_days || e->date_mins != old->date_mins || e->date_ticks != old->date_ticks)
        diff |= AMISNAP_DIFF_DATE;
    if ((e->prot ^ old->prot) & ~(uint32_t)AMISNAP_FIBF_ARCHIVE) diff |= AMISNAP_DIFF_PROT;
    if (comment_len != old->comment_len ||
        (comment_len && memcmp(e->comment, old->comment, comment_len) != 0))
        diff |= AMISNAP_DIFF_COMMENT;
    return diff;
}

amisnap_plan_step amisnap_plan_add(amisnap_plan *p, const amisnap_entry_meta *entry,
                                    const amisnap_plan_old *old)
{
    amisnap_plan_step step;
    int is_dir = entry->type == AMISNAP_ETYPE_DIR;
    size_t i = entry->path_len;

    memset(&step, 0, sizeof(step));
    while (i > 0 && entry->path[i - 1] != '/') i--;
    step.name_cut = p->name_max && entry->path_len - i > p->name_max;
    if (step.name_cut) p->names_cut++;
    /* On a resumed run the list and the drawers may be there already. */
    if (p->keep_old && !p->skip_same) p->list_bytes += 63 + entry->path_len;

    if (!is_dir && entry->type != AMISNAP_ETYPE_FILE) {
        step.action = AMISNAP_PLAN_LINK;
        p->links++;
        /* What it replaces may be a link: then nothing much gets free. */
        if (!old->present || p->keep_old) take(p, p->block_size ? 1 : 0);
        return step;
    }

    if (is_dir) p->dirs++;
    else p->files++;

    if (old->present && !old->is_dir != !is_dir) {
        step.action = AMISNAP_PLAN_BLOCKED;
        p->blocked++;
        return step;
    }
    if (old->present) {
        step.diff = amisnap_plan_diff(entry, old);
        step.action = step.diff ? AMISNAP_PLAN_CHANGE : AMISNAP_PLAN_SAME;
    }
    if (is_dir) {
        if (!old->present) amisnap_plan_add_dir(p);
        return step;
    }

    p->bytes += entry->size;
    if (old->present && !step.diff && p->skip_same) {
        p->same_files++;
        return step;
    }
    take(p, file_cost(p, entry->size));
    if (!old->present) p->new_files++;
    else {
        if (!p->keep_old) p->net -= file_cost(p, old->size);
        if (step.diff) p->changed_files++;
        else p->same_files++;
    }
    return step;
}

uint64_t amisnap_plan_need(const amisnap_plan *p)
{
    int64_t peak = p->peak;

    /* The list, and the drawers it and what is replaced are in. */
    if (p->list_bytes) peak += file_cost(p, p->list_bytes) + (p->block_size ? 1 : 0);
    if (peak <= 0) return 0;
    return (uint64_t)peak * (p->block_size ? p->block_size : 1);
}
