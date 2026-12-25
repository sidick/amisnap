/* listsort.c -- see listsort.h. */
#include <stddef.h>

#include "listsort.h"

typedef struct node {
    struct node *next;
} node;

static node *merge(node *a, node *b, int (*cmp)(const void *, const void *))
{
    node head, *tail = &head;

    while (a && b) {
        if (cmp(a, b) <= 0) { tail->next = a; a = a->next; } /* <= keeps it stable */
        else                { tail->next = b; b = b->next; }
        tail = tail->next;
    }
    tail->next = a ? a : b;
    return head.next;
}

void *amisnap_list_sort(void *head, int (*cmp)(const void *a, const void *b))
{
    node *bins[32] = { NULL }; /* bins[i] is empty or a sorted run of 2^i nodes */
    node *n = (node *)head, *result = NULL;
    size_t i;

    while (n) {
        node *run = n;

        n = n->next;
        run->next = NULL;
        for (i = 0; i < 31 && bins[i]; i++) { /* earlier nodes first, for stability */
            run = merge(bins[i], run, cmp);
            bins[i] = NULL;
        }
        bins[i] = bins[i] ? merge(bins[i], run, cmp) : run;
    }
    for (i = 0; i < 32; i++)
        if (bins[i])
            result = merge(bins[i], result, cmp);
    return result;
}
