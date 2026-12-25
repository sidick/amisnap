/* test_listsort.c -- amisnap_list_sort() and amisnap_path_cmp(). */
#include <stdlib.h>
#include <string.h>

#include "listsort.h"
#include "meta.h"
#include "test.h"

typedef struct item {
    struct item *next;
    int key, seq;
} item;

static int item_cmp(const void *a, const void *b)
{
    return ((const item *)a)->key - ((const item *)b)->key;
}

static int sorts_ok(int n, int keys)
{
    item *items = (item *)calloc((size_t)n + 1, sizeof(*items)), *it;
    unsigned r = 12345;
    int i, seen = 0, ok = 1;

    for (i = 0; i < n; i++) {
        r = r * 1103515245u + 12345u;
        items[i].key = keys > 0 ? (int)((r >> 16) % (unsigned)keys) : keys * i; /* or descending */
        items[i].seq = i;
        items[i].next = i + 1 < n ? &items[i + 1] : NULL;
    }
    for (it = (item *)amisnap_list_sort(n ? items : NULL, item_cmp); it; it = it->next) {
        seen++;
        if (it->next && (it->key > it->next->key ||
                         (it->key == it->next->key && it->seq > it->next->seq)))
            ok = 0;
    }
    free(items);
    return ok && seen == n;
}

static int cmp(const char *a, const char *b)
{
    int c = amisnap_path_cmp((const uint8_t *)a, strlen(a), (const uint8_t *)b, strlen(b));
    int d = amisnap_path_cmp((const uint8_t *)b, strlen(b), (const uint8_t *)a, strlen(a));
    return (c > 0) - (c < 0) == (d < 0) - (d > 0) ? c : 999; /* must be symmetric */
}

void run_listsort_tests(void)
{
    /* tree order: a directory, then all it holds, then its next sibling */
    static const char *const order[] = {
        "", "A", "Sub", "Sub/a", "Sub/a/z", "Sub/a b", "Sub/b", "Sub\x01", "Sub-2", "Sub-2/x",
        "Sub.info", "Sub2", "a", "\xE9t\xE9"
    };
    size_t i;

    TEST_CHECK(sorts_ok(0, 1) && sorts_ok(1, 1) && sorts_ok(2, 1) && sorts_ok(3, 100));
    TEST_CHECK(sorts_ok(1000, 7) && sorts_ok(10000, 1000000));
    TEST_CHECK(sorts_ok(4097, -1));

    for (i = 0; i + 1 < sizeof(order) / sizeof(order[0]); i++)
        TEST_CHECK(cmp(order[i], order[i + 1]) < 0);
    TEST_CHECK(cmp("Sub/a", "Sub/a") == 0);
}
