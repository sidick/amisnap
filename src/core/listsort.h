/* listsort.h -- stable merge sort for a singly linked list, in place and
 * without recursion: the Amiga build runs on a fixed 32KB stack, and the
 * depth of libnix's qsort() is not documented. */
#ifndef AMISNAP_LISTSORT_H
#define AMISNAP_LISTSORT_H

/* The first member of each node must be its `next` pointer (true of
 * dos.library's struct ExAllData). `cmp` works like qsort()'s, on two
 * nodes. Returns the new head. */
void *amisnap_list_sort(void *head, int (*cmp)(const void *a, const void *b));

#endif /* AMISNAP_LISTSORT_H */
