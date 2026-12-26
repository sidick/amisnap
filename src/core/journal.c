/* journal.c -- see journal.h. */
#include <stdlib.h>
#include <string.h>

#include "journal.h"

static const char head[] = "AmiSnap unfinished restore 1\nSNAPID ";
static const char del[] = "DELETE\n";
static const char keep[] = "KEEPOLD\n";
static const char sub[] = "SUBTREE ";
static const char tail[] = "\nEND\n";

#define LEN(s) (sizeof(s) - 1)

int amisnap_journal_encode(const amisnap_journal *j, amisnap_buf *out)
{
    int rc;

    amisnap_buf_init(out);
    rc = amisnap_buf_bytes(out, head, LEN(head));
    if (rc == AMISNAP_OK) rc = amisnap_buf_bytes(out, j->snapid, 16);
    if (rc == AMISNAP_OK) rc = amisnap_buf_bytes(out, "\n", 1);
    if (rc == AMISNAP_OK && j->with_delete) rc = amisnap_buf_bytes(out, del, LEN(del));
    if (rc == AMISNAP_OK && j->keep_old) rc = amisnap_buf_bytes(out, keep, LEN(keep));
    /* Last, so that a path may hold anything. */
    if (rc == AMISNAP_OK && j->subtree) rc = amisnap_buf_bytes(out, sub, LEN(sub));
    if (rc == AMISNAP_OK && j->subtree) rc = amisnap_buf_bytes(out, j->subtree, strlen(j->subtree));
    if (rc == AMISNAP_OK) rc = j->subtree ? amisnap_buf_bytes(out, tail, LEN(tail))
                                          : amisnap_buf_bytes(out, tail + 1, LEN(tail) - 1);
    if (rc != AMISNAP_OK) amisnap_buf_free(out);
    return rc;
}

static int take(const uint8_t **p, size_t *len, const char *text, size_t n)
{
    if (*len < n || memcmp(*p, text, n) != 0) return 0;
    *p += n;
    *len -= n;
    return 1;
}

int amisnap_journal_decode(const uint8_t *data, size_t len, amisnap_journal *out)
{
    size_t i;

    memset(out, 0, sizeof(*out));
    if (!take(&data, &len, head, LEN(head)) || len < 17) return AMISNAP_ERR_MALFORMED;
    for (i = 0; i < 16; i++) {
        if (!(data[i] >= '0' && data[i] <= '9') && !(data[i] >= 'a' && data[i] <= 'f'))
            return AMISNAP_ERR_MALFORMED;
        out->snapid[i] = (char)data[i];
    }
    if (data[16] != '\n') return AMISNAP_ERR_MALFORMED;
    data += 17;
    len -= 17;
    out->with_delete = take(&data, &len, del, LEN(del));
    out->keep_old = take(&data, &len, keep, LEN(keep));
    if (take(&data, &len, sub, LEN(sub))) {
        if (len < LEN(tail) || memcmp(data + len - LEN(tail), tail, LEN(tail)) != 0) return AMISNAP_ERR_MALFORMED;
        len -= LEN(tail);
        if (memchr(data, '\0', len)) return AMISNAP_ERR_MALFORMED;
        out->subtree = (char *)malloc(len + 1);
        if (!out->subtree) return AMISNAP_ERR_NOMEM;
        memcpy(out->subtree, data, len);
        out->subtree[len] = '\0';
        return AMISNAP_OK;
    }
    return len == LEN(tail) - 1 && memcmp(data, tail + 1, len) == 0 ? AMISNAP_OK : AMISNAP_ERR_MALFORMED;
}

void amisnap_journal_free(amisnap_journal *j)
{
    free(j->subtree);
    j->subtree = NULL;
}

int amisnap_journal_same(const amisnap_journal *a, const amisnap_journal *b)
{
    return strcmp(a->snapid, b->snapid) == 0 && !a->with_delete == !b->with_delete &&
           !a->keep_old == !b->keep_old &&
           strcmp(a->subtree ? a->subtree : "", b->subtree ? b->subtree : "") == 0;
}

int amisnap_journal_is_staging(const char *path, size_t len)
{
    static const char name[] = AMISNAP_RESTORE_STAGING;
    size_t i;

    if (len < LEN(name) || (len > LEN(name) && path[LEN(name)] != '/')) return 0;
    for (i = 0; i < LEN(name); i++) {
        char c = path[i] >= 'A' && path[i] <= 'Z' ? (char)(path[i] + 32) : path[i];
        if (c != name[i]) return 0;
    }
    return 1;
}
