/* httpget.c -- see httpget.h. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "httpget.h"

typedef struct {
    amisnap_httpget_fetch fetch;
    void *ctx;
    char *key;
    amisnap_buf data;    /* the last response's body */
    size_t pos;          /* consumed from `data` */
    unsigned long next;  /* offset in the object of the byte after `data` */
    unsigned long total; /* the object's size, once `have_total` */
    int have_total, eof;
} httpget;

static int parse_num(const char **p, const char *end, unsigned long *out)
{
    const char *start = *p;
    unsigned long v = 0;

    while (*p < end && **p >= '0' && **p <= '9') {
        unsigned long d = (unsigned long)(**p - '0');
        if (v > (~0UL - d) / 10) return 0;
        v = v * 10 + d;
        (*p)++;
    }
    *out = v;
    return *p > start;
}

/* "bytes FIRST-LAST/TOTAL", TOTAL possibly "*" (RFC 7233 4.2). The range
 * must be the one asked for: anything else would splice the object wrongly. */
static int check_content_range(httpget *h, const amisnap_http_response *resp)
{
    const amisnap_http_parsed_header *hd = amisnap_http_response_header(resp, "Content-Range");
    unsigned long first, last, total;
    const char *p, *end;

    if (!hd || hd->value_len < 6 || memcmp(hd->value, "bytes ", 6) != 0)
        return AMISNAP_ERR_MALFORMED;
    p = hd->value + 6;
    end = hd->value + hd->value_len;
    if (!parse_num(&p, end, &first) || p == end || *p++ != '-' ||
        !parse_num(&p, end, &last) || p == end || *p++ != '/')
        return AMISNAP_ERR_MALFORMED;
    if (first != h->next || last < first || resp->body.len != last - first + 1 ||
        resp->body.len > AMISNAP_HTTPGET_CHUNK)
        return AMISNAP_ERR_MALFORMED;
    if (p < end && *p == '*') {
        h->eof = resp->body.len < AMISNAP_HTTPGET_CHUNK;
        return AMISNAP_OK;
    }
    if (!parse_num(&p, end, &total) || total <= last || (h->have_total && total != h->total))
        return AMISNAP_ERR_MALFORMED;
    h->total = total;
    h->have_total = 1;
    h->eof = last + 1 == total;
    return AMISNAP_OK;
}

static int fetch_next(httpget *h)
{
    amisnap_http_response resp;
    char range[64];
    int rc;

    snprintf(range, sizeof(range), "bytes=%lu-%lu", h->next, h->next + AMISNAP_HTTPGET_CHUNK - 1);
    rc = h->fetch(h->ctx, h->key, range, &resp);
    if (rc != AMISNAP_OK) return rc;

    amisnap_buf_free(&h->data);
    amisnap_buf_init(&h->data);
    h->pos = 0;
    if (resp.status_code == 404) {
        rc = AMISNAP_ERR_NOT_FOUND;
    } else if (resp.status_code == 416) {
        /* Nothing from here on: an empty object, or one whose size the
         * server never gave that ends on a chunk boundary. */
        h->eof = 1;
    } else if (resp.status_code / 100 != 2 || resp.body_unframed) {
        rc = AMISNAP_ERR_IO;
    } else {
        if (resp.status_code == 206) {
            rc = check_content_range(h, &resp);
        } else {
            /* The server ignores Range (it may) and sent everything. */
            if (resp.body.len < h->next) rc = AMISNAP_ERR_MALFORMED;
            h->pos = (size_t)h->next;
            h->eof = 1;
        }
        if (rc == AMISNAP_OK) {
            h->next += resp.body.len;
            h->data = resp.body;
            amisnap_buf_init(&resp.body);
        }
    }
    amisnap_http_response_free(&resp);
    return rc;
}

int amisnap_httpget_begin(amisnap_httpget_fetch fetch, void *ctx, const char *key,
                           void **handle_out)
{
    httpget *h = (httpget *)calloc(1, sizeof(*h));
    int rc;

    if (!h) return AMISNAP_ERR_NOMEM;
    h->fetch = fetch;
    h->ctx = ctx;
    amisnap_buf_init(&h->data);
    h->key = (char *)malloc(strlen(key) + 1);
    if (!h->key) {
        amisnap_httpget_end(h);
        return AMISNAP_ERR_NOMEM;
    }
    strcpy(h->key, key);
    rc = fetch_next(h); /* now, so that a missing object is reported here */
    if (rc != AMISNAP_OK) {
        amisnap_httpget_end(h);
        return rc;
    }
    *handle_out = h;
    return AMISNAP_OK;
}

int amisnap_httpget_read(void *handle, void *dst, size_t want, size_t *got)
{
    httpget *h = (httpget *)handle;

    *got = 0;
    while (*got < want) {
        size_t n = h->data.len - h->pos;

        if (n == 0) {
            int rc;

            if (h->eof) break;
            rc = fetch_next(h);
            if (rc != AMISNAP_OK) return rc;
            continue;
        }
        if (n > want - *got) n = want - *got;
        memcpy((char *)dst + *got, h->data.data + h->pos, n);
        h->pos += n;
        *got += n;
    }
    return AMISNAP_OK;
}

void amisnap_httpget_end(void *handle)
{
    httpget *h = (httpget *)handle;

    if (!h) return;
    amisnap_buf_free(&h->data);
    free(h->key);
    free(h);
}
