/* test_httpget.c -- httpget.c against servers that treat Range differently. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "httpget.h"
#include "test.h"

#define CHUNK AMISNAP_HTTPGET_CHUNK

enum { RANGES, NO_TOTAL, IGNORES, WRONG_START, GROWS, UNFRAMED };

typedef struct {
    int kind, requests;
    size_t size;
} server;

static unsigned char byte_at(size_t i) { return (unsigned char)(i * 31 + i / 257); }

static int serve(void *ctx, const char *key, const char *range, amisnap_http_response *resp)
{
    server *s = (server *)ctx;
    unsigned long first, last;
    size_t size = s->size, i, n;
    char hdr[200];
    unsigned char *body;
    int done = 0, rc, len;

    TEST_CHECK(strcmp(key, "k") == 0);
    TEST_CHECK(sscanf(range, "bytes=%lu-%lu", &first, &last) == 2 && last - first + 1 == CHUNK);
    if (s->kind == GROWS) size += (size_t)s->requests;
    s->requests++;
    amisnap_http_response_init(resp);
    if (s->kind == IGNORES || s->kind == UNFRAMED) {
        first = 0;
        n = size;
        len = s->kind == UNFRAMED ? sprintf(hdr, "HTTP/1.1 200 OK\r\n\r\n")
                                  : sprintf(hdr, "HTTP/1.1 200 OK\r\nContent-Length: %lu\r\n\r\n",
                                            (unsigned long)n);
        if (s->kind == UNFRAMED) n = 0;
    } else if (first >= size) {
        n = 0;
        len = sprintf(hdr, "HTTP/1.1 416 No\r\nContent-Length: 0\r\n\r\n");
    } else {
        char total[24] = "*";

        if (last >= size) last = size - 1;
        n = last - first + 1;
        if (s->kind != NO_TOTAL) sprintf(total, "%lu", (unsigned long)size);
        len = sprintf(hdr, "HTTP/1.1 206 Partial\r\nContent-Range: bytes %lu-%lu/%s\r\n"
                           "Content-Length: %lu\r\n\r\n",
                      first + (s->kind == WRONG_START), last + (s->kind == WRONG_START), total,
                      (unsigned long)n);
    }
    rc = amisnap_http_response_feed(resp, hdr, (size_t)len, &done);
    body = (unsigned char *)malloc(n + 1);
    for (i = 0; i < n; i++) body[i] = byte_at(first + i);
    if (rc == AMISNAP_OK && n > 0) rc = amisnap_http_response_feed(resp, body, n, &done);
    free(body);
    TEST_CHECK(rc == AMISNAP_OK && done);
    return rc;
}

/* Reads it all, `step` bytes at a time. Returns the size, or an error. */
static long read_all(int kind, size_t size, size_t step, int *requests)
{
    server s;
    void *h;
    unsigned char *buf = (unsigned char *)malloc(step);
    size_t got, off = 0, i;
    int rc;

    s.kind = kind;
    s.requests = 0;
    s.size = size;
    rc = amisnap_httpget_begin(serve, &s, "k", &h);
    if (rc == AMISNAP_OK) {
        do {
            rc = amisnap_httpget_read(h, buf, step, &got);
            for (i = 0; rc == AMISNAP_OK && i < got; i++)
                if (buf[i] != byte_at(off + i)) rc = -999;
            off += got;
        } while (rc == AMISNAP_OK && got == step);
        amisnap_httpget_end(h);
    }
    free(buf);
    *requests = s.requests;
    return rc == AMISNAP_OK ? (long)off : (long)rc;
}

void run_httpget_tests(void)
{
    static const size_t sizes[] = { 0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK, 3 * CHUNK + 5 };
    size_t i;
    int n;

    for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        size_t size = sizes[i];

        TEST_CHECK(read_all(RANGES, size, 1000, &n) == (long)size);
        TEST_CHECK(n == (int)(size ? (size + CHUNK - 1) / CHUNK : 1)); /* no request too many */
        TEST_CHECK(read_all(RANGES, size, CHUNK + 77, &n) == (long)size);
        TEST_CHECK(read_all(NO_TOTAL, size, 999, &n) == (long)size);
        TEST_CHECK(read_all(IGNORES, size, 999, &n) == (long)size && n == 1);
    }
    TEST_CHECK(read_all(WRONG_START, 10, 999, &n) == AMISNAP_ERR_MALFORMED);
    TEST_CHECK(read_all(GROWS, 3 * CHUNK, 999, &n) == AMISNAP_ERR_MALFORMED);
    TEST_CHECK(read_all(UNFRAMED, 10, 999, &n) == AMISNAP_ERR_IO);
}
