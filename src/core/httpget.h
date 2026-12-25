/* httpget.h -- backend.h's streaming get for the HTTP backends, one Range
 * request at a time. Between requests nothing is held open: a reader may
 * leave a long gap (SNAPSHOT uploads files between two reads of its base
 * manifest), longer than a server keeps an idle connection. */
#ifndef AMISNAP_HTTPGET_H
#define AMISNAP_HTTPGET_H

#include <stddef.h>

#include "http.h"

#define AMISNAP_HTTPGET_CHUNK (64u * 1024u)

/* Performs one GET of `key`. `range` is the Range header's value. */
typedef int (*amisnap_httpget_fetch)(void *ctx, const char *key, const char *range,
                                      amisnap_http_response *resp);

int amisnap_httpget_begin(amisnap_httpget_fetch fetch, void *ctx, const char *key,
                           void **handle_out);
int amisnap_httpget_read(void *handle, void *dst, size_t want, size_t *got);
void amisnap_httpget_end(void *handle);

#endif /* AMISNAP_HTTPGET_H */
