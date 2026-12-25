/* repo_manifest.h -- a repository's manifest read as a stream: backend
 * get, decryption and manifest.h's reader, in a fixed amount of memory
 * however many entries there are. */
#ifndef AMISNAP_REPO_MANIFEST_H
#define AMISNAP_REPO_MANIFEST_H

#include "backend.h"
#include "blake2s.h"
#include "manifest.h"
#include "repo_crypto.h"

/* Bytes read from the backend at a time; a multiple of ChaCha20's 64. */
#define AMISNAP_MANIFEST_BLOCK (32u * 1024u)

/* A digest of everything read from the backend, piece by piece, so that a
 * second pass over the manifest can trust each record at once: filled by a
 * pass that ran to its final 0, then compared by the next. 16 bytes per
 * piece. Zero it first. */
typedef struct {
    uint8_t (*digest)[16];
    size_t count, cap, pos;
    int compare;
} amisnap_manifest_pins;

typedef struct {
    amisnap_manifest_reader rd;
    amisnap_manifest_pins *pins; /* or NULL */
    amisnap_backend *be;
    void *handle;
    const amisnap_repo_subkeys *subkeys; /* NULL for a plain repository */
    char snapid[17];

    uint8_t head[8];    /* common header, as amisnap_manifest_reader is to see it */
    size_t head_left;

    /* Encrypted only. `block` holds ciphertext, then the last bytes read,
     * kept back until it is known whether they are the MAC. */
    uint8_t *block;
    size_t have;        /* ciphertext and held-back bytes in `block` */
    size_t plain_pos, plain_len; /* decrypted bytes at the start of `block` */
    uint8_t nonce[AMISNAP_REPO_NONCE_SIZE];
    uint32_t counter;
    amisnap_blake2s_ctx mac;
    int finished;
} amisnap_repo_manifest;

/* Opens snapshots/<snapid>.mf. An encrypted repository's manifest must be
 * encrypted, and a plain one's must not. On error nothing is left open.
 * `m` must stay where it is until closed. */
int amisnap_repo_manifest_begin(amisnap_repo_manifest *m, amisnap_backend *be,
                                 const amisnap_repo_subkeys *subkeys, const char *snapid);

/* The same with `pins`. With pins->compare set, a read that differs from the
 * first pass fails with AMISNAP_ERR_HASH_MISMATCH before it is used. */
int amisnap_repo_manifest_begin_pinned(amisnap_repo_manifest *m, amisnap_backend *be,
                                        const amisnap_repo_subkeys *subkeys, const char *snapid,
                                        amisnap_manifest_pins *pins);
void amisnap_manifest_pins_free(amisnap_manifest_pins *pins);

/* As amisnap_manifest_reader_next(). Only its final 0 says the manifest is
 * whole, genuine and the one asked for. What came before it was not yet
 * checked, so nothing that can't be undone may be done with it. */
int amisnap_repo_manifest_next(amisnap_repo_manifest *m, amisnap_manifest_record *rec);

void amisnap_repo_manifest_end(amisnap_repo_manifest *m);

/* The whole of it, through a visitor. The callbacks see unchecked records:
 * discard what they gathered unless this returns AMISNAP_OK. */
int amisnap_repo_manifest_visit(amisnap_backend *be, const amisnap_repo_subkeys *subkeys,
                                 const char *snapid, const amisnap_manifest_visitor *visitor);

/* --- Writing --- */

typedef struct amisnap_manifest_piece {
    struct amisnap_manifest_piece *next;
    size_t len;
    uint8_t data[1]; /* `len` bytes */
} amisnap_manifest_piece;

/* The way out for a manifest.h writer: encryption, then the backend.
 * Written as it comes where the backend can keep an upload open
 * (put_may_wait); otherwise kept in pieces and sent at the end. */
typedef struct {
    amisnap_backend *be;
    const amisnap_repo_subkeys *subkeys;
    char key[40];
    void *handle; /* an open put, or NULL */
    amisnap_manifest_piece *first, *last;

    /* Encrypted only. */
    uint8_t *block;
    size_t have, skip;
    uint8_t nonce[AMISNAP_REPO_NONCE_SIZE];
    uint32_t counter;
    amisnap_blake2s_ctx mac;
} amisnap_manifest_out;

/* `salt` is 16 fresh random bytes, needed only with `subkeys`. */
int amisnap_manifest_out_begin(amisnap_manifest_out *o, amisnap_backend *be,
                                const amisnap_repo_subkeys *subkeys, const uint8_t *salt,
                                const char *snapid);
int amisnap_manifest_out_write(void *o, const void *data, size_t len);
/* Commits it. Either way `o` is finished with. */
int amisnap_manifest_out_finish(amisnap_manifest_out *o);
/* Discards it. Harmless after finish. */
void amisnap_manifest_out_abort(amisnap_manifest_out *o);

#endif /* AMISNAP_REPO_MANIFEST_H */
