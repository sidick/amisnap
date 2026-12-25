/* repo_crypto.h -- CIPHER 1 (docs/format.md "Encryption") glue: subkey
 * derivation, deterministic object/manifest nonces, the nonce||
 * ciphertext||mac object/manifest frame, and repository-key wrap/
 * unwrap. Built entirely on the vendored primitives (chacha20.h,
 * blake2s.h, pbkdf2.h) -- no new crypto here, only the composition
 * docs/format.md's Encryption section specifies precisely.
 *
 * Deliberately has no dependency on any RNG: every key/nonce this file
 * touches is either passed in by the caller (the repository key,
 * already generated with real entropy at init -- see
 * src/amiga/entropy.h) or derived from the very bytes being encrypted,
 * so that it repeats only if they do (see the nonce functions below). This
 * keeps repo_crypto.c fully portable and host-testable, same as every
 * other src/core/ module -- randomness stays an Amiga-side concern.
 */
#ifndef AMISNAP_REPO_CRYPTO_H
#define AMISNAP_REPO_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#define AMISNAP_REPO_KEY_SIZE     32
#define AMISNAP_REPO_NONCE_SIZE   12
#define AMISNAP_REPO_MAC_SIZE     16
/* WRAPPED_KEY tag content: nonce(12) + ciphertext(32) + mac(16). */
#define AMISNAP_WRAPPED_KEY_SIZE  60

typedef struct {
    uint8_t enc[AMISNAP_REPO_KEY_SIZE];    /* ChaCha20 key */
    uint8_t mac[AMISNAP_REPO_KEY_SIZE];    /* MAC key */
    uint8_t nonce[AMISNAP_REPO_KEY_SIZE];  /* nonce derivation key */
} amisnap_repo_keyset;

/* Objects and manifests use the same frame, so they need separate keys:
 * with shared ones, a backed-up file's object would pass as an
 * authentic manifest. */
typedef struct {
    amisnap_repo_keyset object;
    amisnap_repo_keyset manifest;
} amisnap_repo_subkeys;

/* Derives every subkey from the repository key K via domain-separated
 * keyed BLAKE2s-256 (docs/format.md "Subkey derivation"). */
void amisnap_repo_derive_subkeys(const uint8_t key[AMISNAP_REPO_KEY_SIZE],
                                  amisnap_repo_subkeys *out);

/* Object nonce = first 12 bytes of keyed-BLAKE2s-256(key=K_nonce,
 * message=content_hash). `content_hash` MUST be a hash of the exact
 * bytes ChaCha20 is about to encrypt (repo.c's `body`/`bodylen` --
 * the post-COMPRESS frame, when framed -- not the object's own
 * content-address hash over the pre-compression file bytes, which
 * objects/<hh>/<hex64> is keyed on instead): two different byte
 * streams reusing the same nonce under the same key is a real
 * confidentiality break for a stream cipher, and the pre-compression
 * content-address hash does NOT vary with the compression algorithm
 * chosen for a given run, while the actual ciphertext input does.
 * This bit a real case: an object pruned and later re-stored (same
 * raw file content, different COMPRESS= setting than the first time)
 * would otherwise encrypt two different byte streams under the exact
 * same (key, nonce) pair. Hashing the real cipher input instead keeps
 * the invariant repo.c's call site actually needs: a nonce can only
 * repeat if the bytes it's protecting are identical too, in which
 * case the ciphertext is identical as well and nothing new is
 * leaked -- dedup existing beforehand just means this call never even
 * runs for that case, it isn't what makes the nonce safe. */
void amisnap_repo_object_nonce(const uint8_t subkey_nonce[AMISNAP_REPO_KEY_SIZE],
                                const uint8_t content_hash[32],
                                uint8_t nonce_out[AMISNAP_REPO_NONCE_SIZE]);

/* Manifest nonce = first 12 bytes of keyed-BLAKE2s-256(key=manifest nonce
 * subkey, message=salt || snapid). `salt` is fresh random bytes: a
 * snapid alone can come round again, once the newest snapshot has been
 * pruned. Known before the first byte is written, so a manifest can be
 * encrypted as it grows. Readers use the stored nonce as it is. */
void amisnap_repo_manifest_nonce(const uint8_t subkey_nonce[AMISNAP_REPO_KEY_SIZE],
                                  const uint8_t salt[16], const uint8_t snapid[16],
                                  uint8_t nonce_out[AMISNAP_REPO_NONCE_SIZE]);

/* Encrypts `plaintext`/`len` into `out` (caller-allocated, must hold at
 * least len + AMISNAP_REPO_NONCE_SIZE + AMISNAP_REPO_MAC_SIZE bytes):
 * nonce || ChaCha20(K_enc, nonce, plaintext) || mac, mac = first 16
 * bytes of keyed-BLAKE2s-256(key=K_mac, nonce || ciphertext). `nonce`
 * is caller-supplied (from amisnap_repo_object_nonce/manifest_nonce
 * above) so callers control which derivation applies. */
void amisnap_repo_encrypt_frame(const amisnap_repo_keyset *sk,
                                 const uint8_t nonce[AMISNAP_REPO_NONCE_SIZE],
                                 const uint8_t *plaintext, size_t len,
                                 uint8_t *out);

/* Inverse of amisnap_repo_encrypt_frame: `frame`/`framelen` is
 * nonce||ciphertext||mac (framelen must be >= NONCE+MAC size);
 * `plaintext_out` must hold framelen - NONCE - MAC bytes. Verifies the
 * MAC in constant time before decrypting. Returns AMISNAP_OK, or
 * AMISNAP_ERR_HASH_MISMATCH if the MAC doesn't match (tampering, wrong
 * key, or truncation -- the caller MUST NOT trust plaintext_out on
 * this path, format.md's "verify is a first-class command" principle
 * applies to encrypted repositories too), or AMISNAP_ERR_MALFORMED if
 * framelen is too short to even contain a nonce+mac. */
int amisnap_repo_decrypt_frame(const amisnap_repo_keyset *sk,
                                const uint8_t *frame, size_t framelen,
                                uint8_t *plaintext_out);

/* Wraps the 32-byte repository key under the KDF-derived wrapping key
 * K_wrap (already computed by the caller via
 * amisnap_pbkdf2_hmac_sha256(passphrase, salt, iters, 32, K_wrap) --
 * this function only does the wrap, not the KDF, so callers can
 * calibrate/reuse K_wrap independently). `wrap_nonce` is caller-
 * supplied (a genuinely random 12 bytes at wrap time -- see
 * docs/format.md "Nonce discipline"). `wrapped_out` must hold
 * AMISNAP_WRAPPED_KEY_SIZE bytes -- this is exactly the WRAPPED_KEY
 * tag's content. */
void amisnap_repo_wrap_key(const uint8_t k_wrap[AMISNAP_REPO_KEY_SIZE],
                            const uint8_t wrap_nonce[AMISNAP_REPO_NONCE_SIZE],
                            const uint8_t repo_key[AMISNAP_REPO_KEY_SIZE],
                            uint8_t wrapped_out[AMISNAP_WRAPPED_KEY_SIZE]);

/* Inverse of amisnap_repo_wrap_key. Returns AMISNAP_OK with
 * *repo_key_out set, or AMISNAP_ERR_HASH_MISMATCH on a wrong
 * passphrase/corrupt header (the caller MUST fail closed -- never use
 * repo_key_out on this path). */
int amisnap_repo_unwrap_key(const uint8_t k_wrap[AMISNAP_REPO_KEY_SIZE],
                             const uint8_t wrapped[AMISNAP_WRAPPED_KEY_SIZE],
                             uint8_t repo_key_out[AMISNAP_REPO_KEY_SIZE]);

#endif /* AMISNAP_REPO_CRYPTO_H */
