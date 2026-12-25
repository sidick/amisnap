# AmiSnap repository format, version 1 (DRAFT)

This document is **normative**: the C implementation (`src/core/`) and
the host-side reference reader (`tools/amisnap_reader.py`) both cite
it, and CI asserts they agree. Any change to on-disk structures happens
here first, in the same commit as the code. Design constraints it
serves are in [implementation-plan.md](implementation-plan.md) and
[proposal.md](proposal.md): bit-perfect Amiga metadata, no filename
length assumptions, tag-extensible records, recoverable on a PC with
nothing but this document, cheap to read and write on a 68030.

Status: **draft** until the first repository written by shipped code
exists; field layout may still change. Once v0.x ships a repository to
a real user, v1 is frozen — additions happen only via new tags, and
incompatible changes require a format-version bump.

## Conventions

- All multi-byte integers are **big-endian, unsigned** unless stated
  otherwise. (Native for the 68k writer; trivial everywhere else.)
- `u8`/`u16`/`u32`/`u64` are unsigned integers of that byte width.
- **Strings** are a `u16` byte count followed by that many bytes — no
  NUL terminator, no length ceiling below 65535, and **no character-set
  conversion**: filenames, comments, and volume names are stored as the
  exact byte sequence the filesystem returned (in practice Latin-1 on
  classic AmigaOS). Fidelity over prettiness; presentation-layer
  transcoding is a reader's problem.
- **Hashes** are BLAKE2s-256: 32 bytes. Hex encodings (object names)
  are lower-case.
- **Datestamps** are the native AmigaOS `struct DateStamp`, stored as
  three `u32`s: days since 1978-01-01, minutes past midnight, ticks
  (1/50 s) past the minute. No conversion to Unix time anywhere in the
  format — conversion loses the platform's native precision and epoch,
  and it's the reader's job if wanted.

## TLV encoding

Every structured file is a sequence of **records**; every record is a
sequence of **fields**. Both levels use one primitive:

```
tag     u16
length  u32     byte length of value (0 permitted)
value   length bytes
```

Rules:

- Fields within a record may appear in any order unless stated; a tag
  MUST NOT appear twice in one record unless the field is explicitly
  repeatable.
- **Unknown non-critical tags are skipped** (that's what the length is
  for). Tags with the **high bit set (0x8000) are critical**: a reader
  encountering an unknown critical tag MUST NOT claim a complete read
  of that record — it fails, or reports the record as partially
  understood, but never silently drops it. Writers use critical tags
  only for fields whose omission would corrupt a restore.
- Integers inside a value use the smallest declared width; a field's
  layout is fixed by its tag definition below, not self-describing.

## Limits (explicit, not implied)

The format's only structural limits are inherited from the encoding
primitives; they are stated here so writers can enforce them loudly
rather than anyone discovering them by truncation:

- **Any single string: 65,535 bytes** (u16 byte count). Real
  filesystem ceilings — 107-byte filenames on long-name FFS/SFS/PFS3,
  79-byte FileNotes on FFS — sit far below this; no string a classic
  filesystem can produce comes near it.
- **A full E_PATH: 65,535 bytes total**, since it is one string. This
  is the format's one real ceiling: a path ~600 maximum-length
  components deep would exceed it. **A writer encountering a path that
  does not fit MUST fail that entry with a logged error — never
  truncate, never silently skip** (the "degrades explicitly" rule).
  The snapshot as a whole may continue and MUST report the failure in
  its summary and RC.
- Non-limits, for the record: directory *depth* is unconstrained
  except through the path total (entries are a flat list, nothing
  compounds); TLV values are u32-length (4GB); entries per manifest
  u32 (~4.3 billion); file sizes u64.

## Common file header

Every structured repository file (repository header, manifest — not
content objects) begins:

```
magic    4 bytes   "ASNP"
ftype    u8        1 = repository header, 2 = manifest
version  u8        format version, = 1
flags    u16       bit 0: encrypted (manifests only)
                   bits 1-7: reserved, = 0; must be understood
                   bits 8-15: reserved, = 0; may be ignored
```

A reader MUST refuse a file whose `version` it does not implement, or
with any bit set in the low byte of `flags` that it does not know. It
ignores unknown bits in the high byte.

## Repository layout

Expressed as backend paths (the backend API maps them to a directory
tree, WebDAV collection, or S3 key prefix identically; `/` is the
separator at this layer and never appears in stored Amiga filenames):

```
amisnap.repo                     repository header
snapshots/<snapid>.mf            one manifest per snapshot
snapshots/<snapid>.keep          optional: this snapshot is protected
objects/<hh>/<hex64>             content objects, by BLAKE2s-256 hex
                                 (<hh> = first two hex chars, fan-out)
```

While `snapshots/<snapid>.keep` exists, its snapshot MUST NOT be deleted.
What the file contains has no meaning yet. The top-level names `packs/`,
`catalog/` and `parity/` are reserved. Readers and prune MUST leave alone
any name they don't recognise.

`<snapid>` is 16 lower-case hex characters: the snapshot's creation
`DateStamp` packed as `days:u32 . mins:u16 . ticks:u16`, so
lexicographic order is commit order. If that id is not greater than
every snapid already in the repository (two snapshots in the same tick,
or a clock that was reset), the writer MUST use the greatest existing
snapid plus one, taken as a 64-bit number, instead — "latest" and
retention go by this order. Ids are identifiers, not authoritative
times; the creation time the clock gave is inside the manifest.

## Repository header (`amisnap.repo`)

Common header (`ftype`=1), then records:

**REC_REPO (tag 0x8001, critical)** — exactly one. Fields:

| tag    | name        | value |
|--------|-------------|-------|
| 0x8010 | REPO_ID     | 16 random bytes, fixed at init; lets a client detect that a destination was re-initialized |
| 0x8011 | CIPHER      | u8: 0 = none, 1 = ChaCha20 + keyed-BLAKE2s-256 MAC (see Encryption) |
| 0x0012 | CHUNK_SIZE  | u32: fixed chunk split threshold/size in bytes (default 262144 — 256 KiB, corrected from an original 8 MiB after real testing found that too large a buffer to reliably allocate even at Zorro II's own 8 MiB fast-RAM ceiling; see implementation-plan.md); informational — refs are self-describing |
| 0x8013 | KDF         | present iff CIPHER != 0: `kdfid:u8` (1 = PBKDF2-HMAC-SHA256) `iters:u32` `salt: string` |
| 0x8014 | WRAPPED_KEY | present iff CIPHER != 0: the 32-byte repository key encrypted with the KDF-derived key (layout per Encryption section) |
| 0x8016 | OBJCOMP     | u8: 0 = raw objects, 1 = framed objects (see Content objects). Fixed at init; writers MUST always emit it, and readers treat an absent tag as 0 (headers written before OBJCOMP existed are raw by construction). Each object's frame names its own algorithm, so writers with different preferences can share a repository. |
| 0x0017 | COMP_PREF   | u8, present iff OBJCOMP = 1: the frame algorithm (1 = LZ4, 2 = zlib) the user chose at init, recorded so a writer with no per-run override knows what to compress new objects with. Informational and non-critical: a *reader* never needs it (frames are self-describing), and a writer MAY override it per run without updating it, and MUST use one it has if it lacks this one. |
| 0x0015 | FORMAT_APP  | string, e.g. `"AmiSnap"`: stamped once at repository init, purely for self-identification — someone who finds a stray `amisnap.repo` with no other context and runs `strings` on it (magic `"ASNP"` plus this) learns what wrote it without needing a parser. Informational only; a reader MUST NOT branch on its value (that's what `ftype`/`version`/`CIPHER` are for) — it names the tool, not a contract. |

Tags 0x8018 and 0x0019 are reserved, for packs of small files.

A reader that does not implement the stated CIPHER MUST refuse the
repository (critical tags make this automatic for future ciphers).

## Content objects (`objects/<hh>/<hex64>`)

OFS and FFS silently cut names at 30 characters, so a repository on such
a disk, or copied from one, has `<hex64>` shortened to its first 30
digits. A reader that doesn't find the full name SHOULD try that.

The object name is the BLAKE2s-256 of the object's **plaintext,
uncompressed** content — dedup and `verify` always operate on that
identity, independent of encryption and compression.

- **Raw repository (OBJCOMP 0, CIPHER 0):** the object file IS the raw
  content bytes. No header, no framing — `b2sum`-equivalent tooling
  can verify a repository with no AmiSnap code at all, and disaster
  recovery is `cat`.
- **Framed repository (OBJCOMP 1):** the object body (the file itself
  when CIPHER 0; the plaintext inside the encryption envelope when
  CIPHER != 0) is:

  ```
  alg      u8    0 = stored, 1 = LZ4 block format, 2 = zlib (RFC 1950),
                 3 = zstd, one frame (RFC 8878); not implemented yet
  usize    u64   uncompressed content size in bytes
  payload        alg 0: the raw content bytes
                 otherwise: the compressed stream
  ```

  A reader MUST refuse an `alg` it does not implement — loudly, never
  as a silent skip, and not as damage: the object may be fine and the
  reader too old. `usize` makes every object self-contained for
  buffer allocation and standalone decode (and is what LZ4 block
  decompression requires); it MUST equal the E_CONTENT ref size.
- **Encrypted repository (CIPHER != 0):** see Encryption below.
  Compression sits inside encryption, never outside it
  (compress-then-encrypt; the reverse achieves nothing).

The frame is a property of the **object**, deliberately not of the
manifest's content refs: objects are shared across manifests by
content address and are never rewritten (see Commit protocol), so a
dedup hit against an object written by an earlier snapshot — possibly
under a different algorithm preference — must find the encoding on the
object itself. Per-ref encoding would go stale the moment two
manifests shared an object.

**Writers in a framed repository MUST fall back to `alg` 0 (stored)
when compression does not shrink the payload.** Amiga volumes carry a
lot of already-packed content (LhA, ADF, mods); the fallback keeps the
CPU cost of enabling compression near zero for it and means a framed
repository is never larger than necessary. Objects are at most
CHUNK_SIZE bytes, which bounds compression working memory.

An object holds either a whole file's content or one chunk of a large
file; the object itself doesn't know which — manifests do.

## Manifest (`snapshots/<snapid>.mf`)

Common header (`ftype`=2), then records in this order:

1. exactly one **REC_SNAP**
2. one **REC_VOLUME** per source volume, each followed immediately by
   the REC_ENTRY records belonging to it
3. REC_ENTRY records, **depth-first, directories before their
   contents** (so a restore can create structure in read order)
   After a volume's last entry, at most one **REC_VOLEND**
4. exactly one **REC_END**, last

### REC_SNAP (tag 0x8002, critical)

| tag    | name       | value |
|--------|------------|-------|
| 0x8020 | CREATED    | DateStamp (3×u32): authoritative snapshot creation time |
| 0x0021 | HOSTNAME   | string: user-configured machine label, may be absent |
| 0x0022 | TOOLVER    | string: e.g. "AmiSnap 0.1" — forensic, never parsed |
| 0x0023 | COMMENT    | string: user-supplied snapshot note |
| 0x0024 | ORDER      | u8: 1 = the entries of every volume are in the entry order below. Absent or 0 = nothing promised beyond rule 3 above |

**Entry order.** Ascending by E_PATH, compared as unsigned bytes, except
that `/` ranks below every other byte; a path that starts another comes
before it. So the root entry is first, and each directory is followed at
once by everything under it. Case is not folded: filesystems disagree
about how. Plain byte comparison is **not** this order (it puts
`Sub.info` before `Sub/x`).

Writers SHOULD use this order and declare it. A reader that relies on it
MUST compare each path with the one before, and stop relying on it if
they are the wrong way round.

### REC_VOLUME (tag 0x8003, critical)

Forensic identity + restore-time compatibility data for one source
volume (proposal, "Repository format"):

| tag    | name          | value |
|--------|---------------|-------|
| 0x8030 | VOL_ROOT      | string: the source path this volume section was snapshotted from, e.g. "Work:" or "Work:Projects" |
| 0x0031 | VOL_NAME      | string: volume name |
| 0x0032 | VOL_DOSTYPE   | u32: e.g. 0x444F5303 "DOS\3", 0x444F5307 "DOS\7", "PFS\3", "SFS\0" |
| 0x0033 | VOL_CREATED   | DateStamp: volume creation date |
| 0x0034 | VOL_CAPS      | probed capabilities, not inferred from DosType: `maxnamelen:u16` `flags:u16` (bit 0: owner support observed, bit 1: FileNote support observed; rest reserved 0) |
| 0x0035 | VOL_EXCLUDE   | string, repeatable: one exclude rule, in the order they apply. A single empty string: there were none. Absent: not known, so a reader can't tell a path left out from one that didn't exist |

An exclude rule is a path pattern, matched without regard to ASCII case.
`*` stands for any run of characters and `?` for one, neither matching
`/`. A final `/` limits it to directories. With a `/` elsewhere it must
match the whole path from VOL_ROOT, and a leading `/` only serves to say
that; otherwise it matches a name at any depth. What is under an excluded
directory is excluded too.

### REC_VOLEND (tag 0x0006) — optional, after a volume's last entry

| tag    | name          | value |
|--------|---------------|-------|
| 0x0034 | VOL_CAPS      | as in REC_VOLUME, and wins over it |
| 0x0036 | VOL_MISSED    | string, repeatable: an E_PATH that existed but, itself or something below it, is not in this snapshot although no exclude rule says so: it could not be read, or is a link that can't be recorded. A single empty string: there were none. Absent: not known |

A writer only knows these once it has walked the volume, so this saves
walking it twice. Not an entry: END_COUNT leaves it out.

Before deleting something because it is not in a snapshot, a reader MUST
check both VOL_EXCLUDE and VOL_MISSED, and delete nothing if either is
absent.

### REC_ENTRY (tag 0x8004, critical) — one per path

| tag    | name       | value |
|--------|------------|-------|
| 0x8040 | E_PATH     | string: path relative to VOL_ROOT, components joined with `/` (illegal in Amiga filenames, so unambiguous). Empty = the root itself (carries the root dir's metadata). |
| 0x8041 | E_TYPE     | u8: 1 file, 2 directory, 3 softlink, 4 hardlink |
| 0x8042 | E_PROT     | u32: the **full 32-bit protection mask, verbatim** (`fib_Protection` semantics: low nibble RWED active-low, HSPA). Verbatim means field-blind: the MultiUser (muFS) group/other RWED bits, its setuid bit, and any bit a future filesystem defines all round-trip untouched, because the mask is never re-encoded field by field. |
| 0x8043 | E_DATE     | DateStamp (3×u32), ticks precision |
| 0x0044 | E_COMMENT  | string: the FileNote, byte-exact; absent = no comment (readers MUST distinguish absent from empty) |
| 0x0045 | E_OWNER    | `uid:u16` `gid:u16` (ExAll ED_OWNER — what muFS exposes); absent = filesystem had none. **Numeric IDs verbatim**: the muFS passwd database (name↔ID mapping) is deliberately not stored — restoring onto a system whose user database assigns the IDs differently applies the numbers as-is, an honest documented limit, and restore reports owner application skipped where the target has no owner support at all. |
| 0x8046 | E_SIZE     | u64: file byte size. Required for E_TYPE 1; absent otherwise. (u64, not u32: the format outlives 4GB even if OS 3.x sources can't produce it) |
| 0x8047 | E_CONTENT  | repeatable, ordered: one per content ref, `hash:32 bytes` `size:u64`. Concatenation of refs in record order reconstructs the file; ref sizes MUST sum to E_SIZE. One ref = whole file; several = fixed-size chunks. Required for E_TYPE 1 with E_SIZE > 0. |
| 0x8048 | E_LINK     | string, required for E_TYPE 3/4: link target. Softlink: target path verbatim as stored by the filesystem. Hardlink: the E_PATH of the entry (same volume section) this links to, which may come later: make links after all other entries. A target can be missing if it could not be read; otherwise writers save such a link to a file as E_TYPE 1. Readers MUST check a hard link's target like an E_PATH; one that makes links MUST refuse a manifest with an entry below a link. |
| 0x0049 | E_XHASH    | u32: xxHash32(content, seed 0) — advisory accelerator for the paranoid-verify and dedup fast paths; readers never trust it for integrity |

### REC_END (tag 0x8005, critical) — exactly one, final record

| tag    | name       | value |
|--------|------------|-------|
| 0x8050 | END_COUNT  | u32: number of REC_ENTRY records — truncation tripwire |
| 0x8051 | END_HASH   | 32 bytes: BLAKE2s-256 over every manifest byte from `magic` up to (not including) this REC_END record — manifests aren't content-addressed, so they carry their own integrity check |
| 0x8052 | END_SNAPID | 16 bytes: the `<snapid>` in the manifest's file name. Writers MUST emit it. A reader MUST refuse an encrypted manifest where it is missing or differs from the name: the MAC proves a manifest is genuine, not that it is the one asked for |

A manifest without a valid REC_END is not a snapshot (see Commit
protocol) — readers MUST treat it as absent/corrupt, never as "best
effort".

## Snapshot commit protocol (normative for writers)

1. Write all content objects. An object write is: put to
   `tmp/<hex64>`, finalize (rename) to `objects/<hh>/<hex64>`.
   Finalize-onto-existing is a no-op (dedup). Objects already present
   are never rewritten.
2. Write the manifest to `tmp/<snapid>.mf`, REC_END last.
3. Finalize (rename) to `snapshots/<snapid>.mf`. **This rename is the
   commit.** Before it, the repository is exactly the previous set of
   snapshots plus unreferenced garbage in `tmp/` and possibly some
   pre-deduplicated objects — all harmless, all reclaimed by prune's
   sweep.

Backends MUST provide atomic-on-success finalize (POSIX/AmigaDOS
rename; S3: a single PUT of the full manifest serves as both steps; WebDAV:
MOVE). A manifest is written as the scan goes, so its snapid has to be
chosen at the start, with the repository locked.

A file or directory that exists but cannot be read SHOULD keep its
entries from the previous snapshot of the same VOL_ROOT, copied whole
(old metadata, old content refs), rather than be left out: retention
could otherwise delete the last good copy. Such an entry is not marked;
readers treat it like any other.

## Prune (normative for writers)

0. If a target snapshot is protected (`.keep`), refuse, deleting nothing.
   A retention rule passes over protected snapshots without counting them.
1. Delete the target snapshot's manifest. The snapshot ceases to exist
   atomically.
2. Mark: read every remaining manifest, collect referenced hashes.
3. Sweep: delete unreferenced objects, then stale `tmp/` files. A
   listed object name may be cut short (OFS and FFS keep 30 characters),
   so an object is unreferenced only if no marked hash *starts with* its
   name. Names that aren't 30-64 hex digits MUST be left alone.

Interruption anywhere leaves only harmless garbage (sweep re-run
collects it), never a manifest referencing a deleted object — because
deletion order is always manifest-first, objects-second.

## Encryption (CIPHER 1)

The 32-byte **repository key** `K` is random at init (generated via
the vendored AmiAuth HMAC-DRBG, seeded from `src/amiga/entropy.c`'s
Amiga entropy pool on-target and `/dev/urandom` on the host — see
implementation-plan.md Phase 4), stored KDF-wrapped in the repository
header (`WRAPPED_KEY`), and never changes — losing/changing the
passphrase re-wraps one header field, not the repository.

**Subkey derivation.** Every subkey is domain-separated keyed
BLAKE2s-256, `subkey(parent, label) = keyed-BLAKE2s-256(key=parent,
message=label)`, using the vendored `amisnap_blake2s_init_key()`.
From `K`:

| label                        | use                                   |
|------------------------------|----------------------------------------|
| `"AmiSnap-object-enc-v1"`    | `K_enc` for objects — ChaCha20 key     |
| `"AmiSnap-object-mac-v1"`    | `K_mac` for objects — MAC key          |
| `"AmiSnap-object-nonce-v1"`  | `K_nonce` for objects — nonce derivation (below) |
| `"AmiSnap-manifest-enc-v1"`  | `K_enc` for manifests                  |
| `"AmiSnap-manifest-mac-v1"`  | `K_mac` for manifests                  |
| `"AmiSnap-manifest-nonce-v1"`| `K_nonce` for manifests                |

Objects and manifests share one frame layout, so they MUST NOT share
keys: a backed-up file's object would then pass as an authentic
manifest. Any new kind of encrypted file needs its own set.

From the KDF-derived wrapping key `K_wrap = PBKDF2-HMAC-SHA256(passphrase,
salt, iters, 32)` (the `KDF` tag's parameters):

| label                      | use                                |
|----------------------------|-------------------------------------|
| `"AmiSnap-wrap-enc-v1"`    | `K_wrap_enc` — wraps `K`            |
| `"AmiSnap-wrap-mac-v1"`    | `K_wrap_mac` — authenticates the wrap |

**Nonce discipline.** ChaCha20 nonces must never repeat under the same
key. `K` is never rewrapped per-object, so object/manifest nonces
can't rely on a wrap-time RNG call:

- **Object nonce** = first 12 bytes of `keyed-BLAKE2s-256(key=K_nonce,
  message=<BLAKE2s-256 of the exact bytes ChaCha20 is about to
  encrypt>)` — the object's post-compression frame body under
  OBJCOMP=1, or its raw content under OBJCOMP=0. This is deliberately
  **not** the object's own content-address hash (the name under
  `objects/<hh>/<hex64>`, which is always over the *pre*-compression
  bytes): that hash never changes if the same raw file is later
  re-stored under a different COMPRESS= choice, while the bytes
  actually fed to the cipher do. Hashing the real cipher input instead
  means a nonce can only repeat if the bytes it protects are identical
  too — in which case the ciphertext is identical as well and nothing
  new is leaked. Dedup (skipping re-encryption of an object still
  present) means this derivation usually doesn't even run for a
  repeated plaintext within one repository's lifetime, but it is not
  what makes the nonce safe: an object can be deleted by `PRUNE` and
  the same raw content re-stored later under different compression,
  and this scheme stays safe across exactly that case.
- **Manifest nonce** = first 12 bytes of `keyed-BLAKE2s-256(key=K_nonce,
  message=salt:16 ‖ <snapid>)`, where `salt` is 16 fresh random bytes,
  not stored. It has to be known before the first byte is written, so a
  manifest can be encrypted as it grows. `<snapid>` alone is not enough:
  delete the newest snapshot while the clock is behind, and the next one
  gets the same id. Readers use the stored nonce; a writer may derive it
  in any way that never repeats.
- **WRAPPED_KEY nonce** is a genuinely fresh 12 random bytes from the
  DRBG at every (re)wrap — wrapping is rare (init / passphrase change,
  never per-object), so it isn't CPU-budget-sensitive, and a random
  nonce here means a re-key never has to reason about whether the
  previous salt/nonce pair could repeat.

**Objects:** `nonce:12 bytes` `ciphertext` `mac:16 bytes`, where
ciphertext = ChaCha20(`K_enc`, nonce, counter=0, plaintext) — with
OBJCOMP 1 the "plaintext" here is the framed (possibly compressed)
object body, i.e. compress-then-encrypt — and mac =
first 16 bytes of `keyed-BLAKE2s-256(key=K_mac, message=nonce ‖
ciphertext)`. Object *names* remain the plaintext hash (dedup works;
accepted trade-off: an attacker with the repository learns plaintext
equality and sizes, documented honestly).

**Manifests:** same framing (`K_enc`/`K_mac`, manifest nonce above),
with the manifest keys, applied to the whole file after the common header; `flags` bit 0 of
the common header set = body is encrypted.

**WRAPPED_KEY** (the `0x8014` tag's content, 60 bytes): `nonce_wrap:12
bytes` `ciphertext:32 bytes` `mac:16 bytes`, where ciphertext =
ChaCha20(`K_wrap_enc`, nonce_wrap, counter=0, `K`) and mac = first 16
bytes of `keyed-BLAKE2s-256(key=K_wrap_mac, message=nonce_wrap ‖
ciphertext)`.

## What a reader needs for disaster recovery

By design, a from-scratch reader (the Python reference reader, or a
human with this document): parse `amisnap.repo` (refuse unknown
version/cipher/objcomp), list `snapshots/`, pick a manifest, check
END_HASH, then for each entry concatenate its E_CONTENT objects
(decoding frames where OBJCOMP is 1, verifying each object's
uncompressed bytes against its name) and apply metadata as far as the
target system allows, reporting what it couldn't apply. No index, no
AmiSnap binaries, no Amiga required. Frame algorithms 1 and 2 are in the
Python standard ecosystem: `lz4.block.decompress(payload,
uncompressed_size=usize)` and `zlib.decompress(payload)`.
