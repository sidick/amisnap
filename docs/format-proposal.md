# Repository format: proposed changes before 1.0

Status: **proposal, 2026-12-25**. `docs/format.md` stays normative.
**Decided so far:** packs are left out of 1.0 (D1), and the manifest
nonce is fixed (D5, D6). The rest is open. Covers #40
(packs and catalog), #34 (sorted manifests), #38/#39 (codecs), and a
check of #3 #4 #5 #11 #13 #32 #35 against the format.

Words like MUST are used as in `format.md`. "Measured" means I ran it;
"estimate" means I did not. Section 10 says what each sample was.

## 1. Recommendation

1. **Do before 1.0** (small, and painful or impossible later):
   - Fix the manifest nonce (section 3). **Done.**
   - Sorted manifests with a declared order (#34), written and read as
     a stream. This is the change that pays on every run.
   - Define frame `alg` 3 = zstd (#38). Drop the "earlier in the
     manifest" rule for hard links (#35).
   - Reserve names and rules that an older PRUNE would otherwise
     trample: `snapshots/<snapid>.keep` (#11), `packs/`, `catalog/`,
     `parity/` (#4).
   - Record the exclude rules in each snapshot, so exact-state restore
     (#15) is safe on snapshots made by 1.0.
2. **Packs: not in 1.0. Specify them now, decide after one more
   measurement.** The layout in section 4 can be added later behind
   one critical header tag without harming any existing repository.
   On real Amiga files packing saves little space (3-13%). Its real
   gain is about 10-20x fewer objects, which matters for a first full
   backup and a full restore, not for the daily run. Its cost is permanent:
   PRUNE must rewrite packs or dead space grows without limit, and the
   catalog becomes a second thing that must never be wrong. The
   missing number is the cost per object over WebDAV on a 68030. If
   that is high, build packs in the stages given in section 11.
3. **Shared dictionary: no.** 1-10% on mixed files, no fewer objects,
   and a dictionary whose loss makes every object unreadable.
4. **Worth knowing:** an unchanged snapshot of 10,000 files uploads a
   1.25MB manifest (measured). Thirty of those are 37MB, more than
   packing would save on such a volume. Compressed or shared manifests
   are a better next step than packs; they can come later as manifest
   `version` 2.

## 2. Decisions needed

| # | Decision | Suggested answer |
|---|---|---|
| D1 | Packs in 1.0? | **Decided:** no. Reserve now (4.6, 4.7). Run the WebDAV first-backup timing, then decide. |
| D2 | If packs are built, ship without pack rewriting first (as #40 suggests)? | No. Without rewriting, dead space reached +19% to +230% in 150 simulated days and keeps growing. Rewriting must follow closely. |
| D3 | Manifest order | **Decided and done:** plain byte order, `/` below every other byte, **no case folding**. Differs from #34's text; reasons in 6.1. |
| D4 | Streamed manifests: add per-block hashes/MACs now? | No. Keep END_HASH and one MAC. Read in two passes where the content must be trusted before acting. Block-framed or compressed manifests can be `version` 2 later. |
| D5 | Fix manifest nonce, add END_SNAPID, give manifests, packs and catalog their own subkeys | **Done** for manifests, with a different nonce rule: see 4.3. |
| D6 | Bump the format version? | **Decided:** no, stay at 1 (still DRAFT). Plain test repositories stay readable. Encrypted ones must be re-created: their manifests fail the new check, and they carry the nonce fault. |
| D7 | Unsorted base manifest in SNAPSHOT | **Done:** treat as "no base": read everything once, dedup keeps it cheap. Then delete the in-memory index. #34 asked for an index fallback instead; that keeps the 8MB path alive for no released user. |
| D8 | `.keep` marker honoured by 1.0 PRUNE, even if PROTECT comes later | **Done.** |
| D9 | Record exclude rules in REC_VOLUME from 1.0 | **Done.** One empty rule says there were none. |
| D10 | Allow volume capabilities in a trailing record, so SNAPSHOT walks the tree once | **Done** (REC_VOLEND). The caps pre-pass is a full second walk today. |
| D11 | Common header `flags`: low byte must be understood, high byte may be ignored | **Done.** The earlier "ignore unknown bits" was already untrue for bit 0. |
| D12 | Pack parameters, if built | As in 4.4: files of 16KiB or less, packs of at most 256KiB and 1,024 files, fewer than 4 files left over stored as plain objects. |
| D13 | Shared dictionary | Reject. |

## 3. Fault found, now fixed: the manifest nonce could repeat

`format.md` derived the manifest nonce from the snapid alone and called
the snapid "unique per manifest by construction". It was not. When the
clock is behind, the snapid is "greatest existing plus one"
(`amisnap_repo_writer_finish`). Delete the newest snapshot and take
another, and the new one gets the same snapid, the same nonce and the
same key, over different plaintext.

Reproduced on the host with unmodified `src/core`: clock at 1978,
snapshot, `PRUNE SNAPID=<newest>`, snapshot with a different comment.
Both manifests were `000045ec00000001` with nonce
`162174d5446a774002992ba9`; the XOR of the two ciphertexts was the XOR
of the two plaintexts. It takes only a clock that is behind (any Amiga
without a battery-backed clock) and the newest snapshot deleted. Anyone who keeps both ciphertexts (a provider with
versioning) learns the XOR. Same class as #31. The "plus one" rule was
new that day; before it, a repeat needed two snapshots in the same tick.

## 4. Proposed layouts

### 4.1 Common header

```
magic    4 bytes   "ASNP"
ftype    u8        1 repository header, 2 manifest, 3 catalog segment, 4 pack
version  u8        1
flags    u16       bit 0: encrypted (see each file type)
                   bits 1-7: reserved, 0; a reader MUST refuse a file with any set
                   bits 8-15: reserved, 0; readers ignore
```

### 4.2 Manifest

Record order is unchanged. New and changed tags:

| where | tag | name | value |
|---|---|---|---|
| REC_SNAP | 0x0024 | ORDER | u8. 1 = every volume section is in tree order (6.1). Absent or 0 = no promise beyond "directories before their contents". |
| REC_VOLUME | 0x0035 | VOL_EXCLUDE | repeatable string: one exclude rule as given, in order. Absent = unknown, not "none". |
| new record | 0x0006 | REC_VOLEND | optional, after a volume's last entry. May carry VOL_CAPS (0x0034). A reader uses the last VOL_CAPS seen for the volume. |
| REC_END | 0x8052 | END_SNAPID | 16 bytes: the snapid in the file name. Required when the manifest is encrypted, written always. A reader MUST refuse a manifest whose END_SNAPID differs from its name. |

E_LINK for a hard link: "the E_PATH of the entry (same volume section)
this links to". The words "earlier in the manifest" go; a reader makes
links after all other entries.

END_HASH and END_COUNT are unchanged. Both can be produced and checked
by a streaming writer and reader.

### 4.3 Encryption

Each kind of file gets its own subkeys, derived from `K` as now:

| labels | used for |
|---|---|
| `AmiSnap-object-{enc,mac,nonce}-v1` | content objects (unchanged) |
| `AmiSnap-manifest-{enc,mac,nonce}-v1` | manifests |
| `AmiSnap-pack-{enc,mac,nonce}-v1` | both parts of a pack |
| `AmiSnap-catalog-{enc,mac,nonce}-v1` | catalog segments |

Why: all kinds share one envelope (`nonce:12 | ciphertext | mac:16`).
With shared keys, an object's ciphertext is also a validly
authenticated manifest or catalog segment. In a raw encrypted
repository the object's plaintext is the file's content, so someone
who can get a chosen file backed up and can write to the destination
could plant a forged manifest. Today the manifest nonce check happens
to block this; that check goes away below.

- **Manifest nonce, as implemented:** from END_HASH and the snapid. It
  repeats only if the whole manifest does, and needs no RNG. But it is
  known only at the end, so a streaming writer (section 6) needs the
  scheme below instead, now used (without CREATED, with the snapid).
- **Manifest nonce, for a streaming writer** = first 12 bytes of
  `keyed-BLAKE2s-256(K_manifest_nonce, random:16 || CREATED:12)`.
  `random` is 16 fresh bytes from `amisnap_random()`. The nonce is
  stored in the file as now. A reader uses the stored nonce and does
  not re-derive it; the name binding moves to END_SNAPID. Known at the
  start of the run, so the manifest can be encrypted as it is written.
  (Alternative with no RNG: derive from END_HASH. That needs the whole
  plaintext first, so the manifest must be spooled to disk.)
- **Pack and catalog nonces** use the object rule unchanged: first 12
  bytes of `keyed-BLAKE2s-256(K_x_nonce, BLAKE2s-256(exact bytes about
  to be encrypted))`. No RNG. The #31 argument carries over: the nonce
  repeats only if the plaintext does. A pack re-stored with another
  codec has different bytes, so a different nonce.

### 4.4 Pack (`packs/<h>/<packid>.pack`)

```
common header (ftype 4)
REC_PACKLIST  tag 0x8007, length, value
REC_PACKDATA  tag 0x8008, length, value      exactly these two, in this order
```

With flags bit 0 set, each record's *value* is an envelope
(`nonce | ciphertext | mac`) of the value described here; tags and
lengths stay in clear. Two envelopes, so the list can be read and
authenticated without the data.

**REC_PACKLIST** value, fields:

| tag | name | value |
|---|---|---|
| 0x8060 | PL_ENTRIES | `count` x { `hash:32` `len:u32` }, in data order. `count` = length / 36. |

**REC_PACKDATA** value: one object frame, `alg:u8 usize:u64 payload`,
over the files' contents joined in list order. Same `alg` table and
store-raw fallback as objects. In an OBJCOMP 0 repository the writer
MUST use `alg` 0. Compress, then encrypt.

Rules:

- `hash` is the file's BLAKE2s-256, the same value its E_CONTENT ref
  carries. A file's offset is the sum of the `len`s before it.
- `usize` MUST equal the sum of `len`. `usize` <= CHUNK_SIZE (262,144
  if the header has none). 1 <= `count` <= 1,024. Every `len` >= 1. No
  hash twice in one pack.
- **`packid`** = first 12 bytes of BLAKE2s-256 over the PL_ENTRIES
  value, as 24 lower-case hex digits. `<h>` is its first digit. A
  reader MUST check this after reading the list.
- Only whole files go in packs, never chunks of large files. Suggested
  writer policy: files of 16KiB or less, in manifest order, closing a
  pack when the next file would pass 256KiB. If fewer than 4 files are
  waiting at the end of a run, store them as plain objects, so a small
  daily run writes no pack and no catalog segment.
- Readers MUST verify each extracted file against its hash.

Cost: 36 bytes a file plus 34 a pack, and 44 bytes a file in the
catalog.

### 4.5 Catalog segment (`catalog/<lo><hi>-<segid>.cat`)

```
common header (ftype 3)
REC_CATALOG  tag 0x8009, length, value     (an envelope when flags bit 0 is set)
```

Fields of the value:

| tag | name | value |
|---|---|---|
| 0x8070 | CT_PACKS | n x { `packid:12` `count:u32` `usize:u32` }: the packs this segment refers to, with each pack's own totals |
| 0x8071 | CT_ENTRIES | m x { `hash:32` `pack:u32` `offset:u32` `len:u32` }, ascending by hash then pack. `pack` indexes CT_PACKS. `offset`/`len` are within the pack's unpacked data. |

- `<lo>` and `<hi>` are two hex digits each: every hash in the segment
  has a first byte in `lo..hi`. A SNAPSHOT writes `00ff`. A merge may
  split by range so that a reader can load part of the catalog from a
  listing alone.
- `<segid>` = first 10 bytes of BLAKE2s-256 over the plaintext value,
  as 20 hex digits. A reader MUST check it. This is the segment's
  integrity check in a plain repository.
- The catalog is the union of all segments. An entry may appear in
  several; a hash may be in several packs. Any will do.
- A segment SHOULD stay under 128KiB (about 2,900 entries). A writer
  flushes one when it reaches that, so a first backup of many small
  files writes several.
- PRUNE merges segments when a pack has died or more than about 16
  segments exist: new segments first, then the old ones deleted (5.2).
- The catalog is derived data. A pack's own list is the truth.

### 4.6 Layout, names, reserved words

```
amisnap.repo
snapshots/<snapid>.mf
snapshots/<snapid>.keep          reserved: protected snapshot (#11)
objects/<hh>/<hex64>
packs/<h>/<24 hex>.pack          29 characters
catalog/<4 hex>-<20 hex>.cat     29 characters
parity/                          reserved (#4)
tmp/
```

Every new name is under 30 characters, so OFS and FFS never cut it and
no prefix matching is needed. Sweeps match the full pattern and leave
anything else alone. A 24-digit pack name can never be taken for an
object name, which is 30 to 64 digits.

Rules for 1.0 whether or not packs are built:

- PRUNE MUST NOT delete `snapshots/<id>.mf` while
  `snapshots/<id>.keep` exists. The marker's content is not
  interpreted yet.
- Readers and PRUNE MUST leave alone any top-level name, and any name
  inside a known directory, that they do not recognise.

### 4.7 Header tags

| tag | name | value |
|---|---|---|
| 0x8018 | PACKS | u8 = 1. Present iff the repository may hold packs. Critical: a reader without packs refuses the repository instead of calling every small file missing. Added at INIT, or later by rewriting the header as REKEY does. |
| 0x0019 | PACK_PREF | `small:u32` `target:u32`: the writer policy chosen at INIT (16384, 262144). Informational. |

COMP_PREF gains value 3. Frame `alg` 3 = one zstd frame (RFC 8878),
under the existing rules.

### 4.8 Reading and writing with packs

- **Resolve a hash:** catalog first (memory, no request), then the
  plain object. A reader that has a pack open looks in its list first.
- **Catalog and pack disagree:** the pack's list wins. If the hash is
  in the list at another offset, use the list and warn. If it is not
  in the list, try other catalog entries for the hash, then the plain
  object, then report the file missing and name the catalog as
  suspect. Never report "corrupt" for this.
- **Is it already stored?** A small file counts as stored only if the
  catalog has it **and** its pack is in this run's listing of
  `packs/` (up to 17 listings at the start of the run). A pack on disk with
  no catalog entry is never trusted; a writer that produces the same
  packid overwrites it. Plain objects are not probed for small files:
  a duplicate is harmless and the probe is the request packing exists
  to remove.
- **Unreadable segment** (bad segid, bad MAC, short): warn loudly.
  SNAPSHOT and RESTORE carry on without it. PRUNE stops.
- **Rebuild:** list `packs/`, read every REC_PACKLIST, write fresh
  segments, delete the old ones. The Python reader does the same in
  memory when `catalog/` is missing or short, so a lost catalog costs
  time and not data. With today's backend API that reads whole packs;
  a ranged read would fetch only the lists.
- **VERIFY:** every ref resolves; every catalogued pack is listed; the
  entries known for a pack number its `count`. FULL reads each pack
  once, checks packid, every file's hash, and that list and catalog
  agree.

### 4.9 Memory

| what | bytes | 10,000 small files | 50,000 |
|---|---|---|---|
| Catalog on disk | 44 an entry | 0.44MB | 2.2MB |
| Catalog in memory, compact (16-byte hash prefix, pack number, offset; `len` comes from the ref) | 22-30 | 0.22-0.3MB | 1.1-1.5MB |
| One open pack: stored + decrypted + unpacked | up to 3 x 256KiB | 0.75MB | 0.75MB |

Estimates from the layouts, not measured on target. SNAPSHOT may skip
loading the catalog when memory is short and lose only dedup of small
files. RESTORE and VERIFY need the whole map: lookups are by hash, so
range-split segments do not help them except by working in several
passes. PRUNE and rebuild can work one hash range at a time.

## 5. Commit order and crash walkthroughs

Backends: **dir** puts to `tmp/` and renames. **S3** puts whole
objects; a streamed put is a multipart upload, invisible until
completed. **WebDAV** today PUTs straight to the final name, streamed
or not, with no MOVE; a dropped connection can leave a short file
there on some servers. The lock is unchanged; a crash leaves it for
the user to remove, as now.

### 5.1 SNAPSHOT

| step | stop here leaves | effect |
|---|---|---|
| 1. Lock; list `packs/`; load catalog | lock | none |
| 2. Open the manifest stream in `tmp/` | dir: tmp file. S3: an open multipart upload (costs storage until aborted; needs a lifecycle rule or a sweep). WebDAV: see below | none |
| 3. Per file, in order: plain objects put; packs put as they fill | objects and packs nothing refers to | garbage. A pack is not used for dedup until its segment exists. |
| 4. Put catalog segment(s) (also allowed every N packs) | segments naming packs that exist | harmless; the next run reuses those files. PRUNE removes them if still unreferenced. |
| 5. Write REC_END; commit the manifest | before commit: as 4 | previous snapshots untouched |
| 6. Unlock | committed | done |

A segment is written only after every pack it names was put
successfully, so no segment ever names a missing pack. A short pack
left by WebDAV at a final name is unlisted, so untrusted, and is
overwritten or swept.

WebDAV needs one of: stream to `tmp/<snapid>.mf` then MOVE; or spool
the manifest locally and PUT once. Streaming for the length of a run
to the final name is not acceptable: a short manifest there stops
PRUNE until removed by hand. This is backend work, not format.

### 5.2 PRUNE

| step | stop here leaves | effect |
|---|---|---|
| 1. Lock. Delete target manifests (never one with `.keep`) | fewer snapshots | garbage only |
| 2. Mark: read every remaining manifest. Any unreadable: stop | - | nothing deleted |
| 3. List objects and packs; load every segment; read the list of any pack no segment names | - | - |
| 4. **Check: every marked hash resolves.** If not, stop and say so | - | a damaged catalog cannot cause a deletion |
| 5. Dead packs = packs with no marked hash | - | - |
| 6. If any pack is dead or segments are many: write new segments without the dead packs' entries | old and new segments together | duplicates, harmless |
| 7. Delete the old segments. Any failure: stop | some old segments left; every pack they name still exists | harmless |
| 8. Delete dead packs | packs no segment names | next PRUNE reads their lists at step 3 and deletes them |
| 9. Sweep plain objects, then `tmp/`, as now | - | as now |

"Pruned or not" is never stored. CT_PACKS totals are for reports and
for choosing what to rewrite.

### 5.3 Rewriting a pack

Between steps 5 and 6: for each pack past the dead-space threshold,
read it, put a new pack of its live files (a different list, so a
different packid), and count the old pack as dead.

| stop after | leaves | effect |
|---|---|---|
| new pack put | a pack no segment names | garbage |
| new segments put | files listed in both packs | either will do |
| old segments deleted | old pack on disk, unnamed | next PRUNE finds all its marked files elsewhere and deletes it |

All three backends give the same result at each step (given the
WebDAV note in 5.1), because every step is a whole-object put or a
delete, and each new name is derived from content, so a retry writes
the same name.

## 6. Sorted manifests (#34)

### 6.1 Order

Within one volume section, entries are ascending by E_PATH, compared
byte by byte as unsigned values, except that `/` ranks below every
other byte; a path that is a prefix of another comes first. So: the
root entry, then each directory followed at once by everything under
it, siblings in byte order. Still "directories before their contents",
which RESTORE's reverse-order metadata pass relies on.

Plain `memcmp` is not this order: `Sub.info` sorts before `Sub/x`
because `.` is below `/`. `index.c` sorts that way today.

No case folding, against #34's suggestion:

- A case-insensitive filesystem cannot hold two names differing only
  in case, so folding changes no order there. It only matters after a
  case-only rename, which then costs one re-read; dedup stores nothing
  new. Today's index lookup is case-sensitive too.
- Folding needs a table. OFS, FFS-International and long-name
  filesystems fold differently, and a host tool (#6) may see `a` and
  `A` side by side.

A reader relying on ORDER MUST check each path against the previous
one and stop relying on it at the first violation.

### 6.2 Writer

The scanner sorts one directory at a time and descends at each
subdirectory's place in the order. Memory: the listings of the
directories on the current path. A flat drawer of 10,000 files is
still one listing of 10,000 names (about 0.4MB, estimate).

The new manifest is written through `put_begin/append/finish` with a
running BLAKE2s for END_HASH and, when encrypted, running ChaCha20 and
MAC. The nonce is known at the start (4.3). The snapid is chosen at
the start, under the lock, because a streamed put needs its name
first; it is written into REC_END. Nothing is held but the current
record.

### 6.3 Reader

The base manifest is read as a stream beside the walk; this needs a
streaming `get` in the backend. Equal paths are compared, a base-only
path is dropped, a new path is read. Entries under an unreadable
directory are copied as they pass.

END_HASH and the MAC come at the end of the file:

- **SNAPSHOT base:** one pass. If the check fails at the end, the new
  manifest is abandoned before commit. Objects already written are
  harmless.
- **RESTORE:** two passes, check then act, so nothing is written from
  an unchecked manifest (#21 stays fixed). Costs a second download.
- **LIST, VERIFY, PRUNE's mark:** one pass; the result is discarded on
  failure. PRUNE finishes all marking before deleting anything.

Encrypted manifests need no format change for this: the MAC is over
the ciphertext, so pass one authenticates without decrypting. The
parser must already survive hostile input, since plain repositories
are unauthenticated.

### 6.4 With packs

Packs fill in walk order, so on the first backup pack order is
manifest order and a full restore reads each pack once. Unchanged
files copy their refs from the base and never touch the catalog. A
changed small file costs one catalog lookup. Manifest records can be
streamed before their pack is flushed, because the manifest commits
last.

Deterministic order plus packids taken from the list means a re-run
after a crash produces the same packs up to the point of the crash,
provided the source did not change. With segments flushed every N
packs, that is most of #5 for small files with no extra format.

## 7. Compatibility

"Older reader" means the code in this tree today; nothing is released.

| new thing | critical? | what an older reader does |
|---|---|---|
| ORDER, VOL_EXCLUDE, REC_VOLEND | no | skips them; reads the manifest as before. Loses VOL_CAPS if it was only in REC_VOLEND. |
| END_SNAPID | yes (0x8052) | refuses the manifest (unknown critical field) |
| Manifest subkeys and nonce | - | encrypted manifest fails its nonce check: refused, loudly |
| `alg` 3 | by rule | refuses that object; already tested behaviour |
| PACKS header tag | yes | refuses the repository |
| `packs/`, `catalog/`, `.keep` | - | LIST skips `.keep` (not `<16 hex>.mf`). Today's PRUNE never looks in `packs/` or `catalog/`, but **would delete a protected snapshot**; hence 4.6. |
| flags bits 1-7 | must-understand | ignores them today; hence D11 before anything uses one |
| ftype 3, 4 | - | never opens them |

- **Version:** stay at 1. The spec is DRAFT until a release writes a
  repository; these changes are what "may still change" was for.
- **Existing test repositories:** plain ones stay readable (no ORDER
  means unsorted, which RESTORE, VERIFY, LIST and PRUNE accept).
  Encrypted ones must be re-created. I suggest no compatibility code
  for unreleased layouts.
- A 1.0 without packs refuses a later repository that has PACKS. That
  is the whole cost of deferring: no data written by 1.0 is affected.

## 8. Can the other issues be added later without a break?

| issue | needs from the format | verdict |
|---|---|---|
| #35 links | E_TYPE 3/4 and E_LINK exist | Yes, once the "earlier in the manifest" words go (now). |
| #5 resume | a manifest in `tmp/` without REC_END is already "not a snapshot" | Yes. Sorted order and stable packids make it cheaper. |
| #3 spanning | objects and packs are independent and at most 256KiB | Yes. Routing stays local state. Catalog and manifests must be on the last volume. |
| #4 parity | a namespace PRUNE ignores | Yes; `parity/` reserved now. Packs raise its value: one bad pack loses many files. |
| #11 protected | must survive an older PRUNE | Only if 1.0 honours `.keep` (now). Not a manifest flag: manifests are hashed, MACed and never rewritten. |
| #13 journaled restore | nothing; the journal lives at the destination | Yes. |
| #32 large files | E_SIZE and ref sizes are u64 | Yes. The limit is the 32-bit DOS API. |
| #38 zstd | `alg` 3 | Defined now, built when ready. |
| #39 lz4.library | none | Yes. |
| #15 exact restore, #37 filters | which paths were filtered out | Needs VOL_EXCLUDE from 1.0, or snapshots made by 1.0 can never be restored exactly with safety. |
| #9 mirroring | - | Yes. packids and segids come from plaintext, so they match across repositories with different cipher or codec. |
| #12 #14 #36 | none | Yes. |

Deliberately left for later:

- **Compressed, block-framed or shared (per-directory) manifests.**
  Largest remaining cost (section 10.4). A later manifest `version` 2.
- **Keyed object names** in encrypted repositories. Names leak file
  identity today, a documented trade. Would be a new CIPHER value.
- **A mark on carried-over entries**, a parent-snapshot field: plain
  non-critical tags whenever wanted.
- **Ranged reads**, for rebuilding from pack lists only: backend API.

Not format, but found on the way: `prune.c`'s mark set cost 65 bytes for
every ref of every remaining manifest (30 snapshots of 10,000 files: about
19MB). **Fixed:** 16 bytes a slot, one slot per distinct object, 256KB for
that case if most files are the same in all of them.

## 9. Does packing earn its complexity?

| | Do nothing | Shared dictionary | Packs + catalog |
|---|---|---|---|
| Space, Workbench files | - | -1 to -10% | -3 to -13% |
| Space, text headers | - | -18 to -27% | -24 to -30% |
| Space on an FFS destination | - | same as above | -16 to -26% (text: -45 to -55%) |
| Objects in the repository | 1 a file | 1 a file | 8-20x fewer at 16KiB (10-12x on Workbench files) |
| First backup, 10,000 tiny files, directory destination | 157s measured | no change | about 100s (estimate) |
| Unchanged daily run | 42s measured | no change | no change |
| New things that must not be lost or wrong | none | the dictionary (loss = every object unreadable) | catalog (rebuildable), each pack (holds up to 1,024 files) |
| PRUNE | as now | as now | must rewrite packs: download, recompress, upload |
| Memory | as now | + dictionary | + 22-30 bytes a packed file, + one pack |
| Library needs | none | dictionary calls in zstd.library and lz4.library (not checked) | none |
| New code (estimate) | 0 | small | large: two file types, catalog load/merge/rebuild, PRUNE rework, reader |

Reading it:

- The 35-40% in #40 is the text best case before overhead. With pack
  lists, catalog and stored fallback counted, the same kind of files
  gives 24-30%, and a Workbench install 3-13%. Amiga disks are mostly
  icons, binaries and already-packed files.
- The real gain is the object count. That is a first-backup and
  full-restore gain. The daily run writes a handful of objects either
  way.
- The cost lands on PRUNE, the one command that deletes data. Without
  rewriting, a pack lives while any file in it does, and scattered
  changes mean old packs never die.
- Verdict: **not yet.** Measure a first backup and a full restore over
  WebDAV on a 68030-class machine, and on a real FFS partition. If the
  cost per object there is several times the 6ms measured on a
  directory, packs are worth building, with rewriting. Otherwise the
  work is better spent on manifests.

## 10. Measurements

The scripts were throwaway prototypes and were not kept.

LZ4 is this repository's `lz4.c` (`LZ4_compress_default`) called from
Python. zlib is CPython's at level 6, not miniz. zstd is CPython 3.15's
`compression.zstd` at level 3. Every object and pack counts its 9-byte
frame and falls back to stored. FFS figures are computed for 512-byte
blocks (header, data and extension blocks; directory blocks ignored).

### 10.1 Samples

| name | what it is | files | size | median | files <= 16KiB | their share of bytes |
|---|---|---|---|---|---|---|
| ndk | `m68k-amigaos/ndk-include` from `ghcr.io/sidick/amiga-dev:2`: C headers. Close to #40's set, not identical (1,022 files, 4.19MB against 1,015 and 3.69MB). | 1,022 | 4.19MB | 1,590 | 96% | 64% |
| wb | Eight AmigaOS 3.2 disks unpacked with `xdftool` (Workbench, Extras, Classes, Fonts, Locale, Storage, GlowIcons, Install): roughly a fresh install. | 912 | 5.06MB | 1,374 | 91% | 38% |
| wb-all | All 35 AmigaOS 3.2 disks. 3,461 files are duplicates across disks. | 5,157 | 21.77MB | 1,156 | 94% | 43% |
| tool | `m68k-amigaos/` from the same image, without `bin/`: headers, docs, guides, m68k `.a`/`.o` libraries. | 2,761 | 42.80MB | 2,417 | 89% | 18% |

The Workbench files were unpacked into the temporary directory and
deleted after measuring. No user data partition was available; wb is
small. Treat it as a direction, not a forecast.

### 10.2 Size and object count

Packs of up to 256KiB. Change is against one object per file with the
same codec; pack lists and catalog are included.

| sample | objects today | packed <= 16KiB: objects | LZ4 | zlib | zstd | FFS, zstd | packed <= 32KiB: objects | LZ4 | zlib | zstd |
|---|---|---|---|---|---|---|---|---|---|---|
| ndk | 1,022 | 51 | -23.7% | -26.7% | -27.0% | -51.9% | 28 | -26.0% | -29.4% | -29.7% |
| wb | 788 | 82 | -6.9% | -8.3% | -10.1% | -23.2% | 38 | -6.9% | -9.6% | -12.6% |
| wb-all | 1,697 | 138 | -3.4% | -4.0% | -4.6% | -18.9% | 73 | -3.7% | -4.7% | -6.3% |
| tool | 2,596 | 344 | -7.3% | -7.8% | -8.4% | -19.4% | 244 | -7.9% | -8.5% | -9.6% |

- Uncompressed repositories grow 0.4-1.6% in bytes and use 3.5-12%
  fewer FFS blocks.
- 64KiB packs instead of 256KiB: LZ4 0-3 points worse, zstd 3-4
  points worse, about four times as many packs.
- 16KiB against 32KiB: 32KiB roughly halves the objects again, but on
  the Workbench sets 57-60% of all bytes are then in packs against
  38-43%, so more to rewrite. 16KiB is the suggestion.

Shared dictionary, one object per file, best dictionary size per
codec, trained on a quarter of the same files (so slightly
flattering):

| sample | LZ4 | zlib | zstd |
|---|---|---|---|
| ndk | -21.3% | -22.8% | -27.2% |
| wb | -4.4% | -5.3% | -10.0% |
| wb-all | -1.5% | -2.1% | -4.8% |
| tool | -6.0% | -6.4% | -7.2% |

### 10.3 Time per object

Copperline, emulated 68030 at 50MHz, 8MB, this tree's AmiSnap built
with GCC 16.2, `bulkstage`'s 10,000 files of about 10 bytes in one
drawer, raw repository on a host directory (HOSTFS). A scratch copy of
`run-perf.sh` with three timers.

| run | time | per file |
|---|---|---|
| First SNAPSHOT (10,000 objects written) | 157.2s | 15.7ms |
| SNAPSHOT, nothing changed | 42.4s | 4.2ms |
| SNAPSHOT NOARCHIVEBIT (all read and hashed, all found stored) | 99.9s | 10.0ms |

So about 4.2ms a file to walk twice, build the index and write the
manifest; 5.8ms to open, read, hash and probe; 5.7ms to put the object
and set the archive bit. Packing removes most of the last and some of
the second: at best 157s to about 100s here (estimate). HOSTFS has no
seeks and no block allocation, so real FFS will cost more per object.
**WebDAV and S3 were not measured**: one existence request and one PUT
per object.

### 10.4 Manifests

From the same run: 1,350,176 bytes for 10,001 entries on the first
snapshot, 1,250,176 on the unchanged one. Sample trees: 135-154 bytes
an entry. So 50,000 files is about 7MB per snapshot, every run, and
does not fit in memory on a 4MB machine in any form but a stream.

The real manifests compress to 36-38% (LZ4), 32-34% (zlib), 29-30%
(zstd). Hashes are a quarter of each entry and do not compress.

### 10.5 Dead space in packs

Synthetic. 10,000 small files with wb-all's sizes (24.8MB), KEEP_LAST
14, one snapshot a day for 150 days, a fixed share of files changed
each day, either scattered or in runs of 25 neighbours. "Extra" is
pack bytes held beyond live bytes, averaged over days 75-150. "Moved"
is bytes re-uploaded by rewriting, as a multiple of new data uploaded.

| changed daily | pattern | never rewrite: extra | rewrite when > 50% dead: extra | moved | when > 25% dead: extra | moved |
|---|---|---|---|---|---|---|
| 0.2% | scattered | 19% | 18% | 0.03x | 13% | 1.1x |
| 1% | scattered | 87% | 33% | 0.6x | 11% | 2.1x |
| 1% | runs | 83% | 22% | 0.4x | 6% | 1.2x |
| 5% | scattered | 229% | 20% | 0.7x | 7% | 2.0x |
| 5% | runs | 131% | 15% | 0.5x | 4% | 1.1x |

"Never rewrite" is not a steady state; it keeps rising. Rewriting at
50% holds the extra to a third or less, and costs up to 0.7 times the
new data again in uploads, plus the downloads. Real change patterns
are unknown.

## 11. Implementation order

Each stage ends with `make test-host` passing and `format.md`, the C
code and the Python reader changed together.

1. **Small fixes (done).** Manifest subkeys, nonce and END_SNAPID (done).
   Flags rule. E_LINK wording. `.keep` honoured by PRUNE; unknown names left alone,
   tested. VOL_EXCLUDE written and shown by LIST. `alg` 3 defined;
   until zstd.library support exists the C side refuses it by name.
2. **Sorted writer (done).** Scanner sorts each directory; ORDER = 1; the
   reader checks order when declared. The index still does the lookups
   and now sorts by the same rule. Cross-check extended.
3. **Streaming (done, except packs).** Streaming `get` on all three backends; WebDAV
   tmp-then-MOVE or local spool. Streaming manifest writer and reader.
   Merge walk replaces the index (D7). REC_VOLEND removes the caps
   pre-pass. Gates: #34's acceptance list, peak memory on the 10k
   tree, the 60s gate.
4. **Codecs.** The codec table of #39, then zstd (#38).
5. **Measure for packs.** First backup and full restore of a Workbench
   partition over WebDAV and onto FFS. Decide D1.
6. **Pack reading** (if D1 is yes). Catalog loader, pack decode in the
   fetch path, VERIFY, Python reader with rebuild-by-scan. Fixtures
   from a small test-only writer. A repository without PACKS behaves
   exactly as before.
7. **Pack writing.** INIT sets PACKS; SNAPSHOT packs; PRUNE gains
   steps 3-8 of 5.2. Crash tests at every step, on `test_crash_safety.c`'s
   pattern, against all three backends.
8. **Pack rewriting and a rebuild command.** Not optional (D2).

## 12. Not verified

- Per-object cost over WebDAV, S3 or real FFS. The packing decision
  rests on it.
- Anything on real hardware. All timing is one emulated machine.
- Memory figures in 4.9 and 6.2: arithmetic, not measurement.
- Whether zstd.library and lz4.library export dictionary calls.
- WebDAV servers' behaviour on an interrupted PUT, and consistency of
  listings on S3-compatible stores other than AWS.
- The 30-character fallback in RESTORE and VERIFY, which is not in
  this worktree. The new names avoid the question by being shorter.
- The churn model's change patterns, and zlib sizes under miniz.
- The code size estimates in section 9.
