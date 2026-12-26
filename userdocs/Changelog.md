# Changelog

AmiSnap has not had a tagged release yet -- see
[the index page](index.md)'s note on beta status. This page tracks
major milestones during development; once the first release ships, it
will follow the project's usual `VERSION.REVISION` scheme
(`version.mk`).

## Unreleased (0.1, in development)

- **Core engine**: repository format v1 (draft), content-addressed
  objects (BLAKE2s-256), atomic manifest commit, metadata-first
  incremental change detection (archive bit as corroboration, never
  sole evidence), full/subtree restore with content verification,
  structural and `FULL` (re-hashing) verify, mark-and-sweep prune
  (`KEEP_LAST=<n>` and single-`SNAPID=` forms).
- **Amiga metadata**: `ExAll()`-based capture and `SetProtection()`/
  `SetComment()`/`SetFileDate()`/`SetOwner()` restore, with honest,
  counted gaps for owner (needs AmigaOS V39+).
- **Links**: soft and hard links are saved and restored as links. See
  [RESTORE](CLI-Reference.md#restore) for filesystems without them.
- **Restore plan**: `RESTORE` checks the free space and what is in the way
  before it writes anything, and `DRYRUN` lists every change it would make.
  See [RESTORE](CLI-Reference.md#restore).
- **`RESTORE DELETE`**: also deletes what was added since the snapshot. Off
  unless asked for; see [RESTORE](CLI-Reference.md#restore). It needs a
  snapshot taken by this version or later.
- **`RESTORE RESUME`**: finishes a restore that was cut off.
- **`RESTORE KEEPOLD`** and **`UNDO`**: keep what a restore replaces or
  deletes, and take the restore back. See
  [UNDO](CLI-Reference.md#undo).
- **`RESTORE SKIPSAME`**: leaves files alone that look the same as in the
  snapshot. See [RESTORE](CLI-Reference.md#restore).
- Fixed: `RESTORE` failed if a soft link stood where a file was to go.
- Fixed: Ctrl-C could end AmiSnap on the spot and leave the repository
  locked. It now stops cleanly.
- **`COMPARE`**: lists what was added, removed or changed on the disk since a
  snapshot, or between two snapshots. See
  [COMPARE](CLI-Reference.md#compare).
- `RESTORE` with a `SUBTREE=` that isn't in the snapshot is now an error.
- Fixed: `RESTORE` over existing files stopped at the first one protected
  from deletion.
- **Destinations**: mounted volume (Tier 1), WebDAV (`http://`/
  `https://`, real TLS via AmiSSL), and S3-compatible object storage
  (`s3://`, SigV4 signing, real multipart upload for large objects).
- **Encryption**: optional, per-repository (`INIT ... PASSPHRASE`),
  ChaCha20 + keyed-BLAKE2s framing, PBKDF2 key derivation calibrated to
  the machine running it, `REKEY` without re-encrypting existing
  content.
- **Large files**: fixed-size chunking (256KiB default) so neither
  `SNAPSHOT` nor `RESTORE` needs to hold a whole large file in memory.
- **Exclude lists**: `EXCLUDE=<path>` skips named files/directories
  before they're ever examined -- see [Exclude Lists](Exclude-Lists.md).
- **Disaster recovery**: an independent, stdlib-only Python 3 reference
  reader (`tools/amisnap_reader.py`) that lists/verifies/restores a
  repository without any Amiga or AmiSnap's own code involved, plus
  `.uaem` sidecar export/import for metadata a bare PC can't apply
  directly.
- **Safer snapshots**: a file or drawer that can't be read keeps its
  copy from the previous snapshot and is named in the output; snapshots
  stay in order when the Amiga's clock is unset or goes backwards.
- **Encryption fixed; re-create encrypted repositories.** Two snapshot
  lists could be encrypted with the same nonce if the newest snapshot
  was deleted while the clock was behind, which leaks information about
  both. The fix changes the format, so an encrypted repository made by
  an earlier build can no longer be opened. Others are not affected.
- **Less memory, faster**: `SNAPSHOT` no longer loads the previous
  snapshot's file list. See [Performance](Performance.md#memory). The
  first backup after updating reads every file once, because lists from
  earlier builds aren't in the order this needs.
- **`RESTORE` with `SUBTREE=`** checks only the files it restores, not the
  whole snapshot: faster, and damage elsewhere no longer stops it. It
  also needs far less memory.
- Fixed: `RESTORE` left an empty `tmp` drawer behind, and failed if the
  snapshot had a file of that name at its top level.
- **Safer WebDAV uploads**: a file gets its real name on the server only
  once all of it has arrived, so a dropped connection can't leave a
  broken one behind. It also takes fewer requests than before.
- **Protected snapshots**: `PROTECT` keeps `PRUNE` from ever deleting a
  snapshot. See [PROTECT](CLI-Reference.md#protect-and-unprotect).
- Snapshots record the exclude rules they were made with. `LIST` shows how
  many, and the source.
- `PRUNE` needs far less memory: 16-43 bytes for each different file
  stored, however many snapshots use it.
- **Movable repositories**: a repository copied from an OFS or FFS disk,
  which shortens the names of its files, now works in its new place.
- **Safer pruning**: `KEEP_LAST=<n>` counts each `SOURCE=` separately.
  Fixed: `PRUNE` on a repository stored on an OFS or FFS disk deleted
  data that the remaining snapshots still needed. If you ran it on one
  with an earlier build, check the repository with `VERIFY`.
- **Testing**: host unit/vector tests, a C/Python cross-implementation
  check in CI, and on-target verification against real emulated
  AmigaOS (Copperline) -- including real FFS/OFS/international-FFS
  floppy images, a real independent WebDAV server, and a real
  independent S3 server implementation.

Not yet implemented: calendar-bucketed (daily/weekly/monthly) prune
retention beyond `KEEP_LAST=<n>`, snapshot
spanning across fixed-capacity removable media, TLS for `s3://`
destinations, and user documentation/release packaging beyond this page
(in progress).
