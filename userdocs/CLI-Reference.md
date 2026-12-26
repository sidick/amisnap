# CLI Reference

AmiSnap is a single Shell command, `AmiSnap`, dispatched by a required
positional `ACTION` and a set of `KEY=value` (`/K`) or switch (`/S`)
arguments -- standard `ReadArgs()` keyword syntax, so quoting rules are
the usual AmigaDOS ones (wrap a value containing spaces in double
quotes). The full template, verbatim from the binary itself:

```
ACTION/A,SOURCE/K,REPO/K,DEST/K,SNAPID/K,SUBTREE/K,COMMENT/K,FULL/S,
LOG/K,KEEP_LAST/K/N,PARANOID/S,PASSPHRASE/S,COMPRESS/K,TLS13/S,
TLSINSECURE/S,CIPHERS/K,EXCLUDE/K,SIZE/K/N,NOARCHIVEBIT/S,DRYRUN/S,
FORCE/S,AGAINST/K,DELETE/S,RESUME/S,
KEEPOLD/S,SKIPSAME/S
```

`ACTION` is one of `SNAPSHOT`, `RESTORE`, `COMPARE`, `LIST`, `VERIFY`,
`UNDO`, `PRUNE`, `PROTECT`, `UNPROTECT`, `APPLYUAEM`, `INIT`, `REKEY`,
`BENCHMARK`, `HELP` (case-insensitive).
Each keyword below only does something for the actions it's listed
under; giving it elsewhere is silently ignored, not an error, since one
shared template covers every action (see "Why one template" at the end
of this page).

Two ways to get usage help: `AmiSnap ?` is the native AmigaDOS
convention (ReadArgs' own interactive prompt; answer `?` again at that
prompt for the same per-action detail `HELP` prints). `AmiSnap
ACTION=HELP` -- or, since a bare `--help`/`-h`/`-?` parses as the
`ACTION` value directly, `AmiSnap --help` / `AmiSnap -h` / `AmiSnap
-?` -- print the same text non-interactively and exit `RETURN_OK`, for
anyone coming from a Unix background or invoking it from a script.

## Return codes

Every AmigaDOS-standard value, checkable from a script with `IF WARN`
etc.:

| RC | Meaning |
|----|---------|
| 0 (`RETURN_OK`) | Full success. |
| 5 (`RETURN_WARN`) | Completed, but something was degraded or skipped -- reported in the summary line, not fatal. E.g. some files failed to read, some links were skipped, some objects were missing on verify. For `COMPARE`: something is different. |
| 10 (`RETURN_ERROR`) | A usage/argument problem -- e.g. a required keyword missing, or `PRUNE` given both `SNAPID=` and `KEEP_LAST=`. |
| 20 (`RETURN_FAIL`) | The operation could not run at all -- repository unreachable, out of memory, a corrupt/missing manifest, a wrong passphrase. |

Ctrl-C stops any action. It says `***Break`, and the return code is at
least 10. A `SNAPSHOT` that is stopped leaves no snapshot; the next one makes
use of what was already stored.

## SNAPSHOT

```
AmiSnap ACTION=SNAPSHOT SOURCE=<path> REPO=<path> [COMMENT=<text>]
                        [PARANOID] [EXCLUDE=<path>] [COMPRESS=LZ4|DEFLATE|NONE]
                        [NOARCHIVEBIT]
```

Creates a new snapshot of `SOURCE=` (an AmigaDOS path -- a volume,
assign, or subdirectory) inside `REPO=` (see
[Destinations](Backends.md) for what `REPO=` may be). `SOURCE=` and
`REPO=` must not overlap.

- `COMMENT=<text>` -- free-text note stored with the snapshot, shown by
  `LIST`.
- `PARANOID` -- for files at or under the chunk-size threshold, don't
  just trust a metadata match against the previous snapshot: re-read the
  file and cross-check its xxHash32 (recorded on every snapshot,
  paranoid or not) before skipping it. Catches a file whose bytes
  changed while every other piece of metadata (including the archive
  bit) happens to still match. A mismatch is reported separately from
  the ordinary "changed" count. Large (chunked) files skip this check --
  see [Performance](Performance.md).
- `EXCLUDE=<path>` -- a plain-text pattern file naming entries to skip
  entirely (never scanned, never emitted). See
  [Exclude Lists](Exclude-Lists.md) for the file format.
- `COMPRESS=LZ4|DEFLATE|NONE` -- only valid against a repository that
  was created with `INIT ... COMPRESS=` (compression is a repository
  property, fixed at init): overrides that repository's default
  algorithm for this run's new objects. `NONE` stores this run's new
  objects uncompressed (zero CPU cost) while the repository stays a
  compressed one; already-stored objects are never rewritten either
  way. On an uncompressed repository this keyword is an error, not a
  silent no-op.
- `NOARCHIVEBIT` -- don't set the archive bit on each file backed up
  this run. AmiSnap normally sets it (and relies on AmigaDOS clearing
  it again whenever the file is next written) as the one signal its
  own incremental fast path uses to recognize an unchanged file on the
  *next* `SNAPSHOT` without re-reading it. Give this if something else
  on the system needs the archive bit left alone, or if you'd simply
  rather AmiSnap not touch it -- every file is then fully re-read and
  re-hashed on every run (no incremental speed-up at all), but nothing
  else about the backup changes. Not remembered across runs: give it
  again on every `SNAPSHOT` call where it matters, since there is
  nothing in the repository recording that a past run used it.

**Files that can't be read** (locked by another program, a disk error)
are named in the output, and the previous snapshot's copy is carried
into the new one, so `PRUNE` can't delete the last good version. If
there is no earlier copy, the file is named as not in this snapshot.
Either way the return code is 5 (`WARN`).

**Several sources in one repository** work independently: each
`SNAPSHOT` compares against the newest snapshot of the same `SOURCE=`,
looking up to 16 snapshots back. Write it the same way each time --
`DH0:` and `Workbench:` count as different sources, even if they are the
same disk (upper and lower case don't matter). If none is found, every
file is read again, but nothing already stored is stored twice.

**A clock that isn't set**, or is behind the newest snapshot, gets a
warning. The snapshot is still good and still counts as the newest for
`RESTORE` and `PRUNE`; only its recorded date is wrong.

The summary line reports dirs/files seen, how many files were unchanged
(reused without reading), how many failed to read, how many soft/hard
links were skipped, and how many dirs/files an `EXCLUDE=` list matched.

**Links** are saved as links. The exception is a hard link to something
that isn't in the snapshot itself, because it is outside `SOURCE=` or
excluded: one to a file is saved as an ordinary file, one to a drawer is
skipped and named in the log. `RAM:` doesn't say which of its files are
hard links, so there each is saved as a file.

## RESTORE

```
AmiSnap ACTION=RESTORE REPO=<path> DEST=<path> [SNAPID=<id>]
                       [SUBTREE=<path>] [DRYRUN] [FORCE] [DELETE] [KEEPOLD]
                       [SKIPSAME]
AmiSnap ACTION=RESTORE REPO=<path> DEST=<path> RESUME [DRYRUN]
```

Restores content and metadata from a snapshot into `DEST=`. Without
`SNAPID=`, the most recent snapshot is used. Without `SUBTREE=`, the
whole tree is restored; with it, only the entry at that exact path plus
everything under it (a real path-component match, not a string prefix
-- `SUBTREE=Work` does not also match `Workbench`). Full relative paths
are always preserved under `DEST=`, even for a subtree restore --
restoring `SUBTREE=Work/Projects` into `DEST=RAM:Recovered` produces
`RAM:Recovered/Work/Projects/...`, not a flattened copy.

**Before anything is written**, `RESTORE` compares the snapshot with what
is in `DEST=` and prints a plan:

```
Plan: 12 new files, 3 changed, 303 that look the same; 2 new drawers, 0 links
Space: at least 2810 KB needed, 48112 KB free
```

It stops there, having written nothing, if

- there isn't enough space. A file is written under another name before
  the old one is deleted, and the plan allows for that. On OFS and FFS
  disks the figure is exact; elsewhere it is the least it can be, so a
  restore can still run out of space. A hard link that has to become a
  copy isn't included.
- a file has the name of a drawer in the snapshot, or the other way round.
- the disk is write-protected or still being validated.

`FORCE` goes ahead in spite of the first and last of these, for a volume
that reports wrong figures. If a volume doesn't report any, `RESTORE` says
so and goes ahead. Names that may be too long for the disk are listed, and
the return code is 5.

`DRYRUN` prints the plan with a line for every change, and stops. `DEST=`
isn't even made. "Look the same" means the same size, date, protection and
comment; `RESTORE` writes those files again too, unless `SKIPSAME` is
given. `DRYRUN` doesn't read the
contents in the repository: `VERIFY FULL` checks those.

If `DEST=` is a URL, the plan only says how much will be written.

Then everything to be restored is read and checked, so a damaged or
missing object stops the restore before anything is written. With
`SUBTREE=`, damage elsewhere in the snapshot doesn't matter. Each file is
checked again as it is written. Metadata (protection, comment, datestamp,
owner where supported) is applied after content, so a restrictive
protection mask never blocks the restore itself. A file that is already
in `DEST=` is replaced, even if it is protected from deletion.

**`DELETE`** also deletes what is in `DEST=` but not in the snapshot, so
that `DEST=` ends up as the snapshot has it. Without it, files added since
the snapshot stay. **There is no undo**, and what is deleted may not be in
the repository at all, so look at the list first:

```
AmiSnap ACTION=RESTORE REPO=Backup:MyRepo DEST=Work: DELETE DRYRUN
```

- The plan lists everything that will be deleted, and counts it, before
  anything is written. `RESTORE` doesn't ask.
- Nothing is deleted until every file has been restored. If the restore
  fails before that, nothing has been deleted. So the disk needs room for
  both at once.
- With `SUBTREE=`, nothing outside it is deleted.
- What the snapshot's exclude rules left out stays. So does anything that
  `SNAPSHOT` couldn't read: it is listed as `Keep`, and the return code is 5.
- If `DEST=` isn't where the snapshot was taken, `DELETE` only works with
  `FORCE`. Restoring into the wrong drawer would delete everything in it.
- It refuses if the repository is in `DEST=`, or if `DEST=` has another
  repository with snapshots that this snapshot doesn't have.
- It refuses with a snapshot that doesn't record what it left out, which
  AmiSnap has only done since `DELETE` exists.
- Files protected from deletion are deleted too. One that is in use stays,
  and is named in the log. So put `LOG=` outside `DEST=`.

**A restore that is cut off**, by Ctrl-C, a full disk or a power failure,
leaves `DEST=` partly restored. `RESTORE` keeps a note of what it is doing
in `DEST=`, in the drawer `amisnap-restore.tmp`, until it is done. To finish
the job:

```
AmiSnap ACTION=RESTORE REPO=Backup:MyRepo DEST=Work: RESUME
```

- `RESUME` takes the snapshot, `SUBTREE=` and `DELETE` from the note.
  Giving the same `RESTORE` again does the same.
- Files that are there already, with the right contents, aren't fetched or
  written again. Each is read to make sure.
- A different `RESTORE` into the same place is refused, as it would leave a
  mixture. `FORCE` does it anyway.
- Files that were replaced are gone, unless `KEEPOLD` was given: see
  [UNDO](#undo).
- A `SNAPSHOT` of a place with an unfinished restore warns, and leaves
  `amisnap-restore.tmp` out.
- This doesn't work if `DEST=` is a URL: run the whole `RESTORE` again.

**`KEEPOLD`** keeps what is replaced or deleted, so that [UNDO](#undo) can
take the restore back. The old files are moved to the drawer `amisnap-undo`
in `DEST=`.

- `DEST=` needs room for the old files and the new ones.
- The drawer stays until you delete it or use `UNDO`. While it is there,
  another `RESTORE` into the same place is refused.
- `SNAPSHOT` and `COMPARE` leave the drawer out.
- This doesn't work if `DEST=` is a URL.

**`SKIPSAME`** leaves files alone that look the same as in the snapshot,
which makes a restore over a mostly unchanged drawer much faster. They
aren't fetched from the repository either. The log counts them as
`Already there`.

- A file with a clear archive bit is read first, and only left alone if its
  contents are right. AmigaDOS clears that bit when a file is written, and
  `SNAPSHOT` sets it. So most files are only looked at after a `SNAPSHOT`,
  but are read after a `RESTORE`.
- What it can miss: a file with damaged contents, for example after a disk
  error, or one that was changed and backed up again since, by a program
  that put the old date back. On a filesystem that doesn't clear the
  archive bit when a file is written, it can miss any change that keeps the
  size and the date. To be certain, leave `SKIPSAME` out, or run
  `COMPARE FULL` afterwards.
- `RESUME` ignores it, and reads every file.
- This doesn't work if `DEST=` is a URL.

**Links** are made last, and replace a file of the same name:

- A soft link gets the text it had. One to a full path, such as
  `Work:Docs/Notes`, still leads there, not into `DEST=`.
- A hard link leads to the restored file or drawer. Where the filesystem
  has no hard links, a file is copied instead. With `SUBTREE=`, what it
  leads to must be in the subtree, or in `DEST=` already.
- A link that can't be made is named in the log, and the return code is 5.

If `DEST=` is a URL, only the contents of files are restored: no metadata
and no links.

## COMPARE

```
AmiSnap ACTION=COMPARE REPO=<path> [SNAPID=<id>] [SOURCE=<path>]
                       [SUBTREE=<path>] [FULL]
AmiSnap ACTION=COMPARE REPO=<path> [SNAPID=<id>] AGAINST=<id>
                       [SUBTREE=<path>]
```

Lists what has changed on the disk since a snapshot, for example after
running an installer. It writes nothing, neither to the disk nor to the
repository.

```
Comparing snapshot 0000ffff00000002 with what is now in "Work:"
Changed:  Prefs/env (contents, 812 to 840 bytes, date)
Added:    Libs/new.library
Metadata: Tools/Edit (protection)
Removed:  Tools/Old
Compare 0000ffff00000002: 1 added, 1 removed, 1 changed, 1 with other metadata, 310 the same
```

- `SNAPID=` -- the snapshot to compare with. Without it, the newest one;
  with `SOURCE=`, the newest of that source.
- `SOURCE=` -- the directory to look at. Without it, the one the snapshot
  was taken of. Give both to check a restored copy against its snapshot.
- `SUBTREE=` -- only this file or directory. Upper and lower case don't
  matter here.
- `FULL` -- read every file. Without it, a file is only read if `SNAPSHOT`
  would read it: something about it is different, or its archive bit is
  clear. So a program that changes a file and puts the date and the archive
  bit back is only found with `FULL`. On a filesystem that doesn't clear
  the archive bit when a file is written, a change that keeps the size and
  the date needs `FULL` too.
- `AGAINST=<id>` -- compare with this later snapshot, not with the disk.
  No file is read.

A renamed file is listed as removed and added. What the snapshot's exclude
rules left out isn't listed. Archive bits don't count, and drawers and
links of which only the date is different are just counted. Owners are only
compared if both sides have them.

The return code is 0 if nothing is different, and 5 if something is or
couldn't be read, so a script can use `IF WARN`.

## LIST

```
AmiSnap ACTION=LIST REPO=<path>
```

Prints every snapshot in the repository: id, number of entries, source,
number of exclude rules if it was made with any, whether it is
[protected](#protect-and-unprotect), and comment.

## VERIFY

```
AmiSnap ACTION=VERIFY REPO=<path> [SNAPID=<id>] [FULL]
```

Without `SNAPID=`, verifies the most recent snapshot. Structural verify
(the default) checks the manifest decodes and every referenced object
exists; `FULL` additionally re-reads and re-hashes every object's
content against its recorded BLAKE2s-256. `VERIFY` never aborts early on
finding a problem -- its whole point is a complete report, so a run
always finishes and tells you exactly how many objects are missing or
corrupt.

## PRUNE

```
AmiSnap ACTION=PRUNE REPO=<path> SNAPID=<id>
AmiSnap ACTION=PRUNE REPO=<path> KEEP_LAST=<n>
```

Exactly one of `SNAPID=` or `KEEP_LAST=` must be given -- combining them
or giving neither is a usage error, not a guess at what you meant.
`SNAPID=<id>` deletes exactly that one snapshot. `KEEP_LAST=<n>` keeps
the `n` most recent snapshots **of each `SOURCE=`** and deletes every
older one, so a volume you back up monthly isn't pushed out by one you
back up daily. A source you no longer back up keeps its last `n` too;
delete those with `SNAPID=`. If a snapshot is too damaged to tell which
source it is of, nothing is deleted and it is named. Either way,
pruning deletes the target snapshot's manifest(s) first, then sweeps any
content object no longer referenced by any surviving snapshot -- a
crash partway through a `PRUNE` never corrupts a snapshot that wasn't
being deleted.

Calendar-bucketed retention (daily/weekly/monthly, beyond plain
"keep the last N") is not implemented yet.

A [protected](#protect-and-unprotect) snapshot is never deleted.
`SNAPID=` with one stops with an error; `KEEP_LAST=` passes over it, names
it, and doesn't count it as one of the `n`.

## PROTECT and UNPROTECT

```
AmiSnap ACTION=PROTECT REPO=<path> [SNAPID=<id>]
AmiSnap ACTION=UNPROTECT REPO=<path> SNAPID=<id>
```

`PROTECT` keeps `PRUNE` from deleting a snapshot, for example the last one
from before a system upgrade. Without `SNAPID=` it is the newest.
`UNPROTECT` takes that away again. Neither needs the passphrase of an
encrypted repository.

A protected snapshot has a file next to it in the repository, such as
`snapshots/000045e2041b07f0.keep`, which can also be made or deleted by
hand. It only stops `PRUNE`: anyone who can write to the repository can
still delete the files themselves.

## UNDO

```
AmiSnap ACTION=UNDO DEST=<path> [DRYRUN]
```

Takes back a `RESTORE` with `KEEPOLD`, finished or cut off. Everything it
touched gets back its contents, dates, protection bits, comments and links,
and what it added is deleted. The repository isn't needed. `DRYRUN` lists
what would happen.

- **Files changed since the restore** aren't lost: they are moved to
  `amisnap-undo/changed`, and the old ones take their place.
- A drawer the restore added stays if there is something new in it.
- If `UNDO` is stopped, or something is in use, run it again.
- The return code is 5 if anything of the above happened, or there is
  nothing to undo.

If the restore is what you wanted, delete `amisnap-undo` instead:

```
1.C:> Delete Work:amisnap-undo ALL FORCE
```

## APPLYUAEM

```
AmiSnap ACTION=APPLYUAEM SOURCE=<path>
```

Walks `SOURCE=` looking for `.uaem` sidecar files (the FS-UAE/Amiberry/
Copperline host-directory-metadata convention: one plain-text line per
entry recording protection flags, datestamp, and an optional comment)
and applies each one to its corresponding real file via `SetComment()`/
`SetFileDate()`/`SetProtection()`. This is for metadata that arrived via
that convention -- e.g. a tree prepared on a PC and mounted into an
emulator's host-directory filesystem -- not part of AmiSnap's own
`SNAPSHOT`/`RESTORE` cycle, which applies metadata directly and never
needs `.uaem` sidecars for itself.

## INIT

```
AmiSnap ACTION=INIT REPO=<path> [PASSPHRASE] [COMPRESS=LZ4|DEFLATE]
```

One-time setup for an encrypted and/or compressed repository. Refuses
to run against a repository that's already initialized.

- `PASSPHRASE` -- make the repository encrypted; see
  [Encryption](Encryption.md) for the full picture.
- `COMPRESS=LZ4|DEFLATE` -- make the repository compressed: every
  content object is stored inside a compression frame, with the chosen
  algorithm as the default for every future `SNAPSHOT` (overridable
  per run -- see `SNAPSHOT`'s own `COMPRESS=`). `LZ4` is the
  CPU-budget choice (fast on a 68030, modest ratios); `DEFLATE`
  compresses harder and costs more CPU -- the right trade for a slow
  uplink. Files that don't shrink (LhA archives, ADFs, mods) are
  detected and stored raw inside their frame automatically, so
  compression is never a net loss. This choice is fixed for the
  repository's lifetime.

The two options compose. `INIT` with neither is a usage error: a
plain, uncompressed repository needs no `INIT` step at all -- just
`SNAPSHOT` straight to `REPO=`.

## REKEY

```
AmiSnap ACTION=REKEY REPO=<path>
```

Changes an encrypted repository's passphrase without touching the
repository key itself, so every already-written object and manifest
stays readable. Prompts for the current passphrase (failing closed on a
wrong one) and then the new one, twice.

## BENCHMARK

```
AmiSnap ACTION=BENCHMARK REPO=<path> [SOURCE=<path>] [SIZE=<bytes>]
```

Measures this machine and this destination together, so the
`COMPRESS=` choice at `INIT` (see above) can be a real answer instead
of a guess -- the right choice depends on the ratio of *this* CPU's
compression speed to *this* destination's real write throughput, and
that ratio varies enormously across the Amiga install base (a bare
68020 to an accelerated 060; a mounted local volume to WebDAV over
home broadband).

- Builds a sample: if `SOURCE=` is given, real file content read from
  it (up to `SIZE=`, default 512KiB) -- more representative of your
  actual data than a synthetic guess. Without `SOURCE=`, a synthetic
  50/50 mix of compressible and incompressible data, standing in for
  the realistic blend a real volume holds (text/structured data next
  to already-packed archives and tracker modules).
- Writes and reads that sample back from `REPO=` to measure real
  destination throughput (under `tmp/`, removed afterward; a later
  `PRUNE` sweeps it up even if removal itself fails).
- Times LZ4 and DEFLATE compressing the same sample.
- Reports each measurement, an estimated effective throughput for
  `NONE`/`LZ4`/`DEFLATE` (compress time plus write time at the
  measured rates), and which one to pass to `INIT ... COMPRESS=`.

To compare `CIPHERS=` choices for an `https://` destination, re-run
`BENCHMARK` once per candidate value and compare the "Destination
write" line -- see [Performance](Performance.md). `BENCHMARK`
deliberately doesn't loop over ciphers itself: AmiSSL has a real,
documented history of handshake fragility on this platform (see
`docs/implementation-plan.md`'s TLS section), and reopening it
repeatedly inside a shipped command is exactly the kind of thing that
provoked it before.

## HELP

```
AmiSnap ACTION=HELP
```

Prints the template plus the per-action detail above and exits
`RETURN_OK`. `--help`, `-h`, and `-?` are recognized as aliases (a
bare `AmiSnap --help` parses `--help` straight into the positional
`ACTION` value, so no special argument handling was needed beyond
recognizing those strings alongside the other action names).

## Cross-action keywords

- `LOG=<path>` -- also write every diagnostic/summary line to this file
  (opened unbuffered, so a crash or hang never leaves behind a
  misleadingly-empty log). Independent of `ACTION`.
- `TLS13` -- allow TLS 1.3 for this run's `https://` destinations (the
  default sticks to TLS 1.2; see [Destinations](Backends.md)).
- `TLSINSECURE` -- disable certificate verification entirely for this
  run's `https://` destinations. An explicit, deliberate opt-out --
  useful for a self-signed certificate on a home-lab NAS/WebDAV server,
  never a default.
- `CIPHERS=<list>` -- force a specific TLS cipher/list (a CPU-budget
  lever on accelerated hardware, not a security setting -- see
  [Performance](Performance.md)).

## Why one template

AmiSnap uses a single combined `ReadArgs()` template with `ACTION` as
the one required positional field, rather than a separate template per
action. `ReadArgs()`'s own `/A` (required) can't be made conditional on
another field's value, so each action validates its own required
keywords itself after parsing (e.g. `SNAPSHOT` without `SOURCE=`/`REPO=`
is a normal `RETURN_ERROR`, not a template-level rejection).
