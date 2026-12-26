# Real-hardware test

Version 1.0 waits for one full backup rotation on a real Amiga. Part 1 is
about half an hour with files made for the test. Part 2 is the rotation
itself, with your own files, spread over three days.

**Keep another backup of anything you care about.** Part 1 only touches the
drawers `Work:SnapTest`, `Work:SnapBack` and `Backup:SnapRepo`. Part 2 reads
your files and sets their archive bits, but restores next to them, never
over them.

Before you start:

- Read `Work:` as any partition with 20 MB free, and `Backup:` as wherever
  backups go: another disk or a network drive.
- Copy `AmiSnap` (from `make m68k-docker`, in `build/`) to `C:`.
- Check that the clock is right: `Date`.
- `Prompt "%N.%R.%S> "` shows the return code of the last command as the
  second number. 0 is good, 5 is a warning, 10 and more is an error.

Tick what matches. For anything else, write down the step and what AmiSnap
said.

## Part 1: made-up files

### 1. Make something to back up

```
MakeDir Work:SnapTest
Copy SYS:Prefs Work:SnapTest/Prefs ALL CLONE QUIET
Echo >Work:SnapTest/note "first version"
Filenote Work:SnapTest/note "a comment"
Echo >Work:SnapTest/locked "cannot be deleted"
Protect Work:SnapTest/locked -d
MakeLink Work:SnapTest/link Work:SnapTest/note
```

- [ ] No errors. If `MakeLink` refuses, try it with `HARD` at the end, which
      older versions may want. Not every filesystem has links: go on without.

### 2. Back up and check

```
AmiSnap SNAPSHOT SOURCE=Work:SnapTest REPO=Backup:SnapRepo COMMENT=first
AmiSnap VERIFY REPO=Backup:SnapRepo FULL
AmiSnap COMPARE REPO=Backup:SnapRepo FULL
```

- [ ] `SNAPSHOT`: 0 failed. Return code 0.
- [ ] `VERIFY`: 0 missing, 0 corrupt.
- [ ] `COMPARE`: 0 added, 0 removed, 0 changed, 0 with other metadata.

### 3. Change something and back up again

```
Echo >Work:SnapTest/note "second version"
Echo >Work:SnapTest/new "a new file"
AmiSnap SNAPSHOT SOURCE=Work:SnapTest REPO=Backup:SnapRepo COMMENT=second
```

- [ ] Much faster than the first, with most files `unchanged`.

### 4. Do some damage, and back that up too

```
Delete Work:SnapTest/Prefs ALL FORCE QUIET
Echo >Work:SnapTest/note "broken"
Echo >Work:SnapTest/stranger "in the way"
AmiSnap SNAPSHOT SOURCE=Work:SnapTest REPO=Backup:SnapRepo COMMENT=damaged
AmiSnap LIST REPO=Backup:SnapRepo
```

- [ ] `LIST` shows `first`, `second` and `damaged`.

Put the ids it shows for `first` and `second` here, in place of the zeros:

```
Set FIRST 0000000000000001
Set SECOND 0000000000000002
```

### 5. Restore somewhere else

```
AmiSnap RESTORE REPO=Backup:SnapRepo SNAPID=$FIRST DEST=Work:SnapBack
AmiSnap COMPARE REPO=Backup:SnapRepo SNAPID=$FIRST SOURCE=Work:SnapBack FULL
List Work:SnapBack
Type Work:SnapBack/note
```

- [ ] `COMPARE`: all zeros again, return code 0.
- [ ] `note` says `first version` and has its comment. `locked` has no `d`.
      The dates are the old ones.

### 6. Restore in place, then take it back

```
AmiSnap RESTORE REPO=Backup:SnapRepo SNAPID=$SECOND DEST=Work:SnapTest DELETE DRYRUN
AmiSnap RESTORE REPO=Backup:SnapRepo SNAPID=$SECOND DEST=Work:SnapTest DELETE KEEPOLD
AmiSnap COMPARE REPO=Backup:SnapRepo SNAPID=$SECOND FULL
```

- [ ] `DRYRUN` lists `Prefs` and what is in it as new, `note` as changed, the
      link, and `stranger` to be deleted. Nothing else.
- [ ] `COMPARE`: all zeros.

```
AmiSnap UNDO DEST=Work:SnapTest
AmiSnap COMPARE REPO=Backup:SnapRepo FULL
```

- [ ] The damage is back: compared with `damaged`, all zeros.

### 7. Prune

```
AmiSnap PRUNE REPO=Backup:SnapRepo KEEP_LAST=2
AmiSnap LIST REPO=Backup:SnapRepo
AmiSnap VERIFY REPO=Backup:SnapRepo SNAPID=$SECOND FULL
```

- [ ] `first` is gone, and `second` still has 0 missing, 0 corrupt.

### 8. Clean up

```
Delete Work:SnapTest Work:SnapBack Backup:SnapRepo ALL FORCE QUIET
```

## Part 2: the rotation

Pick a drawer you use every day, with at least a few hundred files, and
read `Work:Mine` as that. There must be room for a second copy of it on
`Work:`. Time the first `SNAPSHOT`.

**Days 1, 2 and 3**, with normal use in between:

```
AmiSnap SNAPSHOT SOURCE=Work:Mine REPO=Backup:MyRepo
```

- [ ] Return code 0 each day, or 5 with a named file that really was in use.

**Day 3**, after that:

```
AmiSnap PRUNE REPO=Backup:MyRepo KEEP_LAST=2
AmiSnap VERIFY REPO=Backup:MyRepo FULL
AmiSnap RESTORE REPO=Backup:MyRepo DEST=Work:MineBack
```

- [ ] `VERIFY`: 0 missing, 0 corrupt.
- [ ] Press Ctrl-C halfway through `RESTORE`. It stops, and says that
      `RESUME` finishes it.

`RESUME` names the snapshot it finishes. Put that id in place of the zeros:

```
AmiSnap RESTORE REPO=Backup:MyRepo DEST=Work:MineBack RESUME
Set LAST 0000000000000003
AmiSnap COMPARE REPO=Backup:MyRepo SNAPID=$LAST SOURCE=Work:MineBack FULL
```

- [ ] `COMPARE`: all zeros.
- [ ] A program and a document in `Work:MineBack` open as they should.

**On a PC or Mac**, if it can reach the repository:

```sh
python3 tools/amisnap_reader.py verify MyRepo --full
```

- [ ] It finds no problems.

Then delete `Work:MineBack`, and keep the repository or not, as you like.

## What to report

Results go in a GitHub issue called "Real-hardware rotation":

- Amiga, CPU and speed, RAM, Kickstart and Workbench version
- disk or network drive, and filesystem, of `Work:` and `Backup:`
- number of files and size of `Work:Mine`
- time of the first `SNAPSHOT`, and of those on days 2 and 3
- which boxes weren't ticked, and what AmiSnap said

Add `LOG=RAM:snap.log` to a command to keep what it says. Look through a log
before posting it: it can contain the names of your files.
