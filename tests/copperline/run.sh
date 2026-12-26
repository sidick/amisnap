#!/bin/sh
# run.sh -- headless Copperline on-target smoke test for AmiSnap
# (implementation-plan.md Phase 1 item 8).
#
# Boots a minimal (no-Workbench) A1200/68020 from ./boot (a host
# directory Copperline mounts live -- see machine.toml). The boot
# script (boot/S/Startup-Sequence) runs: C:stage (creates a small
# source tree with deliberately non-default metadata), two AmiSnap
# SNAPSHOTs back to back over the *unchanged* tree (exercising the
# archive-bit incremental fast path -- implementation-plan.md's "The
# archive bit is corroboration, never sole evidence" policy), C:modify
# (overwrites one file, both changing its content and clearing its
# archive bit), a third SNAPSHOT (must re-read exactly that one file
# while everything else stays recognized as unchanged), then AmiSnap
# LIST/VERIFY/RESTORE (each via LOG=<path> to its own file on the
# Results: mount, not Shell redirection) and C:readback (Examine()s the
# restored tree, an independent verification channel from AmiSnap's own
# reporting). Every host-mounted directory is staged before launch and
# read back after -- implementation-plan.md's item 8 scope.
#
# Prereqs:
#   - copperline on PATH (brew install copperline)
#   - a Kickstart 3.1 A1200 ROM staged at nondistribution/roms/ (see
#     that directory's own README) -- KICK= overrides the default path.
#     Skips cleanly (exit 0, not a false pass) if absent, since CI has
#     no such asset.
#   - the cross-built AmiSnap binary and the stage/readback fixtures
#     (`make m68k copperline-fixtures`)
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)

COPPERLINE=${COPPERLINE:-copperline}
KICK=${KICK:-$ROOT/nondistribution/roms/a1200-kick31-40.68.rom}
BENCH=${BENCH:-210}

AMISNAP_BIN="$ROOT/build/AmiSnap"
STAGE_BIN="$ROOT/build/copperline-fixtures/stage"
READBACK_BIN="$ROOT/build/copperline-fixtures/readback"
MODIFY_BIN="$ROOT/build/copperline-fixtures/modify"
TROUBLE_BIN="$ROOT/build/copperline-fixtures/trouble"
SHORTEN_BIN="$ROOT/build/copperline-fixtures/shorten"
LINKS_BIN="$ROOT/build/copperline-fixtures/links"

if [ ! -e "$KICK" ]; then
    echo "SKIP: no Kickstart ROM at $KICK (see nondistribution/README.md) -- not an asset CI has"
    exit 0
fi
command -v "$COPPERLINE" >/dev/null || { echo "FAIL: $COPPERLINE not found" >&2; exit 2; }
[ -e "$AMISNAP_BIN" ] || { echo "FAIL: missing $AMISNAP_BIN (run: make m68k)" >&2; exit 2; }
[ -e "$STAGE_BIN" ] || { echo "FAIL: missing $STAGE_BIN (run: make copperline-fixtures)" >&2; exit 2; }
[ -e "$READBACK_BIN" ] || { echo "FAIL: missing $READBACK_BIN (run: make copperline-fixtures)" >&2; exit 2; }
[ -e "$MODIFY_BIN" ] || { echo "FAIL: missing $MODIFY_BIN (run: make copperline-fixtures)" >&2; exit 2; }
[ -e "$TROUBLE_BIN" ] || { echo "FAIL: missing $TROUBLE_BIN (run: make copperline-fixtures)" >&2; exit 2; }

echo "ROM: $KICK"

# --- reset every host-mounted directory to a known, empty state ------------
# (except boot/, which we're about to (re)populate) -- a previous local run
# must never leak into this one.
for d in source repo restored results; do
    rm -rf "$HERE/$d"
    mkdir -p "$HERE/$d"
done
mkdir -p "$HERE/boot/C" "$HERE/boot/S"
cp "$AMISNAP_BIN" "$HERE/boot/C/AmiSnap"
cp "$STAGE_BIN" "$HERE/boot/C/stage"
cp "$READBACK_BIN" "$HERE/boot/C/readback"
cp "$MODIFY_BIN" "$HERE/boot/C/modify"
cp "$TROUBLE_BIN" "$HERE/boot/C/trouble"
cp "$SHORTEN_BIN" "$HERE/boot/C/shorten"
cp "$LINKS_BIN" "$HERE/boot/C/links"
cp "$ROOT/build/copperline-fixtures/interrupt" "$HERE/boot/C/interrupt"

# --- boot windowless; --benchmark-until runs with no window until the
# given emulated time, then exits (amiauth/copperline-bridgeboard-plugin's
# own pattern -- no JSON-RPC control server needed since nothing here
# needs indefinite runtime or live interaction). cd so `path = "boot"`
# etc. in machine.toml resolve relative to this directory. --cpu 68020
# explicit even though machine.toml already sets it (AmiPilot's own
# documented lesson: don't rely on a single implicit source for this).
OUT=$(mktemp)
cleanup() { rm -f "$OUT"; }
trap cleanup EXIT INT TERM

set +e
( cd "$HERE" && "$COPPERLINE" --config machine.toml --cpu 68020 --noaudio \
    --benchmark-until "$BENCH" "$KICK" ) >"$OUT" 2>&1
CL_RC=$?
set -e

echo "----- copperline output -----"
cat "$OUT"
echo "------------------------------"
[ "$CL_RC" -eq 0 ] || { echo "FAIL: $COPPERLINE exited $CL_RC"; exit 3; }

# --- read results back off the host-mounted directories --------------------
fail=0
check_log() {
    name=$1; pattern=$2
    path="$HERE/results/$name"
    if [ ! -e "$path" ]; then
        echo "FAIL: missing $name (command never completed?)"
        fail=1
        return
    fi
    echo "--- $name ---"; cat "$path"
    if ! grep -q "$pattern" "$path"; then
        echo "FAIL: $name does not contain expected pattern: $pattern"
        fail=1
    fi
}

check_log stage.log "^stage: done$"
check_log snapshot.log "^Snapshot .*(0 unchanged, 0 failed)"
# --- archive-bit incremental fast path: an immediate second snapshot
# over the untouched tree must recognize every file as unchanged. ----
check_log snapshot2.log "^Snapshot .*(3 unchanged, 0 failed)"
# --- ...but after modify.c touches exactly one file, only that one
# must be re-read; the other two must still be recognized unchanged. --
check_log snapshot3.log "^Snapshot .*(2 unchanged, 0 failed)"
# --- A NOARCHIVEBIT snapshot runs between modify.c and snapshot3. The
# write cleared root.txt's archive bit, and that run must leave it clear:
# if it set the bit, snapshot3 above would report 3 unchanged, not 2. --
check_log snapshot-noarc.log "^Snapshot .*(0 unchanged, 0 failed)"
# --- fixture/trouble.c puts the clock behind the newest snapshot. The
# next one must still sort last: RESTORE below picks it. (The locks that
# fixture also takes do nothing on HOSTFS -- run-ffs.sh checks those.)
# The newest snapshot is then of another SOURCE, which must be passed
# over: its entries are no base for this one.
check_log snapshot-other.log "^Snapshot .*1 dirs, 2 files (0 unchanged, 0 failed)"
check_log trouble.log "^trouble: renamed=1 "
check_log snapshot-trouble.log "^Snapshot 0000ffff00000001: .*(2 unchanged, 0 failed)"
check_log snapshot-trouble.log "^Warning: the clock is behind the newest snapshot"
check_log restore.log "^Restored 0000ffff00000001:"
check_log snapshot.log "^Warning: the clock is not set"
check_log list.log " entries"
check_log verify.log "^Verify .*0 missing, 0 corrupt$"
check_log restore.log "^Restored "
check_log readback.log "^readback: end$"
# HOSTFS has no links to make: run-ffs.sh is their test.
check_log links-snapshot.log "^Snapshot .*: 3 dirs, 2 files (0 unchanged, 0 failed), 0 links skipped"
# KEEP_LAST counts per source: of six snapshots, the newest of Source:
# and the only one of Source:Sub stay.
check_log prune.log "^Prune .*: 4 snapshots, "
check_log verify2.log "^Verify 0000ffff00000001 .*0 missing, 0 corrupt$"
# Object names cut at 30 characters (fixture/shorten.c) must be found.
check_log shorten.log "^shorten: 2 renamed, 0 failed$"
check_log verify-short.log " 2 objects checked, 0 missing, 0 corrupt$"
check_log verify-short-full.log " 2 objects checked, 0 missing, 0 corrupt$"
check_log restore-short.log "^Restored 0000ffff00000001: 2 dirs, 3 files"
# RESTORE looks before it writes: DRYRUN, and what it refuses.
check_log plan-new.log "^New:    D/orig (15 bytes)$"
check_log plan-new.log "^Nothing was written (DRYRUN)"
check_log plan-new-show.log "^Restored:Dry: missing$"
check_log plan-same.log "^Plan: 0 new files, 0 changed, 3 that look the same; 0 new drawers"
check_log plan-subtree.log 'SUBTREE="nothere" is not in snapshot'
check_log plan-ram.log "^Space: at least 1 KB needed, [1-9][0-9]* KB free$"
check_log plan-block.log "^Blocked: D -- a file has that name$"
check_log plan-block.log "^AmiSnap: nothing was written$"
check_log plan-block-show.log "^/D type=-3 size=10 "
check_log plan-block-show.log "^Restored:Block/E: missing$"
# RESTORE DELETE: only what is new goes, not what was left out; dates stay.
check_log delete-fresh.log "^Deleted: 0, not deleted: 0$"
check_log delete-refused.log "DELETE there needs FORCE as well$"
check_log delete-refused.log "^AmiSnap: nothing was written"
check_log delete-dry.log "^Delete: D/sub/deep$"
check_log delete-dry.log "^Nothing was written (DRYRUN)"
check_log delete-before.log "^/D/new type"
check_log delete-sub-show.log "^/zz type"
check_log delete-sub.log "^Deleted: 3, not deleted: 0$"
check_log delete-show.log "^/Skip/x type=-3 size=4 "
check_log delete-show.log "^/D/ date=1001$"
check_log delete-show.log "^/E/ date=1002$"
check_log delete-show.log '^/D/orig type=-3 size=15 ->  "the original"$'
check_log delete-compare.log "^Compare .*: 0 added, 0 removed, 0 changed, 0 with other metadata, "
check_log delete-repo.log "^AmiSnap: the repository is in DEST"
check_log delete-other.log "^AmiSnap: nothing was written"
if grep -E "^/(zz|D/new|D/sub|E/hard2|E/soft2) " "$HERE/results/delete-show.log"; then
    echo "FAIL: RESTORE DELETE left what isn't in the snapshot"
    fail=1
fi
# Ctrl-C while deleting and while writing; RESUME finishes both.
check_log delete-break.log "^AmiSnap: .* is now partly restored"
check_log delete-break.log "^\*\*\*Break"
check_log resume-other.log "was not finished: RESUME finishes it$"
check_log resume-wrong.log "^AmiSnap: that is not the RESTORE to finish: "
check_log resume-delete.log "^Finishing the RESTORE of 0000ffff00000002 "
check_log resume-delete.log ", not deleted: 0$"
check_log resume-delete-show.log "^/D/ date=1001$"
check_log resume-delete-show.log "^/Skip/x type"
check_log delete-repo2.log "^AmiSnap: there is a repository in "
check_log break.log "^AmiSnap: .* is now partly restored"
check_log break-show.log "^/amisnap-restore.tmp type=2"
check_log resume-dry.log "^Nothing was written (DRYRUN)"
check_log resume.log "^Already there: 1 files$"
check_log resume-show.log "^/D/ date=1001$"
check_log resume-compare.log "^Compare .*: 0 added, 0 removed, 0 changed, 0 with other metadata, "
check_log resume-none.log "^There is no unfinished RESTORE in "
check_log resume-bad.log "journal can't be read (error -3). Nothing was written"
check_log snapshot-unfinished.log "^Warning: a RESTORE into SOURCE was not finished"
# Nor does it leave the repository locked, or make a snapshot.
check_log break-snapshot.log "^\*\*\*Break"
check_log break-verify.log "^\*\*\*Break"
if grep -hE "^/(amisnap-restore.tmp|zz|zx|E/soft2) " "$HERE/results/resume-show.log" "$HERE/results/resume-delete-show.log"; then
    echo "FAIL: RESUME left something behind"
    fail=1
fi
if [ -e "$HERE/repo/amisnap.lock" ]; then
    echo "FAIL: the repository was left locked"
    fail=1
fi
# UNDO: everything as it was, dates and protection included.
for u in undo undo2 skip; do
    sort "$HERE/results/$u-before.log" > "$HERE/results/$u-before.txt"
    if ! sort "$HERE/results/$u-after.log" | diff "$HERE/results/$u-before.txt" -; then
        echo "FAIL: UNDO ($u) did not bring back what was there"
        fail=1
    fi
done
check_log undo-break.log "ACTION=UNDO takes it back$"
check_log undo-dry.log "nothing was changed (DRYRUN)$"
check_log undo-dry.log "^Bring back: D/sub/deep$"
check_log undo.log "^Undo Restored:Del: [1-9]"
check_log undo2-resume.log "^What was replaced or deleted is in amisnap-undo"
check_log undo2-compare.log "^Compare .*: 0 added, 0 removed, 0 changed, 0 with other metadata, "
check_log undo2-refused.log "Nothing was written$"
check_log undo2.log "^Undo Restored:Del: [1-9]"
check_log undo3-cut.log "Nothing was changed. The old files are in amisnap-undo/old$"
check_log undo3-resume.log "^AmiSnap: amisnap-undo/list is damaged or gone"
check_log undo-none.log "^There is nothing to undo"
# SKIPSAME: `links EDIT` changed contents behind a file's old date.
check_log skip.log "^Restored .* 2 files "
check_log skip-compare.log "^Compare .*: [02] added, 0 removed, 0 changed, 0 with other metadata, "
check_log skip-undo.log "^Undo Restored:Del: [1-9]"
check_log skip2.log "^Restored .* [1-9] files "
check_log skip3.log "^Restored .* 0 files (0 bytes)"
check_log skip3.log "^Already there: [1-9]"
if grep -hE "Not undone|Not deleted|Changed since|still in" "$HERE/results/undo.log" "$HERE/results/undo2.log"; then
    echo "FAIL: UNDO left something undone"
    fail=1
fi
# COMPARE: nothing right after SNAPSHOT and RESTORE, then what `links EDIT` did.
check_log compare-same.log "^Compare .*: 0 added, 0 removed, 0 changed, 0 with other metadata, "
check_log compare-restored.log "^Compare .*: 0 added, 0 removed, 0 changed, 0 with other metadata, "
check_log compare.log "^Added:    E/new$"
check_log compare.log "^Metadata: exclude (protection)$"
check_log compare-sub.log "^Compare .*: 1 added, 0 removed, 0 changed, 0 with other metadata, "
check_log compare-none.log "there is no .nothere., then or now$"
check_log compare-against.log "^Not compared, .*: 3$"
check_log protect.log "^Snapshot 0000ffff00000002 is now protected$"
check_log list-protected.log "^0000ffff00000002 .*  protected$"
python3 "$ROOT/tests/cross/check_order.py" "$HERE/repo" 4 || fail=1

# --- content fidelity: RESTORE defaults to the latest snapshot
# (snapshot3, taken after modify.c ran), so root.txt must reflect the
# CHANGE, while a file reused via the fast path must still be exactly
# what stage.c originally wrote -- proving reused content refs are as
# trustworthy as freshly-read-and-hashed ones, not just that the count
# in snapshot3.log looked right. ----
if [ -f "$HERE/restored/root.txt" ]; then
    if ! grep -q "^CHANGED content$" "$HERE/restored/root.txt"; then
        echo "FAIL: restored/root.txt content mismatch (expected modify.c's change)"
        fail=1
    fi
else
    echo "FAIL: restored/root.txt does not exist"
    fail=1
fi
if [ -f "$HERE/restored/Sub/nested.txt" ]; then
    if ! grep -q "^nested content here$" "$HERE/restored/Sub/nested.txt"; then
        echo "FAIL: restored/Sub/nested.txt content mismatch"
        fail=1
    fi
else
    echo "FAIL: restored/Sub/nested.txt does not exist"
    fail=1
fi

# --- .uaem sidecar inspection (secondary, independent channel) -------------
# Format per Amiberry's own wiki (Host-Directory-Filesystem-Metadata),
# empirically confirmed for Copperline specifically right here, not
# assumed from a different emulator's docs alone -- see
# implementation-plan.md's item 8 scope for why this needed checking.
echo "--- .uaem sidecars found under restored/ ---"
find "$HERE/restored" -name '*.uaem' -exec sh -c 'echo "$1:"; cat "$1"' _ {} \;

if [ "$fail" -ne 0 ]; then
    echo "FAIL: one or more checks failed"
    exit 1
fi
echo "PASS"
