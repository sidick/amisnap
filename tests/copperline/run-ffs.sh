#!/bin/sh
# run-ffs.sh -- real-FFS-floppy variant of run.sh (implementation-plan.md
# Phase 1 item 8's "noted for later" follow-up).
#
# run.sh exercises Copperline's own custom HOSTFS handler (host directories
# passed through, not a real Amiga filesystem). This script instead formats
# genuine AmigaDOS floppy images (via amitools' xdftool) with each real
# on-disk filesystem AmigaOS 3.1 actually ships -- OFS (DOS0), FFS (DOS1),
# FFS+International (DOS3), FFS+International+DirCache (DOS5) -- and mounts
# them as DF0/DF1/DF2 for Source:/Repo:/Restored:, to catch any semantic gap
# between HOSTFS and real AmigaDOS filesystem behaviour that run.sh alone
# can't see. Boot (AmiSnap/stage/readback binaries) and Results: (LOG=
# output) stay on the same HOSTFS mounts run.sh uses -- only the volumes
# under test move to real floppies. stage.c/readback.c/AmiSnap are reused
# completely unmodified: SOURCE=/REPO=/DEST= already just name volumes.
#
# Prereqs (same as run.sh, plus):
#   - xdftool on PATH (amitools -- already pinned in ghcr.io/sidick/
#     amiga-dev's Dockerfile, `pip3 install amitools[vamos]`; `pipx install
#     amitools` locally). Skips cleanly (exit 0) if absent.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)

COPPERLINE=${COPPERLINE:-copperline}
XDFTOOL=${XDFTOOL:-xdftool}
KICK=${KICK:-$ROOT/nondistribution/roms/a1200-kick31-40.68.rom}
BENCH=${BENCH:-1400}

AMISNAP_BIN="$ROOT/build/AmiSnap"
STAGE_BIN="$ROOT/build/copperline-fixtures/stage"
READBACK_BIN="$ROOT/build/copperline-fixtures/readback"
MODIFY_BIN="$ROOT/build/copperline-fixtures/modify"
TROUBLE_BIN="$ROOT/build/copperline-fixtures/trouble"
SHORTEN_BIN="$ROOT/build/copperline-fixtures/shorten"
LINKS_BIN="$ROOT/build/copperline-fixtures/links"

# xdftool's own `format` command needs a separate invocation from `create`
# -- chaining them in one `xdftool img.adf create format ...` call left the
# boot block's dos_type/checksum unwritten in the tested amitools release
# (0.8.1), a real cross-command-flush quirk, not a usage mistake; confirmed
# empirically here rather than assumed. Two calls per image sidesteps it.
#
# DOS5 (ffs+intl+dc, FFS+International+DirCache) deliberately excluded --
# tried it empirically first (house rule 6), confirmed real and not a
# harness bug: the boot hangs before Copperline's own HOSTFS handlers even
# start (no "HOSTFS0: handler started" log line, blank screen the whole
# run), consistent with Kickstart 3.1's ROM-resident FastFileSystem having
# no DirCache support -- real hardware shows the same "clicking drive" boot
# hang for an unrecognized dostype with no L:FastFileSystem present to load
# it from. A minimal (no-Workbench, no L:) boot has nowhere to load a
# DirCache-capable FFS module from. Revisit only if a future phase adds a
# Workbench/L: asset to the boot volume.
DOSTYPES="ofs ffs ffs+intl"

if [ ! -e "$KICK" ]; then
    echo "SKIP: no Kickstart ROM at $KICK (see nondistribution/README.md) -- not an asset CI has"
    exit 0
fi
command -v "$COPPERLINE" >/dev/null || { echo "FAIL: $COPPERLINE not found" >&2; exit 2; }
if ! command -v "$XDFTOOL" >/dev/null; then
    echo "SKIP: $XDFTOOL not found (pip3/pipx install amitools) -- real-FFS variant needs it"
    exit 0
fi
[ -e "$AMISNAP_BIN" ] || { echo "FAIL: missing $AMISNAP_BIN (run: make m68k)" >&2; exit 2; }
[ -e "$STAGE_BIN" ] || { echo "FAIL: missing $STAGE_BIN (run: make copperline-fixtures)" >&2; exit 2; }
[ -e "$READBACK_BIN" ] || { echo "FAIL: missing $READBACK_BIN (run: make copperline-fixtures)" >&2; exit 2; }
[ -e "$MODIFY_BIN" ] || { echo "FAIL: missing $MODIFY_BIN (run: make copperline-fixtures)" >&2; exit 2; }
[ -e "$TROUBLE_BIN" ] || { echo "FAIL: missing $TROUBLE_BIN (run: make copperline-fixtures)" >&2; exit 2; }

echo "ROM: $KICK"

mkdir -p "$HERE/boot/C" "$HERE/boot/S"
cp "$AMISNAP_BIN" "$HERE/boot/C/AmiSnap"
cp "$STAGE_BIN" "$HERE/boot/C/stage"
cp "$READBACK_BIN" "$HERE/boot/C/readback"
cp "$MODIFY_BIN" "$HERE/boot/C/modify"
cp "$TROUBLE_BIN" "$HERE/boot/C/trouble"
cp "$SHORTEN_BIN" "$HERE/boot/C/shorten"
cp "$LINKS_BIN" "$HERE/boot/C/links"
cp "$ROOT/build/copperline-fixtures/interrupt" "$HERE/boot/C/interrupt"

FFS_WORK="$HERE/ffs"
rm -rf "$FFS_WORK"
mkdir -p "$FFS_WORK"

overall_fail=0
summary=""

for DOSTYPE in $DOSTYPES; do
    label=$(echo "$DOSTYPE" | tr '+' '_')
    work="$FFS_WORK/$label"
    mkdir -p "$work"

    rm -rf "$HERE/results"
    mkdir -p "$HERE/results"

    # --- format one 880K DD floppy per volume, real AmigaDOS filesystem
    # structures (boot block, root block, bitmap) via xdftool -- create then
    # format as two separate invocations (see the header comment above).
    for vol in Source Repo Restored; do
        adf="$work/$vol.adf"
        rm -f "$adf"
        "$XDFTOOL" "$adf" create >/dev/null
        "$XDFTOOL" "$adf" format "$vol" "$DOSTYPE" >/dev/null
    done

    cat > "$work/machine.toml" <<EOF
[cpu]
model = "68020"

[memory]
chip = "1M"
fast = "2M"

[floppy]
drives = 3
speed = 800   # bit-identical faster-than-real DMA, not 0/turbo (0 skips
              # real disk-transfer timing, per Copperline's own docs a
              # "compatibility trade-off" some software depends on --
              # not a valid test of real filesystem behavior)

[floppy.df0]
path = "$work/Source.adf"
write_protected = false

[floppy.df1]
path = "$work/Repo.adf"
write_protected = false

[floppy.df2]
path = "$work/Restored.adf"
write_protected = false

[[filesys]]
path = "boot"
volume = "AmiSnapBoot"
bootpri = 10

[[filesys]]
path = "results"
volume = "Results"
bootpri = -128

[emulation]
power_on = true
warp_speed = "max"
EOF

    echo "=== dostype: $DOSTYPE ==="

    OUT=$(mktemp)
    set +e
    ( cd "$HERE" && "$COPPERLINE" --config "$work/machine.toml" --cpu 68020 --noaudio \
        --benchmark-until "$BENCH" "$KICK" ) >"$OUT" 2>&1
    CL_RC=$?
    set -e

    if [ "$CL_RC" -ne 0 ]; then
        echo "----- copperline output -----"; cat "$OUT"; echo "------------------------------"
        echo "FAIL ($DOSTYPE): $COPPERLINE exited $CL_RC"
        summary="$summary\n$DOSTYPE: FAIL (copperline exit $CL_RC)"
        overall_fail=1
        rm -f "$OUT"
        continue
    fi
    rm -f "$OUT"

    fail=0
    check_log() {
        name=$1; pattern=$2
        path="$HERE/results/$name"
        if [ ! -e "$path" ]; then
            echo "FAIL ($DOSTYPE): missing $name (command never completed?)"
            fail=1
            return
        fi
        echo "--- $name ---"; cat "$path"
        if ! grep -q "$pattern" "$path"; then
            echo "FAIL ($DOSTYPE): $name does not contain expected pattern: $pattern"
            fail=1
        fi
    }

    check_log stage.log "^stage: done$"
    check_log snapshot.log "^Snapshot "
    # --- a locked file and a locked directory (fixture/trouble.c) must be
    # kept from the previous snapshot, by name. RESTORE uses this very
    # snapshot, so the content checks below prove the copies are real.
    # The newest snapshot is then of another SOURCE, which must be passed
    # over: its entries are no base for this one.
    check_log snapshot-other.log "^Snapshot .*1 dirs, 2 files (0 unchanged, 0 failed)"
    check_log trouble.log "^trouble: renamed=1 file=1 dir=1$"
    check_log trouble.log "^trouble: rc=5$"
    check_log snapshot-trouble.log "^Snapshot 0000ffff00000001: .*(0 unchanged, 1 failed)"
    check_log snapshot-trouble.log '^Cannot back up "root.txt" (.*keeping the previous'
    check_log snapshot-trouble.log '^Cannot read directory "Sub" (.*keeping 2 entries'
    check_log snapshot-trouble.log "^Kept 3 entries"
    check_log list.log " entries"
    check_log verify.log "^Verify .*0 missing, 0 corrupt$"
    check_log restore.log "^Restored 0000ffff00000001: 2 dirs, 3 files"
    check_log readback.log "^readback: end$"
    # KEEP_LAST counts per source: of six snapshots, the newest of Source:
    # and the only one of Source:Sub stay.
    check_log prune.log "^Prune .*: 4 snapshots, "
    check_log verify2.log "^Verify 0000ffff00000001 .*0 missing, 0 corrupt$"
    # Object names cut at 30 characters (fixture/shorten.c) must be found.
    check_log shorten.log "^shorten: 0 renamed, 0 failed$"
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
    # One block less than it takes: refused. Exactly enough: all of it fits.
    check_log plan-full.log "too little$"
    check_log plan-full.log "^AmiSnap: nothing was written. FORCE"
    check_log plan-full-show.log "^Restored:Full: missing$"
    check_log plan-fits.log "^Restored .*: 3 dirs, 4 files (54 bytes), 0 links skipped"
    check_log plan-fits.log "^Links: 6 made, 0 of them as copies$"
    check_log plan-fits-show.log '^/E/hard type=-4 size=15 -> Restored:Full/D/orig '
    # RESTORE DELETE: only what is new goes, not what was left out; dates stay.
    check_log delete-fresh.log "^Deleted: 0, not deleted: 0$"
    check_log delete-refused.log "DELETE there needs FORCE as well$"
    check_log delete-refused.log "^AmiSnap: nothing was written"
    check_log delete-dry.log "^Delete: D/sub/deep$"
    check_log delete-dry.log "^Keep:   outsidedir/x "
    check_log delete-dry.log "^Nothing was written (DRYRUN)"
    check_log delete-before.log "^/D/new type"
    check_log delete-sub-show.log "^/zz type"
    check_log delete-sub.log "^Deleted: 3, not deleted: 0$"
    check_log delete-show.log "^/Skip/x type=-3 size=4 "
    check_log delete-show.log "^/outsidedir/x type=-3 size=4 "
    check_log delete-show.log "^/D/ date=1001$"
    check_log delete-show.log "^/E/ date=1002$"
    check_log delete-show.log '^/D/orig type=-3 size=15 ->  "the original"$'
    check_log delete-compare.log "^Compare .*: 2 added, 0 removed, 0 changed, 0 with other metadata, "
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
    check_log delete-open.log "^Not deleted: zz (object is in use)$"
    check_log delete-open.log "^Deleted: 5, not deleted: 1$"
    # A link to the same contents is not the file.
    check_log resume-delete.log "^Already there: 3 files$"
    check_log resume-delete-show.log "^/x type=-3 "
    check_log delete-link.log "^Blocked: E -- a link has that name$"
    check_log delete-link.log "^AmiSnap: nothing was written$"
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
    check_log undo2-compare.log "^Compare .*: 2 added, 0 removed, 0 changed, 0 with other metadata, "
    check_log undo2-refused.log "Nothing was written$"
    check_log undo2.log "^Undo Restored:Del: [1-9]"
    check_log undo3-cut.log "Nothing was changed. The old files are in amisnap-undo/old$"
    check_log undo3-resume.log "^AmiSnap: amisnap-undo/list is damaged or gone"
    check_log undo-none.log "^There is nothing to undo"
    # SKIPSAME: `links EDIT` changed contents behind a file's old date.
    check_log skip.log "^Restored .* 4 files "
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
    check_log compare.log "^Changed:  D/orig (contents)$"
    check_log compare.log "^Metadata: outside (comment)$"
    check_log compare.log "^Removed:  x$"
    check_log compare.log "^Compare .*: 1 added, 1 removed, 1 changed, 2 with other metadata, 5 the same$"
    check_log compare-against.log "^Compare .*: 1 added, 1 removed, 1 changed, 2 with other metadata, 5 the same$"
    check_log protect.log "^Snapshot 0000ffff00000002 is now protected$"
    check_log list-protected.log "^0000ffff00000002 .*  protected$"

    # --- links (fixture/links.c): all kinds, among them one that comes before
    # its target, and hard links to what the snapshot doesn't have.
    check_log links-snapshot.log "^Snapshot .*: 3 dirs, 4 files (0 unchanged, 0 failed), 1 links skipped, 1 dirs"
    check_log links-snapshot.log "^Links: 6, and 2 hard links to files"
    check_log links-snapshot.log '^Link "outsidedir" is not in the snapshot'
    # The second time over what the first left, with plain files in the way
    # of two links, and with "outside" protected from deletion.
    for n in "" 2; do
        check_log links-restore$n.log "^Restored .*: 3 dirs, 4 files (54 bytes), 0 links skipped"
        check_log links-restore$n.log "^Links: 6 made, 0 of them as copies$"
        for want in '^/A type=-4 size=15 -> Restored:Links/D/orig ' '^/E/hard type=-4 size=15 -> Restored:Links/D/orig ' \
                    '^/harddir type=4 .*-> Restored:Links/D ' '^/soft type=3 .*-> D/orig ' \
                    '^/E/up type=3 .*-> /D/orig ' '^/dangling type=3 .*-> Nowhere:at/all ' \
                    '^/outside type=-3 size=18 .*"root level file"$' '^/x type=-3 size=15 ' \
                    '^/D/orig type=-3 size=15 .*"the original"$' '^/D/ date=1001$' '^/E/ date=1002$' '^links: end$'; do
            check_log links-show$n.log "$want"
        done
    done
    # Onto HOSTFS, which has no links.
    check_log links-restore3.log '^Cannot make link "soft" to "D/orig" ('
    check_log links-restore3.log "^Restored .*: 3 dirs, 4 files (54 bytes), 4 links skipped"
    check_log links-restore3.log "^Links: 2 made, 2 of them as copies$"
    check_log links-show3.log '^/E/hard type=-3 size=15 .*"the original"$'
    check_log links-show3.log '^/E/ date=1002$'

    # --- content fidelity: extract the restored floppy back to the host via
    # xdftool unpack (there's no HOSTFS-style live host directory for a real
    # floppy image) and check restored bytes match what stage.c wrote.
    extract="$work/extracted"
    rm -rf "$extract"; mkdir -p "$extract"
    "$XDFTOOL" "$work/Restored.adf" unpack "$extract" >/dev/null
    "$XDFTOOL" "$work/Repo.adf" unpack "$extract" >/dev/null
    python3 "$ROOT/tests/cross/check_order.py" "$extract/Repo" 4 || fail=1

    if [ -f "$extract/Restored/root.txt" ]; then
        if ! grep -q "^root file content$" "$extract/Restored/root.txt"; then
            echo "FAIL ($DOSTYPE): restored root.txt content mismatch"
            fail=1
        fi
    else
        echo "FAIL ($DOSTYPE): restored root.txt does not exist"
        fail=1
    fi
    if [ -f "$extract/Restored/Sub/nested.txt" ]; then
        if ! grep -q "^nested content here$" "$extract/Restored/Sub/nested.txt"; then
            echo "FAIL ($DOSTYPE): restored Sub/nested.txt content mismatch"
            fail=1
        fi
    else
        echo "FAIL ($DOSTYPE): restored Sub/nested.txt does not exist"
        fail=1
    fi

    if [ "$fail" -ne 0 ]; then
        summary="$summary\n$DOSTYPE: FAIL"
        overall_fail=1
    else
        summary="$summary\n$DOSTYPE: PASS"
    fi
done

echo "=== summary ==="
printf '%b\n' "$summary"

if [ "$overall_fail" -ne 0 ]; then
    echo "FAIL: one or more dostypes failed"
    exit 1
fi
echo "PASS"
