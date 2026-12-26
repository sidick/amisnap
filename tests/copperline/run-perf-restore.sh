#!/bin/sh
# run-perf-restore.sh -- how long RESTORE, with DELETE and KEEPOLD, and UNDO
# take on a real FFS hard disk: a 68030/50 with 2MB of fast RAM and an IDE
# drive timed like one of 1995. 1,000 small files in 10 drawers; for 10,000,
# which takes over an hour: DIRS=100 BENCH=17000. The
# repository is on a shared folder, which costs next to nothing, so what is
# measured is the destination.
#
# Each step's time is the guest's own. UNDO may take no longer than the
# RESTORE it takes back, nor a RESTORE with SKIPSAME, right after a SNAPSHOT
# (skip) and after a RESTORE, when it reads the files (skipread), longer than
# one without. Not part of `make test-target`: it is slow.
#
# Prereqs: as run-perf.sh, and amitools' rdbtool and xdftool.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
COPPERLINE=${COPPERLINE:-copperline}
KICK=${KICK:-$ROOT/nondistribution/roms/a1200-kick31-40.68.rom}
BENCH=${BENCH:-2500}
DIRS=${DIRS:-10}
FILES=${FILES:-100}
TIMING=${TIMING:-quantum-fireball-1080at}

if [ ! -e "$KICK" ]; then
    echo "SKIP: no Kickstart ROM at $KICK (see nondistribution/README.md) -- not an asset CI has"
    exit 0
fi
for tool in "$COPPERLINE" rdbtool xdftool; do
    command -v "$tool" >/dev/null || { echo "FAIL: $tool not found" >&2; exit 2; }
done
for bin in AmiSnap copperline-fixtures/bulkstage copperline-fixtures/timeit; do
    [ -e "$ROOT/build/$bin" ] || { echo "FAIL: missing build/$bin (run: make m68k copperline-fixtures)" >&2; exit 2; }
done

WORK="$HERE/perf-restore-work"
rm -rf "$WORK"
mkdir -p "$WORK/boot/C" "$WORK/boot/S" "$WORK/repo" "$WORK/results"
cp "$ROOT/build/AmiSnap" "$ROOT/build/copperline-fixtures/bulkstage" "$ROOT/build/copperline-fixtures/timeit" \
    "$WORK/boot/C/"

rdbtool "$WORK/disk.hdf" create size=64Mi + init + add size=100% name=DH0 dostype=DOS3 >/dev/null
xdftool "$WORK/disk.hdf" open part=0 + format Disk ffs+intl >/dev/null

cat > "$WORK/boot/S/Startup-Sequence" <<END
FailAt 21
bulkstage Disk:t $DIRS $FILES
timeit TO Results:snapshot.time AmiSnap ACTION=SNAPSHOT SOURCE=Disk:t REPO=Repo: LOG=Results:snapshot.log
timeit TO Results:skip.time AmiSnap ACTION=RESTORE REPO=Repo: DEST=Disk:t SKIPSAME LOG=Results:skip.log
timeit TO Results:restore.time AmiSnap ACTION=RESTORE REPO=Repo: DEST=Disk:t LOG=Results:restore.log
timeit TO Results:skipread.time AmiSnap ACTION=RESTORE REPO=Repo: DEST=Disk:t SKIPSAME LOG=Results:skipread.log
timeit TO Results:keep.time AmiSnap ACTION=RESTORE REPO=Repo: DEST=Disk:t KEEPOLD LOG=Results:keep.log
timeit TO Results:undo.time AmiSnap ACTION=UNDO DEST=Disk:t LOG=Results:undo.log
bulkstage Disk:t/more 20 $FILES
timeit TO Results:delkeep.time AmiSnap ACTION=RESTORE REPO=Repo: DEST=Disk:t DELETE KEEPOLD LOG=Results:delkeep.log
timeit TO Results:delundo.time AmiSnap ACTION=UNDO DEST=Disk:t LOG=Results:delundo.log
timeit TO Results:delete.time AmiSnap ACTION=RESTORE REPO=Repo: DEST=Disk:t DELETE LOG=Results:delete.log
END

cat > "$WORK/machine.toml" <<END
[cpu]
model = "68030"
clock_mhz = 50.0

[memory]
chip = "1M"
fast = "2M"

[ide]
timing = "$TIMING"
master = "$WORK/disk.hdf"

[[filesys]]
path = "$WORK/boot"
volume = "AmiSnapBoot"
bootpri = 10

[[filesys]]
path = "$WORK/repo"
volume = "Repo"
bootpri = -128

[[filesys]]
path = "$WORK/results"
volume = "Results"
bootpri = -128

[emulation]
power_on = true
warp_speed = "max"
END

set +e
"$COPPERLINE" --config "$WORK/machine.toml" --model A4000 --cpu 68030 --noaudio \
    --benchmark-until "$BENCH" "$KICK" >"$WORK/out.log" 2>&1
CL_RC=$?
set -e
[ "$CL_RC" -eq 0 ] || { echo "FAIL: $COPPERLINE exited $CL_RC"; tail -20 "$WORK/out.log"; exit 3; }

fail=0
seconds() { sed -n 's/^timeit: elapsed_seconds=\([0-9]*\).*/\1/p' "$WORK/results/$1.time" 2>/dev/null; }
for t in snapshot skip restore skipread keep undo delkeep delundo delete; do
    if [ -z "$(seconds $t)" ]; then
        echo "FAIL: $t didn't finish -- BENCH=$BENCH too short?"
        fail=1
    elif ! grep -q '^timeit: command rc=0$' "$WORK/results/$t.time"; then
        echo "FAIL: $t:"; tail -5 "$WORK/results/$t.log"
        fail=1
    else
        echo "$t: $(seconds $t)s"
    fi
done
[ "$fail" -eq 0 ] || exit 1
for pair in "skip restore" "skipread restore" "undo keep" "delundo delkeep"; do
    set -- $pair
    if [ "$(seconds $1)" -gt "$(seconds $2)" ]; then
        echo "FAIL: $1 took longer than $2"
        fail=1
    fi
done
[ "$fail" -eq 0 ] || exit 1
echo "PASS"
