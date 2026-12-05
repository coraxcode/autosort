#!/usr/bin/env bash
#
# autosort - power-failure simulation (Linux, root only)
#
#   sudo bash tests/powerfail_test.sh ./autosort [FILES] [WORKDIR]
#
# MAX_COPIES=N limits the copies taken in each phase (default 120);
# VERBOSE=1 describes every disk state that is checked;
# EXTRA_CONF='durable = strict\nchecksum = always\n' adds settings;
# SORT_ARGS='-b date' adds options to the sorting runs.
#
# A small ext4 file system is created in an image file and mounted on a loop
# device. While autosort sorts (and, in a second phase, undoes) a directory
# on it, the raw image is copied again and again. Each copy holds exactly
# what had reached the "disk" at that moment and nothing of what was still
# in memory: the state a power cut would leave behind.
#
# Every copy is then mounted in the same place and must satisfy:
#   1. no file content is missing, none is changed, none exists twice;
#   2. the next run repairs the interrupted transaction without an error;
#   3. undoing every transaction gives back the original files, each one
#      under its original name.
#
# A copy taken while the kernel itself was writing can be inconsistent in a
# way no real disk would be; such copies are recognised with e2fsck and left
# out. Nothing outside WORKDIR and the mount point is touched.

set -u
LC_ALL=C
export LC_ALL

BIN=${1:-./autosort}
FILES=${2:-300}
WORK=${3:-/tmp/autosort-powerfail}
MAX_COPIES=${MAX_COPIES:-120}
SORT_ARGS=${SORT_ARGS:-}
MNT=$WORK/mnt
IMG=$WORK/disk.img
case $BIN in /*) ;; *) BIN=$PWD/$BIN ;; esac
[ -x "$BIN" ] || { echo "usage: $0 /path/to/autosort [FILES] [WORKDIR]" >&2; exit 2; }
[ "$(id -u)" -eq 0 ] || { echo "this test mounts a file system: run it as root" >&2; exit 2; }

export AUTOSORT_ALLOW_ROOT=1
export HOME=$MNT/home
unset XDG_CONFIG_HOME XDG_STATE_HOME
D=$HOME/Downloads
J=$HOME/.local/state/autosort/journal

cleanup() { umount "$MNT" 2>/dev/null; rm -rf "$WORK"; }
trap cleanup EXIT
rm -rf "$WORK"; mkdir -p "$MNT" "$WORK/snaps" || exit 2

FAIL=0
bad() { FAIL=$((FAIL + 1)); printf 'FAIL [%s] %s\n' "$1" "$2"; }

# the files of the directory: "<checksum> <path>" (files) / the checksums alone (contents)
files()    { ( cd "$D" && find . -type f -print0 | sort -z | xargs -0 -r sha256sum ); }
contents() { files | cut -d' ' -f1 | sort; }

# snapshots PHASE COMMAND...: run the command, copy the image while it runs
snapshots() {
    local phase=$1 n=0 pid
    shift
    "$@" > /dev/null 2>&1 &
    pid=$!
    while [ "$n" -lt "$MAX_COPIES" ] && kill -0 "$pid" 2>/dev/null; do
        kill -STOP "$pid" 2>/dev/null || break
        n=$((n + 1))
        cp --sparse=always "$IMG" "$WORK/snaps/$phase-$(printf '%03d' "$n").img"
        kill -CONT "$pid" 2>/dev/null
        sleep 0.00"$((RANDOM % 9 + 1))"
    done
    wait "$pid"
}

# usable IMAGE: mount it once (the kernel replays the ext4 journal) and
# check that the file system itself is intact
usable() {
    mount -o loop "$1" "$MNT" 2>/dev/null || return 1
    umount "$MNT"
    e2fsck -fn "$1" > /dev/null 2>&1
}

# ---------------------------------------------------------------- set-up

dd if=/dev/zero of="$IMG" bs=1M count=32 status=none
mkfs.ext4 -q -F "$IMG" || exit 2
mount -o loop "$IMG" "$MNT" || { echo "cannot mount a loop device here" >&2; exit 2; }
mkdir -p "$D/sub/deep" "$D/01_inbox" "$HOME/.config/autosort"
printf 'min_age_seconds = 0\n%b' "${EXTRA_CONF:-}" > "$HOME/.config/autosort/autosort.conf"
i=0
while [ "$i" -lt "$FILES" ]; do
    i=$((i + 1))
    case $((i % 5)) in
        0) printf 'pdf %d' "$i" > "$D/f$i.pdf" ;;
        1) printf 'txt %d' "$i" > "$D/sub/f$i.txt" ;;
        2) printf 'none %d' "$i" > "$D/sub/deep/f$i" ;;
        3) printf 'inbox %d' "$i" > "$D/01_inbox/f$i.pdf" ;;
        4) printf 'clash %d' "$i" > "$D/sub/f$((i - 4)).pdf" ;;
    esac
done
sync
ORIGINAL=$(files)
ORIGINAL_CONTENTS=$(contents)

# ---------------------------------------------------------------- phase 1 and 2

snapshots sort "$BIN" -q -R $SORT_ARGS -d "$D"
[ "$(contents)" = "$ORIGINAL_CONTENTS" ] || bad "live" "the run itself lost or changed a file"
sync
snapshots undo "$BIN" -q -u
[ "$(files)" = "$ORIGINAL" ] || bad "live" "the undo itself did not restore the files"
umount "$MNT"

# ---------------------------------------------------------------- the verdicts

checked=0
skipped=0
for snap in "$WORK"/snaps/*.img; do
    name=$(basename "$snap" .img)
    if ! usable "$snap"; then
        skipped=$((skipped + 1))
        rm -f "$snap"
        continue
    fi
    mount -o loop "$snap" "$MNT" || { bad "$name" "cannot mount"; continue; }
    checked=$((checked + 1))
    [ -n "${VERBOSE:-}" ] && printf '%s: %s file(s) in the managed folders, log: %s\n' "$name" \
        "$(find "$D/00_sorted" "$D/99_unknown" -type f 2>/dev/null | wc -l)" "$(ls "$J" 2>/dev/null | tr '\n' ' ')"

    [ "$(contents)" = "$ORIGINAL_CONTENTS" ] || bad "$name" "after the power cut: a file is missing, changed or doubled"
    [ "$(find "$D" -type f -links +1 | wc -l)" -eq 0 ] || bad "$name" "after the power cut: a file has two names"

    case $name in
    sort-*)
        "$BIN" -q -R $SORT_ARGS -d "$D" > "$WORK/out.txt" 2>&1 || bad "$name" "the next run failed: $(head -3 "$WORK/out.txt")"
        [ "$(contents)" = "$ORIGINAL_CONTENTS" ] || bad "$name" "after the repair: a file is missing, changed or doubled"
        [ "$(ls "$J" 2>/dev/null | grep -c '\.open$')" -eq 0 ] || bad "$name" "an interrupted transaction was not repaired"
        ;;
    undo-*)
        "$BIN" -q -u > "$WORK/out.txt" 2>&1 || bad "$name" "continuing the undo failed: $(head -3 "$WORK/out.txt")"
        ;;
    esac
    for id in $(ls -r "$J" 2>/dev/null | grep -v '\.undone$' | cut -d. -f1); do
        "$BIN" -q -u "$id" > "$WORK/out.txt" 2>&1 || bad "$name" "undo of $id failed: $(head -3 "$WORK/out.txt")"
    done
    [ "$(files)" = "$ORIGINAL" ] || bad "$name" "after undoing everything: the files are not where they were"
    [ "$(find "$D" -mindepth 1 -type d \( -name 00_sorted -o -name 99_unknown \) -exec find {} -type f \; | wc -l)" -eq 0 ] \
        || bad "$name" "after undoing everything: files remain in a managed folder"

    umount "$MNT"
    rm -f "$snap"
done

printf '\npower-failure simulation: %d disk states checked, %d inconsistent copies left out, %d failure(s)\n' \
    "$checked" "$skipped" "$FAIL"
[ "$checked" -gt 0 ] && [ "$FAIL" -eq 0 ]
