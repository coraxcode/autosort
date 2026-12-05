#!/usr/bin/env bash
#
# autosort - tests of the Windows build (autosort.exe), run under Wine
#
#   bash tests/run_tests_wine.sh ./autosort.exe
#
# Needs: wine (32-bit), i686-w64-mingw32-gcc (to build a small helper that
# keeps a file open). WINEPREFIX is taken from the environment.

set -u
export LC_ALL=C.UTF-8 WINEDEBUG=${WINEDEBUG:--all}

EXE=${1:-./autosort.exe}
case $EXE in /*) ;; *) EXE=$PWD/$EXE ;; esac
[ -f "$EXE" ] || { echo "usage: $0 /path/to/autosort.exe" >&2; exit 2; }
: "${WINEPREFIX:=$HOME/.wine}"
WUSER=$(ls "$WINEPREFIX/drive_c/users" | grep -v -i '^public$' | head -1)
PROFILE=$WINEPREFIX/drive_c/users/$WUSER
WPROFILE="C:\\users\\$WUSER"
CONF=$PROFILE/AppData/Roaming/autosort
STATE=$PROFILE/AppData/Local/autosort
J=$STATE/journal
D=$PROFILE/SortTest
WD="$WPROFILE\\SortTest"
TMP=$(mktemp -d /tmp/autosort-wine.XXXXXX) || exit 2
trap 'rm -rf "$TMP" "$D" "$CONF" "$STATE"' EXIT
OUT=$TMP/out.txt

PASS=0; FAIL=0; CUR=; RC=0
t()   { CUR=$1; }
ok()  { PASS=$((PASS + 1)); }
bad() { FAIL=$((FAIL + 1)); printf 'FAIL [%s] %s\n' "$CUR" "$1"; sed 's/^/    | /' "$OUT" | head -20; }
run() { wine "$EXE" "$@" > "$OUT" 2>&1; RC=$?; sed -i 's/\r$//' "$OUT"; }
rc_is()      { if [ "$RC" -eq "$1" ]; then ok; else bad "exit status $RC, expected $1"; fi; }
has()        { if grep -qF -- "$1" "$OUT"; then ok; else bad "output lacks: $1"; fi; }
hasnt()      { if grep -qF -- "$1" "$OUT"; then bad "output has: $1"; else ok; fi; }
is_file()    { if [ -f "$1" ]; then ok; else bad "missing file: $1"; fi; }
no_entry()   { if [ -e "$1" ] || [ -L "$1" ]; then bad "should not exist: $1"; else ok; fi; }
same()       { if [ "$1" = "$2" ]; then ok; else bad "${3:-values differ}"; fi; }
content_is() { if [ "$(cat -- "$1" 2>/dev/null)" = "$2" ]; then ok; else bad "content of $1 is not '$2'"; fi; }
snap()       { ( cd "$1" && find . -mindepth 1 -type f -print0 | sort -z | xargs -0 -r sha256sum; find . -type f -printf '%h\n' | sort -u ); }
mk()         { mkdir -p -- "$(dirname -- "$1")"; printf '%s' "${2:-$1}" > "$1"; }
fresh() {
    rm -rf "$D" "$CONF" "$STATE"; mkdir -p "$D" "$CONF"
    printf 'min_age_seconds = 0\r\n' > "$CONF/autosort.conf"    # CRLF, as Notepad writes it
}
newest_id() { ls "$J" | tail -1 | cut -d. -f1; }
logs()      { ls "$J" 2>/dev/null | grep -c "\\.$1\$"; }
# transaction logs: see tests/run_tests.sh
mklog() {
    local file=$1 chain=0000000000000000000000000000000000000000000000000000000000000000 seq=0 body
    printf '# autosort transaction log v6\n' > "$file"
    while IFS= read -r body; do
        seq=$((seq + 1))
        chain=$(printf '%s %d %s' "$chain" "$seq" "$body" | sha256sum | cut -c1-64)
        printf '%s %d %s\n' "$chain" "$seq" "$body" >> "$file"
    done
}
records() { tail -n +2 "$1" | cut -d' ' -f3-; }
relog()   { records "$1" | sed "$3" | mklog "$2.tmp" && mv "$2.tmp" "$2"; [ "$1" = "$2" ] || rm -f "$1"; }

t "self-test"
fresh; run --self-test; rc_is 0; has "checks passed"

t "sort and undo"
fresh
mk "$D/a.pdf"; mk "$D/SONG.MP3"; mk "$D/arch.tar.gz"; mk "$D/noext"; mk "$D/01_inbox/a.pdf" "other"
mk "$D/Personal/keep.txt"; mk "$D/sub/deep/s.pdf"
mk "$D/café 日本 😀.txt"; mk "$D/with space.zzz"; mk "$D/Ünïcödé ДА.pdf"
before=$(snap "$D")
run -p -R -d "$WD" -x 'Personal\'; rc_is 0; has "Would move:  9"
same "$before" "$(snap "$D")" "preview changed something"
run -R -d "$WD" -x 'Personal\'; rc_is 0; has "Moved:       9 (7 sorted, 2 unknown)"
is_file "$D/00_sorted/pdf_documents/a.pdf"; is_file "$D/00_sorted/pdf_documents/a_1.pdf"
is_file "$D/00_sorted/mp3_audio/SONG.MP3"; is_file "$D/00_sorted/tar_gz_archives/arch.tar.gz"
is_file "$D/00_sorted/txt_documents/café 日本 😀.txt"; is_file "$D/00_sorted/pdf_documents/Ünïcödé ДА.pdf"
is_file "$D/00_sorted/pdf_documents/s.pdf"; is_file "$D/99_unknown/noext"; is_file "$D/Personal/keep.txt"
has 'Personal/ (-x "Personal/")'; has "café 日本 😀.txt"
grep -q ' T [0-9a-f]*:[0-9a-f]* [a-z]* - [0-9a-f]* C:\\\\users' "$J"/*.journal && ok || bad "directory not recorded"
run -H; rc_is 0; has "COMPLETED"
run -u; rc_is 0; has "Restored 9 file(s)"
same "$before" "$(snap "$D")" "undo did not restore the tree"

t "never overwrites; names differing only in case clash"
fresh
mk "$D/00_sorted/pdf_documents/Report.pdf" "ORIGINAL"; mk "$D/report.PDF" "NEW"
run -d "$WD"; rc_is 0
content_is "$D/00_sorted/pdf_documents/Report.pdf" "ORIGINAL"; content_is "$D/00_sorted/pdf_documents/report_1.PDF" "NEW"

t "exclusions ignore case, also beyond ASCII"
fresh
mk "$D/SEGREDO Ção.TXT"; mk "$D/keep.PDF"; mk "$D/go.pdf"
run -i "segredo ção.txt"; rc_is 0
printf 'KEEP.pdf\r\n' > "$D/.autosortignore"
run -d "$WD"; rc_is 0
is_file "$D/SEGREDO Ção.TXT"; is_file "$D/keep.PDF"; is_file "$D/00_sorted/pdf_documents/go.pdf"
has "in ignore.conf"; has "in .autosortignore"

t "protected directories are refused"
fresh
for dir in 'C:\' 'C:\windows' 'C:\windows\system32' 'C:\Program Files' "$WPROFILE" 'C:\users' \
           "$WPROFILE\\AppData\\Roaming" "$WPROFILE\\AppData\\Local" 'C:\ProgramData'; do
    run -d "$dir"; rc_is 1; has "refusing to work on"
done
mkdir -p "$D/.git" "$D/src"; run -d "$WD"; rc_is 1; has "software project"
run -d "$WD\\src"; rc_is 1; has "software project"; rmdir "$D/.git" "$D/src"
mkdir -p "$D/00_sorted/x"; run -d "$WD\\00_sorted\\x"; rc_is 1; has "managed by autosort"
run -d "$WD\\nope"; rc_is 1; has "no such directory"
run -d '\\.\C:\'; rc_is 1; run -d '\\?\C:\users'; rc_is 1


t "invalid categories and device names are rejected"
fresh
for evil in '..\..\system' '../Personal' 'C:\Windows' 'CON' 'nul' 'com1' 'LPT9' 'a\b' 'a:b' 'aux'; do
    run -a .evil "$evil"; rc_is 2
done
run -P con -l; rc_is 2
printf 'zz1 ..\\..\\outside\r\nzz2 con\r\nzz3 good_folder\r\nzz4 c:evil\r\n' > "$CONF/extensions.conf"
mk "$D/a.zz1"; mk "$D/b.zz2"; mk "$D/c.zz3"; mk "$D/d.zz4"
run -d "$WD"; rc_is 0
is_file "$D/99_unknown/a.zz1"; is_file "$D/99_unknown/b.zz2"; is_file "$D/00_sorted/good_folder/c.zz3"
is_file "$D/99_unknown/d.zz4"

t "a log is verified as a whole before it is acted upon"
fresh
mkdir -p "$PROFILE/SortOutside"; mk "$PROFILE/SortOutside/victim" "VICTIM"
mk "$D/a.txt" "AAAA"; mk "$D/b.txt" "BBBB"
run -d "$WD"; rc_is 0
id=$(newest_id); log=$J/$id.journal; cp "$log" "$TMP/good.log"
before=$(snap "$D")
try_log() {
    cp "$TMP/good.log" "$log"; relog "$log" "$log" "$2"
    run -u "$id"; rc_is 1; has "nothing was changed"
    same "$before" "$(snap "$D")" "$1: the directory was changed"
    same "victim" "$(ls "$PROFILE/SortOutside")" "$1: the outside directory was changed"
}
try_log "source outside"       's|^S a.txt$|S ../SortOutside/stolen|'
try_log "backslash source"     's|^S a.txt$|S ..\\\\SortOutside\\\\stolen|'
try_log "drive-relative"       's|^S a.txt$|S C:evil|'
try_log "data stream"          's|^S a.txt$|S a.txt:stream|'
try_log "device name"          's|^S a.txt$|S con.txt|'
try_log "destination outside"  's|^\(D [^ ]* [^ ]* [^ ]* \)00_sorted/txt_documents/a.txt$|\1../SortOutside/victim|'
try_log "same place"           's|^\(D [^ ]* [^ ]* [^ ]* \)00_sorted/txt_documents/a.txt$|\1a.txt|'
try_log "protected directory"  's|^T \([^ ]* [a-z]* [^ ]* [^ ]*\) .*$|T \1 C:\\\\windows|'
cp "$TMP/good.log" "$log"; sed -i '6s/$/x/' "$log"
run -u "$id"; rc_is 1; has "nothing was changed"; same "$before" "$(snap "$D")" "changed record"
cp "$TMP/good.log" "$log"; sed -i '6d' "$log"
run -u "$id"; rc_is 1; same "$before" "$(snap "$D")" "removed record"
printf '# autosort transaction log v3\nI %s\nT C:\\\\x\nS a\nF 1 1 0\nD b\nC 1 1 0\n' "$id" > "$log"
run -u "$id"; rc_is 1; has "another version"
cp "$TMP/good.log" "$log"; run -u "$id"; rc_is 0; content_is "$D/a.txt" "AAAA"; content_is "$D/b.txt" "BBBB"
content_is "$PROFILE/SortOutside/victim" "VICTIM"; rm -rf "$PROFILE/SortOutside"

t "undo wants proof of identity"
fresh
mk "$D/a.pdf" "ORIGINAL"; mk "$D/b.pdf" "B"; mk "$D/c.pdf" "C"
run -d "$WD"; rc_is 0
f=$D/00_sorted/pdf_documents/a.pdf
printf 'IMPOSTOR' > "$TMP/impostor"; touch -r "$f" "$TMP/impostor"; mv "$TMP/impostor" "$f"
mk "$D/c.pdf" "IN THE WAY"
run -u; rc_is 1; has "a.pdf (changed since it was sorted, or not the file that was moved)"; has "c.pdf exists again"
content_is "$f" "IMPOSTOR"; no_entry "$D/a.pdf"; content_is "$D/b.pdf" "B"; same 1 "$(logs partial)" "not partial"
rm "$D/c.pdf"; run -u; rc_is 1; has "1 already in place"; content_is "$D/c.pdf" "C"       # the partial one is continued

t "checksums recognise a file by its content"
fresh
printf 'min_age_seconds = 0\r\nchecksum = always\r\n' > "$CONF/autosort.conf"
mk "$D/a.pdf" "ORIGINAL"; run -d "$WD"; rc_is 0
f=$D/00_sorted/pdf_documents/a.pdf; cp "$f" "$f.copy"; rm "$f"; mv "$f.copy" "$f"
run -u; rc_is 0; content_is "$D/a.pdf" "ORIGINAL"

t "writing the settings never truncates or follows a planted file"
fresh
mk "$PROFILE/personal.txt" "MY PERSONAL NOTES"
ln "$PROFILE/personal.txt" "$CONF/extensions.conf.new"; ln "$PROFILE/personal.txt" "$CONF/extensions.conf.tmp"
run -a .q1 stuff; rc_is 0; run -i "*.bak"; rc_is 0
content_is "$PROFILE/personal.txt" "MY PERSONAL NOTES"
grep -q '^q1 q1_stuff' "$CONF/extensions.conf" && ok || bad "entry not stored"
same "" "$(ls "$CONF" | grep 'tmp-')" "a temporary file was left behind"
rm -f "$PROFILE/personal.txt"

t "exclusions reach the managed folders; folders have their own rules"
fresh
mk "$D/99_unknown/a.pdf"; mk "$D/b.pdf"; mk "$D/sub/keep.pdf"; mk "$D/sub/c.pdf"
printf 'keep.pdf\r\n' > "$D/sub/.autosortignore"
run -R -d "$WD" -x '99_unknown/'; rc_is 0
is_file "$D/99_unknown/a.pdf"; is_file "$D/sub/keep.pdf"; is_file "$D/00_sorted/pdf_documents/b.pdf"
is_file "$D/00_sorted/pdf_documents/c.pdf"

t "settings that other users can change are refused; an undo leaves folders in place"
fresh
mk "$D/a.pdf" "A"; chmod 777 "$CONF"
run -d "$WD"; rc_is 1; has "can modify it"; is_file "$D/a.pdf"
chmod 755 "$CONF"; printf 'min_age_seconds = 0\r\ndurable = strict\r\n' > "$CONF/autosort.conf"
run -d "$WD"; rc_is 0; has "not available on Windows"; run -u; rc_is 0
content_is "$D/a.pdf" "A"; [ -d "$D/00_sorted/pdf_documents" ] && ok || bad "the folder was removed"

t "an undo puts files back into the original folders only"
fresh
mk "$D/sub/a.pdf" "A"; run -R -d "$WD"; rc_is 0
mv "$D/sub" "$D/oldsub"; mkdir "$D/sub"
run -u; rc_is 1; has "was replaced by another one"; no_entry "$D/sub/a.pdf"
rmdir "$D/sub"; mv "$D/oldsub" "$D/sub"; run -u; rc_is 0; content_is "$D/sub/a.pdf" "A"
mkdir "$D/sub/.git"; run -R -d "$WD"; rc_is 0; is_file "$D/sub/a.pdf"        # a project now: left alone

t "-b date, name, size"
fresh
mk "$D/Alpha.txt" "A"; mk "$D/9.pdf" "9"; mk "$D/Ünï.doc" "U"; : > "$D/empty.bin"; truncate -s 2M "$D/two.bin"
touch -d '2024-06-15 12:00:00 UTC' "$D/Alpha.txt"
before=$(snap "$D")
run -b name -d "$WD"; rc_is 0; is_file "$D/00_sorted/name_a/Alpha.txt"; is_file "$D/00_sorted/name_0_9/9.pdf"
is_file "$D/00_sorted/name_other/Ünï.doc"; is_file "$D/00_sorted/name_e/empty.bin"
run -u; rc_is 0; same "$before" "$(snap "$D")" "undo by name"
run -b size -d "$WD"; rc_is 0; is_file "$D/00_sorted/size_0_empty/empty.bin"; is_file "$D/00_sorted/size_2_under_100mb/two.bin"
is_file "$D/00_sorted/size_1_under_1mb/Alpha.txt"
run -u; rc_is 0; same "$before" "$(snap "$D")" "undo by size"
run -b date -d "$WD" -f "Alpha.txt"; rc_is 0; is_file "$D/00_sorted/date_2024_06/Alpha.txt"
run -u; rc_is 0; same "$before" "$(snap "$D")" "undo by date"
run -b bogus -d "$WD"; rc_is 2; run -b 'C:\x' -d "$WD"; rc_is 2

t "two names of one file are not duplicates"
fresh
mk "$D/a.bin" "same bytes here"; ln "$D/a.bin" "$D/b.bin"
run -D -d "$WD"; rc_is 0; has "No duplicates found."
mk "$D/c.bin" "same bytes here"
run -D -d "$WD"; rc_is 0; has "1 group(s), 1 redundant file(s)"

t "crash recovery"
fresh
mk "$D/a.pdf" "AAAA"; run -d "$WD"; rc_is 0; id=$(newest_id)
relog "$J/$id.journal" "$J/$id.open" '/^C /d;/^E /d'
run -p -u "$id"; rc_is 1; has "not repaired yet"
mk "$D/b.pdf" "B"; sleep 1
run -d "$WD"; rc_is 0; has "recovered the interrupted transaction $id (1 file(s)"
run -u "$id"; rc_is 0; content_is "$D/a.pdf" "AAAA"
fresh                                   # the move had not happened
mk "$D/a.pdf" "AAAA"; run -d "$WD"; id=$(newest_id); run -u; rc_is 0
relog "$J/$id.undone" "$J/$id.open" '/^C /d;/^E /d;/^P /d;/^R /d;/^Y /d;/^U /d;/^K /d'
run -d "$WD"; rc_is 0; is_file "$D/00_sorted/pdf_documents/a.pdf"
same 0 "$(logs open)" "open log remains"

t "killed in the middle of a run: nothing is lost"
fresh
for i in $(seq 1 300); do mk "$D/f$i.pdf" "content $i"; done
all=$(cd "$D" && find . -type f -print0 | xargs -0 sha256sum | cut -d' ' -f1 | sort)
wine "$EXE" -q -d "$WD" > /dev/null 2>&1 &
while [ "$(find "$D/00_sorted" -type f 2>/dev/null | wc -l)" -lt 30 ] && kill -0 $! 2>/dev/null; do :; done
pkill -9 -f 'autosort.exe -q -d' 2>/dev/null; wait 2>/dev/null
same "$all" "$(cd "$D" && find . -type f -print0 | xargs -0 sha256sum | cut -d' ' -f1 | sort)" "a file was lost by the kill"
run -d "$WD"; rc_is 0
same "$all" "$(cd "$D" && find . -type f -print0 | xargs -0 sha256sum | cut -d' ' -f1 | sort)" "a file was lost by the recovery"
same 300 "$(find "$D/00_sorted/pdf_documents" -type f | wc -l)" "not everything was sorted"
ls "$J" | grep -q '\.open$' && bad "an open log remains" || ok
for id in $(ls -r "$J" | cut -d. -f1); do run -u "$id"; rc_is 0; done
same 300 "$(find "$D" -maxdepth 1 -type f | wc -l)" "undo did not bring every file back"

t "a file open in another program, and a second instance"
fresh
cat > "$TMP/hold.c" <<'EOF'
#include <windows.h>
int main(void)
{   /* hold.exe FILE SECONDS: keep FILE open, shared for reading only */
    int n; wchar_t **a = CommandLineToArgvW(GetCommandLineW(), &n);
    if (n < 3) return 2;
    HANDLE h = CreateFileW(a[1], GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_ALWAYS, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 1;
    Sleep((DWORD)_wtoi(a[2]) * 1000);
    return 0;
}
EOF
if i686-w64-mingw32-gcc -O1 -o "$TMP/hold.exe" "$TMP/hold.c" -lshell32 -static 2>/dev/null; then
    mk "$D/busy.pdf" "BUSY"; mk "$D/free.pdf" "FREE"
    wine "$TMP/hold.exe" "$WD\\busy.pdf" 6 & sleep 2
    run -d "$WD"; rc_is 0; has "busy.pdf (open in another program)"
    is_file "$D/busy.pdf"; is_file "$D/00_sorted/pdf_documents/free.pdf"
    wait
    run -d "$WD"; rc_is 0; is_file "$D/00_sorted/pdf_documents/busy.pdf"
    mk "$D/later.pdf"; mkdir -p "$STATE"
    wine "$TMP/hold.exe" "$WPROFILE\\AppData\\Local\\autosort\\autosort.lock" 6 & sleep 2
    run -d "$WD"; rc_is 1; has "another autosort is running"; is_file "$D/later.pdf"
    wait
    run -d "$WD"; rc_is 0; is_file "$D/00_sorted/pdf_documents/later.pdf"
else
    echo "note: helper not built (no i686-w64-mingw32-gcc): sharing tests skipped"
fi

t "paths longer than MAX_PATH"
fresh
long=$D; for i in 1 2 3 4 5 6; do long=$long/$(printf 'directory_number_%02d_with_a_long_name_to_pass_260' "$i"); done
mk "$long/deep file.pdf" "DEEP"
[ "${#long}" -gt 300 ] && ok || bad "test path is not long enough"
run -R -d "$WD"; rc_is 0; content_is "$D/00_sorted/pdf_documents/deep file.pdf" "DEEP"
run -u; rc_is 0; content_is "$long/deep file.pdf" "DEEP"

t "reports and settings"
fresh
mk "$D/a.txt" "same"; mk "$D/b.txt" "same"; mk "$D/c.txt" "different"
run -D -d "$WD"; rc_is 0; has "2 identical files"
run -c; rc_is 0; has "AppData"; has "min_age_seconds = 0"; has "checksum = auto"; has "durable = yes"
run -S; rc_is 0; run -L -d "$WD"; rc_is 0; run -l; rc_is 0; has ".tar.gz"
run -a .xyz1 stuff; rc_is 0; run -s xyz1; rc_is 0; has "xyz1_stuff (user)"; run -r xyz1; rc_is 0
run -n -d "$WD"; has "notifications are not available"
run -h; rc_is 0; has "USERPROFILE"; run -v; rc_is 0; run -Z; rc_is 2; run; rc_is 2
if grep -q $'\033' "$OUT"; then bad "escape sequences written to a pipe"; else ok; fi

printf '\n%d checks passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
