#!/usr/bin/env bash
#
# autosort - functional and security test suite (Linux)
#
#   bash tests/run_tests.sh ./autosort
#
# Every test runs in a private sandbox (its own HOME, configuration, history
# and target directory) below a temporary directory, so nothing outside it
# is read or changed. Optional:
#   RUNNER="valgrind -q --error-exitcode=99"   run autosort under a checker
#   SHIM=/path/to/faultshim.so                 enable the fault-injection tests
#
# The tests named "audit NN" reproduce, one by one, the findings of the
# security audit of version 3.0.0.

set -u
LC_ALL=C
export LC_ALL

BIN=${1:-./autosort}
case $BIN in /*) ;; *) BIN=$PWD/$BIN ;; esac
[ -x "$BIN" ] || { echo "usage: $0 /path/to/autosort" >&2; exit 2; }
RUNNER=${RUNNER:-}
RUN_ENV=${RUN_ENV:-}          # e.g. "LD_PRELOAD=/path/to/faultshim.so" for every run
SHIM=${SHIM:-}

BASE=$(mktemp -d /tmp/autosort-test.XXXXXX) || exit 2
trap 'chmod -R u+rwx "$BASE" 2>/dev/null; rm -rf "$BASE"' EXIT
IS_ROOT=0
# a second group of the user, with other members (for the access tests); may be empty
GROUP2=$(id -G | tr ' ' '\n' | grep -vx "$(id -g)" | head -1)
if [ "$(id -u)" -eq 0 ]; then
    IS_ROOT=1
    export AUTOSORT_ALLOW_ROOT=1
fi

PASS=0
FAIL=0
CUR=
OUT=$BASE/out.txt
RC=0

# ---------------------------------------------------------------- helpers

t()   { CUR=$1; }
ok()  { PASS=$((PASS + 1)); }
bad() { FAIL=$((FAIL + 1)); printf 'FAIL [%s] %s\n' "$CUR" "$1"; [ -s "$OUT" ] && sed 's/^/    | /' "$OUT" | head -25; }

# run autosort; output in $OUT, exit status in $RC
run() { env $RUN_ENV $RUNNER "$BIN" "$@" > "$OUT" 2>&1; RC=$?; }
# the same, with the fault-injection shim: shim MODE [AT] -- arguments
shim() {
    local mode=$1 at=0
    shift
    if [ "$1" != "--" ]; then at=$1; shift; fi
    shift
    LD_PRELOAD=$SHIM SHIM_MODE=$mode SHIM_AT=$at "$BIN" "$@" > "$OUT" 2>&1; RC=$?
}

rc_is()      { if [ "$RC" -eq "$1" ]; then ok; else bad "exit status $RC, expected $1"; fi; }
has()        { if grep -qF -- "$1" "$OUT"; then ok; else bad "output lacks: $1"; fi; }
hasnt()      { if grep -qF -- "$1" "$OUT"; then bad "output has: $1"; else ok; fi; }
is_file()    { if [ -f "$1" ] && [ ! -L "$1" ]; then ok; else bad "missing file: $1"; fi; }
no_entry()   { if [ -e "$1" ] || [ -L "$1" ]; then bad "should not exist: $1"; else ok; fi; }
is_dir()     { if [ -d "$1" ] && [ ! -L "$1" ]; then ok; else bad "missing directory: $1"; fi; }
same()       { if [ "$1" = "$2" ]; then ok; else bad "${3:-values differ}"; printf '    expected: %s\n    got:      %s\n' "$1" "$2" | head -40; fi; }
content_is() { if [ "$(cat -- "$1" 2>/dev/null)" = "$2" ]; then ok; else bad "content of $1 is not '$2'"; fi; }
logs()       { ls "$J" 2>/dev/null | grep -c "\\.$1\$"; }
newest()     { ls "$J" | tail -1; }
newest_id()  { newest | cut -d. -f1; }

# snap DIR: every entry with its type and, for files, its checksum
snap() {
    ( cd "$1" && find . -mindepth 1 -print0 | sort -z | while IFS= read -r -d '' p; do
        if [ -L "$p" ]; then printf 'L %q -> %q\n' "$p" "$(readlink -- "$p")"
        elif [ -f "$p" ]; then printf 'F %q %s\n' "$p" "$(sha256sum < "$p" | cut -d' ' -f1)"
        elif [ -d "$p" ]; then
            case $p in      # the empty folders autosort leaves behind do not count
            ./00_sorted*|./99_unknown*) [ -n "$(find "$p" ! -type d -print -quit)" ] || continue ;;
            esac
            printf 'D %q\n' "$p"
        else printf 'O %q\n' "$p"; fi
    done )
}

# contents DIR: the checksums of all regular files, wherever they are
contents() { ( cd "$1" && find . -type f -print0 | xargs -0 -r sha256sum | cut -d' ' -f1 | sort ); }

# fresh: a new sandbox. $D is the target directory, $J the journal directory.
N=0
fresh() {
    N=$((N + 1))
    export HOME=$BASE/h$N
    unset XDG_CONFIG_HOME XDG_STATE_HOME
    D=$HOME/Downloads
    J=$HOME/.local/state/autosort/journal
    CONF=$HOME/.config/autosort
    mkdir -p "$D" "$CONF"
    printf 'min_age_seconds = 0\n' > "$CONF/autosort.conf"
    : > "$OUT"
}

mk() { mkdir -p -- "$(dirname -- "$1")"; printf '%s' "${2:-$1}" > "$1"; }
# the history directory, private, as autosort itself creates it
mkstate() { ( umask 077; mkdir -p "$J" ); }

# --- transaction logs -------------------------------------------------------
# A log is a header line followed by "<chain> <number> <tag> <text>" records;
# <chain> is the first 16 hex digits of SHA-256("<previous chain> <number> <tag> <text>").

# mklog FILE: write the records read from stdin ("S a.pdf", ...) as a valid log
mklog() {
    local file=$1 chain=0000000000000000000000000000000000000000000000000000000000000000 seq=0 body
    printf '# autosort transaction log v6\n' > "$file"
    while IFS= read -r body; do
        seq=$((seq + 1))
        chain=$(printf '%s %d %s' "$chain" "$seq" "$body" | sha256sum | cut -c1-64)
        printf '%s %d %s\n' "$chain" "$seq" "$body" >> "$file"
    done
}
# records FILE: its records without chain and number
records() { tail -n +2 "$1" | cut -d' ' -f3-; }
# relog FILE NEW_FILE SED_SCRIPT: edit the records, write a correctly chained log
relog() { records "$1" | sed "$3" | mklog "$2.tmp" && mv "$2.tmp" "$2"; [ "$1" = "$2" ] || rm -f "$1"; }
# fstate FILE: the state of a file as a log records it
fstate() {
    local ino size m c
    read -r ino size m c < <(stat -c '%i %s %.9Y %.9Z' -- "$1")
    printf '0:%x %s %s %s %s %s -' "$ino" "$size" "${m%.*}" "$((10#${m#*.}))" "${c%.*}" "$((10#${c#*.}))"
}
dirid() { printf '0:%x' "$(stat -c %i -- "$1")"; }
# drec SOURCE_DIR DESTINATION_DIR PATH: the record that announces a move
drec() { printf 'D %s %s O %s' "$(dirid "$1")" "$(dirid "$2")" "$3"; }

# ---------------------------------------------------------------- tests

t "self-test"
fresh; run --self-test; rc_is 0; has "checks passed"

t "basic sort"
fresh
mk "$D/a.pdf"; mk "$D/song.MP3"; mk "$D/arch.tar.gz"; mk "$D/noext"; mk "$D/weird.zzz"
mk "$D/Personal/keep.txt"; mk "$D/.hidden"; mk "$D/01_inbox/b.pdf"
run -d "$D"; rc_is 0
is_file "$D/00_sorted/pdf_documents/a.pdf"; is_file "$D/00_sorted/pdf_documents/b.pdf"
is_file "$D/00_sorted/mp3_audio/song.MP3"; is_file "$D/00_sorted/tar_gz_archives/arch.tar.gz"
is_file "$D/99_unknown/noext"; is_file "$D/99_unknown/weird.zzz"
is_file "$D/Personal/keep.txt"; is_file "$D/.hidden"
no_entry "$D/a.pdf"; has "Status:      COMPLETED"; has "Moved:       6 (4 sorted, 2 unknown)"
content_is "$D/00_sorted/pdf_documents/a.pdf" "$D/a.pdf"
head -1 "$J"/*.journal | grep -q 'transaction log v6' && ok || bad "log header"

t "second run is a no-op and leaves no log"
before=$(snap "$D"); n=$(ls "$J" | wc -l)
run -d "$D"; rc_is 0; has "nothing was moved"
same "$before" "$(snap "$D")" "tree changed"; same "$n" "$(ls "$J" | wc -l)" "a log was left behind"

t "undo restores the exact tree"
fresh
mk "$D/a.pdf"; mk "$D/b.txt"; mk "$D/01_inbox/a.pdf" "other"; mk "$D/x"; mk "$D/Personal/p.pdf"
before=$(snap "$D")
run -d "$D"; rc_is 0
run -u; rc_is 0; has "Restored 4 file(s)"
same "$before" "$(snap "$D")" "undo did not restore the tree"
run -u; rc_is 0; has "Nothing to undo."
same 1 "$(logs undone)" "log not marked undone"

t "preview changes nothing"
fresh
mk "$D/a.pdf"; mk "$D/b.zzz"; mk "$D/01_inbox/a.pdf" "x"
before=$(snap "$HOME")
run -p -d "$D"; rc_is 0; has "Would move:  3"; has "01_inbox/a.pdf -> 00_sorted/pdf_documents/a_1.pdf"
same "$before" "$(snap "$HOME")" "preview changed something"

t "never overwrites: name clashes"
fresh
mk "$D/00_sorted/pdf_documents/a.pdf" "ORIGINAL"; mk "$D/00_sorted/pdf_documents/a_1.pdf" "FIRST"
mk "$D/a.pdf" "NEW"; mk "$D/01_inbox/a.pdf" "ORIGINAL"
all=$(contents "$D")
run -d "$D"; rc_is 0
content_is "$D/00_sorted/pdf_documents/a.pdf" "ORIGINAL"; content_is "$D/00_sorted/pdf_documents/a_1.pdf" "FIRST"
content_is "$D/00_sorted/pdf_documents/a_2.pdf" "NEW"; content_is "$D/00_sorted/pdf_documents/a_3.pdf" "ORIGINAL"
has "duplicate: same content as the existing a.pdf"
same "$all" "$(contents "$D")" "file contents changed"

t "clash counter goes before a compound extension"
fresh
mk "$D/00_sorted/tar_gz_archives/x.tar.gz" "1"; mk "$D/x.tar.gz" "2"
run -d "$D"; rc_is 0; is_file "$D/00_sorted/tar_gz_archives/x_1.tar.gz"

t "exclusions: -x, -f, ignore.conf, .autosortignore"
fresh
mk "$D/a.pdf"; mk "$D/b.pdf"; mk "$D/c.iso"; mk "$D/secret.txt"; mk "$D/note.txt"; mk "$D/01_inbox/d.iso"; mk "$D/KEEP.PDF"
run -i "secret.txt"; rc_is 0
run -i "secret.txt"; rc_is 0; has "already ignored"
printf '# local rules\n01_inbox/*.iso\n' > "$D/.autosortignore"
run -d "$D" -x "b.pdf" -x "keep.*" -f "*.pdf" -f "*.iso" -f "secret.txt"; rc_is 0
is_file "$D/00_sorted/pdf_documents/a.pdf"; is_file "$D/00_sorted/iso_disks/c.iso"
is_file "$D/b.pdf"; is_file "$D/secret.txt"; is_file "$D/note.txt"; is_file "$D/01_inbox/d.iso"; is_file "$D/KEEP.PDF"
has "excluded  b.pdf (-x \"b.pdf\")"; has "rule \"secret.txt\" in ignore.conf"; has "in .autosortignore"
has "Not selected: 1"
run -L -d "$D"; rc_is 0; has "secret.txt"; has "01_inbox/*.iso"
run -I "secret.txt"; rc_is 0
run -I "secret.txt"; rc_is 1; has "no such rule"

t "every folder may have its own .autosortignore"
fresh
mk "$D/sub/a.pdf"; mk "$D/sub/keep.pdf"; mk "$D/sub/deep/keep.pdf"; mk "$D/sub/deep/x/b.pdf"; mk "$D/keep.pdf"
mk "$D/other/keep.pdf"; mk "$D/01_inbox/c.pdf"; mk "$D/01_inbox/d.txt"; mk "$D/bad/e.pdf"
printf 'keep.pdf\n/deep/x/\n' > "$D/sub/.autosortignore"
printf '*.txt\n' > "$D/01_inbox/.autosortignore"
printf '../escape\n' > "$D/bad/.autosortignore"
run -R -d "$D"; rc_is 1
is_file "$D/sub/keep.pdf"; is_file "$D/sub/deep/keep.pdf"; is_file "$D/sub/deep/x/b.pdf"; is_file "$D/01_inbox/d.txt"
is_file "$D/00_sorted/pdf_documents/a.pdf"; is_file "$D/00_sorted/pdf_documents/keep.pdf"
is_file "$D/00_sorted/pdf_documents/keep_1.pdf"; is_file "$D/00_sorted/pdf_documents/c.pdf"
is_file "$D/bad/e.pdf"; has "this folder was left alone"; has "in sub/.autosortignore"

t "an invalid rule stops the run before anything changes"
fresh
mk "$D/a.pdf"; printf '*.iso\n../outside\n' > "$D/.autosortignore"
before=$(snap "$D")
run -d "$D"; rc_is 1; has "nothing was changed"
same "$before" "$(snap "$D")" "tree changed"
rm "$D/.autosortignore"
run -d "$D" -x "../x"; rc_is 2
run -d "$D" -x 'a\b'; rc_is 2
printf 'x\n' > "$D/.autosortignore.real"; ln -s .autosortignore.real "$D/.autosortignore"
run -d "$D"; rc_is 1; has "must be a regular file"

t "symbolic links are never followed or moved"
fresh
OUTSIDE=$BASE/outside$N; mkdir -p "$OUTSIDE"; mk "$OUTSIDE/victim.pdf" "VICTIM"
mk "$D/a.pdf"; ln -s "$OUTSIDE/victim.pdf" "$D/link.pdf"; ln -s "$OUTSIDE" "$D/dirlink"
run -R -d "$D"; rc_is 0; has "link.pdf (symbolic link)"
[ -L "$D/link.pdf" ] && ok || bad "link was moved"
[ -L "$D/dirlink" ] && ok || bad "directory link was touched"
content_is "$OUTSIDE/victim.pdf" "VICTIM"; same "victim.pdf" "$(ls "$OUTSIDE")" "outside directory changed"

t "a linked 00_sorted / 99_unknown / category folder is refused"
fresh
OUTSIDE=$BASE/outside$N; mkdir -p "$OUTSIDE"
mk "$D/a.pdf"; ln -s "$OUTSIDE" "$D/00_sorted"
run -d "$D"; rc_is 1; has "symbolic link"; is_file "$D/a.pdf"; same "" "$(ls -A "$OUTSIDE")" "outside directory changed"
rm "$D/00_sorted"; ln -s "$OUTSIDE" "$D/99_unknown"
run -d "$D"; rc_is 1; has "symbolic link"; is_file "$D/a.pdf"
rm "$D/99_unknown"; mkdir "$D/00_sorted"; ln -s "$OUTSIDE" "$D/00_sorted/pdf_documents"; mk "$D/b.txt"
run -d "$D"; rc_is 1; has "FAILED"; has "is a symbolic link"
is_file "$D/a.pdf"; is_file "$D/00_sorted/txt_documents/b.txt"; same "" "$(ls -A "$OUTSIDE")" "outside directory changed"
rm "$D/00_sorted/pdf_documents"; mk "$D/00_sorted/pdf_documents" "i am a file"
run -d "$D"; rc_is 1; has "exists but is not a directory"; is_file "$D/a.pdf"
rm -rf "$D/00_sorted"; mkdir "$D/inbox_real"; mk "$D/inbox_real/z.pdf"; ln -s inbox_real "$D/01_inbox"
run -d "$D"; rc_is 0; has "01_inbox is a symbolic link; not sorted"; is_file "$D/inbox_real/z.pdf"

t "protected directories are refused"
fresh
for dir in / /etc /usr /usr/share /var /home "$HOME" /tmp /proc; do
    [ -d "$dir" ] || continue
    run -d "$dir"; rc_is 1; has "refusing to work on"
    run -p -d "$dir"; rc_is 1
done
mkdir -p "$HOME/.cache/x" "$D/00_sorted/pdf_documents" "$D/99_unknown"
run -d "$HOME/.cache/x"; rc_is 1; has "hidden directory"
run -d "$D/00_sorted/pdf_documents"; rc_is 1; has "managed by autosort"
run -d "$D/99_unknown"; rc_is 1
run -d "$D/nope"; rc_is 1; has "no such directory"
mk "$D/file"; run -d "$D/file"; rc_is 1; has "not a directory"
run -d "$HOME/.config/.."; rc_is 1; has "home directory"
ln -s / "$D/rootlink"; run -d "$D/rootlink"; rc_is 1; has "root of the file system"
run -d ""; rc_is 2

t "recursion: -R"
fresh
mk "$D/sub/a.pdf"; mk "$D/sub/deep/b.mp3"; mk "$D/Personal/c.pdf"; mk "$D/proj/Makefile"; mk "$D/proj/d.c"
mk "$D/.hid/e.pdf"; mk "$D/00_sorted/pdf_documents/keep.txt"; mk "$D/99_unknown/f.pdf"; mk "$D/01_inbox/in/g.txt"
run -R -d "$D" -x "Personal/"; rc_is 0
is_file "$D/00_sorted/pdf_documents/a.pdf"; is_file "$D/00_sorted/mp3_audio/b.mp3"
is_file "$D/Personal/c.pdf"; is_file "$D/proj/d.c"; is_file "$D/proj/Makefile"; is_file "$D/.hid/e.pdf"
is_file "$D/00_sorted/pdf_documents/keep.txt"; is_file "$D/00_sorted/pdf_documents/f.pdf"
is_file "$D/00_sorted/txt_documents/g.txt"
has "looks like a project: Makefile found"; has "Personal/ (-x \"Personal/\")"
run -u; rc_is 0
is_file "$D/sub/a.pdf"; is_file "$D/sub/deep/b.mp3"; is_file "$D/99_unknown/f.pdf"; is_file "$D/01_inbox/in/g.txt"

t "without -R sub-directories are left alone"
fresh
mk "$D/sub/a.pdf"; mk "$D/b.pdf"
run -d "$D"; rc_is 0; is_file "$D/sub/a.pdf"; is_file "$D/00_sorted/pdf_documents/b.pdf"

t "extensions: -a -e -r -l -s"
fresh
run -a .Blend 3d; rc_is 0; has "already registered"
run -a .xyz1 stuff; rc_is 0; has "registered: .xyz1 -> xyz1_stuff"
run -s xyz1; rc_is 0; has "00_sorted/xyz1_stuff (user)"
run -a xyz1 other; rc_is 1; has "use -e"
run -e xyz1 pdf_documents; rc_is 0; has "changed: .xyz1 -> pdf_documents"
run -r xyz1; rc_is 0
run -s xyz1; rc_is 1; has "not registered"
run -r pdf; rc_is 0; run -s pdf; rc_is 1
grep -q '^pdf -$' "$CONF/extensions.conf" && ok || bad "built-in extension not disabled"
run -a pdf documents; rc_is 0; run -s pdf; rc_is 0; has "pdf_documents (built-in)"
run -l; rc_is 0; has ".tar.gz"; has "tar_gz_archives"
same "" "$(ls "$CONF" | grep tmp-)" "a temporary file was left behind"
for evil in "../../system" "../Personal" "/etc" 'C:\Windows' "CON" "NUL" "con" "a/b" "a..b" "" "x y" "_x" "a__b"; do
    run -a .evil "$evil"; rc_is 2
done
for evil in "../x" "a/b" ".." "" "a b" "x.y.z.w"; do
    run -a "$evil" docs; rc_is 2
done
same "" "$(grep -c evil "$CONF/extensions.conf" 2>/dev/null | grep -v '^0$')" "an invalid entry was stored"

t "a hand-edited extensions.conf cannot point outside"
fresh
printf 'zz1 ../../outside\nzz2 /etc\nzz3 con\nzz4 good_folder\nzz5 a/b\n' > "$CONF/extensions.conf"
mk "$D/a.zz1"; mk "$D/b.zz2"; mk "$D/c.zz3"; mk "$D/d.zz4"; mk "$D/e.zz5"
run -d "$D"; rc_is 0; has "line ignored (invalid folder name)"
is_file "$D/99_unknown/a.zz1"; is_file "$D/99_unknown/b.zz2"; is_file "$D/99_unknown/c.zz3"
is_file "$D/00_sorted/good_folder/d.zz4"; is_file "$D/99_unknown/e.zz5"
same "00_sorted 99_unknown" "$(ls "$D" | tr '\n' ' ' | sed 's/ $//')" "unexpected entries"

t "files in 99_unknown are picked up once registered"
fresh
mk "$D/a.qqq"; run -d "$D"; is_file "$D/99_unknown/a.qqq"
run -a qqq things; run -d "$D"; rc_is 0; is_file "$D/00_sorted/qqq_things/a.qqq"

t "special file names"
fresh
names=( "with space.txt" "-rf.txt" "--help.pdf" "café 日本 😀.txt" $'new\nline.txt' $'tab\there.txt'
        $'esc\033[31mred.txt' $'bad\377\376utf8.txt' 'back\slash.txt' 'quote"s.txt' "star*.txt" "semi;colon.txt"
        '$(touch pwned).txt' '`id`.txt' "trailing. .txt" "a.b.c.d.txt" "UPPER.TXT" $'cr\rname.txt' )
for n in "${names[@]}"; do mk "$D/$n" "$n"; done
before=$(snap "$D"); all=$(contents "$D")
run -d "$D"; rc_is 0; has "Moved:       ${#names[@]} (${#names[@]} sorted, 0 unknown)"
for n in "${names[@]}"; do
    case $n in *.pdf) is_file "$D/00_sorted/pdf_documents/$n" ;; *) is_file "$D/00_sorted/txt_documents/$n" ;; esac
done
same "$all" "$(contents "$D")" "contents changed"
no_entry "$D/pwned"; no_entry "$PWD/pwned"
if grep -q $'\033' "$OUT"; then bad "raw escape character in the output"; else ok; fi
if grep -q $'\r' "$OUT"; then bad "raw carriage return in the output"; else ok; fi
same "$(wc -l < "$(ls "$J"/*.journal)")" "$(grep -c '' "$(ls "$J"/*.journal)")" "log lines"
run -H "$(newest_id)" -V; rc_is 0
if grep -q $'\033' "$OUT"; then bad "raw escape character in the history"; else ok; fi
run -u; rc_is 0
same "$before" "$(snap "$D")" "undo did not restore special names"

t "a log is verified as a whole before it is acted upon"
fresh
OUTSIDE=$BASE/outside$N; mkdir -p "$OUTSIDE"; mk "$OUTSIDE/victim" "VICTIM"
mk "$D/a.txt" "AAAA"; mk "$D/b.txt" "BBBB"; mk "$D/.secret" "S"
run -d "$D"; rc_is 0
log=$J/$(newest); id=$(newest_id); cp "$log" "$BASE/good.log"
before=$(snap "$D"); out_before=$(snap "$OUTSIDE")
try_log() {     # try_log DESCRIPTION SED_SCRIPT: a log edited that way must be refused, untouched
    cp "$BASE/good.log" "$log"; relog "$log" "$log" "$2"
    run -u "$id"; rc_is 1; has "nothing was changed"
    same "$before" "$(snap "$D")" "$1: the directory was changed"
    same "$out_before" "$(snap "$OUTSIDE")" "$1: the outside directory was changed"
    [ -f "$log" ] && ok || bad "$1: the log was renamed or removed"
}
try_log "source outside"        's|^S a.txt$|S ../../outside'"$N"'/stolen|'
try_log "absolute source"       's|^S a.txt$|S /etc/evil|'
try_log "destination outside"   's|^\(D [^ ]* [^ ]* [^ ]* \)00_sorted/txt_documents/a.txt$|\1../outside'"$N"'/victim|'
try_log "hidden source"         's|^S a.txt$|S .secret|'
try_log "hidden destination"    's|^\(D [^ ]* [^ ]* [^ ]* \)00_sorted/txt_documents/a.txt$|\100_sorted/txt_documents/.a.txt|'
try_log "other name"            's|^\(D [^ ]* [^ ]* [^ ]* \)00_sorted/txt_documents/a.txt$|\100_sorted/txt_documents/b_1.txt|'
try_log "not a managed folder"  's|^\(D [^ ]* [^ ]* [^ ]* \)00_sorted/txt_documents/a.txt$|\1Personal/a.txt|'
try_log "same place"            's|^\(D [^ ]* [^ ]* [^ ]* \)00_sorted/txt_documents/a.txt$|\1a.txt|'
try_log "dot component"         's|^S a.txt$|S x/./a.txt|'
try_log "foreign folder record" 's|^K \([^ ]*\) 00_sorted$|K \1 ../../outside'"$N"'|'
try_log "misplaced record"      's|^F .*$|X oops x|'
try_log "short state"           's|^\(C [^ ]* [^ ]* [^ ]*\) .*$|\1|'
try_log "no end"                '/^E /d'
try_log "protected directory"   's|^T \([^ ]* stable [^ ]* [^ ]*\) .*$|T \1 /etc|'
cp "$BASE/good.log" "$log"; sed -i '5{s/^0/f/;t;s/^./0/}' "$log"                 # a damaged chain value
run -u "$id"; rc_is 1; has "does not continue the chain"; same "$before" "$(snap "$D")" "broken chain"
cp "$BASE/good.log" "$log"; sed -i '6s/$/x/' "$log"                              # a changed record
run -u "$id"; rc_is 1; same "$before" "$(snap "$D")" "changed record"
cp "$BASE/good.log" "$log"; sed -i '6d' "$log"                                   # a removed record
run -u "$id"; rc_is 1; same "$before" "$(snap "$D")" "removed record"
cp "$BASE/good.log" "$log"; sed -i '7{h;d};8{G}' "$log"                          # two records swapped
run -u "$id"; rc_is 1; same "$before" "$(snap "$D")" "swapped records"
printf 'garbage\0\0\0\nS a\n' > "$log"
run -u "$id"; rc_is 1; has "not a transaction log"
printf '# autosort transaction log v3\nI %s\nT %s\nS a.txt\nD 00_sorted/txt_documents/a.txt\nC 4 1 0\n' "$id" "$D" > "$log"
run -u "$id"; rc_is 1; has "another version"
run -H; rc_is 0; has "OTHER VERSION"
cp "$BASE/good.log" "$log"; ln -s "$D" "$HOME/alias"
relog "$log" "$log" 's|^T \([^ ]* stable [^ ]* [^ ]*\) .*$|T \1 '"$HOME"'/alias|'
run -u "$id"; rc_is 1; has "leads to another place"
run -u "../../etc/passwd"; rc_is 2
run -u "20200101-000000-009"; rc_is 1; has "no such transaction"
cp "$BASE/good.log" "$log"; run -u "$id"; rc_is 0; content_is "$D/a.txt" "AAAA"

t "undo refuses what is no longer safe"
fresh
mk "$D/a.pdf" "A"; mk "$D/b.pdf" "B"; mk "$D/c.pdf" "C"; mk "$D/sub/d.pdf" "D"; mk "$D/e.pdf" "E"
run -R -d "$D"; rc_is 0
mk "$D/a.pdf" "NEW A"                                   # the old name is taken again
printf 'changed' >> "$D/00_sorted/pdf_documents/b.pdf"    # the file was edited
rm "$D/00_sorted/pdf_documents/c.pdf"                     # the file is gone
rmdir "$D/sub"                                           # the original folder is gone
run -u; rc_is 1
has "a.pdf exists again"; has "changed since it was sorted"; has "no longer there"; has "original folder of sub/d.pdf is gone"
has "Restored 1 file(s)"; has "Nothing was overwritten"
content_is "$D/a.pdf" "NEW A"; content_is "$D/00_sorted/pdf_documents/a.pdf" "A"; content_is "$D/e.pdf" "E"
same 1 "$(logs partial)" "log not marked partial"
rm "$D/a.pdf"; mkdir "$D/sub"
run -u; has "Restored 1 file(s)"; has "1 already in place"       # no ID: the partial one is continued
content_is "$D/a.pdf" "A"
has "original folder of sub/d.pdf was replaced by another one"; no_entry "$D/sub/d.pdf"

t "crash recovery: the move had happened, the log did not say so"
fresh
mk "$D/a.pdf" "AAAA"
run -d "$D"; rc_is 0; id=$(newest_id)
relog "$J/$id.journal" "$J/$id.open" '/^C /d;/^E /d'
mk "$D/b.pdf" "B"; sleep 1
run -d "$D"; rc_is 0; has "recovered the interrupted transaction $id (1 file(s) had been moved"
[ -f "$J/$id.journal" ] && ok || bad "open log was not closed"; no_entry "$J/$id.open"
records "$J/$id.journal" | grep -q '^C ' && ok || bad "move was not confirmed"
run -u "$id"; rc_is 0; content_is "$D/a.pdf" "AAAA"

t "crash recovery: the move had not happened"
fresh
mk "$D/a.pdf" "AAAA"; mkstate; id=20200101-000000-001
printf 'I %s\nB 2020-01-01 00:00:00\nT %s stable O 0000000000000000 %s\nS a.pdf\nF %s\nD %s 0:1 O 00_sorted/pdf_documents/a.pdf\n' \
    "$id" "$(dirid "$D")" "$D" "$(fstate "$D/a.pdf")" "$(dirid "$D")" | mklog "$J/$id.open"
sed -i '$ s/$/x/' "$J/$id.open"; printf 'torn rec' >> "$J/$id.open"     # a damaged last line and no line feed
run -H; has "DAMAGED"
sed -i '$ d' "$J/$id.open"; sed -i '$ s/x$//' "$J/$id.open"; printf '0000 torn' >> "$J/$id.open"
run -H; has "INTERRUPTED"
run -p -u "$id"; rc_is 1; has "not repaired yet"
run -d "$D"; rc_is 0
no_entry "$J/$id.open"; no_entry "$J/$id.journal"
is_file "$D/00_sorted/pdf_documents/a.pdf"

t "crash recovery: the directory is not available"
fresh
mk "$D/a.pdf"; run -d "$D"; id=$(newest_id)
relog "$J/$id.journal" "$J/$id.open" '/^C /d;/^E /d;s|^T \([^ ]* stable [^ ]* [^ ]*\) .*$|T \1 '"$BASE"'/gone|'
mk "$D/x.pdf"; run -d "$D"; rc_is 1; has "stays open and will be repaired later"       # reported until it is repaired
[ -f "$J/$id.open" ] && ok || bad "open log was removed"

t "SIGKILL in the middle of a run loses nothing"
fresh
for i in $(seq 1 400); do mk "$D/f$i.pdf" "content $i"; done
before=$(snap "$D"); all=$(contents "$D")
"$BIN" -q -d "$D" > /dev/null 2>&1 &
pid=$!
while [ "$(find "$D/00_sorted" -type f 2>/dev/null | wc -l)" -lt 40 ] && kill -0 $pid 2>/dev/null; do :; done
kill -9 $pid 2>/dev/null; wait $pid 2>/dev/null
same "$all" "$(contents "$D")" "a file was lost or changed by the kill"
same 400 "$(find "$D" -type f | wc -l)" "number of files changed"
run -d "$D"; rc_is 0
same "$all" "$(contents "$D")" "a file was lost or changed by the recovery"
same 400 "$(find "$D/00_sorted/pdf_documents" -type f | wc -l)" "not everything was sorted"
same 0 "$(logs open)" "an open log remains"
for id in $(ls -r "$J" | cut -d. -f1); do run -u "$id"; rc_is 0; done
same "$before" "$(snap "$D")" "undoing every transaction did not restore the tree"

t "SIGINT stops cleanly"
fresh
for i in $(seq 1 3000); do : > "$D/f$i.txt"; done
"$BIN" -q -d "$D" > /dev/null 2>&1 &
pid=$!
while [ "$(find "$D/00_sorted" -type f 2>/dev/null | wc -l)" -lt 20 ] && kill -0 $pid 2>/dev/null; do :; done
kill -INT $pid 2>/dev/null; wait $pid; rc=$?
if [ "$(find "$D" -maxdepth 1 -type f | wc -l)" -gt 0 ]; then
    same 130 "$rc" "exit status after SIGINT"
    run -H; has "INTERRUPTED"
    same 1 "$(logs journal)" "log not closed after SIGINT"
else
    ok; ok; ok          # the machine was too fast: the run had finished
fi
same 3000 "$(find "$D" -type f | wc -l)" "number of files changed"
run -u; rc_is 0; same 3000 "$(find "$D" -maxdepth 1 -type f | wc -l)" "undo after SIGINT"

t "one writer at a time"
fresh
mk "$D/a.pdf"; mkstate
( flock -x 9; sleep 3 ) 9> "$HOME/.local/state/autosort/autosort.lock" &
sleep 0.5
run -d "$D"; rc_is 1; has "another autosort is running"; is_file "$D/a.pdf"
run -p -d "$D"; rc_is 0
wait
flock -x "$D" sleep 3 &         # another autosort, with another configuration, in the same directory
sleep 0.5
run -d "$D"; rc_is 1; has "another autosort is working on"; is_file "$D/a.pdf"
wait
run -d "$D"; rc_is 0; is_file "$D/00_sorted/pdf_documents/a.pdf"

t "files still being written are left alone"
fresh
printf 'min_age_seconds = 5\n' > "$CONF/autosort.conf"
mk "$D/old.pdf"; touch -d '1 hour ago' "$D/old.pdf"; mk "$D/fresh.pdf"
mk "$D/future.pdf"; touch -d 'next year' "$D/future.pdf"
mk "$D/movie.mkv"; mk "$D/movie.mkv.part"; mk "$D/x.crdownload"; mk "$D/y.tmp"; mk "$D/open.pdf"
touch -d '1 hour ago' "$D/movie.mkv" "$D/movie.mkv.part" "$D/x.crdownload" "$D/y.tmp" "$D/open.pdf"
exec 8>> "$D/open.pdf"          # a program that has the file open for writing
run -d "$D"; rc_is 0
exec 8>&-
is_file "$D/00_sorted/pdf_documents/old.pdf"; is_file "$D/fresh.pdf"; is_file "$D/00_sorted/pdf_documents/future.pdf"
is_file "$D/movie.mkv"; is_file "$D/movie.mkv.part"; is_file "$D/x.crdownload"; is_file "$D/y.tmp"
has "modified less than 5s ago"; has "its download is still in progress"
is_file "$D/open.pdf"; has "open.pdf (open in another program)"
run -d "$D"; rc_is 0; is_file "$D/00_sorted/pdf_documents/open.pdf"

t "only regular files are moved"
fresh
mk "$D/a.pdf"; mkfifo "$D/pipe.pdf"; mkdir "$D/dir.pdf"
run -V -d "$D"; rc_is 0; has "pipe.pdf (not a regular file)"
[ -p "$D/pipe.pdf" ] && ok || bad "FIFO was moved"; is_dir "$D/dir.pdf"

t "settings"
fresh
printf 'use_sorted_dir = no\nmin_age_seconds = 0\ncolor = never\nhistory_keep = 2\ndurable = no\nnotify = no\nchecksum = never\nnew_folders = inherit\n' > "$CONF/autosort.conf"
mk "$D/a.pdf"; mk "$D/Personal/x.pdf"
run -R -d "$D"; rc_is 0; is_file "$D/pdf_documents/a.pdf"; is_file "$D/pdf_documents/x.pdf"; no_entry "$D/00_sorted"
same "$(stat -c %a "$D")" "$(stat -c %a "$D/pdf_documents")" "new_folders = inherit"
run -R -d "$D"; rc_is 0; has "nothing was moved"
for i in 1 2 3 4; do mk "$D/n$i.txt"; run -d "$D"; done
same 2 "$(ls "$J" | wc -l)" "history_keep not honoured"
run -c; rc_is 0; has "use_sorted_dir = no"; has "history_keep = 2"; has "durable = no"; has "checksum = never"
has "new_folders = inherit"
run -c; cp "$OUT" "$CONF/autosort.conf"; run -c; rc_is 0       # its own output is a valid configuration
run -S; rc_is 0; has "transactions kept"; run -S -d "$D"; rc_is 0; has "pdf_documents"
printf 'min_age_seconds = 0\ndurable = strict\nchecksum = always\n' > "$CONF/autosort.conf"
mk "$D/s.pdf"; run -d "$D"; rc_is 0; is_file "$D/00_sorted/pdf_documents/s.pdf"
records "$J/$(newest)" | grep -q '^F .* [0-9a-f]\{64\}$' && ok || bad "checksum not recorded"
run -u; rc_is 0; is_file "$D/s.pdf"
for bad_line in "min_age_seconds = -1" "min_age_seconds = 999999" "history_keep = 0" "color = blue" "bogus = 1" \
                "no equals sign" "use_sorted_dir = maybe" "durable = maybe" "checksum = md5" "new_folders = public"; do
    printf '%s\n' "$bad_line" > "$CONF/autosort.conf"
    run -d "$D"; rc_is 1
done

t "profiles"
fresh
mkdir -p "$CONF/profiles/work"; printf 'min_age_seconds = 0\nuse_sorted_dir = no\n' > "$CONF/profiles/work/autosort.conf"
mk "$D/a.pdf"; run -P work -d "$D"; rc_is 0; is_file "$D/pdf_documents/a.pdf"
run -P nope -d "$D"; rc_is 1; has "does not exist"
run -P "../x" -d "$D"; rc_is 2; run -P "a/b" -l; rc_is 2

t "duplicates report changes nothing"
fresh
mk "$D/a.txt" "same content"; mk "$D/b.txt" "same content"; mk "$D/c.txt" "other content"
mk "$D/sub/d.txt" "same content"; mk "$D/e.bin" "SAME CONTENT"; : > "$D/empty1"; : > "$D/empty2"
before=$(snap "$D")
run -D -d "$D"; rc_is 0; has "2 identical files"; has "1 group(s), 1 redundant file(s)"
run -D -R -d "$D"; rc_is 0; has "3 identical files"; has "sub/d.txt"
run -D -d "$D" -x "b.txt"; rc_is 0; has "No duplicates found."
same "$before" "$(snap "$D")" "the report changed something"

t "command line"
fresh
run; rc_is 2; run -Z; rc_is 2; run --bogus; rc_is 2; run -d; rc_is 2; run stray; rc_is 2
run -l -s pdf; rc_is 2; has "cannot be combined"
run -p -l; rc_is 2; run -R -l; rc_is 2; run -x "*.x" -l; rc_is 2; run -q -V -d "$D"; rc_is 2
run -d "$D" -d "$D"; rc_is 2; run -a .x; rc_is 2; run --list=x; rc_is 2; run -D; rc_is 2
run -v; rc_is 0; has "autosort 3."; run --version; rc_is 0; run -h; rc_is 0; has "SAFETY"
run --directory="$D" --preview; rc_is 0; run -pqd "$D"; rc_is 0; run -pd"$D"; rc_is 0
run -d "$D" -- extra; rc_is 2
run -u "$(printf 'x\033[31m')"; rc_is 2
if grep -q $'\033' "$OUT"; then bad "raw escape character in an error message"; else ok; fi
run -d "$(printf '/tmp/x\033[2J')"; rc_is 1

if [ "$IS_ROOT" -eq 0 ]; then
    t "permissions"
    fresh
    mk "$D/a.pdf"; mk "$D/ro/b.pdf"; chmod 555 "$D/ro"
    run -R -d "$D"; rc_is 0; has "folder not writable"; is_file "$D/ro/b.pdf"; is_file "$D/00_sorted/pdf_documents/a.pdf"
    mk "$D/c.txt"; mkdir "$D/00_sorted/txt_documents"; chmod 555 "$D/00_sorted/txt_documents"
    run -d "$D"; rc_is 1; has "is not writable"; is_file "$D/c.txt"
    chmod 755 "$D/00_sorted/txt_documents" "$D/ro"; chmod 555 "$D"
    run -d "$D"; rc_is 1; has "not writable"
    chmod 755 "$D"
else
    t "refuses to run as root"
    fresh; mk "$D/a.pdf"
    AUTOSORT_ALLOW_ROOT=0 run -d "$D"; rc_is 1; has "refusing to run as root"; is_file "$D/a.pdf"
fi

t "the settings and the history must be the user's alone"
fresh
mk "$D/a.pdf"; chmod 777 "$CONF"
run -d "$D"; rc_is 1; has "every user of this computer can modify it"; is_file "$D/a.pdf"
chmod 755 "$CONF"; chmod 666 "$CONF/autosort.conf"
run -d "$D"; rc_is 1; has "can modify it"; is_file "$D/a.pdf"
chmod 644 "$CONF/autosort.conf"; mkstate
chmod 775 "$CONF" "$HOME/.local/state/autosort"        # writable by the user's own private group: fine
run -p -d "$D"; rc_is 0
if [ -n "$GROUP2" ]; then                               # ... by a group with other members: refused
    chgrp "$GROUP2" "$CONF"
    run -d "$D"; rc_is 1; has "can modify it"; has "chmod go-w"; is_file "$D/a.pdf"
    chmod 755 "$CONF"; chgrp "$GROUP2" "$CONF/autosort.conf"; chmod 664 "$CONF/autosort.conf"
    run -d "$D"; rc_is 1; has "can modify it"; is_file "$D/a.pdf"
    chmod 644 "$CONF/autosort.conf"; chgrp "$GROUP2" "$HOME/.local/state/autosort"
    run -d "$D"; rc_is 1; has "can modify it"; is_file "$D/a.pdf"
    chmod 700 "$HOME/.local/state/autosort"; chgrp "$GROUP2" "$J"; chmod 770 "$J"
    run -d "$D"; rc_is 1; is_file "$D/a.pdf"
fi
chmod 700 "$J" "$HOME/.local/state/autosort"; run -d "$D"; rc_is 0

t "race: folders are swapped for links while files are being sorted"
OUTSIDE=$BASE/race_out; VICTIMS=$BASE/race_victims; mkdir -p "$OUTSIDE" "$VICTIMS"
for i in 1 2 3 4 5; do mk "$VICTIMS/victim$i.pdf" "VICTIM $i"; done
victims_before=$(snap "$VICTIMS")
for round in 1 2 3; do
    fresh
    for i in $(seq 1 300); do mk "$D/sub/s$i.pdf" "sub $i"; mk "$D/r$i.txt" "root $i"; done
    all=$(contents "$D")
    (   # the attacker: keeps replacing a source and a destination folder by links
        while [ ! -e "$BASE/race_stop" ]; do
            mv "$D/sub" "$D/sub.real" 2>/dev/null && ln -s "$VICTIMS" "$D/sub" 2>/dev/null
            rm -f "$D/sub" 2>/dev/null; mv "$D/sub.real" "$D/sub" 2>/dev/null
            if [ -d "$D/00_sorted/pdf_documents" ] && [ ! -L "$D/00_sorted/pdf_documents" ]; then
                mv "$D/00_sorted/pdf_documents" "$D/00_sorted/pdf.real" 2>/dev/null \
                    && ln -s "$OUTSIDE" "$D/00_sorted/pdf_documents" 2>/dev/null
                rm -f "$D/00_sorted/pdf_documents" 2>/dev/null
                mv "$D/00_sorted/pdf.real" "$D/00_sorted/pdf_documents" 2>/dev/null
            fi
        done
    ) &
    attacker=$!
    for pass in 1 2 3 4 5 6; do "$BIN" -q -R -d "$D" > /dev/null 2>&1; done
    : > "$BASE/race_stop"; wait $attacker; rm -f "$BASE/race_stop"
    same "" "$(ls -A "$OUTSIDE")" "round $round: a file was moved out through a link"
    same "$victims_before" "$(snap "$VICTIMS")" "round $round: files outside the directory were touched"
    same "$all" "$(contents "$D")" "round $round: a file of the directory was lost or changed"
done

t "the target may not contain autosort's own files"
fresh
export XDG_STATE_HOME=$D/state; mk "$D/a.pdf"
run -d "$D"; rc_is 1; has "settings or the history"; is_file "$D/a.pdf"
unset XDG_STATE_HOME

t "resource limits"
fresh
mk "$D/a.pdf"
head -c 2000000 /dev/zero | tr '\0' 'a' > "$CONF/ignore.conf"
run -d "$D"; rc_is 1; is_file "$D/a.pdf"
printf '%s\n' "$(head -c 300 /dev/zero | tr '\0' 'a')" > "$CONF/ignore.conf"
run -d "$D"; rc_is 1; has "pattern too long"
: > "$CONF/ignore.conf"
long=$(head -c 250 /dev/zero | tr '\0' 'n')
mk "$D/$long.pdf"; mk "$D/00_sorted/pdf_documents/$long.pdf" "other"
run -d "$D"; rc_is 1; has "FAILED"; is_file "$D/$long.pdf"

# ------------------------------------------------- the findings of the audit

t "audit 02: a log whose source and destination are the same file is refused"
fresh
mk "$D/00_sorted/pdf_documents/a.pdf" "ONLY COPY"
st=$(fstate "$D/00_sorted/pdf_documents/a.pdf"); mkstate
printf 'I 20200101-000000-001\nB 2020-01-01 00:00:00\nT %s stable O 0000000000000000 %s\nS 00_sorted/pdf_documents/a.pdf\nF %s\nD 0:1 0:1 O 00_sorted/pdf_documents/a.pdf\n' \
    "$(dirid "$D")" "$D" "$st" | mklog "$J/20200101-000000-001.open"
mk "$D/x.txt"; run -d "$D"; has "cannot be used"; content_is "$D/00_sorted/pdf_documents/a.pdf" "ONLY COPY"
printf 'I 20200101-000000-001\nB 2020-01-01 00:00:00\nT %s stable O 0000000000000000 %s\nS x/a.pdf\nF %s\nD 0:1 %s O 00_sorted/pdf_documents/a.pdf\n' \
    "$(dirid "$D")" "$D" "$st" "$(dirid "$D/00_sorted/pdf_documents")" | mklog "$J/20200101-000000-001.open"
ln "$D/00_sorted/pdf_documents/a.pdf" "$BASE/second_name$N"        # a file with two names
mk "$D/y.txt"; run -d "$D"; rc_is 0
content_is "$D/00_sorted/pdf_documents/a.pdf" "ONLY COPY"; same 2 "$(stat -c %h "$BASE/second_name$N")" "a name was removed"

t "audit 03: writing the settings never truncates or follows a planted file"
fresh
mk "$HOME/personal.txt" "MY PERSONAL NOTES"
ln "$HOME/personal.txt" "$CONF/extensions.conf.new"; ln "$HOME/personal.txt" "$CONF/extensions.conf.tmp"
ln -s "$HOME/personal.txt" "$CONF/ignore.conf.new"
run -a .q1 stuff; rc_is 0; run -i "*.bak"; rc_is 0; run -r pdf; rc_is 0
content_is "$HOME/personal.txt" "MY PERSONAL NOTES"
grep -q '^q1 q1_stuff$' "$CONF/extensions.conf" && ok || bad "entry not stored"
rm "$CONF/extensions.conf"; ln -s "$HOME/personal.txt" "$CONF/extensions.conf"
run -a .q2 stuff; rc_is 1; content_is "$HOME/personal.txt" "MY PERSONAL NOTES"
rm "$CONF/extensions.conf"; ln "$HOME/personal.txt" "$CONF/extensions.conf"       # a second name of a personal file
run -a .q3 stuff; content_is "$HOME/personal.txt" "MY PERSONAL NOTES"

t "audit 05: undo wants proof of identity, not just size and date"
fresh
mk "$D/a.pdf" "ORIGINAL"; mk "$D/b.pdf" "ORIGINAL B"
run -d "$D"; rc_is 0
f=$D/00_sorted/pdf_documents/a.pdf
printf 'IMPOSTOR' > "$BASE/impostor"; touch -r "$f" "$BASE/impostor"; mv "$BASE/impostor" "$f"   # same size, same date
g=$D/00_sorted/pdf_documents/b.pdf
cp -p "$g" "$BASE/keep_time"; printf 'DIFFERENT!' > "$g"; touch -r "$BASE/keep_time" "$g"        # edited in place, date reset
run -u; rc_is 1; has "a.pdf (changed since it was sorted, or not the file that was moved)"
has "b.pdf (changed since it was sorted"
content_is "$f" "IMPOSTOR"; no_entry "$D/a.pdf"; no_entry "$D/b.pdf"

t "audit 05: with checksums a file is recognised by its content"
fresh
printf 'min_age_seconds = 0\nchecksum = always\n' > "$CONF/autosort.conf"
mk "$D/a.pdf" "ORIGINAL"; mk "$D/b.pdf" "ORIGINAL B"
run -d "$D"; rc_is 0
f=$D/00_sorted/pdf_documents/a.pdf; cp "$f" "$f.copy"; rm "$f"; mv "$f.copy" "$f"    # the same content in a new file
printf 'OTHER  B..' > "$D/00_sorted/pdf_documents/b.pdf"
run -u; rc_is 1; content_is "$D/a.pdf" "ORIGINAL"; no_entry "$D/b.pdf"; has "b.pdf (changed since"

t "audit 07: undo does not work in another directory that took the name"
fresh
mk "$D/a.pdf" "A"; run -d "$D"; rc_is 0
mv "$D" "$D.moved"; mk "$D/00_sorted/pdf_documents/a.pdf" "A"; touch -r "$D.moved/00_sorted/pdf_documents/a.pdf" "$D/00_sorted/pdf_documents/a.pdf"
run -u; rc_is 1; has "another directory has taken its place"
is_file "$D/00_sorted/pdf_documents/a.pdf"; no_entry "$D/a.pdf"

t "audit 10: repairing a log never touches a protected directory"
fresh
mk "$HOME/a.pdf" "HOME FILE"; mkstate
printf 'I 20200101-000000-001\nB 2020-01-01 00:00:00\nT %s stable O 0000000000000000 %s\nS a.pdf\nF %s\nD 0:1 0:1 O 00_sorted/pdf_documents/a.pdf\n' \
    "$(dirid "$HOME")" "$HOME" "$(fstate "$HOME/a.pdf")" | mklog "$J/20200101-000000-001.open"
before=$(snap "$HOME/a.pdf" 2>/dev/null; ls -la "$HOME")
mk "$D/x.txt"; run -d "$D"; rc_is 1; has "home directory"; has "stays open"; is_file "$D/00_sorted/txt_documents/x.txt"
content_is "$HOME/a.pdf" "HOME FILE"; [ -f "$J/20200101-000000-001.open" ] && ok || bad "log was closed"

t "audit 11: a log cannot make undo move a hidden file"
fresh
mk "$D/a.txt" "A"; mk "$D/00_sorted/txt_documents/.secret" "SECRET"; mkstate
st=$(fstate "$D/00_sorted/txt_documents/.secret")
printf 'I 20200101-000000-001\nB 2020-01-01 00:00:00\nT %s stable O 0000000000000000 %s\nS secret.txt\nF %s\nD 0:1 0:1 O 00_sorted/txt_documents/.secret\nC %s\nE status=COMPLETED\n' \
    "$(dirid "$D")" "$D" "$st" "$st" | mklog "$J/20200101-000000-001.journal"
run -u 20200101-000000-001; rc_is 1; has "nothing was changed"
is_file "$D/00_sorted/txt_documents/.secret"; no_entry "$D/secret.txt"

if [ "$IS_ROOT" -eq 0 ]; then
    t "audit 13: settings that cannot be read are not taken for absent"
    fresh
    mk "$D/a.pdf"; printf '*.pdf\n' > "$CONF/ignore.conf"; chmod 000 "$CONF"
    run -d "$D"; rc_is 1; has "cannot access"; is_file "$D/a.pdf"
    chmod 700 "$CONF"; chmod 000 "$CONF/ignore.conf"
    run -d "$D"; rc_is 1; is_file "$D/a.pdf"
    chmod 600 "$CONF/ignore.conf"; mkstate; chmod 000 "$J"
    run -d "$D" -x a.pdf; rc_is 1; has "cannot"
    chmod 700 "$J"

    t "audit 14: a move never widens who can reach a file"
    fresh
    mk "$D/a.pdf"; run -d "$D"; rc_is 0
    same "700 700" "$(stat -c %a "$D/00_sorted" "$D/00_sorted/pdf_documents" | tr '\n' ' ' | sed 's/ $//')" "new folders are not private"
    chmod 755 "$D/00_sorted" "$D/00_sorted/pdf_documents"       # folders made by an older version
    mk "$D/private/secret.pdf" "SECRET"; chmod 700 "$D/private"; mk "$D/open/b.pdf"; chmod 755 "$D/open"
    run -R -d "$D"; rc_is 0
    is_file "$D/private/secret.pdf"; has "its folder is private"; is_file "$D/00_sorted/pdf_documents/b.pdf"
    chmod 700 "$D/00_sorted/pdf_documents"
    run -R -d "$D"; rc_is 0; is_file "$D/00_sorted/pdf_documents/secret.pdf"
fi

t "audit 15: a damaged log is never treated as undone"
fresh
mk "$D/a.pdf" "A"; mk "$D/b.pdf" "B"
run -d "$D"; rc_is 0; log=$J/$(newest); id=$(newest_id); cp "$log" "$BASE/good.log"
before=$(snap "$D")
{ sed -n '1,9p' "$BASE/good.log"; head -c 1100000 /dev/zero | tr '\0' 'x'; echo; sed -n '10,$p' "$BASE/good.log"; } > "$log"
run -u "$id"; rc_is 1; has "nothing was changed"; same "$before" "$(snap "$D")" "something was restored"
[ -f "$log" ] && ok || bad "the damaged log was marked as undone"
cp "$BASE/good.log" "$log"; sed -i '$ d' "$log"; printf '%s' "$(tail -1 "$log" | cut -d' ' -f1-6)" > "$BASE/cut"
sed -i '$ d' "$log"; cat "$BASE/cut" >> "$log"                  # the last C record cut short, no line feed
run -u "$id"; rc_is 1; has "nothing was changed"; same "$before" "$(snap "$D")" "something was restored"
cp "$BASE/good.log" "$log"; printf 'half a rec' >> "$log"        # only a torn last line: harmless
run -u "$id"; rc_is 0; content_is "$D/a.pdf" "A"; content_is "$D/b.pdf" "B"
same 1 "$(logs undone)" "not marked undone"

t "audit 17: 'already in place' needs proof"
fresh
mk "$D/a.pdf" "A"; run -d "$D"; rc_is 0
rm "$D/00_sorted/pdf_documents/a.pdf"; mk "$D/a.pdf" "SOMETHING ELSE"
run -u; rc_is 1; has "was not put there by autosort"; hasnt "1 already in place"
same 1 "$(logs partial)" "marked as undone"; content_is "$D/a.pdf" "SOMETHING ELSE"

t "audit 18: undo removes no folder, whoever created it"
fresh
mk "$D/a.pdf" "A"; mk "$D/b.txt" "B"; run -d "$D"; rc_is 0
mv "$D/00_sorted/txt_documents" "$D/00_sorted/txt.tmp"; mkdir "$D/00_sorted/txt_documents"      # another folder, same name
mv "$D/00_sorted/txt.tmp/b.txt" "$D/00_sorted/txt_documents/"; rmdir "$D/00_sorted/txt.tmp"
run -u; is_file "$D/a.pdf"; is_dir "$D/00_sorted/txt_documents"; is_dir "$D/00_sorted/pdf_documents"   # never removed

t "audit 19: an exclusion of 99_unknown is honoured"
fresh
mk "$D/99_unknown/a.pdf"; mk "$D/b.pdf"
run -d "$D" -x "99_unknown/"; rc_is 0; is_file "$D/99_unknown/a.pdf"; is_file "$D/00_sorted/pdf_documents/b.pdf"
has "99_unknown/ (-x"
printf '99_unknown/\n' > "$D/.autosortignore"; run -d "$D"; rc_is 0; is_file "$D/99_unknown/a.pdf"
rm "$D/.autosortignore"; run -d "$D"; rc_is 0; is_file "$D/00_sorted/pdf_documents/a.pdf"

t "audit 20: a folder inside a project is refused"
fresh
mk "$D/proj/.git/HEAD"; mk "$D/proj/src/main.c"; mk "$D/proj/src/deep/util.c"
mk "$D/app/package.json"; mk "$D/app/lib/x.js"; mk "$D/plain/a.pdf"
for dir in "$D/proj" "$D/proj/src" "$D/proj/src/deep" "$D/app" "$D/app/lib"; do
    run -d "$dir"; rc_is 1; has "software project"
    run -R -d "$dir"; rc_is 1
done
is_file "$D/proj/src/main.c"; is_file "$D/app/lib/x.js"
run -d "$D/plain"; rc_is 0; is_file "$D/plain/00_sorted/pdf_documents/a.pdf"

t "audit 21: undo continues a partly undone transaction first"
fresh
mk "$D/old.pdf" "OLD"; run -d "$D"; rc_is 0; first=$(newest_id); sleep 1
mk "$D/new.pdf" "NEW"; mk "$D/new2.pdf" "NEW2"; run -d "$D"; rc_is 0; second=$(newest_id)
mk "$D/new.pdf" "IN THE WAY"
run -u; rc_is 1; has "Restored 1 file(s)"; same 1 "$(logs partial)" "not partial"
rm "$D/new.pdf"
run -u; rc_is 0; has "Undoing transaction $second"; content_is "$D/new.pdf" "NEW"
is_file "$D/00_sorted/pdf_documents/old.pdf"
run -u; rc_is 0; has "Undoing transaction $first"; content_is "$D/old.pdf" "OLD"

t "audit 22: unfinished transactions are never pruned"
fresh
printf 'min_age_seconds = 0\nhistory_keep = 1\n' > "$CONF/autosort.conf"
mk "$D/a.pdf" "A"; run -d "$D"; partial=$(newest_id); mk "$D/a.pdf" "IN THE WAY"; run -u; rc_is 1
relog "$J/$partial.partial" "$J/$partial.partial" 's/^$//'       # unchanged, still valid
mk "$D/p.pdf"; run -d "$D"; open=$(newest_id)
relog "$J/$open.journal" "$J/$open.open" '/^C /d;/^E /d;s|^T \([^ ]* stable [^ ]* [^ ]*\) .*$|T \1 '"$BASE"'/gone|'
for i in 1 2 3 4; do sleep 1; mk "$D/n$i.txt"; run -d "$D"; done
[ -f "$J/$partial.partial" ] && ok || bad "the partly undone transaction was pruned"
[ -f "$J/$open.open" ] && ok || bad "the interrupted transaction was pruned"
same 1 "$(logs journal)" "history_keep"

t "audit 23: the preview shows the names the run will give"
fresh
mk "$D/A.pdf" "UPPER"; mk "$D/a.pdf" "lower"
run -p -d "$D"; rc_is 0; has "A.pdf -> 00_sorted/pdf_documents/A.pdf"; has "a.pdf -> 00_sorted/pdf_documents/a.pdf"
hasnt "_1.pdf"; grep '^  sorted' "$OUT" > "$BASE/preview"
run -d "$D"; rc_is 0; grep '^  sorted' "$OUT" > "$BASE/real"
same "$(cat "$BASE/preview")" "$(cat "$BASE/real")" "preview and run differ"

t "audit 24: two names of one file are not duplicates"
fresh
mk "$D/a.bin" "same bytes here"; ln "$D/a.bin" "$D/b.bin"
run -D -d "$D"; rc_is 0; has "No duplicates found."
mk "$D/c.bin" "same bytes here"
run -D -d "$D"; rc_is 0; has "2 identical files"; has "another name of the file above"
has "1 group(s), 1 redundant file(s), 15 B could be freed"

# ---------------------------------------- the findings of the second audit

t "review 02: the directory itself must still be where it was"       # see also the shim tests
fresh
mk "$D/a.pdf" "A"; run -d "$D"; rc_is 0
mv "$D" "$D.moved"; mkdir "$D"
run -u; rc_is 1; has "another directory has taken its place"; is_file "$D.moved/00_sorted/pdf_documents/a.pdf"

if [ "$IS_ROOT" -eq 0 ]; then
    t "review 03: owners and groups count, not only permission bits"
    fresh
    mk "$D/mine/a.pdf" "SECRET"; chmod 750 "$D/mine"; mkdir -p "$D/00_sorted/pdf_documents"
    chmod 755 "$D/00_sorted"; chmod 750 "$D/00_sorted/pdf_documents"
    run -R -d "$D"; rc_is 0; is_file "$D/00_sorted/pdf_documents/a.pdf"         # the same group on both sides
    if [ -n "$GROUP2" ]; then
        fresh
        mk "$D/mine/a.pdf" "SECRET"; chmod 750 "$D/mine"; mkdir -p "$D/00_sorted/pdf_documents"
        chmod 755 "$D/00_sorted"; chmod 750 "$D/00_sorted/pdf_documents"; chgrp "$GROUP2" "$D/00_sorted/pdf_documents"
        run -R -d "$D"; rc_is 0; has "its folder is private"; is_file "$D/mine/a.pdf"
        chgrp "$GROUP2" "$D/mine"
        run -R -d "$D"; rc_is 0; is_file "$D/00_sorted/pdf_documents/a.pdf"
    fi
    fresh
    mk "$D/a.pdf"; mk "$D/list/b.pdf"; chmod 711 "$D/list"; mkdir -p "$D/00_sorted/pdf_documents"; chmod 755 "$D/00_sorted" "$D/00_sorted/pdf_documents"
    run -R -d "$D"; rc_is 0; is_file "$D/list/b.pdf"; has "its folder is private"; is_file "$D/00_sorted/pdf_documents/a.pdf"

    t "review 06: an undo does not make a file more public than it was"
    fresh
    mk "$D/private/a.pdf" "SECRET"; chmod 700 "$D/private"; mk "$D/b.pdf" "B"
    run -R -d "$D"; rc_is 0; is_file "$D/00_sorted/pdf_documents/a.pdf"
    chmod 755 "$D/private"
    run -u; rc_is 1; has "more users can reach the original folder"; is_file "$D/00_sorted/pdf_documents/a.pdf"
    content_is "$D/b.pdf" "B"; no_entry "$D/private/a.pdf"
    chmod 700 "$D/private"; run -u; rc_is 0; content_is "$D/private/a.pdf" "SECRET"

    t "review: a duplicate report with gaps is not a success"
    fresh
    mk "$D/a.bin" "same"; mk "$D/b.bin" "same"; chmod 000 "$D/b.bin"
    run -D -d "$D"; rc_is 1; has "were not compared"; chmod 600 "$D/b.bin"
fi

t "review 05: an undo puts files back into the original folders only"
fresh
mk "$D/sub/a.pdf" "A"; mk "$D/b.pdf" "B"
run -R -d "$D"; rc_is 0
mv "$D/sub" "$D/oldsub"; mkdir "$D/sub"
run -u; rc_is 1; has "original folder of sub/a.pdf was replaced by another one"
no_entry "$D/sub/a.pdf"; is_file "$D/00_sorted/pdf_documents/a.pdf"; content_is "$D/b.pdf" "B"
rmdir "$D/sub"; mv "$D/oldsub" "$D/sub"; run -u; rc_is 0; content_is "$D/sub/a.pdf" "A"
fresh                                           # ... and takes them from the original folders only
mk "$D/a.pdf" "A"; run -d "$D"; rc_is 0
mv "$D/00_sorted/pdf_documents" "$D/00_sorted/old"; mkdir "$D/00_sorted/pdf_documents"
cp -p "$D/00_sorted/old/a.pdf" "$D/00_sorted/pdf_documents/a.pdf"
run -u; rc_is 1; no_entry "$D/a.pdf"

t "review 07: a file put back by hand is not taken for restored"
fresh
mk "$D/a.pdf" "ORIGINAL"; run -d "$D"; rc_is 0
f=$D/00_sorted/pdf_documents/a.pdf; cp -p "$f" "$BASE/stamp"
mv "$f" "$D/a.pdf"; printf 'MODIFIED' > "$D/a.pdf"; touch -r "$BASE/stamp" "$D/a.pdf"
run -u; rc_is 1; hasnt "1 already in place"; has "was not put there by autosort"
same 1 "$(logs partial)" "the transaction was marked as undone"; same 0 "$(logs undone)" "marked as undone"

t "review 10: an undo leaves folders alone"
fresh
printf 'min_age_seconds = 0\n' > "$CONF/autosort.conf"
mk "$D/a.pdf" "A"; run -d "$D"; rc_is 0; run -u; rc_is 0
content_is "$D/a.pdf" "A"; is_dir "$D/00_sorted/pdf_documents"
printf 'min_age_seconds = 0\nundo_removes_folders = yes\n' > "$CONF/autosort.conf"       # the option is gone
run -c; rc_is 1; has "unknown setting"

t "review 12: an undo that is not finished comes before a newer transaction"
fresh
mk "$D/old.pdf" "OLD"; mk "$D/old2.pdf" "OLD2"; run -d "$D"; rc_is 0; first=$(newest_id); sleep 1
mk "$D/old.pdf" "IN THE WAY"
run -u; rc_is 1; same 1 "$(logs partial)" "not partial"
rm "$D/old.pdf"                                 # the conflict is resolved ...
mk "$D/new.pdf" "NEW"; run -d "$D"; rc_is 0     # ... and another run is made
run -u; rc_is 0; has "Undoing transaction $first"; content_is "$D/old.pdf" "OLD"
is_file "$D/00_sorted/pdf_documents/new.pdf"
run -u; rc_is 0; content_is "$D/new.pdf" "NEW"

t "review 13: an undo does not put files into a software project"
fresh
mk "$D/sub/a.pdf" "A"; mk "$D/sub/deep/b.pdf" "B"; mk "$D/c.pdf" "C"
run -R -d "$D"; rc_is 0
mkdir "$D/sub/.git"
run -u; rc_is 1; has "is now part of a software project"; content_is "$D/c.pdf" "C"
no_entry "$D/sub/a.pdf"; no_entry "$D/sub/deep/b.pdf"
rmdir "$D/sub/.git"; run -u; rc_is 0; content_is "$D/sub/deep/b.pdf" "B"
mkdir "$D/.git"; mk "$D/z.txt"
run -u; rc_is 0                                 # nothing left to undo
rmdir "$D/.git"; run -d "$D"; rc_is 0; mkdir "$D/.git"
run -u; rc_is 1; has "software project"; is_file "$D/00_sorted/txt_documents/z.txt"

# ------------------------------------------------ -b: by date, name or size

t "-b date: the month of the last modification, in local time"
fresh
mk "$D/a.pdf" "A"; touch -d '2024-02-29 12:00:00 UTC' "$D/a.pdf"
mk "$D/b.txt" "B"; touch -d '2026-01-01 01:00:00 UTC' "$D/b.txt"
mk "$D/noext" "C"; touch -d '1999-12-31 23:59:59 UTC' "$D/noext"
mk "$D/01_inbox/d.zzz" "D"; touch -d '2024-02-01 00:00:00 UTC' "$D/01_inbox/d.zzz"
mk "$D/.hidden" "H"; mk "$D/99_unknown/old.q" "Q"; touch -d '2001-05-05 UTC' "$D/99_unknown/old.q"
before=$(snap "$D")
TZ=UTC run -p -b date -d "$D"; rc_is 0; has "Would move:  4"; has "a.pdf -> 00_sorted/date_2024_02/a.pdf"
same "$before" "$(snap "$D")" "the preview changed something"
TZ=UTC run -b date -d "$D"; rc_is 0; has "Sorted by:   date"; has "Moved:       4 (4 sorted, 0 unknown)"
is_file "$D/00_sorted/date_2024_02/a.pdf"; is_file "$D/00_sorted/date_2026_01/b.txt"
is_file "$D/00_sorted/date_1999_12/noext"; is_file "$D/00_sorted/date_2024_02/d.zzz"
is_file "$D/.hidden"; is_file "$D/99_unknown/old.q"              # hidden and 99_unknown stay
TZ=UTC run -b date -d "$D"; rc_is 0; has "nothing was moved"
run -u; rc_is 0; same "$before" "$(snap "$D")" "undo did not restore the tree"
TZ=BRT3 run -b date -d "$D"; rc_is 0                             # three hours west of UTC
is_file "$D/00_sorted/date_2025_12/b.txt"; is_file "$D/00_sorted/date_2024_01/d.zzz"; is_file "$D/00_sorted/date_2024_02/a.pdf"
run -u; rc_is 0; same "$before" "$(snap "$D")" "undo did not restore the tree (local time)"
if touch -d @253402300800 "$D/far.pdf" 2>/dev/null && [ "$(stat -c %Y "$D/far.pdf")" = 253402300800 ]; then
    TZ=UTC run -b date -d "$D" -f far.pdf; rc_is 0; is_file "$D/00_sorted/date_unknown/far.pdf"   # the year 10000
fi

t "-b name: the first character"
fresh
for n in Alpha.txt apple.pdf Zed 9lives.mp3 _under.txt "Éclair.txt" "-dash.txt" "ábaco" "CON.txt" " space.txt"; do mk "$D/$n" "$n"; done
mk "$D/01_inbox/apple.pdf" "second apple"
before=$(snap "$D")
run -b name -d "$D"; rc_is 0; has "Sorted by:   name"; has "Moved:       11 (11 sorted, 0 unknown)"
is_file "$D/00_sorted/name_a/Alpha.txt"; is_file "$D/00_sorted/name_a/apple.pdf"; is_file "$D/00_sorted/name_a/apple_1.pdf"
is_file "$D/00_sorted/name_z/Zed"; is_file "$D/00_sorted/name_0_9/9lives.mp3"; is_file "$D/00_sorted/name_c/CON.txt"
for n in _under.txt "Éclair.txt" "-dash.txt" "ábaco" " space.txt"; do is_file "$D/00_sorted/name_other/$n"; done
same "00_sorted" "$(ls "$D" | grep -v '^01_inbox$' | tr '\n' ' ' | sed 's/ $//')" "unexpected entries in the directory"
run -u; rc_is 0; same "$before" "$(snap "$D")" "undo did not restore the tree"

t "-b size: five folders"
fresh
: > "$D/empty.bin"; mk "$D/small.txt" "x"; truncate -s 1048575 "$D/almost.bin"; truncate -s 1048576 "$D/one.bin"
truncate -s 104857600 "$D/hundred.bin"; truncate -s 1073741824 "$D/giga.iso"; truncate -s 5G "$D/huge.iso"
before=$(snap "$D")
run -b size -d "$D"; rc_is 0; has "Sorted by:   size"
is_file "$D/00_sorted/size_0_empty/empty.bin"; is_file "$D/00_sorted/size_1_under_1mb/small.txt"
is_file "$D/00_sorted/size_1_under_1mb/almost.bin"; is_file "$D/00_sorted/size_2_under_100mb/one.bin"
is_file "$D/00_sorted/size_3_under_1gb/hundred.bin"; is_file "$D/00_sorted/size_4_1gb_or_more/giga.iso"
is_file "$D/00_sorted/size_4_1gb_or_more/huge.iso"
run -u; rc_is 0; same "$before" "$(snap "$D")" "undo did not restore the tree"

t "-b: command line, and it never becomes part of a path"
fresh
mk "$D/a.pdf"
for bad_kind in bogus "" "../x" "date/../.." "DATE" "date " "type,date" "/etc" 'C:\x' "con"; do
    run -b "$bad_kind" -d "$D"; rc_is 2; is_file "$D/a.pdf"
done
run -d "$D" -b; rc_is 2; run -b date -b name -d "$D"; rc_is 2; run -b date -u; rc_is 2; run -b size -l; rc_is 2
run -b date -D -d "$D"; rc_is 2; run -b name -H; rc_is 2
same "a.pdf" "$(ls "$D")" "something was created"
run --by=type -p -d "$D"; rc_is 0; has "a.pdf -> 00_sorted/pdf_documents/a.pdf"
run -b date -b date -p -d "$D"; rc_is 0; run -pb name -d "$D"; rc_is 0; has "00_sorted/name_a/a.pdf"
run --by size -d "$D"; rc_is 0; is_file "$D/00_sorted/size_1_under_1mb/a.pdf"

t "-b with -R, rules, the inbox and the folders of an earlier run"
fresh
mk "$D/sub/a.pdf"; mk "$D/sub/deep/b.txt"; mk "$D/Personal/c.pdf"; mk "$D/proj/Makefile"; mk "$D/proj/d.c"
mk "$D/keep.pdf"; mk "$D/e.txt"; mk "$D/01_inbox/f.pdf"; ln -s /etc/passwd "$D/link.pdf"; mkfifo "$D/pipe.pdf"
mk "$D/00_sorted/pdf_documents/sorted_before.pdf"
printf 'keep.pdf\n' > "$D/.autosortignore"
run -R -b name -d "$D" -x "Personal/" -f "*.pdf"; rc_is 0
is_file "$D/00_sorted/name_a/a.pdf"; is_file "$D/00_sorted/name_f/f.pdf"
is_file "$D/sub/deep/b.txt"; is_file "$D/e.txt"; is_file "$D/Personal/c.pdf"; is_file "$D/proj/d.c"; is_file "$D/keep.pdf"
is_file "$D/00_sorted/pdf_documents/sorted_before.pdf"; [ -L "$D/link.pdf" ] && ok || bad "the link was moved"
[ -p "$D/pipe.pdf" ] && ok || bad "the FIFO was moved"
printf 'min_age_seconds = 0\nuse_sorted_dir = no\n' > "$CONF/autosort.conf"
run -b name -d "$D"; rc_is 0; is_file "$D/name_e/e.txt"; no_entry "$D/name_k"
run -R -b name -d "$D" -x "Personal/"; rc_is 0; is_file "$D/name_e/e.txt"; is_file "$D/name_b/b.txt"   # stays put
for id in $(ls -r "$J" | cut -d. -f1); do run -u "$id"; rc_is 0; done
is_file "$D/sub/a.pdf"; is_file "$D/sub/deep/b.txt"; is_file "$D/e.txt"; is_file "$D/01_inbox/f.pdf"

t "-b simulation: 240 files, every one in the folder its date, name and size call for"
fresh
i=0
while [ "$i" -lt 240 ]; do
    i=$((i + 1))
    case $((i % 6)) in 0) n="Report $i.pdf" ;; 1) n="$i-photo.JPG" ;; 2) n="zeta$i" ;; 3) n="_tmp$i.txt" ;; 4) n="música $i.mp3" ;; 5) n="Ünï$i.doc" ;; esac
    case $((i % 5)) in 0) : > "$D/$n" ;; 1) mk "$D/$n" "file $i" ;; 2) mk "$D/$n" "file $i"; truncate -s $((1048576 + i)) "$D/$n" ;;
                        3) mk "$D/$n" "file $i"; truncate -s $((104857600 + i)) "$D/$n" ;; 4) mk "$D/$n" "$i $i $i" ;; esac
    touch -d "@$((1262304000 + i * 2100000))" "$D/$n"          # from 2010 on, about 24 days apart
done
before=$(snap "$D"); all=$(contents "$D")
for mode in date name size; do
    TZ=BRT3 run -p -b $mode -d "$D"; rc_is 0; has "Would move:  240"; grep '^  sorted' "$OUT" | sort > "$BASE/plan"
    TZ=BRT3 run -b $mode -d "$D"; rc_is 0; has "Moved:       240 (240 sorted, 0 unknown)"; has "Errors:      0"
    grep '^  sorted' "$OUT" | sort > "$BASE/done"
    same "$(cat "$BASE/plan")" "$(cat "$BASE/done")" "$mode: the run did not do what the preview announced"
    same "$all" "$(contents "$D")" "$mode: a content was lost or changed"
    wrong=0
    while IFS= read -r -d '' p; do
        folder=$(basename "$(dirname "$p")"); name=$(basename "$p")
        case $mode in
        date) want=$(TZ=BRT3 date -d "@$(stat -c %Y "$p")" +date_%Y_%m) ;;
        name) case $name in [A-Za-z]*) want=name_$(printf '%s' "${name:0:1}" | tr A-Z a-z) ;; [0-9]*) want=name_0_9 ;; *) want=name_other ;; esac ;;
        size) sz=$(stat -c %s "$p")
              if [ "$sz" -eq 0 ]; then want=size_0_empty; elif [ "$sz" -lt 1048576 ]; then want=size_1_under_1mb
              elif [ "$sz" -lt 104857600 ]; then want=size_2_under_100mb; elif [ "$sz" -lt 1073741824 ]; then want=size_3_under_1gb
              else want=size_4_1gb_or_more; fi ;;
        esac
        [ "$folder" = "$want" ] || wrong=$((wrong + 1))
    done < <(find "$D/00_sorted" -type f -print0)
    same 0 "$wrong" "$mode: files in the wrong folder"
    same 240 "$(find "$D/00_sorted" -type f | wc -l)" "$mode: not every file was sorted"
    TZ=BRT3 run -b $mode -d "$D"; rc_is 0; has "nothing was moved"
    run -u; rc_is 0; has "Restored 240 file(s)"
    same "$before" "$(snap "$D")" "$mode: the undo did not give back the original tree"
done

# ----------------------------------------- the findings of the third review

t "third 07: a file with several names (hard links) is left alone"
fresh
mk "$D/a.pdf" "SHARED"; ln "$D/a.pdf" "$D/b.pdf"; mk "$D/c.pdf" "C"
run -d "$D"; rc_is 0; has "a.pdf (it has more than one name (hard links))"; has "b.pdf (it has more than one name"
is_file "$D/a.pdf"; is_file "$D/b.pdf"; is_file "$D/00_sorted/pdf_documents/c.pdf"
run -u; rc_is 0; content_is "$D/c.pdf" "C"; same 2 "$(stat -c %h "$D/a.pdf")" "link count"

t "third 08: a file that was put back by hand, unchanged, is recognised by its checksum"
fresh
mk "$D/a.pdf" "ORIGINAL"; run -d "$D"; rc_is 0
mv "$D/00_sorted/pdf_documents/a.pdf" "$D/a.pdf"
run -u; rc_is 0; has "1 already in place"; content_is "$D/a.pdf" "ORIGINAL"

t "third 10: an interrupted run is not pruned before it is undone"
fresh
printf 'min_age_seconds = 0\nhistory_keep = 1\n' > "$CONF/autosort.conf"
for i in $(seq 1 300); do mk "$D/f$i.pdf" "content $i"; done
before=$(snap "$D")
"$BIN" -q -d "$D" > /dev/null 2>&1 &
pid=$!
while [ "$(find "$D/00_sorted" -type f 2>/dev/null | wc -l)" -lt 30 ] && kill -0 $pid 2>/dev/null; do :; done
kill -9 $pid 2>/dev/null; wait $pid 2>/dev/null
sleep 1; run -d "$D"; rc_is 0                  # repairs the first run and sorts the rest
same 2 "$(logs journal)" "the interrupted run was pruned"
for id in $(ls -r "$J" | cut -d. -f1); do run -u "$id"; rc_is 0; done
same "$before" "$(snap "$D")" "a part of the interrupted run could not be undone any more"

t "third 12: a damaged interrupted log is reported, not passed over"
fresh
mk "$D/a.pdf" "A"; run -d "$D"; rc_is 0; id=$(newest_id)
relog "$J/$id.journal" "$J/$id.open" '/^C /d;/^E /d'; sed -i '6s/$/x/' "$J/$id.open"
run -u; rc_is 1; has "could not be repaired"; hasnt "Nothing to undo."
mk "$D/b.txt"; run -d "$D"; rc_is 1; is_file "$D/00_sorted/txt_documents/b.txt"; [ -f "$J/$id.open" ] && ok || bad "the damaged log was removed"
run -H; has "DAMAGED"

if [ "$IS_ROOT" -eq 0 ]; then
    t "third 01: the permissions of the directory itself are part of the privacy rule"
    fresh
    chmod 755 "$BASE" "$HOME"; chmod 700 "$D"
    mk "$D/a.pdf" "SECRET"; run -d "$D"; rc_is 0
    run -p -u; rc_is 0                                      # nothing changed: fine
    chmod 755 "$D"
    run -u; rc_is 1; has "more users can reach this directory now"; is_file "$D/00_sorted/pdf_documents/a.pdf"
    chmod 700 "$D"; run -u; rc_is 0; content_is "$D/a.pdf" "SECRET"
    mk "$D/b.pdf" "B"; chmod 755 "$D"; run -d "$D"; rc_is 0; chmod 700 "$D"      # narrower than it was: fine
    run -u; rc_is 0; content_is "$D/b.pdf" "B"
    chmod 700 "$BASE"

    if command -v setfacl > /dev/null 2>&1 && setfacl -m u:daemon:r "$BASE/out.txt" 2>/dev/null; then
        setfacl -b "$BASE/out.txt"
        t "third 03: an access control list that lets others write is not trusted"
        fresh
        mk "$D/a.pdf" "A"; printf '*.pdf\n' > "$CONF/ignore.conf"
        run -d "$D"; rc_is 0; is_file "$D/a.pdf"
        setfacl -m u:daemon:rw "$CONF/ignore.conf"
        run -d "$D"; rc_is 1; has "access control list lets other users modify it"; is_file "$D/a.pdf"
        setfacl -b "$CONF/ignore.conf"; setfacl -m g:daemon:rwx "$CONF"
        run -d "$D"; rc_is 1; has "access control list"; is_file "$D/a.pdf"
        setfacl -b "$CONF"; setfacl -m u:daemon:r "$CONF/ignore.conf"       # read only: fine
        run -d "$D"; rc_is 0; is_file "$D/a.pdf"
        setfacl -b "$CONF/ignore.conf"; mkstate; setfacl -m u:daemon:rwx "$J"
        run -d "$D" -f '*.txt'; rc_is 1; has "access control list"
        setfacl -b "$J"
    fi
fi

t "simulation: 400 files of many kinds, sorted, checked and undone in several ways"
fresh
exts=(pdf txt jpg png mp3 mp4 zip tar.gz docx xlsx iso csv html py c zzz q7)
i=0
while [ "$i" -lt 400 ]; do
    i=$((i + 1)); e=${exts[$((i % ${#exts[@]}))]}
    case $((i % 10)) in
        0) f="$D/sub/deep/file $i.$e" ;;                     # in sub-folders
        1) f="$D/01_inbox/in$i.$e" ;;                         # in the drop folder
        2) f="$D/noext$i" ;;                                  # without an extension
        3) f="$D/Ünï cödé 日本 $i.$e" ;;                      # not ASCII
        4) f="$D/UPPER$i.$(printf '%s' "$e" | tr a-z A-Z)" ;; # upper-case extension
        5) f="$D/sub/same.$e"; [ -e "$f" ] && f="$D/sub/other/same.$e"; [ -e "$f" ] && f="$D/same$i.$e" ;;
        *) f="$D/f$i.$e" ;;
    esac
    mk "$f" "content of file number $i"
done
mk "$D/sub/Personal/private.pdf" "private"; mk "$D/.hidden.pdf" "hidden"; mk "$D/keep/Makefile"; mk "$D/keep/src.c"
total=$(find "$D" -type f | wc -l); before=$(snap "$D"); all=$(contents "$D")
run -p -R -d "$D" -x "Personal/"; rc_is 0; planned=$(grep -c '^  \(sorted\|unknown\) ' "$OUT")
same "$before" "$(snap "$D")" "the preview changed something"
run -R -d "$D" -x "Personal/"; rc_is 0; has "Errors:      0"; has "Status:      COMPLETED"
same "$planned" "$(grep -c '^  \(sorted\|unknown\) ' "$OUT")" "the run did not do what the preview announced"
same 400 "$planned" "not all 400 files were sorted"
same "$total" "$(find "$D" -type f | wc -l)" "the number of files changed"
same "$all" "$(contents "$D")" "a content was lost or changed"
same 0 "$(find "$D" -maxdepth 1 -type f ! -name '.*' | wc -l)" "loose files were left behind"
is_file "$D/sub/Personal/private.pdf"; is_file "$D/.hidden.pdf"; is_file "$D/keep/src.c"
wrong=0                                                     # every file is in the folder of its extension
while IFS= read -r -d '' p; do
    folder=$(basename "$(dirname "$p")"); name=$(basename "$p"); lower=$(printf '%s' "$name" | tr A-Z a-z)
    case $lower in *.tar.gz) ext=tar_gz ;; *.*) ext=${lower##*.} ;; *) ext= ;; esac
    case $folder in "${ext}"_*) ;; *) wrong=$((wrong + 1)) ;; esac
done < <(find "$D/00_sorted" -type f -print0)
same 0 "$wrong" "files in the wrong folder"
same "$(find "$D/99_unknown" -type f | wc -l)" "$(find "$D/99_unknown" -type f \( -name 'noext*' -o -iname '*.zzz' -o -iname '*.q7' \) | wc -l)" "99_unknown holds a registered type"
run -R -d "$D" -x "Personal/"; rc_is 0; has "nothing was moved"                  # idempotent
run -D -R -d "$D"; rc_is 0
run -S -d "$D"; rc_is 0; run -H; rc_is 0; run -H "$(newest_id)" -V; rc_is 0
run -u; rc_is 0; has "Restored 400 file(s)"
same "$before" "$(snap "$D")" "the undo did not give back the original tree"
printf 'min_age_seconds = 0\nchecksum = always\ndurable = strict\n' > "$CONF/autosort.conf"   # the strictest settings
run -R -d "$D" -x "Personal/"; rc_is 0; has "Moved:       400"
run -u; rc_is 0; same "$before" "$(snap "$D")" "strict: the undo did not give back the original tree"
printf 'min_age_seconds = 0\nchecksum = never\ndurable = no\nuse_sorted_dir = no\n' > "$CONF/autosort.conf"   # the loosest
run -R -d "$D" -x "Personal/" -x "keep/"; rc_is 0; has "Moved:       400"; is_dir "$D/pdf_documents"
run -u; rc_is 0; same "$(printf '%s\n' "$before" | grep '^F ')" "$(snap "$D" | grep '^F ')" "loose: the undo did not give back the original files"
printf 'min_age_seconds = 0\n' > "$CONF/autosort.conf"
"$BIN" -q -R -d "$D" -x "Personal/" > /dev/null 2>&1 &     # interrupted twice, finished by a third run
pid=$!; while [ "$(find "$D/00_sorted" -type f 2>/dev/null | wc -l)" -lt 60 ] && kill -0 $pid 2>/dev/null; do :; done
kill -INT $pid 2>/dev/null; wait $pid
"$BIN" -q -R -d "$D" -x "Personal/" > /dev/null 2>&1 &
pid=$!; while [ "$(find "$D/00_sorted" -type f 2>/dev/null | wc -l)" -lt 200 ] && kill -0 $pid 2>/dev/null; do :; done
kill -9 $pid 2>/dev/null; wait $pid 2>/dev/null
same "$all" "$(contents "$D")" "interrupted: a content was lost or changed"
sleep 1; run -R -d "$D" -x "Personal/"; rc_is 0
same 0 "$(find "$D" -maxdepth 1 -type f ! -name '.*' | wc -l)" "interrupted: loose files were left behind"
same "$all" "$(contents "$D")" "resumed: a content was lost or changed"
for id in $(ls -r "$J" | cut -d. -f1); do run -u "$id"; rc_is 0; done
same "$(printf '%s\n' "$before" | grep '^F ')" "$(snap "$D" | grep '^F ')" "interrupted: undoing every run did not give back the original files"

if [ -n "$SHIM" ] && [ -f "$SHIM" ]; then
    t "-b: a crash at any move loses nothing and can be undone"
    for by in date name size; do
        for mode in crash-before crash-after; do
            for at in 1 2 3; do
                fresh
                mk "$D/a.pdf" "A"; mk "$D/b.pdf" "B"; mk "$D/01_inbox/a.pdf" "A2"; mk "$D/c.txt" "C"; : > "$D/d"
                before=$(snap "$D"); all=$(contents "$D")
                shim $mode $at -- -q -b $by -d "$D"
                same "$all" "$(contents "$D")" "$by $mode at $at: contents after the crash"
                run -b $by -d "$D"; rc_is 0
                same "$all" "$(contents "$D")" "$by $mode at $at: contents after the recovery"
                for id in $(ls -r "$J" | cut -d. -f1); do run -u "$id"; rc_is 0; done
                same "$before" "$(snap "$D")" "$by $mode at $at: tree after undoing everything"
            done
        done
    done

    t "third 02: permissions are asked again for every file, not remembered"
    if [ "$IS_ROOT" -eq 0 ]; then
        fresh
        mk "$D/private/a.pdf" "A"; mk "$D/private/b.pdf" "B"; chmod 700 "$D/private"
        mkdir -p "$D/00_sorted/pdf_documents"; chmod 700 "$D/00_sorted" "$D/00_sorted/pdf_documents"
        export SHIM_CMD="chmod 755 '$D/00_sorted' '$D/00_sorted/pdf_documents'"
        shim cmd-after 1 -- -R -d "$D"; rc_is 1; unset SHIM_CMD
        has "the permissions of a folder were changed"; is_file "$D/private/a.pdf"; is_file "$D/private/b.pdf"
        run -R -d "$D"; rc_is 0; has "its folder is private"; is_file "$D/private/a.pdf"; is_file "$D/private/b.pdf"
        fresh
        mk "$D/private/a.pdf" "A"; mk "$D/private/b.pdf" "B"; chmod 700 "$D/private"
        run -R -d "$D"; rc_is 0; is_file "$D/00_sorted/pdf_documents/b.pdf"
        export SHIM_CMD="chmod 755 '$D/private'"
        shim cmd-after 1 -- -u; rc_is 1; unset SHIM_CMD
        has "the permissions of a folder were changed meanwhile"
        same 2 "$(find "$D/00_sorted" -type f | wc -l)" "a file was put back into a folder that had been opened"
    fi

    t "third 04: a file system that cannot flush is never reported as flushed"
    fresh
    mk "$D/a.pdf" "A"
    shim sync-unsupported -- -d "$D"; rc_is 1; has "cannot flush to the disk"; is_file "$D/00_sorted/pdf_documents/a.pdf"
    grep -q 'synced=no' "$J"/*.journal && ok || bad "the log claims that it was flushed"
    printf 'min_age_seconds = 0\ndurable = strict\n' > "$CONF/autosort.conf"; mk "$D/b.pdf" "B"
    shim sync-unsupported -- -d "$D"; rc_is 1; content_is "$D/b.pdf" "B"       # strict: no flush, no move
    printf 'min_age_seconds = 0\ndurable = no\n' > "$CONF/autosort.conf"
    shim sync-unsupported -- -d "$D"; rc_is 0; is_file "$D/00_sorted/pdf_documents/b.pdf"

    t "third 05: a resumed undo flushes the folders of what was already put back"
    fresh
    printf 'min_age_seconds = 0\ndurable = strict\n' > "$CONF/autosort.conf"
    mk "$D/a.pdf" "A"; run -d "$D"; rc_is 0
    shim crash-after 1 -- -q -u
    content_is "$D/a.pdf" "A"
    shim fsync-fail 1 -- -u; rc_is 1; has "cannot flush"; same 0 "$(logs undone)" "marked as undone"
    run -u; rc_is 0; same 1 "$(logs undone)" "not undone"

    t "third 06: a restoration that did not survive is done again"
    fresh
    mk "$D/a.pdf" "A"; mk "$D/b.pdf" "B"; run -d "$D"; rc_is 0; id=$(newest_id)
    run -u; rc_is 0
    mv "$D/a.pdf" "$D/00_sorted/pdf_documents/a.pdf"            # as if the rename had not reached the disk
    relog "$J/$id.undone" "$J/$id.journal" '/^U /d'
    run -u; rc_is 0; has "restored  00_sorted/pdf_documents/a.pdf -> a.pdf"; has "1 already in place"
    content_is "$D/a.pdf" "A"; content_is "$D/b.pdf" "B"; same 1 "$(logs undone)" "not undone"

    t "third 08: recovery certifies nothing it cannot prove"
    fresh
    mk "$D/a.pdf" "ORIGINAL"; cp -p "$D/a.pdf" "$BASE/stamp"
    shim crash-after 1 -- -q -d "$D"
    f=$D/00_sorted/pdf_documents/a.pdf; printf 'MODIFIED' > "$f"; touch -r "$BASE/stamp" "$f"
    mk "$D/z.txt"; run -d "$D"; rc_is 0; has "cannot establish what became of a.pdf"
    id=$(ls "$J" | head -1 | cut -d. -f1); run -u "$id"; rc_is 3; content_is "$f" "MODIFIED"; no_entry "$D/a.pdf"
    fresh
    printf 'min_age_seconds = 0\nchecksum = never\n' > "$CONF/autosort.conf"
    mk "$D/a.pdf" "ORIGINAL"
    shim crash-after 1 -- -q -d "$D"                             # no checksum: no proof, even untouched
    mk "$D/z.txt"; run -d "$D"; rc_is 0; has "cannot establish what became of a.pdf"
    is_file "$D/00_sorted/pdf_documents/a.pdf"
    fresh
    mk "$D/a.pdf" "ORIGINAL"; cp -p "$D/a.pdf" "$BASE/stamp"; run -d "$D"; rc_is 0
    shim crash-after 1 -- -q -u
    printf 'MODIFIED' > "$D/a.pdf"; touch -r "$BASE/stamp" "$D/a.pdf"
    run -u; rc_is 1; hasnt "1 already in place"; has "cannot be proven to be the same"
    fresh
    printf 'min_age_seconds = 0\nchecksum = never\n' > "$CONF/autosort.conf"
    mk "$D/a.pdf" "ORIGINAL"; run -d "$D"; rc_is 0
    shim crash-after 1 -- -q -u
    run -u; rc_is 3; has "cannot be proven"; same 1 "$(logs review)" "not kept for review"; content_is "$D/a.pdf" "ORIGINAL"

    t "third 09: an undo that was cut short comes first, whatever its file is called"
    fresh
    mk "$D/a.pdf" "A"; mk "$D/b.pdf" "B"; run -d "$D"; rc_is 0; first=$(newest_id)
    shim crash-after 1 -- -q -u
    same 1 "$(logs journal)" "the log of the interrupted undo was renamed"
    sleep 1; mk "$D/c.txt" "C"; run -d "$D" -x a.pdf -x b.pdf; rc_is 0
    run -u; rc_is 0; has "Undoing transaction $first"; content_is "$D/a.pdf" "A"; content_is "$D/b.pdf" "B"
    is_file "$D/00_sorted/txt_documents/c.txt"

    t "third 11: an error while examining a file is an error"
    fresh
    mk "$D/a.pdf" "A"; mk "$D/b.pdf" "B"
    SHIM_NAME=a.pdf shim stat-fail -- -d "$D"; rc_is 1; has "a.pdf (cannot examine it"; hasnt "Errors:      0"
    is_file "$D/a.pdf"; is_file "$D/00_sorted/pdf_documents/b.pdf"

    t "review 01: a transaction with an unconfirmed move is never thrown away"
    fresh
    mk "$D/a.pdf" "ORIGINAL"; mkdir -p "$D/00_sorted/pdf_documents"
    export SHIM_CMD="mv '$D/00_sorted/pdf_documents/a.pdf' '$D/taken' && printf X > '$D/00_sorted/pdf_documents/a.pdf' && printf Y > '$D/a.pdf'"
    shim cmd-after 1 -- -d "$D"; rc_is 3; unset SHIM_CMD
    has "Unconfirmed: 1"; has "could not be put back"
    same 1 "$(logs journal)" "the log of an unconfirmed move was removed"
    run -H; has "20"; run -H "$(newest_id)" -V; has "Unconfirmed: 1"
    content_is "$D/taken" "ORIGINAL"
    printf 'min_age_seconds = 0\nhistory_keep = 1\n' > "$CONF/autosort.conf"
    for i in 1 2 3; do sleep 1; mk "$D/n$i.txt"; run -d "$D"; done
    same 2 "$(logs journal)" "the unconfirmed transaction was pruned"

    t "review 02: a file is not sorted inside a directory that was moved away"
    fresh
    mk "$D/a.pdf" "A"; mk "$D/b.pdf" "B"
    export SHIM_CMD="mv '$D' '$D.moved' && mkdir '$D'"
    shim cmd-before 1 -- -d "$D"; rc_is 1; unset SHIM_CMD
    has "a folder was moved or replaced"; content_is "$D.moved/a.pdf" "A"; content_is "$D.moved/b.pdf" "B"
    no_entry "$D.moved/00_sorted/pdf_documents/a.pdf"
    fresh
    mk "$D/a.pdf" "A"; run -d "$D"; rc_is 0
    export SHIM_CMD="mv '$D' '$D.moved' && mkdir '$D'"
    shim cmd-before 1 -- -u; rc_is 1; unset SHIM_CMD
    has "a folder was moved or replaced"; is_file "$D.moved/00_sorted/pdf_documents/a.pdf"; no_entry "$D.moved/a.pdf"

    t "review 04: an undo that cannot be flushed is not reported as done"
    fresh
    printf 'min_age_seconds = 0\ndurable = strict\n' > "$CONF/autosort.conf"
    mk "$D/a.pdf" "A"; run -d "$D"; rc_is 0
    shim fsync-fail 1 -- -u; rc_is 1; has "cannot flush"; has "could not be flushed to the disk"
    same 0 "$(logs undone)" "marked as undone"; same 1 "$(logs partial)" "not kept as unfinished"
    grep -q 'synced=no' "$J"/*.partial && ok || bad "the log does not say that the flush failed"
    run -u; rc_is 0; content_is "$D/a.pdf" "A"; same 1 "$(logs undone)" "not undone after the flush worked"
    fresh
    mk "$D/a.pdf" "A"; run -d "$D"; rc_is 0
    shim fsync-fail 1 -- -u; rc_is 1; has "cannot flush"; same 1 "$(logs partial)" "not kept as unfinished"
    run -u; rc_is 0

    t "review 08: the checksum belongs to the content that was moved"
    fresh
    printf 'min_age_seconds = 0\nchecksum = always\n' > "$CONF/autosort.conf"
    mk "$D/a.pdf" "ORIGINAL"; cp -p "$D/a.pdf" "$BASE/stamp"
    export SHIM_CMD="printf MODIFIED > '$D/a.pdf'; touch -r '$BASE/stamp' '$D/a.pdf'"
    shim cmd-before 1 -- -d "$D"; rc_is 1; unset SHIM_CMD
    has "its content changed while it was being sorted"; content_is "$D/a.pdf" "MODIFIED"
    no_entry "$D/00_sorted/pdf_documents/a.pdf"
    fresh
    printf 'min_age_seconds = 0\nchecksum = always\n' > "$CONF/autosort.conf"
    mk "$D/a.pdf" "ORIGINAL"; mkdir -p "$D/00_sorted/pdf_documents"
    export SHIM_CMD="printf MODIFIED > '$D/00_sorted/pdf_documents/a.pdf'"      # changed right after the move
    shim cmd-after 1 -- -d "$D"; rc_is 1; unset SHIM_CMD
    has "its content changed while it was being sorted"; content_is "$D/a.pdf" "MODIFIED"
    no_entry "$D/00_sorted/pdf_documents/a.pdf"

    t "review 09: an unconfirmed move keeps its transaction out of 'undone'"
    fresh
    printf 'min_age_seconds = 0\nhistory_keep = 1\n' > "$CONF/autosort.conf"
    mk "$D/a.pdf" "ORIGINAL"; mk "$D/b.txt" "B"
    shim crash-before 1 -- -q -d "$D" -x b.txt
    mv "$D/a.pdf" "$BASE/elsewhere$N"; printf 'IMPOSTOR' > "$D/a.pdf"
    run -d "$D" -x a.pdf; rc_is 0; id=$(ls "$J" | head -1 | cut -d. -f1)
    run -u "$id"; rc_is 3; has "never confirmed"; same 1 "$(logs review)" "not kept for review"
    run -H; has "NEEDS REVIEW"
    for i in 1 2 3; do sleep 1; mk "$D/n$i.txt"; run -d "$D" -x a.pdf; done
    [ -f "$J/$id.review" ] && ok || bad "the transaction that needs a review was pruned"
    run -u "$id"; rc_is 3; has "kept until you remove"
    run -u; rc_is 0; hasnt "$id"

    t "review 11: a folder made by somebody else is never recorded as created"
    fresh
    mk "$D/a.pdf" "A"; mkdir "$D/00_sorted"
    export SHIM_CMD="mkdir '$D/00_sorted/pdf_documents' && touch '$BASE/made_by_other$N'"
    shim cmd-mkdir 1 -- -d "$D"; rc_is 0; unset SHIM_CMD
    is_file "$BASE/made_by_other$N"; is_file "$D/00_sorted/pdf_documents/a.pdf"
    records "$J/$(newest)" | grep -q '^K ' && bad "the folder was recorded as created by autosort" || ok
    run -u; rc_is 0; content_is "$D/a.pdf" "A"; is_dir "$D/00_sorted/pdf_documents"

    t "review 14: a confirmation that could not be flushed is not believed blindly"
    fresh
    printf 'min_age_seconds = 0\ndurable = strict\n' > "$CONF/autosort.conf"
    mk "$D/a.pdf" "A"
    SHIM_TAG=C shim sync-fail 1 -- -d "$D"; rc_is 1; has "put back"; content_is "$D/a.pdf" "A"
    same 1 "$(logs open)" "the log was closed"
    records "$J"/*.open | grep -q '^C ' && ok || bad "the confirmation is not in the log (test is void)"
    run -d "$D" -x a.pdf; rc_is 0; has "0 file(s) had been moved"
    id=$(ls "$J" | head -1 | cut -d. -f1); records "$J/$id.journal" | grep -q '^W not-moved' && ok || bad "not withdrawn"
    run -u "$id"; hasnt "1 already in place"; content_is "$D/a.pdf" "A"

    t "review: the run survives the last moment of a crash (log ended, not yet renamed)"
    fresh
    mk "$D/a.pdf" "A"; run -d "$D"; rc_is 0; id=$(newest_id)
    mv "$J/$id.journal" "$J/$id.open"
    mk "$D/b.txt"; sleep 1; run -d "$D"; rc_is 0; has "recovered the interrupted transaction $id"
    run -u "$id"; rc_is 0; content_is "$D/a.pdf" "A"

    t "audit 01: without a safe rename the file stays (no fallback)"
    for mode in enosys einval; do
        fresh
        mk "$D/a.pdf" "A"; before=$(snap "$D")
        shim $mode -- -d "$D"; rc_is 1; has "without the risk of overwriting"
        content_is "$D/a.pdf" "A"; same 1 "$(stat -c %h "$D/a.pdf")" "a second name was created"
        no_entry "$D/00_sorted/pdf_documents/a.pdf"
    done

    t "audit 04: a move that cannot be logged is taken back"
    fresh
    mk "$D/a.pdf" "A"; mk "$D/b.pdf" "B"; mk "$D/c.pdf" "C"
    SHIM_TAG=C shim write-fail 2 -- -d "$D"; rc_is 1; has "cannot write the transaction log"; has "put back"
    content_is "$D/00_sorted/pdf_documents/a.pdf" "A"; content_is "$D/b.pdf" "B"; content_is "$D/c.pdf" "C"
    same 1 "$(logs open)" "the log was closed"; same 0 "$(logs journal)" "the log was closed"
    run -p -u; has "Nothing to undo"
    run -d "$D"; rc_is 0; has "recovered the interrupted transaction"
    run -u "$(ls "$J" | head -1 | cut -d. -f1)"; rc_is 0; content_is "$D/a.pdf" "A"
    for tag in S F D E K; do
        fresh
        mk "$D/a.pdf" "A"; mk "$D/b.pdf" "B"; all=$(contents "$D")
        SHIM_TAG=$tag shim write-fail 1 -- -d "$D"; rc_is 1
        same "$all" "$(contents "$D")" "tag $tag: contents"
        run -d "$D"; rc_is 0; same 0 "$(logs open)" "tag $tag: open log left"
        for id in $(ls -r "$J" | cut -d. -f1); do run -u "$id"; rc_is 0; done
        content_is "$D/a.pdf" "A"; content_is "$D/b.pdf" "B"
    done
    fresh; mk "$D/a.pdf" "A"; mk "$D/b.pdf" "B"
    shim fdatasync-fail 2 -- -d "$D"; rc_is 1; has "cannot write the transaction log"
    content_is "$D/a.pdf" "A"; content_is "$D/b.pdf" "B"

    t "audit 06: recovery does not take another file for the one in flight"
    fresh
    mk "$D/a.pdf" "ORIGINAL"; mk "$D/b.pdf" "B"
    shim crash-before 1 -- -q -d "$D"
    mv "$D/a.pdf" "$BASE/kept_elsewhere$N"                          # the user moved the original away ...
    printf 'IMPOSTOR' > "$D/00_sorted/pdf_documents/a.pdf"          # ... and something else sits at the destination
    touch -r "$BASE/kept_elsewhere$N" "$D/00_sorted/pdf_documents/a.pdf"
    run -d "$D"; rc_is 0; has "cannot establish what became of a.pdf"
    id=$(ls "$J" | head -1 | cut -d. -f1)
    run -H "$id" -V; has "Unconfirmed: 1"; has "unconfirmed"
    run -u "$id"; rc_is 3; has "never confirmed"; content_is "$D/00_sorted/pdf_documents/a.pdf" "IMPOSTOR"; no_entry "$D/a.pdf"
    same 1 "$(logs review)" "the transaction is not kept for review"

    t "audit 08: a file replaced at the last moment is not moved"
    fresh
    mk "$D/a.pdf" "ORIGINAL"; mk "$D/b.pdf" "B"
    export SHIM_CMD="mv '$D/a.pdf' '$D/a.orig' && printf SUBSTITUTE > '$D/a.pdf'"
    shim cmd-before 1 -- -d "$D"; rc_is 1; unset SHIM_CMD
    has "replaced or changed at the last moment"; has "another program is changing this directory"
    content_is "$D/a.pdf" "SUBSTITUTE"; content_is "$D/a.orig" "ORIGINAL"; content_is "$D/b.pdf" "B"
    no_entry "$D/00_sorted/pdf_documents/a.pdf"
    run -u; rc_is 0; content_is "$D/a.pdf" "SUBSTITUTE"; content_is "$D/a.orig" "ORIGINAL"

    t "audit 09: a file does not follow a folder that is moved away"
    fresh
    OUTSIDE=$BASE/outside$N; mkdir -p "$OUTSIDE"
    mk "$D/a.pdf" "A"; mk "$D/b.pdf" "B"; mkdir -p "$D/00_sorted/pdf_documents"
    export SHIM_CMD="mv '$D/00_sorted/pdf_documents' '$OUTSIDE/stolen'"
    shim cmd-before 1 -- -d "$D"; rc_is 1; unset SHIM_CMD
    has "a folder was moved or replaced"; content_is "$D/a.pdf" "A"; content_is "$D/b.pdf" "B"
    same "" "$(ls -A "$OUTSIDE/stolen")" "a file left the directory"
    fresh
    OUTSIDE=$BASE/outside$N; mkdir -p "$OUTSIDE"
    mk "$D/sub/a.pdf" "A"
    export SHIM_CMD="mv '$D/sub' '$OUTSIDE/sub'"                    # the source folder leaves
    shim cmd-before 1 -- -R -d "$D"; rc_is 1; unset SHIM_CMD
    content_is "$OUTSIDE/sub/a.pdf" "A"; no_entry "$D/00_sorted/pdf_documents/a.pdf"

    t "audit 12: a failed flush is an error, not a success"
    fresh
    mk "$D/a.pdf" "A"
    shim fsync-fail 2 -- -d "$D"; rc_is 1; has "cannot flush"; has "could not be flushed to the disk"; hasnt "Errors:      0"
    printf 'min_age_seconds = 0\ndurable = strict\n' > "$CONF/autosort.conf"; mk "$D/b.pdf" "B"
    shim fsync-fail 2 -- -d "$D"; rc_is 1; has "cannot flush"
    mk "$D/c.pdf" "C"; before=$(snap "$D")
    shim fsync-fail 1 -- -d "$D"; rc_is 1; has "cannot write the transaction log"; same "$before" "$(snap "$D")" "moved without a log"
    printf 'min_age_seconds = 0\ndurable = no\n' > "$CONF/autosort.conf"
    shim fsync-fail 1 -- -d "$D"; rc_is 0

    t "audit 16: an interrupted undo is continued, never repeated"
    for mode in crash-before crash-after; do
        for at in 1 2 3; do
            fresh
            mk "$D/a.pdf" "A"; mk "$D/b.pdf" "B"; mk "$D/c.txt" "C"; mk "$D/01_inbox/a.pdf" "A2"
            before=$(snap "$D"); all=$(contents "$D")
            run -d "$D"; rc_is 0; id=$(newest_id)
            shim $mode $at -- -q -u
            same "$all" "$(contents "$D")" "$mode at $at: contents after the crash"
            run -H; has "UNDO PENDING"
            run -u; rc_is 0; has "Undoing transaction $id"
            same "$before" "$(snap "$D")" "$mode at $at: tree after the undo was continued"
            same 1 "$(logs undone)" "$mode at $at: not marked undone"
        done
    done
    fresh
    mk "$D/a.pdf" "A"; mk "$D/b.pdf" "B"; before=$(snap "$D"); run -d "$D"
    SHIM_TAG=Y shim write-fail 1 -- -u; rc_is 1; has "again to finish"
    run -u; rc_is 0; same "$before" "$(snap "$D")" "undo after a log failure"
    fresh
    mk "$D/a.pdf" "A"; mk "$D/b.pdf" "B"; before=$(snap "$D"); run -d "$D"
    SHIM_TAG=R shim write-fail 2 -- -u; rc_is 1
    run -u; rc_is 0; same "$before" "$(snap "$D")" "undo after a log failure (intent)"

    # Kill the program at every possible point of every move, then let the
    # next run repair the log. Nothing may be lost, and undoing everything
    # must give back the original tree.
    for mode in crash-before crash-after; do
        t "fault injection: $mode"
        for at in 1 2 3 4 5 6; do
            fresh
            mk "$D/a.pdf" "A"; mk "$D/b.pdf" "B"; mk "$D/01_inbox/a.pdf" "A2"; mk "$D/c.txt" "C"
            mk "$D/00_sorted/pdf_documents/b.pdf" "OLD B"; mk "$D/d" "D"
            before=$(snap "$D"); all=$(contents "$D")
            shim $mode $at -- -q -d "$D"
            same "$all" "$(contents "$D")" "$mode at $at: contents after the crash"
            run -d "$D"; rc_is 0
            same "$all" "$(contents "$D")" "$mode at $at: contents after the recovery"
            same 0 "$(logs open)" "$mode at $at: an open log remains"
            same 0 "$(find "$D" -type f -links +1 | wc -l)" "$mode at $at: a file has two names"
            for id in $(ls -r "$J" | cut -d. -f1); do run -u "$id"; rc_is 0; done
            same "$before" "$(snap "$D")" "$mode at $at: tree after undoing everything"
        done
    done
fi

# ---------------------------------------------------------------- result

printf '\n%d checks passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
