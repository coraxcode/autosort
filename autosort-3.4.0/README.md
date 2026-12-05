# autosort 3.4.0

Sort the files of a directory into folders named after their extension:
safely, predictably and reversibly.

```
DIR/
|-- 00_sorted/              one "<extension>_<category>" folder per type
|   |-- mp3_audio/
|   `-- pdf_documents/
|-- 01_inbox/               optional drop folder, sorted too when present
|-- 99_unknown/             files with no / an unregistered extension
`-- Personal/               your own folders are left alone
```

One ISO C17 source file (`autosort.c`), no dependencies beyond the C library
and the operating system, for **Linux** (x86-64, ARM64) and **Windows 7 / 10
/ 11** (a 32-bit executable that runs on 32-bit and 64-bit Windows). It needs
no network, no administrator rights, sends no telemetry and never runs
another program to sort files.

## What is in this package

```
autosort.c                 the whole program
Makefile                   Linux build
Makefile.mingw32           Windows build, 32-bit (MinGW)
CMakeLists.txt             CMake build for both systems
toolchain-mingw32.cmake    CMake toolchain file for cross-compiling
CHANGES.md                 what changed in each version, finding by finding
tests/run_tests.sh         Linux test suite (about 1480 checks)
tests/faultshim.c          fault and race injection used by the suite
tests/powerfail_test.sh    power-failure simulation on a loop-mounted disk
tests/run_tests_wine.sh    tests of the Windows build under Wine
bin/linux-x86_64/autosort  ready to run: any 64-bit Linux (static)
bin/linux-arm64/autosort   ready to run: any ARM64 Linux (static)
bin/windows-x86/autosort.exe   ready to run: Windows 7 to 11, 32/64-bit
bin/SHA256SUMS             checksums of the three executables
```

## Quick start

```
autosort -p -d ~/Downloads        preview: show what would happen, change nothing
autosort -d ~/Downloads           sort
autosort -d ~/Downloads -b date   sort by month instead of by type (also: name, size)
autosort -u                       undo the last sort
autosort -H                       what was done, and when
autosort -h                       everything else
```

On Windows: `autosort -p -d %USERPROFILE%\Downloads`

## Sorting by date, name or size

By default the extension decides where a file goes. `-b` (`--by`) chooses
another criterion for one run; everything else - preview, rules, `-R`, the
log, undo, every safety check - works exactly the same.

| Option    | Folder (in `00_sorted/`)                          | Decided by |
|-----------|---------------------------------------------------|------------|
| `-b type` | `pdf_documents`, ... / `99_unknown` (the default)  | the extension |
| `-b date` | `date_2026_12`; `date_unknown`                     | year and month of the last modification, local time; a year outside 1601-9999 is "unknown" |
| `-b name` | `name_a` ... `name_z`; `name_0_9`; `name_other`    | the first character: an ASCII letter (either case), a digit, anything else |
| `-b size` | `size_0_empty`, `size_1_under_1mb`, `size_2_under_100mb`, `size_3_under_1gb`, `size_4_1gb_or_more` | the size in bytes (1 MiB = 1 048 576) |

The folder names come from a fixed vocabulary built from a number or one
letter: nothing typed after `-b` and nothing taken from a file name ever
becomes part of a path, and anything but the four words above is a usage
error (exit status 2). With `-b date|name|size` every file has a folder, so
`99_unknown` is neither used nor emptied. Files that an earlier run put
into `00_sorted` stay where they are; to arrange them differently, undo
that run first (`autosort -u`), then sort again with another `-b`.

## Building

### Linux (GCC or Clang)

```
make                # ./autosort, optimised and hardened
make check          # self-test + the full test suite (see "Testing")
make static         # the same program as one static file, for any distribution
sudo make install   # /usr/local/bin/autosort
```

### Windows, 32-bit (MinGW / MinGW-w64, GCC 9.5.0 or later)

```
mingw32-make -f Makefile.mingw32
mingw32-make -f Makefile.mingw32 check
```

or directly:
`gcc -std=c17 -m32 -O2 -o autosort.exe autosort.c -static -lshell32`

### Cross-compiling the Windows build on Linux

```
make windows        # needs i686-w64-mingw32-gcc
```

### CMake (both systems)

```
cmake -B build && cmake --build build
cmake -B build-win -DCMAKE_TOOLCHAIN_FILE=toolchain-mingw32.cmake && cmake --build build-win
```

## Where things are stored

|                | Linux                                      | Windows                                  |
|----------------|--------------------------------------------|------------------------------------------|
| settings       | `~/.config/autosort/autosort.conf`         | `%APPDATA%\autosort\autosort.conf`       |
| extensions     | `~/.config/autosort/extensions.conf`       | `%APPDATA%\autosort\extensions.conf`     |
| exclusions     | `~/.config/autosort/ignore.conf`           | `%APPDATA%\autosort\ignore.conf`         |
| per folder     | `.autosortignore` in DIR or any sub-folder | the same                                 |
| history        | `~/.local/state/autosort/journal/`         | `%LOCALAPPDATA%\autosort\journal\`       |

`XDG_CONFIG_HOME` and `XDG_STATE_HOME` are honoured on Linux. `autosort -c`
prints the configuration in force, in `autosort.conf` syntax:

```
use_sorted_dir  = yes      # sort into DIR/00_sorted/... (no: straight into DIR/...)
min_age_seconds = 5        # leave alone files modified this recently (0 = off)
history_keep    = 50       # finished transactions kept for -H and -u
durable         = yes      # yes: the log is flushed before every move
                           # strict: the folders are flushed after every move too
                           #         (slow; Linux only)
                           # no: nothing is flushed
checksum        = auto     # record the SHA-256 of every moved file: proof for
                           # recovery and undo. auto: files up to 64 MiB, and all
                           # files where identities are not kept (FAT, network)
                           # always / never
new_folders     = private  # folders autosort creates: owner only / inherit
notify          = no       # desktop notification (Linux, needs notify-send)
color           = auto     # auto, always, never (NO_COLOR is honoured)
```

## Safety model

What the program guarantees, and how.

**Nothing is overwritten, copied, deleted or modified.**
A file is moved by one atomic rename that the operating system refuses when
the destination name exists: `renameat2(RENAME_NOREPLACE)` on Linux; on
Windows a rename through an exclusive handle to the file
(`SetFileInformationByHandle`, no replace). There is no other way and no
fallback: on a file system where the system cannot do this (some network and FUSE file systems, very old kernels)
the file stays where it is and the program says so. A name clash gives
`name_1.ext`, `name_2.ext`, ...

**The file that is moved is the file that was examined.**
Linux: the file is pinned by a descriptor and compared (inode, size, time)
with what was examined; after the rename the entry at the new name is
compared again, and a stranger is taken straight back. Windows: the file is
opened with no sharing at all - nobody else can write, rename or delete it -
its identity is read from that handle and the rename is done through it. If
a file was swapped at the last moment the run stops and reports it.

**Nothing outside the directory can be reached.**
The directory is opened once and pinned. On Linux every operation is relative
to that descriptor, one component at a time, with
`openat2(RESOLVE_BENEATH | NO_SYMLINKS | NO_MAGICLINKS | NO_XDEV)` (or
`O_NOFOLLOW` plus a device and mount-ID check on kernels before 5.6). Before
and after every move the directory itself is verified to still be at its
path, and both folders at their place inside it; a file that travelled into
something that was moved away meanwhile is taken back and the run stops. On Windows directories are held open without `FILE_SHARE_DELETE`, so
they cannot be renamed or replaced while the program works, and every path
uses the `\\?\` form. Symbolic links, junctions and other reparse points are
never followed and never moved.

**Only what is safe to move is moved.**
Regular files only. Hidden files, links, devices, FIFOs, partial downloads
(`*.part`, `*.crdownload`, ...), files with a partial download next to them,
files modified in the last few seconds and files that another program has
open (Linux: open for writing, detected with a read lease that is also held
during the rename; Windows: open at all) are left alone.

**A move never widens who can reach a file.**
Folders autosort creates are private (`0700`). For existing folders the
modes, owners and groups of every folder on the way are compared: a file
goes only where the users who might reach it are provably among those who
already could - everybody, one group, or the owner. Access control lists and
mixed owners or groups are not looked into and count as "wider". The same
rule holds for undo, against what was recorded when the file was sorted. On
Windows a file keeps its own access control list when it is moved and the
folders above it do not gate access, so there is nothing to compare.

**Some directories are refused outright.**
The root of a file system or drive, system directories, the home directory
itself, other users' profiles, hidden directories, application data, the
folders autosort manages, software projects (a directory, or any directory
above it, holding `.git`, `Makefile`, `package.json`, ...), and any directory
that contains autosort's own settings or history. The same rules apply to
the directory named in a log before it is repaired or undone. Linux refuses
to run as root.

**Every run is a transaction with a write-ahead log.**
The intent of each move is in the log - and flushed to the disk - before the
rename; the result (identity, size, times of the file at its new place) is
recorded afterwards. If the log cannot be written the move is taken back
and the run stops. A run that was killed or lost power is repaired by the
next one: the single move that was in flight is classified as done, not done
or *unknown* from the identity of the file - never from its name, size or
date - and nothing is ever moved or deleted to "repair" it.

**A log is evidence, not trust.**
Every record carries a sequence number and a hash chain (full SHA-256) over all
records before it. A log is read completely and checked - chain, order of
records, every path (relative, inside the directory, not hidden, a managed
folder as destination, source and destination different) - before a single
file is touched. One damaged *last* line is the trace of a crash and is
dropped; anything else rejects the whole log. The chain detects damage and
casual editing; it is not a signature and does not stop someone who can
already write to your history directory (which must be yours alone: the
program refuses settings or history that other users can modify).

**Undo is itself a transaction.**
`autosort -u` puts a file back only if the file at the new place is provably
the one that was moved: same identity (inode / file ID), same size, same
modification time and - as evidence that nobody touched it - same change
time; where a checksum was recorded (by default: every file up to 64 MiB)
it is the SHA-256 of the content that decides. The old name must be free,
and the old folder must exist, be the very folder the file came from (its
identity is in the log), not have become part of a software project and
not be open to more users than it was - and neither may the directory
itself or anything above it (their permissions are recorded too). All of
this is asked again for every file, before and after it is moved. A file
that is already back counts as restored only if its checksum matches; a
restoration recorded earlier is checked against the disk and repeated if
it did not survive a power failure. Each step is logged before it is made,
so an undo that was interrupted is simply continued by the next
`autosort -u`; without an ID, `-u` first finishes an undo that is not
finished (the newest one), then takes the newest run. The folders are
flushed to the disk; an undo that could not be flushed is not reported as
done. The empty folders a run created are left in place: they are reused,
and no system call can remove a folder only if it still is the one that was
created, so autosort removes none.

**What cannot be established is said, and kept.**
If the fate of a file cannot be determined (a crash or interference at the
wrong moment), the move is recorded as *unconfirmed*: the program exits
with status 3, `-H ID -V` names the two places to look at, the transaction
is never counted as undone ("NEEDS REVIEW") and its log is never removed
automatically.

**Settings are written safely and read strictly.**
Files are replaced atomically through a new file with a random name created
exclusively (`O_EXCL`); an existing file is never truncated and a link is
never written through. A file that exists but cannot be read is an error,
not "no file". Folder names are limited to `[a-z0-9_]`, device names (`CON`,
`NUL`, `COM1`, ...) are rejected on every system, patterns are only ever
compared with names - never expanded, never executed. A rule that cannot be
understood stops the run (or, in a sub-folder, leaves that folder alone).

**The terminal is not trusted with file names.**
Control characters, escape sequences and Unicode text-direction overrides in
names are shown as `?`. The log stores names in an escaped one-line form.

**Hardened build.**
Linux: PIE, full RELRO, non-executable stack, stack canaries, stack-clash and
control-flow protection, fortified libc calls. Windows: DEP, ASLR, stack
canaries (when the toolchain has libssp), static runtime. The source compiles
without warnings under `-Wall -Wextra -Wpedantic -Wshadow -Wconversion`.

## Exit status

`0` success, `1` an error occurred or something had to be left alone,
`2` wrong usage, `3` the fate of a file could not be established (look at
it: `autosort -H ID -V`), `130` interrupted (Ctrl-C).

## Testing

```
make check                                    # Linux: self-test + test suite
sudo bash tests/powerfail_test.sh ./autosort  # power-failure simulation
bash tests/run_tests_wine.sh ./autosort.exe   # Windows build, under Wine
```

`tests/run_tests.sh` runs about 1480 checks in private sandboxes: sorting,
undo, previews, name clashes, exclusion rules, hostile file names, symbolic
link attacks, protected directories, manipulated logs, crash recovery,
`SIGKILL`/`SIGINT` in the middle of a run, locking, permissions, resource
limits, and one group of checks for every finding of the
three security reviews ("audit NN" for 3.0.0, "review NN" for 3.1.0,
"third NN" for 3.2.0) and a simulation with 400 files of 17 kinds (preview
against run, every file in the right folder, idempotence, undo under three
configurations, two interruptions and a resume) and one with 240 files for
`-b date`, `-b name` and `-b size` (every file checked against the folder
its own date, name and size call for; a crash at every move). With `tests/faultshim.c` (built by
`make check`) the program is killed before and after every single rename of
a sort and of an undo, log writes and flushes are made to fail, and files
and folders are swapped at the exact moment of the rename.

`tests/powerfail_test.sh` (root, Linux) sorts and undoes a directory on an
ext4 image while copying the raw image again and again; every copy is the
disk as a power cut would have left it, and must lose nothing, be repaired
by the next run and be undoable to the original names.

The suite can be run under other checkers:

```
make debug && bash tests/run_tests.sh ./autosort-debug            # ASan + UBSan
RUNNER="valgrind -q --error-exitcode=99" bash tests/run_tests.sh ./autosort
```

## Notes and limits

* Moves never cross file systems or volumes: a destination folder on another
  one is refused.
* A file system without a no-replace rename cannot be sorted (see above).
  The usual local Linux file systems (ext4, XFS, Btrfs, F2FS, tmpfs, vfat,
  exFAT) have it; NFS and many FUSE file systems (ntfs-3g, sshfs) do not.
* Logs of earlier versions (3.2.0: format v5, 3.1.0: v4, 3.0.0: v3, the
  shell version) are listed by `-H` as "OTHER VERSION" and are not acted
  upon: they lack what the present checks rely on. Undo them with the
  version that wrote them before upgrading.
* A file with more than one name (hard links) is not sorted, and neither is
  a file whose use by another program cannot be ruled out (on Linux: a file
  that is not your own or that you cannot read). Both are reported.
* A move that was in flight when the computer crashed is confirmed by its
  checksum. Without one (`checksum = never`, or a file above 64 MiB with
  `auto`) it is recorded as unconfirmed for you to look at - at most one
  file per crash. `checksum = always` covers files of any size.
* Settings and history must be the user's alone. A file or folder that its
  group can write is accepted only when that group is provably the user's
  own private group (local `/etc/passwd` and `/etc/group`); otherwise the
  program stops and says what to change (`chmod go-w`). An access control
  list must not give write permission to another user or a group. On
  Windows only the user, SYSTEM and the Administrators may be allowed to
  change them.
* Windows offers no way to flush a folder to the disk. The log is flushed
  before every move, but `durable = strict` is not available there, and
  after a power failure the last move of a run may have to be classified by
  the next run - as on Linux, from the identity of the file, never by guess.
* The identity of a file is its inode (Linux) or volume serial number and
  file ID (Windows), together with size and both time stamps. Linux device
  numbers are not recorded: they change between restarts, and a false
  mismatch would block every undo.
* Undo is deliberately strict. A file whose permissions, owner or name was
  changed after sorting (anything that updates its change time) is reported
  as changed and stays where it is, unless `checksum` was on when it was
  sorted. Nothing is lost by that; move it back by hand.
* The Linux user who owns the directory can always rename things in it while
  autosort runs; no program can prevent that. Such interference is detected
  (identity checks before and after each move), undone where possible, and
  stops the run. It cannot make autosort overwrite or lose a file; in the
  worst case a file stays where the interference left it and is reported as
  unconfirmed (exit status 3).
* A run stops, and says so, before its log grows too large to be read back
  (16 MiB, roughly 25 000 files); the next run continues.
* `-D` (duplicates) reads files; on Windows, online-only cloud files are
  skipped rather than downloaded. Hard links to one file are listed as one.
* A run that was interrupted (Ctrl-C, crash, log size limit) stays in the
  history until it is undone; `history_keep` only limits the runs that
  completed. Remove a log by hand if you do not want to keep it.
* Desktop notifications (`-n`) exist on Linux only.
* With `durable = no` a power failure can lose the last log records; files
  are never lost, but such a run may not be fully undoable.
* After a power failure an empty folder that autosort had just created may
  remain; it is harmless and is reused.

## License

MIT - see `LICENSE`.
