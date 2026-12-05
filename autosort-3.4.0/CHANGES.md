# Changes in autosort 3.4.0

New: `-b` / `--by type|date|name|size` chooses what decides the folder of a
file for one run (see README, "Sorting by date, name or size").

* The folder names (`date_2026_12`, `name_a`, `size_1_under_1mb`, ...) are
  built from a fixed vocabulary; the value given to `-b` is compared with a
  list of four words and never used as text. They pass the same name check
  as every other folder, so the log format (v6) is unchanged and logs of
  3.3.0 and 3.4.0 can be undone by either version.
* The month is taken in local time. Time stamps the system clock cannot
  express (32-bit `time_t`, years before 1601 or after 9999) are handled by
  a calendar routine of the program itself; impossible dates go to
  `date_unknown`.
* Nothing else changed: the move, the log, recovery, undo and all checks
  are the ones of 3.3.0.

Tests added: folders for chosen dates (two time zones, month and year
boundaries, the year 10000), names (letters of both cases, digits, symbols,
non-ASCII, a device name) and sizes (0, 1 MiB - 1, 1 MiB, 100 MiB, 1 GiB,
5 GiB); wrong and hostile values of `-b`; combination with `-R`, `-x`,
`-f`, the inbox, links, FIFOs and `use_sorted_dir = no`; a 240-file
simulation per mode with preview/run equality, independent verification of
every destination, idempotence and undo; a crash before and after each of
the first moves for each mode; the power-failure simulation with `-b`.

# Changes in autosort 3.3.0

3.3.0 answers the third security review (of 3.2.0). Tests: "third NN" in
`tests/run_tests.sh`, plus a simulation with 400 files.

| #  | Finding (3.2.0)                                                   | Fix in 3.3.0 |
|----|-------------------------------------------------------------------|--------------|
| 01 | The privacy rule ignored the permissions of the directory itself   | The log records who could reach the directory (its own permissions and those of every directory above it) and a fingerprint of them. An undo goes ahead only if nothing changed, or if what changed provably admits nobody new. |
| 02 | Permissions were remembered instead of asked again                 | Permissions, owners, groups and ACL flags are read afresh for every file, before and after its move, in sort and in undo; a change in between takes the file back and stops the run. |
| 03 | ACLs on settings and history were not examined                     | The POSIX ACL is parsed: a named user or group with write permission (within the mask), or an ACL that cannot be read, makes the file untrusted. |
| 04 | `durable = strict` accepted "cannot flush" for the log             | `fsync` is tried when `fdatasync` is not supported; if neither works, strict stops before the move, and no mode ever records `synced=yes`. |
| 05 | A resumed undo did not flush the folders of files already back     | They are added to the folders to flush (and flushed before the confirmation in strict mode). |
| 06 | A recorded restoration was believed without looking at the disk    | Every restoration recorded earlier is checked: if the file is found at its sorted place again, untouched, the record is withdrawn (`Z lost`) and the file is put back again. |
| 07 | Files with hard links could not be undone correctly                | A file with more than one name is left alone and reported. |
| 08 | Recovery took identity + size + date as proof of content           | A move interrupted in flight is confirmed only by a checksum; without one it is recorded as unconfirmed. `checksum = auto` now records SHA-256 for every file up to 64 MiB, so this is the normal case. A file found back at its old place counts as restored only with a matching checksum; otherwise it is reported for the user to check. |
| 09 | An undo cut short (log still named `.journal`) was passed over     | The log itself is read: an open undo comes first, whatever the file is called. |
| 10 | An interrupted run could be pruned from the history                | Interrupted runs are kept until they are undone. |
| 11 | An error while examining a file was taken for "gone"               | Only "does not exist" is; anything else is reported and counted as an error. |
| 12 | A damaged interrupted log gave "Nothing to undo", exit 0           | Interrupted transactions that cannot be repaired make undo (and every run) exit 1 and say so. |
| 13 | Memory leak in `-H ID`                                             | Fixed; the whole test suite now runs under LeakSanitizer without a report, error exits included. |

From the list of risks:

| Risk | What was done |
|---|---|
| Windows ACL check limited to well-known groups | Every entry that allows a change is examined; only the user, SYSTEM and Administrators may have one. |
| Optional folder removal still racy | The option is gone: an undo never removes a folder. |
| Chain truncated to 64 bits | The full SHA-256 (256 bits) is recorded for every record. |
| Log may fill up after many undo attempts | An unchanged reason is no longer written again on every attempt, so repeated attempts add two short records each; the hard limit stays. |
| Folder that cannot be opened for flushing was skipped | It counts as "not flushed". |
| Leases unavailable | A file whose state cannot be told (not the user's own, not readable, or no lease support) is left alone and reported. |
| Reading the history needs memory | Logs are limited to 64 MiB (a run stops at 16 MiB, roughly 25 000 files, and the next run continues); one log is in memory at a time. |
| No persistent volume identity on Linux | Unchanged, on purpose (see README, "Notes and limits"). |
| Logs of 3.1.0 / 3.2.0 cannot be undone | Unchanged, on purpose: those formats lack the folder identities, the audience and the directory fingerprint that the checks above rely on; acting on them would bring the fixed defects back. Undo with the version that wrote the log before upgrading. |

Incompatible changes: log format v6; `undo_removes_folders` no longer
exists; hard-linked files and files of other users are skipped; `checksum =
auto` reads files up to 64 MiB (twice when sorting, once when undoing).

# Changes in autosort 3.2.0

3.2.0 answers the second security review (of 3.1.0). Every reproduced
finding has a fix and a regression test (`tests/run_tests.sh`, tests named
"review NN").

| #  | Finding (3.1.0)                                                  | Fix in 3.2.0 |
|----|------------------------------------------------------------------|--------------|
| 01 | The log of a run with an unconfirmed (ambiguous) move was deleted | A log is deleted only when nothing was changed *and* nothing is in doubt. Such a run ends with exit status 3 and "Unconfirmed: N". |
| 02 | A renamed/replaced target directory was not noticed               | The path of the directory is checked against its identity before and after every move, in sort and in undo; a file that travelled is taken back and the run stops. |
| 03 | The privacy rule compared permission bits only                    | Owners and groups of every folder on the way are compared too. What cannot be proven (ACLs, mixed owners or groups) counts as wider. |
| 04 | Undo reported success although flushing failed                    | Undo flushes the folders (before each confirmation with `durable = strict`), records `synced=no`, stays "partly undone" and exits 1 until a later `-u` can flush. |
| 05 | Undo put files into a folder that had replaced the original       | Every move records the identity of its source and destination folder; undo and recovery refuse other folders of the same name. |
| 06 | Undo did not apply the privacy rule                               | Every move records who could reach the file; undo refuses to put it back if its old folder is open to more users now. |
| 07 | A modified file moved back by hand counted as "already in place"  | "Already in place" needs the recorded intent of an interrupted undo, or a matching checksum. |
| 08 | The recorded checksum could describe other content than was moved | A file must be untouched (change time included) between examination and move; with checksums the content is verified again at the destination before the move is confirmed, or it is taken back. |
| 09 | A transaction with unconfirmed moves became "undone" and was pruned | New state "needs review" (`.review`): never pruned, never counted as undone, exit status 3. |
| 10 | Removing a folder was open to a race                              | Undo no longer removes folders unless `undo_removes_folders = yes`; the limit of that option is documented. |
| 11 | A folder made by another program was recorded as created          | Only a folder whose creation succeeded in this run is recorded. |
| 12 | `-u` preferred a newer run over an unfinished undo                | An unfinished undo comes first (the newest one), then the newest run. |
| 13 | Undo ignored the protection of software projects                  | Undo refuses a directory, or an original folder, that has become (part of) a project. |
| 14 | A confirmation whose flush failed stayed in the log               | Recovery checks the last confirmation against the disk and withdraws it (`W`) when the file is provably back at its old place. |

Also fixed, found by this release's own audit:

* Pruning counted logs that may not be removed, so that newer finished
  transactions could be pruned in their place.
* A run killed after its last record but before its log was renamed
  produced a log with two end records, which could not be read afterwards.
* A preview could consult an uninitialised access record (found by Valgrind).

From the list of further observations:

| Observation | What was done |
|---|---|
| Windows: settings/history were trusted blindly | The access control list is read; a folder or file that "Everyone", "Users", "Authenticated Users", guests or anonymous users can modify is refused. |
| Windows: no folder flush | Not available on Windows. `durable = strict` is therefore refused there (with a warning, `yes` is used); nothing is promised that cannot be kept. The log file itself is flushed. |
| Windows: folder permissions not compared | By design: a moved file keeps its own access control list and Windows does not check the folders above a file (traverse checking is bypassed by default). Documented. |
| Windows: path-based rename fallback | Removed. The rename through the exclusive handle is the only way; where it is not available the file stays. |
| Linux: lease released before the move | A read lease is now held across the rename itself. |
| Linux: `flock` errors treated as success | Only a lock that was really acquired counts; any other result stops the program. |
| Linux: "cannot flush" treated as flushed | With `durable = strict` it is an error. |
| Settings writable by a group | Refused, unless the group is provably the user's own private group (the usual `umask 002` set-up). |
| `openat` fallback without mount check | The fallback (kernels before 5.6) compares device and mount ID by hand. |
| Log size | A run stops before its log gets too large to be read back (a quarter of the reading limit, leaving room for undo records) and says so; the next run continues. |
| Duplicate report | Exit status 1 when files could not be compared. |
| Linux: no persistent volume identity | Not changed, on purpose: device numbers and most file-system IDs are not stable across restarts, and a wrong mismatch would block every undo. The directory identity, file identity, size and both time stamps (or the checksum) must all match. |

Incompatible changes: log format v5 (logs of 3.1.0 are listed as "OTHER
VERSION" and not acted upon); undo leaves the empty folders of a run in
place by default; new exit status 3.

# Changes in autosort 3.1.0

3.1.0 answers the security audit of 3.0.0. Every finding has a fix and at
least one regression test (`tests/run_tests.sh`, tests named "audit NN").

| #  | Finding (3.0.0)                                               | Fix in 3.1.0 |
|----|---------------------------------------------------------------|--------------|
| 01 | `link()`+`unlink()` fallback could remove a replaced name      | Fallback removed. Without `RENAME_NOREPLACE` the file stays and the reason is reported. |
| 02 | Recovery could delete the only copy (source = destination)     | Recovery never deletes or moves anything; a log whose source and destination coincide is rejected. |
| 03 | Fixed temporary names (`.new`, `.tmp`) truncated planted files | Random names created with `O_EXCL` / `CREATE_NEW`; nothing is truncated; links are never written through. |
| 04 | Moves continued when the log could not be written              | Any log failure stops the run; a move whose confirmation cannot be recorded is taken back; the log stays open for repair. |
| 05 | Undo trusted size + date (2 s tolerance)                       | Undo needs the same file identity, exact times and an unchanged change time, or a matching SHA-256 (`checksum`). |
| 06 | Recovery took any file at the destination for the moved one    | Classification by identity: done / not done / unknown (recorded as `A`, shown by `-H`, never undone). |
| 07 | Undo worked on whatever directory now had the logged path      | The identity of the directory is recorded and verified. |
| 08 | A source swapped between check and rename was moved            | The file is pinned (descriptor / exclusive handle), compared, and compared again after the rename; a stranger is taken back and the run stops. |
| 09 | A destination folder moved away took files with it             | Folders are verified in place before and after every move; `openat2(RESOLVE_BENEATH, NO_XDEV)`. |
| 10 | Recovery ignored the directory protections                     | The same protections, plus identity and a directory lock, apply to every logged directory. |
| 11 | Undo could move hidden files named in a log                    | Hidden components are rejected in every logged path. |
| 12 | Flush errors were ignored                                      | Every flush is checked; a failure is an error, is recorded (`synced=no`) and changes the exit status. |
| 13 | Unreadable settings were treated as absent                     | Only "does not exist" means absent; anything else stops the program. |
| 14 | A move could expose a private file                             | New folders are `0700`; a file is not moved to a folder reachable by more users than its own. |
| 15 | Over-long / damaged log lines were skipped                     | The whole log is validated (hash chain, sequence, grammar, paths) before anything changes. |
| 16 | An interrupted undo was not resumable                          | Undo is write-ahead logged (`P`, `R`, `Y`, `Z`, `U`) and continued by the next `-u`. |
| 17 | "Already in place" was decided by name                         | Decided by identity. |
| 18 | Undo could remove a folder it had not created                  | Created folders are recorded with their identity and removed only if it matches and they are empty. |
| 19 | Exclusions did not apply to `01_inbox` / `99_unknown`          | They do. |
| 20 | A sub-folder of a project was accepted                         | Every directory above the target (up to the home directory) is checked. |
| 21 | `-u` skipped a partly undone transaction                       | It is continued first. |
| 22 | Pruning could delete unfinished transactions                   | Only finished, valid logs are pruned. |
| 23 | The preview ignored the case rules of the file system          | The preview compares names the way the file system does. |
| 24 | Hard links were reported as duplicates                         | Names of one file are grouped and not counted as redundant. |

Further hardening asked for by the audit:

* **Races:** read-lease detection of writers (Linux); rename through an
  exclusive handle (Windows); one autosort per directory (lock on the
  directory itself) in addition to one per user.
* **Journal:** format v4 with sequence numbers and a SHA-256 hash chain;
  write-ahead intent flushed before every rename; settings `durable = strict`
  and `checksum`; history and settings must not be writable by other users.
* **Undo:** see 05, 16, 17, 18, 21.
* **Files in general:** a `.autosortignore` in any folder applies to it and
  everything below; file identity uses volume serial + file ID on Windows.

Tests added: fault injection at every rename of sort and undo, failing log
writes and flushes, files and folders swapped at the moment of the rename
(`tests/faultshim.c`), a power-failure simulation on a loop-mounted ext4
image (`tests/powerfail_test.sh`), log fuzzing with a valid hash chain.

Incompatible changes: log format v4 (older logs are listed, not acted upon);
file systems without a no-replace rename are refused; new folders are
private by default (`new_folders = inherit` restores the old behaviour).
