/*
 * autosort - sort the files of a directory into folders named after their
 *            extension: safely, predictably and reversibly.
 *
 *   DIR/
 *   |-- 00_sorted/              one "<extension>_<category>" folder per type
 *   |   |-- mp3_audio/
 *   |   `-- pdf_documents/
 *   |-- 01_inbox/               optional drop folder, sorted too when present
 *   |-- 99_unknown/             files with no / an unregistered extension
 *   `-- Personal/               your own folders are left alone
 *
 * Design rules
 *   * Every move is an atomic, no-replace rename inside DIR. Nothing is
 *     copied, overwritten, deleted or modified; a name clash gives
 *     name_1.ext, name_2.ext, ... Where the system offers no such rename,
 *     the file stays where it is: there is no weaker fallback.
 *   * The directory is opened once and pinned. Every later operation is
 *     relative to that handle and never follows a symbolic link, junction
 *     or mount point, so nothing outside DIR can be reached. A file is
 *     moved only if it still is the very file that was examined.
 *   * Exclusion rules win over everything else: built-in safety rules, the
 *     global ignore.conf, every .autosortignore and -x on the command line.
 *   * Each run is a transaction with a write-ahead log whose records are
 *     numbered and chained by checksums. It can be undone (autosort -u
 *     [ID]) and is repaired after a crash or a power failure. A log is
 *     verified as a whole before it is acted upon, and a file is only put
 *     back when its identity - not just its size and date - proves that it
 *     is the file that was moved.
 *   * Configuration files are plain data. Nothing found in them is ever
 *     executed, and no external program is needed to sort files.
 *
 * Language: ISO C17.   Systems: Linux, Windows 7/10/11 (x86, x86-64, ARM64).
 * Build:    see Makefile (Linux), Makefile.mingw32 (Windows), CMakeLists.txt.
 * License:  MIT.
 *
 * Source map
 *    1. Platform selection and system headers
 *    2. Constants, types and global state
 *    3. Memory, strings and containers
 *    4. Text helpers (UTF-8, case, numbers)
 *    5. Platform abstraction layer (PAL): Windows
 *    6. Platform abstraction layer (PAL): Linux
 *    7. Output and messages
 *    8. Line reader
 *    9. SHA-256
 *   10. Wildcard matching
 *   11. Paths of the configuration and settings
 *   12. Extension map
 *   13. Exclusion and include rules
 *   14. Target directory checks
 *   15. Classification
 *   16. Transaction log
 *   17. Sorting
 *   18. Crash recovery
 *   19. Undo
 *   20. History, statistics, configuration report
 *   21. Duplicates
 *   22. Self-test
 *   23. Command line
 */

/* ======================================================================
 * 1. Platform selection and system headers
 * ==================================================================== */

#if defined(_WIN32)
#  define PLATFORM_WINDOWS 1
#elif defined(__linux__)
#  define PLATFORM_LINUX 1
#else
#  error "Unsupported operating system: autosort supports Linux and Windows"
#endif

#ifdef PLATFORM_WINDOWS
#  ifndef UNICODE
#    define UNICODE
#  endif
#  ifndef _UNICODE
#    define _UNICODE
#  endif
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  undef _WIN32_WINNT
#  define _WIN32_WINNT 0x0601              /* Windows 7 */
#  ifndef __USE_MINGW_ANSI_STDIO
#    define __USE_MINGW_ANSI_STDIO 1       /* C99 vsnprintf on every runtime */
#  endif
#else
#  ifndef _GNU_SOURCE
#    define _GNU_SOURCE
#  endif
#  ifndef _FILE_OFFSET_BITS
#    define _FILE_OFFSET_BITS 64
#  endif
#endif

#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef PLATFORM_WINDOWS
#  include <windows.h>
#  include <winioctl.h>
#  include <aclapi.h>
#  include <shellapi.h>
#  include <shlobj.h>
#  include <wchar.h>
#else
#  include <dirent.h>
#  include <fcntl.h>
#  include <sys/file.h>
#  include <sys/ioctl.h>
#  include <sys/stat.h>
#  include <sys/syscall.h>
#  include <sys/types.h>
#  include <sys/vfs.h>
#  include <sys/wait.h>
#  include <sys/xattr.h>
#  include <unistd.h>
#endif

#if defined(__GNUC__)
#  define NORETURN __attribute__((noreturn))
#  define RETURNS_NONNULL __attribute__((returns_nonnull))
#  if defined(__MINGW_PRINTF_FORMAT)
#    define PRINTF_LIKE(f, a) __attribute__((format(__MINGW_PRINTF_FORMAT, f, a)))
#  else
#    define PRINTF_LIKE(f, a) __attribute__((format(printf, f, a)))
#  endif
#else
#  define NORETURN
#  define RETURNS_NONNULL
#  define PRINTF_LIKE(f, a)
#endif

/* ======================================================================
 * 2. Constants, types and global state
 * ==================================================================== */

#define PROG            "autosort"
#define VERSION         "3.4.0"

#define SORTED_DIR      "00_sorted"
#define INBOX_DIR       "01_inbox"
#define UNKNOWN_DIR     "99_unknown"
#define LOCAL_IGNORE    ".autosortignore"
#define LOG_HEADER      "# autosort transaction log v6"
#define CHAIN_LEN       64              /* a chain value: SHA-256 in hexadecimal */
#define LOG_CHAIN_START "0000000000000000000000000000000000000000000000000000000000000000"

#define MAX_DEPTH       16          /* deepest sub-directory entered by -R  */
#define FUTURE_SLACK    120         /* seconds: a later time is a bad clock */
#define MAX_CLASH       9999        /* name_1 ... name_9999                 */
#define MAX_PATTERN     255         /* longest exclusion / include pattern  */
#define MAX_LINE        (1u << 20)  /* longest accepted line of text        */
#define MAX_LOG_BYTES   (64u << 20)  /* largest transaction log read (it is held in memory) */
#define CHECKSUM_AUTO_MAX ((uint64_t)64 << 20) /* checksum = auto: files up to this size */
#ifndef MAX_SORT_LOG_BYTES      /* (a test build may set a small limit) */
#define MAX_SORT_LOG_BYTES (MAX_LOG_BYTES / 4) /* a run stops here: an undo needs room too */
#endif
#define EXIT_REVIEW 3            /* something could not be confirmed: look at it */
#define MAX_DIR_ENTRIES 5000000u    /* entries read from one directory      */
#define MAX_REL_PATH    32000u      /* longest path kept in a log           */
#define MAX_RULES       10000u      /* exclusion / include rules in force   */
#define IO_CHUNK        65536u
#define DEST_CACHE      8           /* destination folders kept open        */

#ifdef PLATFORM_WINDOWS
#  define NATIVE_SEP  '\\'
#  define NATIVE_SEPS "\\/"     /* every character that ends a path component */
#else
#  define NATIVE_SEP  '/'
#  define NATIVE_SEPS "/"
#endif

/* Who may reach the files of a directory, as far as the system tells. */
typedef struct {
    int           applies;              /* 0: access does not depend on the folder */
    int           other_x, other_r;     /* everybody: pass through, list           */
    int           group_x, group_r;     /* its group: pass through, list           */
    unsigned long uid, gid;
    int           acl;                  /* more rules that are not looked into     */
} pal_perm;

/* Result codes of the platform layer. */
enum {
    PAL_OK = 0,
    PAL_ENOENT,     /* no such file or directory                        */
    PAL_EEXIST,     /* the name is already taken                        */
    PAL_ELINK,      /* a symbolic link, junction, ...                   */
    PAL_ENOTDIR,    /* not a directory                                  */
    PAL_EXDEV,      /* on another file system, volume or mount          */
    PAL_EACCES,     /* permission denied, read-only                     */
    PAL_EBUSY,      /* in use by another program                        */
    PAL_ENOTSUP,    /* the file system cannot do this safely            */
    PAL_ENOTEMPTY,  /* directory not empty                              */
    PAL_EINVAL,     /* invalid name or argument                         */
    PAL_ECHANGED,   /* not the file that was examined: nothing was moved,
                       or what was moved has been put back              */
    PAL_ESTRAY,     /* another file was moved and could not be put back */
    PAL_EOTHER      /* see pal_errtext()                                */
};

enum { PAL_T_NONE = 0, PAL_T_FILE, PAL_T_DIR, PAL_T_LINK, PAL_T_OTHER };

/* Traits of the file system a directory is on. */
enum {
    PAL_FS_VOLATILE_IDS = 1,    /* file identities do not survive a remount */
    PAL_FS_IGNORES_CASE = 2     /* "A.pdf" and "a.pdf" are the same name    */
};

/* What is known about one directory entry (links are never followed). */
typedef struct {
    int      type;          /* PAL_T_*                                    */
    uint64_t size;
    int64_t  mtime_sec;     /* last modification of the content           */
    uint32_t mtime_nsec;
    int64_t  ctime_sec;     /* last change of any kind; set by the system */
    uint32_t ctime_nsec;    /* only, it cannot be chosen by a program     */
    uint64_t id_hi, id_lo;  /* identity: device + inode, volume + file ID */
    int      has_id;        /* the identity could be read                 */
    unsigned long nlink;    /* number of names (hard links)               */
    int      hidden;        /* Windows: hidden or system attribute        */
    int      offline;       /* Windows: content is not on this computer   */
} pal_stat;

typedef struct { int year, mon, day, hour, min, sec; } pal_tm;

typedef struct pal_dir  pal_dir;    /* an open, pinned directory */
typedef struct pal_file pal_file;   /* an open file              */

/* How a file of the configuration or of the history is opened: for
 * reading; created (it must not exist) for appending; an existing one for
 * appending. No file is ever truncated or opened through a link. */
enum { PAL_F_READ, PAL_F_CREATE_EXCL, PAL_F_APPEND };

enum { DURABLE_NO, DURABLE_YES, DURABLE_STRICT };
enum { CHECKSUM_AUTO, CHECKSUM_ALWAYS, CHECKSUM_NEVER };

/* Settings (autosort.conf). */
static struct {
    int use_sorted;     /* sort into DIR/00_sorted/... instead of DIR/...  */
    int min_age;        /* leave alone files modified this recently        */
    int keep;           /* finished transactions kept for -H and -u        */
    int notify;         /* desktop notification after each run             */
    int color;          /* 0 auto, 1 always, 2 never                       */
    int durable;        /* DURABLE_*: what is flushed to the disk, and when */
    int checksum;       /* CHECKSUM_*: record the SHA-256 of moved files   */
    int private_dirs;   /* new folders are for the owner only              */
} cfg = { 1, 5, 50, 0, 0, DURABLE_YES, CHECKSUM_AUTO, 1 };

/* -b: what decides the folder a file goes to. */
enum { BY_TYPE, BY_DATE, BY_NAME, BY_SIZE };

/* Command line. */
static struct {
    int   action;               /* option letter, 0 = none yet             */
    const char *action_label;
    char *dir;                  /* -d                                      */
    int   have_dir;
    char *ext, *cat, *rule, *id, *profile;
    int   dry_run, recursive, notify, quiet, verbose, want_help;
    int   by;                   /* BY_*: what decides the folder of a file */
    int   have_by;
} opt;

/* Where things are stored. */
static struct {
    char *home;         /* canonical home directory ("" when unknown)      */
    char *conf_root;    /* .../autosort                                     */
    char *conf_dir;     /* conf_root, or conf_root/profiles/NAME            */
    char *conf_file, *ext_file, *ignore_file;
    char *state_dir, *journal_dir, *lock_file;
} P;

/* Counters of one run. */
static struct {
    unsigned long scanned, sorted, unknown, noext, excluded, protected_,
                  unselected, dirs_skipped, dupes, errors, bad_names;
} cnt;

static volatile sig_atomic_t g_interrupted = 0; /* Ctrl-C, SIGTERM, ...   */
static volatile sig_atomic_t g_finished = 0;    /* main() is about to exit */
static int g_log_broken = 0;    /* the log cannot be written: no more moves */
static int g_log_full = 0;      /* the transaction log has reached its size limit */
static int pal_sync_unproven = 0; /* the system could not confirm a flush      */
static int g_tampered = 0;      /* another program is changing the directory */

static const char *C_OK = "", *C_WARN = "", *C_SKIP = "", *C_ERR = "",
                  *C_BOLD = "", *C_OFF = "";

NORETURN static void die(const char *fmt, ...) PRINTF_LIKE(1, 2);
NORETURN static void usage_die(const char *fmt, ...) PRINTF_LIKE(1, 2);
static void warn(const char *fmt, ...) PRINTF_LIKE(1, 2);
static void out_flush(void);
/* ======================================================================
 * 3. Memory, strings and containers
 * ==================================================================== */

NORETURN static void die_oom(void)
{
    /* no allocation here: the message is written as it is */
    static const char msg[] = PROG ": error: out of memory\n";
    fwrite(msg, 1, sizeof msg - 1, stderr);
    exit(1);
}

static size_t size_add(size_t a, size_t b)
{
    if (a > SIZE_MAX - b)
        die_oom();
    return a + b;
}

static size_t size_mul(size_t a, size_t b)
{
    if (b != 0 && a > SIZE_MAX / b)
        die_oom();
    return a * b;
}

RETURNS_NONNULL static void *xmalloc(size_t n)
{
    void *p = malloc(n != 0 ? n : 1);
    if (p == NULL)
        die_oom();
    return p;
}

RETURNS_NONNULL static void *xcalloc(size_t n, size_t size)
{
    void *p = calloc(n != 0 ? n : 1, size != 0 ? size : 1);
    if (p == NULL)
        die_oom();
    return p;
}

RETURNS_NONNULL static void *xrealloc(void *p, size_t n)
{
    void *q = realloc(p, n != 0 ? n : 1);
    if (q == NULL)
        die_oom();
    return q;
}

RETURNS_NONNULL static char *xstrndup(const char *s, size_t n)
{
    char *p = xmalloc(size_add(n, 1));
    memcpy(p, s, n);
    p[n] = '\0';
    return p;
}

RETURNS_NONNULL static char *xstrdup(const char *s)
{
    return xstrndup(s, strlen(s));
}

/* --- growable string ------------------------------------------------- */

typedef struct { char *data; size_t len, cap; } sbuf;

static void sb_reserve(sbuf *b, size_t extra)
{
    size_t need = size_add(size_add(b->len, extra), 1);
    if (need <= b->cap)
        return;
    size_t cap = b->cap != 0 ? b->cap : 64;
    while (cap < need)
        cap = size_mul(cap, 2);
    b->data = xrealloc(b->data, cap);
    b->data[b->len] = '\0';     /* always a valid string, even when empty */
    b->cap = cap;
}

static void sb_add(sbuf *b, const char *s, size_t n)
{
    sb_reserve(b, n);
    memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = '\0';
}

static void sb_adds(sbuf *b, const char *s) { sb_add(b, s, strlen(s)); }
static void sb_addc(sbuf *b, char c)        { sb_add(b, &c, 1); }

static void sb_add_u64(sbuf *b, uint64_t v)
{
    char tmp[24];
    size_t i = sizeof tmp;
    do {
        tmp[--i] = (char)('0' + (int)(v % 10));
        v /= 10;
    } while (v != 0);
    sb_add(b, tmp + i, sizeof tmp - i);
}

static void sb_add_i64(sbuf *b, int64_t v)
{
    if (v < 0) {
        sb_addc(b, '-');
        sb_add_u64(b, (uint64_t)(-(v + 1)) + 1u);
    } else {
        sb_add_u64(b, (uint64_t)v);
    }
}

static void sb_vaddf(sbuf *b, const char *fmt, va_list ap)
{
    size_t room = 256;
    for (;;) {
        va_list copy;
        sb_reserve(b, room);
        va_copy(copy, ap);
        int n = vsnprintf(b->data + b->len, room + 1, fmt, copy);
        va_end(copy);
        if (n >= 0 && (size_t)n <= room) {
            b->len += (size_t)n;
            return;
        }
        b->data[b->len] = '\0';
        room = (n >= 0) ? (size_t)n : size_mul(room, 2);
        if (room > MAX_LINE)
            die_oom();
    }
}

static void sb_addf(sbuf *b, const char *fmt, ...) PRINTF_LIKE(2, 3);
static void sb_addf(sbuf *b, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    sb_vaddf(b, fmt, ap);
    va_end(ap);
}

static void sb_reset(sbuf *b)
{
    b->len = 0;
    if (b->data != NULL)
        b->data[0] = '\0';
}

static const char *sb_str(const sbuf *b) { return b->data != NULL ? b->data : ""; }

static void sb_free(sbuf *b)
{
    free(b->data);
    b->data = NULL;
    b->len = b->cap = 0;
}

/* Hand the string over to the caller. */
RETURNS_NONNULL static char *sb_detach(sbuf *b)
{
    char *s = b->data != NULL ? b->data : xstrdup("");
    b->data = NULL;
    b->len = b->cap = 0;
    return s;
}

RETURNS_NONNULL static char *xasprintf(const char *fmt, ...) PRINTF_LIKE(1, 2);
static char *xasprintf(const char *fmt, ...)
{
    sbuf b = { 0 };
    va_list ap;
    va_start(ap, fmt);
    sb_vaddf(&b, fmt, ap);
    va_end(ap);
    return sb_detach(&b);
}

/* --- list of strings -------------------------------------------------- */

typedef struct { char **items; size_t count, cap; } strlist;

/* The list takes ownership of S. */
static void sl_push(strlist *l, char *s)
{
    if (l->count == l->cap) {
        size_t cap = l->cap != 0 ? size_mul(l->cap, 2) : 16;
        l->items = xrealloc(l->items, size_mul(cap, sizeof *l->items));
        l->cap = cap;
    }
    l->items[l->count++] = s;
}

static void sl_free(strlist *l)
{
    for (size_t i = 0; i < l->count; i++)
        free(l->items[i]);
    free(l->items);
    l->items = NULL;
    l->count = l->cap = 0;
}

static int cmp_str(const void *a, const void *b)
{
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

/* Byte order, like a shell glob in the C locale: the same on every system. */
static void sl_sort(strlist *l)
{
    if (l->count > 1)
        qsort(l->items, l->count, sizeof *l->items, cmp_str);
}

/* --- hash map: string -> pointer (open addressing, FNV-1a) ------------ */

typedef struct { char **keys; void **vals; size_t cap, count; } strmap;

static size_t str_hash(const char *s)
{
    uint32_t h = 2166136261u;
    for (const unsigned char *p = (const unsigned char *)s; *p != 0; p++) {
        h ^= *p;
        h *= 16777619u;
    }
    return (size_t)h;
}

static size_t map_slot(const strmap *m, const char *key)
{
    size_t i = str_hash(key) & (m->cap - 1);
    while (m->keys[i] != NULL && strcmp(m->keys[i], key) != 0)
        i = (i + 1) & (m->cap - 1);
    return i;
}

static void *map_find(const strmap *m, const char *key)
{
    if (m->cap == 0)
        return NULL;
    size_t i = map_slot(m, key);
    return m->keys[i] != NULL ? m->vals[i] : NULL;
}

/* VAL must not be NULL: NULL means "not found". */
static void map_free(strmap *m)
{
    for (size_t i = 0; i < m->cap; i++)
        free(m->keys[i]);       /* the values belong to the caller */
    free(m->keys);
    free(m->vals);
    memset(m, 0, sizeof *m);
}

static void map_put(strmap *m, const char *key, void *val)
{
    if (size_mul(size_add(m->count, 1), 10) > size_mul(m->cap, 7)) {
        strmap bigger = { 0 };
        bigger.cap = m->cap != 0 ? size_mul(m->cap, 2) : 256;
        bigger.keys = xcalloc(bigger.cap, sizeof *bigger.keys);
        bigger.vals = xcalloc(bigger.cap, sizeof *bigger.vals);
        for (size_t i = 0; i < m->cap; i++) {
            if (m->keys[i] != NULL) {
                size_t j = map_slot(&bigger, m->keys[i]);
                bigger.keys[j] = m->keys[i];
                bigger.vals[j] = m->vals[i];
            }
        }
        bigger.count = m->count;
        free(m->keys);
        free(m->vals);
        *m = bigger;
    }
    size_t i = map_slot(m, key);
    if (m->keys[i] == NULL) {
        m->keys[i] = xstrdup(key);
        m->count++;
    }
    m->vals[i] = val;
}

/* ======================================================================
 * 4. Text helpers (UTF-8, case, numbers)
 * ==================================================================== */

static int is_blank(char c) { return c == ' ' || c == '\t' || c == '\r'; }

/* Copy of S[0..N) without blanks and carriage returns at both ends. */
static char *trim_dup(const char *s, size_t n)
{
    while (n > 0 && is_blank(s[0])) {
        s++;
        n--;
    }
    while (n > 0 && is_blank(s[n - 1]))
        n--;
    return xstrndup(s, n);
}

static char ascii_lower(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
}

/* ASCII only, on purpose: byte offsets stay the same. */
static char *ascii_lower_dup(const char *s)
{
    char *r = xstrdup(s);
    for (char *p = r; *p != '\0'; p++)
        *p = ascii_lower(*p);
    return r;
}

static int ascii_casecmp(const char *a, const char *b)
{
    for (;; a++, b++) {
        unsigned char x = (unsigned char)ascii_lower(*a);
        unsigned char y = (unsigned char)ascii_lower(*b);
        if (x != y)
            return x < y ? -1 : 1;
        if (x == 0)
            return 0;
    }
}

static int has_control_chars(const char *s)
{
    for (const unsigned char *p = (const unsigned char *)s; *p != 0; p++)
        if (*p < 0x20 || *p == 0x7f)
            return 1;
    return 0;
}

static int starts_with(const char *s, const char *prefix)
{
    return strncmp(s, prefix, strlen(prefix)) == 0;
}

/* Digits only, at most MAX_DIGITS of them, no overflow. */
static int parse_u64(const char *s, size_t max_digits, uint64_t *out)
{
    uint64_t v = 0;
    size_t n = 0;
    if (*s == '\0')
        return 0;
    for (; *s != '\0'; s++, n++) {
        if (*s < '0' || *s > '9' || n >= max_digits)
            return 0;
        unsigned d = (unsigned)(*s - '0');
        if (v > (UINT64_MAX - d) / 10)
            return 0;
        v = v * 10 + d;
    }
    *out = v;
    return 1;
}

static int parse_i64(const char *s, int64_t *out)
{
    uint64_t v;
    int neg = (*s == '-');
    if (!parse_u64(s + neg, 18, &v))
        return 0;
    *out = neg ? -(int64_t)v : (int64_t)v;
    return 1;
}

/*
 * Decode one character of the UTF-8 string S (N bytes left). A byte that is
 * not part of a well-formed sequence is returned as 0x110000 + byte, so
 * that it never compares equal to a real character. Returns the bytes used.
 */
static size_t utf8_next(const unsigned char *s, size_t n, uint32_t *cp)
{
    uint32_t c = s[0], min;
    size_t len;

    if (c < 0x80) {
        *cp = c;
        return 1;
    }
    if (c >= 0xC2 && c <= 0xDF) {
        len = 2; min = 0x80; c &= 0x1F;
    } else if (c >= 0xE0 && c <= 0xEF) {
        len = 3; min = 0x800; c &= 0x0F;
    } else if (c >= 0xF0 && c <= 0xF4) {
        len = 4; min = 0x10000; c &= 0x07;
    } else {
        *cp = 0x110000u + s[0];
        return 1;
    }
    if (n < len) {
        *cp = 0x110000u + s[0];
        return 1;
    }
    for (size_t i = 1; i < len; i++) {
        if ((s[i] & 0xC0) != 0x80) {
            *cp = 0x110000u + s[0];
            return 1;
        }
        c = (c << 6) | (s[i] & 0x3Fu);
    }
    if (c < min || c > 0x10FFFF || (c >= 0xD800 && c <= 0xDFFF)) {
        *cp = 0x110000u + s[0];
        return 1;
    }
    *cp = c;
    return len;
}

/* Characters that must never reach a terminal as they are. */
static int unsafe_to_display(uint32_t cp)
{
    return cp < 0x20 || cp == 0x7F              /* C0 controls, DEL       */
        || (cp >= 0x80 && cp <= 0x9F)           /* C1 controls (CSI, ...) */
        || (cp >= 0x202A && cp <= 0x202E)       /* bidi embedding/override */
        || (cp >= 0x2066 && cp <= 0x2069)       /* bidi isolates           */
        || cp >= 0x110000;                      /* not UTF-8               */
}

/*
 * show(NAME): NAME made safe for the terminal. A file name may legally
 * contain escape sequences, line feeds and text-direction overrides; they
 * are displayed as "?". The result stays valid for the next few calls.
 */
static const char *show(const char *s)
{
    static sbuf slots[6];
    static unsigned next;
    sbuf *b = &slots[next];
    next = (next + 1) % 6;

    const unsigned char *p = (const unsigned char *)s;
    size_t n = strlen(s);
    sb_reset(b);
    sb_reserve(b, n);
    while (n > 0) {
        uint32_t cp;
        size_t used = utf8_next(p, n, &cp);
        if (unsafe_to_display(cp))
            sb_addc(b, '?');
        else
            sb_add(b, (const char *)p, used);
        p += used;
        n -= used;
    }
    return sb_str(b);
}

/*
 * A name that can be used as one path component and nothing else: it cannot
 * leave its directory. Every file operation of the platform layer checks
 * its NAME argument with this function.
 */
static int name_is_plain(const char *name)
{
    if (name[0] == '\0' || strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
        return 0;
    for (const unsigned char *p = (const unsigned char *)name; *p != 0; p++) {
        if (*p == '/')
            return 0;
#ifdef PLATFORM_WINDOWS
        /* ":" would address an alternate data stream */
        if (*p < 0x20 || strchr("\\:*?\"<>|", *p) != NULL)
            return 0;
#endif
    }
    return 1;
}

/* "a/b" - relative paths always use "/" inside the program and in logs. */
static char *rel_join(const char *dir_rel, const char *name)
{
    if (dir_rel[0] == '\0')
        return xstrdup(name);
    return xasprintf("%s/%s", dir_rel, name);
}

/* A relative path made of plain components only (no "..", no "//"). */
static int rel_is_safe(const char *rel)
{
    size_t len = strlen(rel);
    if (len == 0 || len > MAX_REL_PATH)
        return 0;
    const char *p = rel;
    for (;;) {
        const char *slash = strchr(p, '/');
        size_t n = slash != NULL ? (size_t)(slash - p) : strlen(p);
        char *part = xstrndup(p, n);
        int ok = name_is_plain(part);
        free(part);
        if (!ok)
            return 0;
        if (slash == NULL)
            return 1;
        p = slash + 1;
    }
}

/* PATH with its last SUFFIX_LEN characters replaced by NEW_SUFFIX. */
static char *swap_suffix(const char *path, size_t suffix_len, const char *new_suffix)
{
    size_t n = strlen(path);
    char *stem = xstrndup(path, n > suffix_len ? n - suffix_len : 0);
    char *result = xasprintf("%s%s", stem, new_suffix);
    free(stem);
    return result;
}

/*
 * The year and month (UTC) of a time given in seconds since 1970, for any
 * 64-bit value, without the C library (whose time_t may be 32 bits wide).
 * Days are counted in 400-year cycles of the Gregorian calendar.
 */
static void civil_from_epoch(int64_t sec, int64_t *year, int *month)
{
    int64_t days = sec / 86400 - (sec % 86400 < 0 ? 1 : 0);    /* rounded down */
    int64_t z = days + 719468;                                  /* days since 0000-03-01 */
    int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    int64_t doe = z - era * 146097;                             /* day of the cycle: 0 ... 146096 */
    int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);      /* day of the year, from March 1 */
    int64_t mp = (5 * doy + 2) / 153;                           /* month, March = 0 */
    *month = (int)(mp < 10 ? mp + 3 : mp - 9);
    *year = yoe + era * 400 + (*month <= 2 ? 1 : 0);
}

/* Native absolute path of DIR + NAME. */
static char *path_join(const char *dir, const char *name)
{
    size_t n = strlen(dir);
    if (n > 0 && strchr(NATIVE_SEPS, dir[n - 1]) != NULL)
        return xasprintf("%s%s", dir, name);
    return xasprintf("%s%c%s", dir, NATIVE_SEP, name);
}

/* ======================================================================
 * 5. Platform abstraction layer (PAL): Windows
 *
 * Paths are UTF-8 inside the program and UTF-16 at the Win32 boundary,
 * always in the "\\?\" form: no MAX_PATH limit, and names such as "CON" or
 * "name." are taken literally. A directory is opened with FILE_LIST_DIRECTORY
 * and without FILE_SHARE_DELETE: while the handle is open, neither it nor
 * any folder above it can be renamed, deleted or replaced by a junction.
 * A file is moved through a handle that is opened exclusively: the object
 * that is renamed is exactly the one that was examined.
 * ==================================================================== */

#ifdef PLATFORM_WINDOWS

#ifndef WC_ERR_INVALID_CHARS
#  define WC_ERR_INVALID_CHARS 0x00000080
#endif
#ifndef ENABLE_VIRTUAL_TERMINAL_PROCESSING
#  define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004
#endif
#ifndef FSCTL_GET_REPARSE_POINT
#  define FSCTL_GET_REPARSE_POINT 0x000900A8
#endif
#ifndef FILE_ATTRIBUTE_RECALL_ON_OPEN
#  define FILE_ATTRIBUTE_RECALL_ON_OPEN 0x00040000
#endif
#ifndef FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
#  define FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS 0x00400000
#endif
#ifndef LOCALE_INVARIANT
#  define LOCALE_INVARIANT 0x007F
#endif
#ifndef INVALID_FILE_ATTRIBUTES
#  define INVALID_FILE_ATTRIBUTES ((DWORD)0xFFFFFFFF)
#endif
#ifndef CSIDL_APPDATA
#  define CSIDL_APPDATA 0x001a
#endif
#ifndef CSIDL_PROFILE
#  define CSIDL_PROFILE 0x0028
#endif
#ifndef CSIDL_LOCAL_APPDATA
#  define CSIDL_LOCAL_APPDATA 0x001c
#endif

#define W_PATH_MAX       32767u
#define W_LINK_TAG_BIT   0x20000000u    /* "name surrogate": link, junction */
#define W_OFFLINE_ATTRS  (FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_OPEN \
                          | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)
#define W_SHARE_ALL      (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)

/*
 * Handle-based file information (Windows Vista and later). The functions
 * are looked up at run time and the structures are declared here, because
 * not every set of MinGW headers has them.
 */
typedef BOOL (WINAPI *w_get_info_fn)(HANDLE, int, LPVOID, DWORD);
typedef BOOL (WINAPI *w_set_info_fn)(HANDLE, int, LPVOID, DWORD);
enum { W_FileBasicInfo = 0, W_FileRenameInfo = 3, W_FileDispositionInfo = 4 };
struct w_basic_info {
    LARGE_INTEGER CreationTime, LastAccessTime, LastWriteTime, ChangeTime;
    DWORD FileAttributes;
};
struct w_rename_info {
    BOOLEAN ReplaceIfExists;
    HANDLE  RootDirectory;
    DWORD   FileNameLength;     /* in bytes, without the terminator */
    WCHAR   FileName[1];
};
struct w_disposition_info { BOOLEAN DeleteFile; };

struct pal_dir  { HANDLE h; wchar_t *wpath; DWORD volume; uint64_t index; int traits; };
struct pal_file { HANDLE h; };

static char pal_errbuf[256];
static const char *pal_errtext(void) { return pal_errbuf; }

/* --- UTF-8 <-> UTF-16, strict ----------------------------------------- */

static wchar_t *w_from_utf8(const char *s)
{
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, NULL, 0);
    if (n <= 0)
        return NULL;
    wchar_t *w = xmalloc(size_mul((size_t)n, sizeof *w));
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, w, n) != n) {
        free(w);
        return NULL;
    }
    return w;
}

/* NULL when W is not valid UTF-16 (a lone surrogate in a file name). */
static char *utf8_from_w(const wchar_t *w)
{
    int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w, -1, NULL, 0, NULL, NULL);
    if (n <= 0)
        return NULL;
    char *s = xmalloc((size_t)n);
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w, -1, s, n, NULL, NULL) != n) {
        free(s);
        return NULL;
    }
    return s;
}

static wchar_t *w_concat(const wchar_t *a, const wchar_t *b)
{
    size_t la = wcslen(a), lb = wcslen(b);
    wchar_t *r = xmalloc(size_mul(size_add(size_add(la, lb), 1), sizeof *r));
    memcpy(r, a, la * sizeof *r);
    memcpy(r + la, b, (lb + 1) * sizeof *r);
    return r;
}

/* A function of kernel32 that old headers may not declare, or NULL. */
static FARPROC w_kernel_proc(const char *name)
{
    HMODULE kernel = GetModuleHandleW(L"kernel32.dll");
    return kernel != NULL ? GetProcAddress(kernel, name) : NULL;
}

/* Remember the text of a Windows error and translate its code. */
static int pal_map_error(DWORD e)
{
    wchar_t wmsg[200];
    DWORD n = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, e,
                             MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), wmsg, 200, NULL);
    while (n > 0 && (wmsg[n - 1] == L'\r' || wmsg[n - 1] == L'\n' || wmsg[n - 1] == L' '
                     || wmsg[n - 1] == L'.'))
        n--;
    int len = 0;
    if (n > 0)
        len = WideCharToMultiByte(CP_UTF8, 0, wmsg, (int)n, pal_errbuf,
                                  (int)sizeof pal_errbuf - 1, NULL, NULL);
    if (len > 0)
        pal_errbuf[len] = '\0';
    else
        snprintf(pal_errbuf, sizeof pal_errbuf, "Windows error %lu", (unsigned long)e);

    switch (e) {
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
    case ERROR_INVALID_NAME:
        return PAL_ENOENT;
    case ERROR_ALREADY_EXISTS:
    case ERROR_FILE_EXISTS:
        return PAL_EEXIST;
    case ERROR_NOT_SAME_DEVICE:
        return PAL_EXDEV;
    case ERROR_ACCESS_DENIED:
    case ERROR_WRITE_PROTECT:
        return PAL_EACCES;
    case ERROR_SHARING_VIOLATION:
    case ERROR_LOCK_VIOLATION:
        return PAL_EBUSY;
    case ERROR_DIR_NOT_EMPTY:
        return PAL_ENOTEMPTY;
    case ERROR_DIRECTORY:
        return PAL_ENOTDIR;
    default:
        return PAL_EOTHER;
    }
}

/*
 * Absolute "\\?\" form of PATH. Device paths ("\\.\", "\\?\") given by the
 * user are refused: only ordinary drive and network paths are accepted.
 */
static wchar_t *w_extended_path(const char *path)
{
    wchar_t *w = w_from_utf8(path);
    if (w == NULL)
        return NULL;
    DWORD need = GetFullPathNameW(w, 0, NULL, NULL);
    if (need == 0 || need > W_PATH_MAX) {
        free(w);
        return NULL;
    }
    wchar_t *full = xmalloc(size_mul((size_t)need + 1, sizeof *full));
    DWORD got = GetFullPathNameW(w, need + 1, full, NULL);
    free(w);
    if (got == 0 || got > need) {
        free(full);
        return NULL;
    }
    wchar_t *result = NULL;
    if (full[0] == L'\\' && full[1] == L'\\') {
        if (full[2] != L'?' && full[2] != L'.' && full[2] != L'\0')
            result = w_concat(L"\\\\?\\UNC\\", full + 2);
    } else if (((full[0] >= L'A' && full[0] <= L'Z') || (full[0] >= L'a' && full[0] <= L'z'))
               && full[1] == L':' && full[2] == L'\\') {
        result = w_concat(L"\\\\?\\", full);
    }
    free(full);
    if (result != NULL && wcslen(result) > W_PATH_MAX) {
        free(result);
        result = NULL;
    }
    return result;
}

/* "\\?\C:\x" -> "C:\x", "\\?\UNC\server\share" -> "\\server\share" */
static char *w_display_path(const wchar_t *wpath)
{
    if (wcsncmp(wpath, L"\\\\?\\UNC\\", 8) == 0) {
        wchar_t *tmp = w_concat(L"\\\\", wpath + 8);
        char *s = utf8_from_w(tmp);
        free(tmp);
        return s;
    }
    if (wcsncmp(wpath, L"\\\\?\\", 4) == 0)
        return utf8_from_w(wpath + 4);
    return utf8_from_w(wpath);
}

/* DIR + "\" + NAME; NAME must be a plain component. */
static wchar_t *w_child_path(const wchar_t *dir, const char *name)
{
    if (!name_is_plain(name))
        return NULL;
    wchar_t *wname = w_from_utf8(name);
    if (wname == NULL)
        return NULL;
    size_t dl = wcslen(dir);
    wchar_t *base = (dl > 0 && dir[dl - 1] == L'\\') ? w_concat(dir, L"") : w_concat(dir, L"\\");
    wchar_t *result = w_concat(base, wname);
    free(base);
    free(wname);
    if (wcslen(result) > W_PATH_MAX) {
        free(result);
        return NULL;
    }
    return result;
}

/* Tag of a reparse point; an unreadable tag counts as a link. */
static DWORD w_reparse_tag(HANDLE h)
{
    static union { DWORD tag; unsigned char raw[16384]; } buf;
    DWORD got = 0;
    if (!DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, NULL, 0, &buf, sizeof buf, &got, NULL)
        || got < sizeof(DWORD))
        return 0xFFFFFFFFu;
    return buf.tag;
}

/* Canonical path of an open handle (links and junctions resolved). */
static wchar_t *w_final_path(HANDLE h)
{
    typedef DWORD (WINAPI *final_path_fn)(HANDLE, LPWSTR, DWORD, DWORD);
    final_path_fn fn = (final_path_fn)(void (*)(void))w_kernel_proc("GetFinalPathNameByHandleW");
    if (fn == NULL)
        return NULL;
    wchar_t *buf = xmalloc(size_mul(W_PATH_MAX + 1, sizeof *buf));
    DWORD n = fn(h, buf, W_PATH_MAX, 0);
    if (n == 0 || n >= W_PATH_MAX || wcsncmp(buf, L"\\\\?\\", 4) != 0) {
        free(buf);
        return NULL;
    }
    return buf;
}

static int64_t w_unix_time(uint64_t t, uint32_t *nsec)
{
    if (nsec != NULL)
        *nsec = (uint32_t)(t % 10000000u) * 100u;
    return (int64_t)(t / 10000000u) - INT64_C(11644473600);
}

static uint64_t w_filetime(FILETIME ft)
{
    return ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
}

/* Everything about the object behind an open handle. 0 on failure. */
static int w_stat_handle(HANDLE h, pal_stat *st)
{
    BY_HANDLE_FILE_INFORMATION info;
    memset(st, 0, sizeof *st);
    if (!GetFileInformationByHandle(h, &info))
        return 0;
    DWORD attr = info.dwFileAttributes;
    if ((attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0 && (w_reparse_tag(h) & W_LINK_TAG_BIT) != 0)
        st->type = PAL_T_LINK;
    else if ((attr & FILE_ATTRIBUTE_DIRECTORY) != 0)
        st->type = PAL_T_DIR;
    else if ((attr & FILE_ATTRIBUTE_DEVICE) != 0)
        st->type = PAL_T_OTHER;
    else
        st->type = PAL_T_FILE;
    st->size = ((uint64_t)info.nFileSizeHigh << 32) | info.nFileSizeLow;
    st->mtime_sec = w_unix_time(w_filetime(info.ftLastWriteTime), &st->mtime_nsec);
    st->id_hi = info.dwVolumeSerialNumber;
    st->id_lo = ((uint64_t)info.nFileIndexHigh << 32) | info.nFileIndexLow;
    st->has_id = 1;
    st->nlink = info.nNumberOfLinks;
    st->hidden = (attr & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)) != 0;
    st->offline = (attr & W_OFFLINE_ATTRS) != 0;

    /* the change time: updated by the file system on every modification */
    w_get_info_fn get = (w_get_info_fn)(void (*)(void))w_kernel_proc("GetFileInformationByHandleEx");
    struct w_basic_info basic;
    if (get != NULL && get(h, W_FileBasicInfo, &basic, sizeof basic) && basic.ChangeTime.QuadPart > 0)
        st->ctime_sec = w_unix_time((uint64_t)basic.ChangeTime.QuadPart, &st->ctime_nsec);
    return 1;
}

/* --- directories ------------------------------------------------------ */

static void pal_dir_close(pal_dir *d)
{
    if (d == NULL)
        return;
    CloseHandle(d->h);
    free(d->wpath);
    free(d);
}

/* Windows compares names without regard to case; FAT volumes and network
 * shares do not keep file identities for good. */
static int w_fs_traits(HANDLE h, const wchar_t *wpath)
{
    typedef BOOL (WINAPI *volume_fn)(HANDLE, LPWSTR, DWORD, LPDWORD, LPDWORD, LPDWORD, LPWSTR, DWORD);
    volume_fn fn = (volume_fn)(void (*)(void))w_kernel_proc("GetVolumeInformationByHandleW");
    wchar_t fs[32] = L"";
    int traits = PAL_FS_IGNORES_CASE;
    if (wcsncmp(wpath, L"\\\\?\\UNC\\", 8) == 0)
        traits |= PAL_FS_VOLATILE_IDS;
    if (fn == NULL || !fn(h, NULL, 0, NULL, NULL, NULL, fs, 32))
        return traits | PAL_FS_VOLATILE_IDS;    /* unknown: assume the worst */
    if (fs[0] == L'F' || fs[0] == L'f' || fs[0] == L'e')    /* FAT, FAT32, exFAT */
        traits |= PAL_FS_VOLATILE_IDS;
    return traits;
}

/* WPATH is owned by this function. FOLLOW: resolve a link given by the user. */
static pal_dir *w_dir_open(wchar_t *wpath, int follow, int *err)
{
    HANDLE h = CreateFileW(wpath, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                           OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS | (follow ? 0u : FILE_FLAG_OPEN_REPARSE_POINT),
                           NULL);
    if (h == INVALID_HANDLE_VALUE) {
        *err = pal_map_error(GetLastError());
        free(wpath);
        return NULL;
    }
    pal_stat st;
    if (!w_stat_handle(h, &st)) {
        *err = pal_map_error(GetLastError());
    } else if (st.type == PAL_T_LINK && !follow) {
        *err = PAL_ELINK;
    } else if (st.type != PAL_T_DIR && st.type != PAL_T_LINK) {
        *err = PAL_ENOTDIR;
    } else {
        pal_dir *d = xcalloc(1, sizeof *d);
        d->h = h;
        d->wpath = wpath;
        d->volume = (DWORD)st.id_hi;
        d->index = st.id_lo;
        d->traits = w_fs_traits(h, wpath);
        *err = PAL_OK;
        return d;
    }
    CloseHandle(h);
    free(wpath);
    return NULL;
}

/* Open a directory named by the user or by a log; *CANON gets its real path. */
static pal_dir *pal_dir_open_root(const char *path, char **canon, int *err)
{
    wchar_t *wpath = w_extended_path(path);
    if (wpath == NULL) {
        *err = PAL_EINVAL;
        return NULL;
    }
    pal_dir *d = w_dir_open(wpath, 1, err);
    if (d == NULL)
        return NULL;
    wchar_t *final = w_final_path(d->h);
    if (final != NULL) {
        free(d->wpath);
        d->wpath = final;
    }
    /* no trailing "\", except for the root of a drive ("\\?\C:\") */
    size_t n = wcslen(d->wpath);
    while (n > 7 && d->wpath[n - 1] == L'\\')
        d->wpath[--n] = L'\0';
    if (canon != NULL) {
        *canon = w_display_path(d->wpath);
        if (*canon == NULL) {
            pal_dir_close(d);
            *err = PAL_EINVAL;
            return NULL;
        }
    }
    return d;
}

/* Open the sub-directory NAME of PARENT; a link or junction is refused. */
static pal_dir *pal_dir_open_child(pal_dir *parent, const char *name, int *err)
{
    wchar_t *wpath = w_child_path(parent->wpath, name);
    if (wpath == NULL) {
        *err = PAL_EINVAL;
        return NULL;
    }
    pal_dir *d = w_dir_open(wpath, 0, err);
    if (d != NULL && d->volume != parent->volume) {     /* a volume mounted on a folder */
        pal_dir_close(d);
        *err = PAL_EXDEV;
        return NULL;
    }
    return d;
}

/* Names of all entries; *BAD counts names that are not valid Unicode. */
static int pal_dir_list(pal_dir *d, strlist *out, unsigned long *bad)
{
    wchar_t *pattern = w_concat(d->wpath, d->wpath[wcslen(d->wpath) - 1] == L'\\' ? L"*" : L"\\*");
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pattern, &fd);
    free(pattern);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        return e == ERROR_FILE_NOT_FOUND ? PAL_OK : pal_map_error(e);
    }
    int rc = PAL_OK;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
            continue;
        char *name = utf8_from_w(fd.cFileName);
        if (name == NULL) {
            (*bad)++;
            continue;
        }
        if (out->count >= MAX_DIR_ENTRIES) {
            free(name);
            snprintf(pal_errbuf, sizeof pal_errbuf, "too many entries");
            rc = PAL_EOTHER;
            break;
        }
        sl_push(out, name);
    } while (FindNextFileW(h, &fd));
    if (rc == PAL_OK && GetLastError() != ERROR_NO_MORE_FILES)
        rc = pal_map_error(GetLastError());
    FindClose(h);
    return rc;
}

/*
 * Like lstat(): a link is reported as a link, never followed. The entry is
 * examined through a handle, which also gives its identity; where no handle
 * can be had (a file locked by the system), the attributes alone are used
 * and the entry has no identity.
 */
static int pal_stat_child(pal_dir *d, const char *name, pal_stat *st)
{
    memset(st, 0, sizeof *st);
    wchar_t *wpath = w_child_path(d->wpath, name);
    if (wpath == NULL)
        return PAL_EINVAL;
    HANDLE h = CreateFileW(wpath, FILE_READ_ATTRIBUTES, W_SHARE_ALL, NULL, OPEN_EXISTING,
                           FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        int ok = w_stat_handle(h, st);
        DWORD e = GetLastError();
        CloseHandle(h);
        free(wpath);
        return ok ? PAL_OK : pal_map_error(e);
    }
    int rc = pal_map_error(GetLastError());
    WIN32_FILE_ATTRIBUTE_DATA a;
    if (rc != PAL_ENOENT && GetFileAttributesExW(wpath, GetFileExInfoStandard, &a)) {
        DWORD attr = a.dwFileAttributes;
        st->type = (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ? PAL_T_LINK
                 : (attr & FILE_ATTRIBUTE_DIRECTORY) != 0 ? PAL_T_DIR : PAL_T_FILE;
        st->size = ((uint64_t)a.nFileSizeHigh << 32) | a.nFileSizeLow;
        st->mtime_sec = w_unix_time(w_filetime(a.ftLastWriteTime), &st->mtime_nsec);
        st->hidden = (attr & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)) != 0;
        st->offline = (attr & W_OFFLINE_ATTRS) != 0;
        st->nlink = 1;
        rc = PAL_OK;
    }
    free(wpath);
    return rc;
}

/* Create the folder NAME; it inherits the access rules of its parent. */
static int pal_mkdir_child(pal_dir *d, const char *name, const pal_dir *like)
{
    (void)like;
    wchar_t *wpath = w_child_path(d->wpath, name);
    if (wpath == NULL)
        return PAL_EINVAL;
    int rc = CreateDirectoryW(wpath, NULL) ? PAL_OK : pal_map_error(GetLastError());
    free(wpath);
    return rc;
}

static int w_same_file(const pal_stat *a, const pal_stat *b)
{
    return a->type == PAL_T_FILE && a->has_id && b->has_id
        && a->id_hi == b->id_hi && a->id_lo == b->id_lo && a->size == b->size
        && a->mtime_sec == b->mtime_sec && a->mtime_nsec == b->mtime_nsec
        && a->ctime_sec == b->ctime_sec && a->ctime_nsec == b->ctime_nsec;  /* untouched */
}

/* Rename the open file H to the full path DST, never replacing anything.
 * -1: this system wants the path-based way. */
/* There is no weaker way to move a file: it stays where it is. */
static int w_no_safe_rename(void)
{
    snprintf(pal_errbuf, sizeof pal_errbuf,
             "this file system cannot move a file without the risk of overwriting");
    return PAL_ENOTSUP;
}

static int w_rename_by_handle(HANDLE h, const wchar_t *dst)
{
    w_set_info_fn set = (w_set_info_fn)(void (*)(void))w_kernel_proc("SetFileInformationByHandle");
    if (set == NULL)
        return w_no_safe_rename();
    size_t bytes = wcslen(dst) * sizeof(WCHAR);
    size_t total = size_add(size_add(offsetof(struct w_rename_info, FileName), bytes), sizeof(WCHAR));
    struct w_rename_info *info = xcalloc(1, total);
    info->ReplaceIfExists = FALSE;
    info->RootDirectory = NULL;
    info->FileNameLength = (DWORD)bytes;
    memcpy(info->FileName, dst, bytes + sizeof(WCHAR));
    int rc = PAL_OK;
    if (!set(h, W_FileRenameInfo, info, (DWORD)total)) {
        DWORD e = GetLastError();
        if (e == ERROR_NOT_SUPPORTED || e == ERROR_INVALID_FUNCTION || e == ERROR_CALL_NOT_IMPLEMENTED)
            rc = w_no_safe_rename();
        else
            rc = pal_map_error(e);
    }
    free(info);
    return rc;
}

/*
 * Move SD/SNAME to DD/DNAME: atomically, only if DNAME is free, and only
 * if SNAME still is the file EXPECT (the one that was examined).
 *
 * The file is opened with no sharing at all: this fails when any other
 * program has it open, and while the handle is held nobody else can read,
 * write, rename or delete the file. Its identity is read from the handle
 * and compared with EXPECT, and the rename is done through that handle,
 * without replacing anything and without copying across volumes.
 * *AFTER gets the state of the file at its new place.
 */
static int pal_move_noreplace(pal_dir *sd, const char *sname, pal_dir *dd, const char *dname,
                              const pal_stat *expect, pal_stat *after)
{
    wchar_t *src = w_child_path(sd->wpath, sname);
    wchar_t *dst = w_child_path(dd->wpath, dname);
    int rc = PAL_EINVAL;
    if (src != NULL && dst != NULL) {
        HANDLE h = CreateFileW(src, DELETE | FILE_READ_ATTRIBUTES, 0, NULL, OPEN_EXISTING,
                               FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        if (h == INVALID_HANDLE_VALUE) {
            rc = pal_map_error(GetLastError());
        } else {
            pal_stat now;
            if (!w_stat_handle(h, &now) || !w_same_file(&now, expect))
                rc = PAL_ECHANGED;
            else
                rc = w_rename_by_handle(h, dst);
            if (rc == PAL_OK) {
                if (!w_stat_handle(h, after))
                    *after = now;
                after->id_hi = now.id_hi;   /* the same handle: the same file */
                after->id_lo = now.id_lo;
                after->has_id = now.has_id;
            }
            CloseHandle(h);
        }
    }
    free(src);
    free(dst);
    return rc;
}

static int pal_dir_writable(pal_dir *d) { (void)d; return 1; }  /* decided by the move itself */
static int pal_dir_same_fs(const pal_dir *a, const pal_dir *b) { return a->volume == b->volume; }
static int pal_dir_same(const pal_dir *a, const pal_dir *b)
{
    return a->volume == b->volume && a->index == b->index;
}
static int pal_dir_traits(const pal_dir *d) { return d->traits; }

/*
 * On Windows a moved file keeps its own access control list, and access to
 * a file does not depend on the folders above it (traverse checking is
 * bypassed for every user by default): there is nothing to compare.
 */
static void pal_dir_perm(const pal_dir *d, pal_perm *p)
{
    (void)d;
    memset(p, 0, sizeof *p);
}

static void pal_path_perm(const char *path, pal_perm *p, sbuf *raw)
{
    (void)path;
    (void)raw;
    memset(p, 0, sizeof *p);
}

static unsigned long pal_user_id(void) { return 0; }

/* Does PATH still lead to this very directory? */
static int pal_dir_at_path(const pal_dir *d, const char *path)
{
    int e;
    pal_dir *now = pal_dir_open_root(path, NULL, &e);
    int same = now != NULL && pal_dir_same(now, d);
    pal_dir_close(now);
    return same;
}

/* Identities as they are written to a log: volume serial number + file ID. */
static void pal_dir_log_id(const pal_dir *d, uint64_t *hi, uint64_t *lo)
{
    *hi = d->volume;
    *lo = d->index;
}

static void pal_stat_log_id(const pal_stat *st, uint64_t *hi, uint64_t *lo)
{
    *hi = st->id_hi;
    *lo = st->id_lo;
}

/* Is the entry on the volume of ROOT? */
static int pal_stat_on_fs(const pal_stat *st, const pal_dir *root)
{
    return st->has_id && st->id_hi == root->volume;
}

/* NTFS logs its own metadata; there is nothing to flush by hand. */
static int pal_dir_sync(pal_dir *d) { (void)d; return 0; }

/*
 * One autosort at a time per directory: a named mutex made of the identity
 * of the directory. The system releases it when the process ends.
 * 0: acquired, 1: held by another process.
 */
static int pal_dir_lock(pal_dir *d)
{
    char name[96];
    snprintf(name, sizeof name, "Global\\autosort-%08lx-%08lx%08lx", (unsigned long)d->volume,
             (unsigned long)(d->index >> 32), (unsigned long)(d->index & 0xFFFFFFFFu));
    wchar_t *wname = w_from_utf8(name);
    if (wname == NULL)
        return 0;
    HANDLE m = CreateMutexW(NULL, FALSE, wname);
    DWORD e = GetLastError();
    free(wname);
    if (m == NULL)
        return e == ERROR_ACCESS_DENIED;    /* it belongs to another user's autosort */
    DWORD wait = WaitForSingleObject(m, 0);
    if (wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED)
        return 0;                           /* kept until the process ends */
    CloseHandle(m);
    return 1;
}

/* Is the file open in another program? (Then it is not ours to move.) */
static int pal_file_in_use(pal_dir *d, const char *name)
{
    wchar_t *wpath = w_child_path(d->wpath, name);
    if (wpath == NULL)
        return 2;
    /* DELETE access with no sharing: fails if anyone reads or writes the file */
    HANDLE h = CreateFileW(wpath, DELETE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    DWORD e = GetLastError();
    free(wpath);
    if (h != INVALID_HANDLE_VALUE) {
        CloseHandle(h);
        return 0;
    }
    return e == ERROR_SHARING_VIOLATION || e == ERROR_LOCK_VIOLATION ? 1 : 2;   /* 2: cannot be told */
}

/* --- files ------------------------------------------------------------ */

static pal_file *w_file_wrap(HANDLE h)
{
    pal_file *f = xmalloc(sizeof *f);
    f->h = h;
    return f;
}

/* Open the regular file NAME of D for reading; links are refused. */
static pal_file *pal_dir_open_file(pal_dir *d, const char *name, int *err)
{
    wchar_t *wpath = w_child_path(d->wpath, name);
    if (wpath == NULL) {
        *err = PAL_EINVAL;
        return NULL;
    }
    HANDLE h = CreateFileW(wpath, GENERIC_READ, W_SHARE_ALL, NULL, OPEN_EXISTING,
                           FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    DWORD e = GetLastError();
    free(wpath);
    if (h == INVALID_HANDLE_VALUE) {
        *err = pal_map_error(e);
        return NULL;
    }
    pal_stat st;
    if (!w_stat_handle(h, &st) || st.type != PAL_T_FILE) {
        CloseHandle(h);
        *err = PAL_EINVAL;
        return NULL;
    }
    return w_file_wrap(h);
}

/*
 * Open a file of the configuration or of the history by its path. A file
 * that is written to is either new (created exclusively) or an existing
 * regular file with a single name, opened for appending; nothing is ever
 * truncated.
 */
static pal_file *pal_file_open(const char *path, int mode, int *err)
{
    wchar_t *wpath = w_extended_path(path);
    if (wpath == NULL) {
        *err = PAL_EINVAL;
        return NULL;
    }
    DWORD access = GENERIC_READ, share = W_SHARE_ALL, creation = OPEN_EXISTING;
    DWORD flags = FILE_ATTRIBUTE_NORMAL;
    if (mode == PAL_F_READ) {
        flags |= FILE_FLAG_SEQUENTIAL_SCAN;
    } else {
        access = FILE_APPEND_DATA | FILE_READ_ATTRIBUTES;
        share = FILE_SHARE_READ;
        creation = mode == PAL_F_CREATE_EXCL ? CREATE_NEW : OPEN_EXISTING;
        flags |= FILE_FLAG_OPEN_REPARSE_POINT;
    }
    HANDLE h = CreateFileW(wpath, access, share, NULL, creation, flags, NULL);
    DWORD e = GetLastError();
    free(wpath);
    if (h == INVALID_HANDLE_VALUE) {
        *err = pal_map_error(e);
        return NULL;
    }
    pal_stat st;
    if (!w_stat_handle(h, &st) || st.type != PAL_T_FILE || (mode != PAL_F_READ && st.nlink > 1)) {
        CloseHandle(h);
        snprintf(pal_errbuf, sizeof pal_errbuf, "not a regular file with a single name");
        *err = PAL_EINVAL;
        return NULL;
    }
    return w_file_wrap(h);
}

/* Bytes read (0 at the end of the file), or -1. */
static int pal_file_read(pal_file *f, void *buf, size_t n)
{
    DWORD got = 0;
    if (!ReadFile(f->h, buf, (DWORD)n, &got, NULL)) {
        pal_map_error(GetLastError());
        return -1;
    }
    return (int)got;
}

/* Writes everything, or fails. */
static int pal_file_write(pal_file *f, const void *buf, size_t n)
{
    const char *p = buf;
    while (n > 0) {
        DWORD put = 0;
        DWORD chunk = n > 0x40000000u ? 0x40000000u : (DWORD)n;
        if (!WriteFile(f->h, p, chunk, &put, NULL) || put == 0) {
            pal_map_error(GetLastError());
            return -1;
        }
        p += put;
        n -= put;
    }
    return 0;
}

/* Flush the file to the disk. 0 or -1. */
static int pal_file_sync(pal_file *f)
{
    if (FlushFileBuffers(f->h))
        return 0;
    pal_map_error(GetLastError());
    return -1;
}

static void pal_file_close(pal_file *f)
{
    if (f == NULL)
        return;
    CloseHandle(f->h);
    free(f);
}

/* --- paths of the configuration and state directories ----------------- */

/*
 * What is at PATH? PAL_OK with *TYPE (PAL_T_NONE when nothing is there).
 * Any other failure - no permission, a device error - is returned as such:
 * "cannot be read" must never be taken for "does not exist".
 */
static int pal_path_probe(const char *path, int *type)
{
    *type = PAL_T_NONE;
    wchar_t *wpath = w_extended_path(path);
    if (wpath == NULL)
        return PAL_EINVAL;
    DWORD attr = GetFileAttributesW(wpath);
    DWORD e = GetLastError();
    free(wpath);
    if (attr == INVALID_FILE_ATTRIBUTES) {
        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND)
            return PAL_OK;
        return pal_map_error(e);
    }
    *type = (attr & FILE_ATTRIBUTE_DIRECTORY) != 0 ? PAL_T_DIR : PAL_T_FILE;
    return PAL_OK;
}

static int pal_path_is_link(const char *path)
{
    wchar_t *wpath = w_extended_path(path);
    if (wpath == NULL)
        return 0;
    DWORD attr = GetFileAttributesW(wpath);
    free(wpath);
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

/* The user profile is protected by its own access control list. */
/*
 * Is SID one that may write to the settings and the history: the user
 * himself, the system, the administrators, or the place-holders "creator
 * owner" / "owner rights"?
 */
static int w_trusted_sid(PSID sid, PSID user)
{
    static const struct { BYTE authority; BYTE count; DWORD a, b; } TRUSTED[] = {
        { 5, 1, 18, 0 },        /* Local System    S-1-5-18     */
        { 5, 2, 32, 544 },      /* Administrators  S-1-5-32-544 */
        { 3, 1, 0, 0 },         /* Creator Owner   S-1-3-0      */
        { 3, 1, 4, 0 },         /* Owner Rights    S-1-3-4      */
    };
    if (user != NULL && EqualSid(sid, user))
        return 1;
    for (size_t i = 0; i < sizeof TRUSTED / sizeof TRUSTED[0]; i++) {
        SID_IDENTIFIER_AUTHORITY authority = { { 0, 0, 0, 0, 0, TRUSTED[i].authority } };
        PSID known = NULL;
        if (!AllocateAndInitializeSid(&authority, TRUSTED[i].count, TRUSTED[i].a, TRUSTED[i].b,
                                      0, 0, 0, 0, 0, 0, &known))
            continue;
        int same = EqualSid(sid, known) != 0;
        FreeSid(known);
        if (same)
            return 1;
    }
    return 0;
}

/* The security identifier of the user running the program (caller frees), or NULL. */
static void *w_current_user(PSID *sid)
{
    HANDLE token = NULL;
    DWORD need = 0;
    void *buf = NULL;
    *sid = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return NULL;
    (void)GetTokenInformation(token, TokenUser, NULL, 0, &need);
    if (need > 0 && need < 4096) {
        buf = xcalloc(1, need);
        if (GetTokenInformation(token, TokenUser, buf, need, &need))
            *sid = ((TOKEN_USER *)buf)->User.Sid;
    }
    CloseHandle(token);
    return buf;
}

/*
 * Why PATH cannot be trusted with settings or history, or NULL. Every
 * entry of its access control list that allows a change is examined:
 * anybody but the user, the system and the administrators is a reason, and
 * so is a list that is missing or cannot be read. STRICT makes no
 * difference here.
 */
static const char *pal_path_untrusted(const char *path, int strict)
{
    (void)strict;
    wchar_t *wpath = w_extended_path(path);
    if (wpath == NULL || GetFileAttributesW(wpath) == INVALID_FILE_ATTRIBUTES) {
        free(wpath);
        return NULL;                    /* absent or unreadable: handled by the caller */
    }
    PACL dacl = NULL;
    PSECURITY_DESCRIPTOR sd = NULL;
    PSID user = NULL;
    void *user_buf = w_current_user(&user);
    const char *why = NULL;
    if (GetNamedSecurityInfoW(wpath, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, &dacl,
                              NULL, &sd) != ERROR_SUCCESS || user == NULL) {
        why = "its access rights cannot be read";
    } else if (dacl == NULL) {
        why = "every user of this computer can modify it";      /* no list: no protection */
    } else {
        const DWORD WRITE_RIGHTS = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_DELETE_CHILD | DELETE
                                 | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL;
        for (DWORD i = 0; i < dacl->AceCount && why == NULL; i++) {
            void *entry = NULL;
            if (!GetAce(dacl, i, &entry)) {
                why = "its access rights cannot be read";
                break;
            }
            const ACCESS_ALLOWED_ACE *ace = entry;
            if (ace->Header.AceType == ACCESS_DENIED_ACE_TYPE || (ace->Header.AceFlags & INHERIT_ONLY_ACE) != 0)
                continue;               /* takes rights away, or is only handed down */
            if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE)
                why = "its access rights cannot be understood";
            else if ((ace->Mask & WRITE_RIGHTS) != 0 && !w_trusted_sid((PSID)(uintptr_t)&ace->SidStart, user))
                why = "other users can modify it";
        }
    }
    if (sd != NULL)
        LocalFree(sd);
    free(user_buf);
    free(wpath);
    return why;
}

static int pal_sync_parent(const char *path) { (void)path; return 0; }

/* Atomically put FROM in the place of TO. 0: done; -1: not done. */
static int pal_path_replace(const char *from, const char *to)
{
    wchar_t *wf = w_extended_path(from), *wt = w_extended_path(to);
    int rc = -1;
    if (wf != NULL && wt != NULL) {
        if (MoveFileExW(wf, wt, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
            rc = 0;
        else
            pal_map_error(GetLastError());
    }
    free(wf);
    free(wt);
    return rc;
}

static int pal_path_remove(const char *path)
{
    wchar_t *wpath = w_extended_path(path);
    int rc = -1;
    if (wpath != NULL) {
        if (DeleteFileW(wpath))
            rc = 0;
        else
            pal_map_error(GetLastError());
    }
    free(wpath);
    return rc;
}

/* Create PATH and its missing parents (the profile is private already). */
static int pal_mkdir_private(const char *path)
{
    wchar_t *w = w_extended_path(path);
    if (w == NULL)
        return -1;
    for (size_t i = 7;; i++) {      /* 7: past "\\?\C:\" */
        wchar_t c = w[i];
        if (c == L'\\' || c == L'\0') {
            w[i] = L'\0';
            CreateDirectoryW(w, NULL);  /* failure is detected below */
            w[i] = c;
        }
        if (c == L'\0')
            break;
    }
    DWORD attr = GetFileAttributesW(w);
    free(w);
    return (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0) ? 0 : -1;
}

/* Unpredictable bytes, for the names of temporary files. */
static void pal_random_bytes(unsigned char *buf, size_t n)
{
    typedef BOOLEAN (WINAPI *random_fn)(PVOID, ULONG);
    HMODULE advapi = LoadLibraryW(L"advapi32.dll");
    random_fn fn = advapi != NULL
        ? (random_fn)(void (*)(void))GetProcAddress(advapi, "SystemFunction036") : NULL;
    if (fn != NULL && fn(buf, (ULONG)n))
        return;
    /* last resort; the file is created exclusively in any case */
    static uint64_t counter;
    LARGE_INTEGER tick;
    QueryPerformanceCounter(&tick);
    uint64_t mix = (uint64_t)tick.QuadPart ^ ((uint64_t)GetCurrentProcessId() << 32) ^ ++counter;
    for (size_t i = 0; i < n; i++) {
        mix = mix * UINT64_C(6364136223846793005) + UINT64_C(1442695040888963407);
        buf[i] = (unsigned char)(mix >> 33);
    }
}

/* --- one writer at a time --------------------------------------------- */

static HANDLE w_lock = INVALID_HANDLE_VALUE;

/* 0: acquired, 1: another autosort is running, -1: error. The system
 * releases the lock when the process ends, however it ends. */
static int pal_lock_acquire(const char *path)
{
    wchar_t *wpath = w_extended_path(path);
    if (wpath == NULL)
        return -1;
    w_lock = CreateFileW(wpath, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_ALWAYS,
                         FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD e = GetLastError();
    free(wpath);
    if (w_lock != INVALID_HANDLE_VALUE)
        return 0;
    if (e == ERROR_SHARING_VIOLATION)
        return 1;
    pal_map_error(e);
    return -1;
}

static void pal_lock_release(void)
{
    if (w_lock != INVALID_HANDLE_VALUE) {
        CloseHandle(w_lock);
        w_lock = INVALID_HANDLE_VALUE;
    }
}

/* --- console, environment, clock, signals ----------------------------- */

static HANDLE w_std(int which)
{
    return GetStdHandle(which == 2 ? STD_ERROR_HANDLE : STD_OUTPUT_HANDLE);
}

static int pal_isatty(int which)
{
    DWORD mode;
    return GetConsoleMode(w_std(which), &mode) != 0;
}

/* Colours need a console that understands escape sequences (Windows 10+). */
static int pal_enable_colors(void)
{
    for (int which = 1; which <= 2; which++) {
        DWORD mode;
        HANDLE h = w_std(which);
        if (GetConsoleMode(h, &mode)
            && !SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING))
            return 0;
    }
    return 1;
}

/* UTF-16 to a console, the bytes as they are to a file or a pipe. */
static int pal_std_write(int which, const char *s, size_t n)
{
    HANDLE h = w_std(which);
    DWORD mode, done;
    if (h == NULL || h == INVALID_HANDLE_VALUE)
        return -1;
    if (GetConsoleMode(h, &mode)) {
        while (n > 0) {
            wchar_t wbuf[2048];
            size_t chunk = n > 2000 ? 2000 : n;
            /* do not cut a character in two */
            while (chunk < n && chunk > 0 && ((unsigned char)s[chunk] & 0xC0) == 0x80)
                chunk--;
            if (chunk == 0)
                chunk = n > 2000 ? 2000 : n;
            int wn = MultiByteToWideChar(CP_UTF8, 0, s, (int)chunk, wbuf, 2048);
            if (wn > 0 && !WriteConsoleW(h, wbuf, (DWORD)wn, &done, NULL))
                return -1;
            s += chunk;
            n -= chunk;
        }
        return 0;
    }
    while (n > 0) {
        DWORD chunk = n > 32768u ? 32768u : (DWORD)n;
        if (!WriteFile(h, s, chunk, &done, NULL) || done == 0)
            return -1;
        s += done;
        n -= done;
    }
    return 0;
}

/* Value of an environment variable (caller frees), or NULL. */
static char *pal_getenv(const char *name)
{
    wchar_t *wname = w_from_utf8(name);
    if (wname == NULL)
        return NULL;
    char *result = NULL;
    DWORD need = GetEnvironmentVariableW(wname, NULL, 0);
    if (need > 0 && need <= W_PATH_MAX) {
        wchar_t *buf = xmalloc(size_mul((size_t)need + 1, sizeof *buf));
        DWORD got = GetEnvironmentVariableW(wname, buf, need + 1);
        if (got > 0 && got <= need)
            result = utf8_from_w(buf);
        free(buf);
    }
    free(wname);
    return result;
}

/* Seconds since 1970; *LOCAL gets the local date and time. */
/* The year and month, in local time, of a time stamp. 0 if it cannot be told. */
static int pal_local_month(int64_t sec, int64_t *year, int *month)
{
    /* Windows counts 100 ns steps from the year 1601; anything outside the
     * years 1601 to 9999 is left to the caller */
    if (sec < -11644473600LL || sec > 253402300799LL)
        return 0;
    uint64_t ticks = (uint64_t)(sec + 11644473600LL) * 10000000u;
    FILETIME ft;
    SYSTEMTIME utc, local;
    ft.dwLowDateTime = (DWORD)(ticks & 0xFFFFFFFFu);
    ft.dwHighDateTime = (DWORD)(ticks >> 32);
    if (!FileTimeToSystemTime(&ft, &utc) || !SystemTimeToTzSpecificLocalTime(NULL, &utc, &local))
        return 0;
    *year = local.wYear;
    *month = local.wMonth;
    return 1;
}

static int64_t pal_now(pal_tm *local)
{
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    if (local != NULL) {
        SYSTEMTIME st;
        GetLocalTime(&st);
        local->year = st.wYear;
        local->mon = st.wMonth;
        local->day = st.wDay;
        local->hour = st.wHour;
        local->min = st.wMinute;
        local->sec = st.wSecond;
    }
    return w_unix_time(w_filetime(ft), NULL);
}

static BOOL WINAPI w_ctrl_handler(DWORD type)
{
    g_interrupted = 1;
    if (type == CTRL_CLOSE_EVENT || type == CTRL_LOGOFF_EVENT || type == CTRL_SHUTDOWN_EVENT) {
        /* the process is killed when this returns: give the main thread
         * time to finish the current move and to close the log */
        for (int i = 0; i < 80 && !g_finished; i++)
            Sleep(50);
    }
    return TRUE;
}

static void pal_install_signals(void)
{
    SetConsoleCtrlHandler(w_ctrl_handler, TRUE);
}

static int pal_is_admin(void) { return 0; }

/* Desktop notification: not available without extra dependencies. */
static int pal_notify(const char *title, const char *text)
{
    (void)title; (void)text;
    return -1;
}

/* --- user directories, identity of the program, arguments ------------- */

static char *w_known_folder(int csidl, const char *env_fallback)
{
    wchar_t buf[MAX_PATH + 1];
    if (SHGetFolderPathW(NULL, csidl, NULL, 0, buf) == S_OK && buf[0] != L'\0')
        return utf8_from_w(buf);
    return pal_getenv(env_fallback);
}

/* Home, configuration root and state root; NULL when unknown. */
static void pal_user_dirs(char **home, char **conf_root, char **state_root)
{
    *home = w_known_folder(CSIDL_PROFILE, "USERPROFILE");
    *conf_root = w_known_folder(CSIDL_APPDATA, "APPDATA");
    *state_root = w_known_folder(CSIDL_LOCAL_APPDATA, "LOCALAPPDATA");
}

static struct { int known; uint64_t volume, index; } w_self;

static void pal_self_init(void)
{
    wchar_t *buf = xmalloc(size_mul(W_PATH_MAX + 1, sizeof *buf));
    DWORD n = GetModuleFileNameW(NULL, buf, W_PATH_MAX);
    if (n > 0 && n < W_PATH_MAX) {
        HANDLE h = CreateFileW(buf, FILE_READ_ATTRIBUTES, W_SHARE_ALL, NULL, OPEN_EXISTING, 0, NULL);
        pal_stat st;
        if (h != INVALID_HANDLE_VALUE) {
            if (w_stat_handle(h, &st)) {
                w_self.known = 1;
                w_self.volume = st.id_hi;
                w_self.index = st.id_lo;
            }
            CloseHandle(h);
        }
    }
    free(buf);
}

/* Is D/NAME this very program? */
static int pal_is_self(pal_dir *d, const char *name, const pal_stat *st)
{
    (void)d; (void)name;
    return w_self.known && st->has_id && st->id_hi == w_self.volume && st->id_lo == w_self.index;
}

/* Lower case as Windows compares file names (not only ASCII). */
static char *pal_lower_dup(const char *s)
{
    wchar_t *w = w_from_utf8(s);
    if (w == NULL)
        return ascii_lower_dup(s);
    size_t n = wcslen(w);
    char *result = NULL;
    if (n > 0 && n < INT_MAX) {
        wchar_t *lower = xmalloc(size_mul(n + 1, sizeof *lower));
        if (LCMapStringW(LOCALE_INVARIANT, LCMAP_LOWERCASE, w, (int)n, lower, (int)n) == (int)n) {
            lower[n] = L'\0';
            result = utf8_from_w(lower);
        }
        free(lower);
    }
    free(w);
    return result != NULL ? result : ascii_lower_dup(s);
}

/* The command line as UTF-8, whatever the code page of the console. */
static void pal_get_args(int *argc, char ***argv)
{
    int n = 0;
    wchar_t **wargv = CommandLineToArgvW(GetCommandLineW(), &n);
    if (wargv == NULL || n < 1)
        die("cannot read the command line");
    char **args = xcalloc((size_t)n + 1, sizeof *args);
    for (int i = 0; i < n; i++) {
        args[i] = utf8_from_w(wargv[i]);
        if (args[i] == NULL)
            die("argument %d is not valid Unicode", i);
    }
    LocalFree(wargv);
    *argc = n;
    *argv = args;
}

#endif /* PLATFORM_WINDOWS */

/* ======================================================================
 * 6. Platform abstraction layer (PAL): Linux
 *
 * A directory is an open descriptor. Every operation is relative to it and
 * resolved by the kernel "beneath" it - openat2(RESOLVE_BENEATH |
 * RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV) where the kernel has it, openat()
 * with O_NOFOLLOW on one plain component otherwise - so that no symbolic
 * link and no mount point is ever crossed. A file is moved with
 * renameat2(RENAME_NOREPLACE) only: where the kernel or the file system
 * does not offer it, the file stays where it is.
 * ==================================================================== */

#ifdef PLATFORM_LINUX

#ifndef RENAME_NOREPLACE
#  define RENAME_NOREPLACE (1 << 0)
#endif
#ifndef SYS_openat2
#  define SYS_openat2 437           /* the same number on every architecture */
#endif
#ifndef O_PATH
#  define O_PATH 010000000
#endif
#ifndef FS_IOC_GETFLAGS
#  define FS_IOC_GETFLAGS _IOR('f', 1, long)
#endif

#define L_RESOLVE_NO_XDEV       0x01u
#define L_RESOLVE_NO_MAGICLINKS 0x02u
#define L_RESOLVE_NO_SYMLINKS   0x04u
#define L_RESOLVE_BENEATH       0x08u
#define L_CASEFOLD_FLAG         0x40000000L

struct l_open_how { uint64_t flags, mode, resolve; };  /* struct open_how */

struct pal_dir {
    int      fd;
    dev_t    dev;
    ino_t    ino;
    unsigned mode;      /* permission bits                        */
    int      traits;    /* PAL_FS_*                               */
};
struct pal_file { int fd; };

static char pal_errbuf[256];
static const char *pal_errtext(void) { return pal_errbuf; }

/* Remember the text of an errno value and translate its code. */
static int pal_map_error(int e)
{
    snprintf(pal_errbuf, sizeof pal_errbuf, "%s", strerror(e));
    switch (e) {
    case ENOENT:    return PAL_ENOENT;
    case EEXIST:    return PAL_EEXIST;
    case ENOTEMPTY: return PAL_ENOTEMPTY;
    case ELOOP:     return PAL_ELINK;
    case ENOTDIR:   return PAL_ENOTDIR;
    case EXDEV:     return PAL_EXDEV;
    case EACCES:
    case EPERM:
    case EROFS:     return PAL_EACCES;
    case EBUSY:
    case ETXTBSY:   return PAL_EBUSY;
    default:        return PAL_EOTHER;
    }
}

/*
 * Open the plain component NAME of the directory DIRFD without following a
 * link and without crossing a mount point. Returns a descriptor, or -1
 * with errno set.
 */
/* The mount an open file belongs to, from /proc; -1 when it cannot be told. */
static long l_mount_id(int fd)
{
    char path[64], buf[512];
    snprintf(path, sizeof path, "/proc/self/fdinfo/%d", fd);
    int info = open(path, O_RDONLY | O_CLOEXEC | O_NOCTTY);
    if (info < 0)
        return -1;
    ssize_t n = read(info, buf, sizeof buf - 1);
    close(info);
    if (n <= 0)
        return -1;
    buf[n] = '\0';
    const char *p = strstr(buf, "mnt_id:");
    return p != NULL ? strtol(p + 7, NULL, 10) : -1;
}

/* Are two open files on the same mounted file system (not across a mount point)? */
static int l_same_mount(int a, int b)
{
    struct stat sa, sb;
    if (fstat(a, &sa) != 0 || fstat(b, &sb) != 0 || sa.st_dev != sb.st_dev)
        return 0;
    long ma = l_mount_id(a), mb = l_mount_id(b);
    return ma < 0 || mb < 0 || ma == mb;
}

static int l_open_beneath(int dirfd, const char *name, int flags)
{
    static int have_openat2 = 1;        /* decided at run time */
    flags |= O_NOFOLLOW | O_CLOEXEC;
    if ((flags & O_PATH) == 0)
        flags |= O_NOCTTY;              /* openat2 refuses it together with O_PATH */
    if (have_openat2) {
        struct l_open_how how;
        memset(&how, 0, sizeof how);
        how.flags = (uint64_t)flags;
        how.resolve = L_RESOLVE_BENEATH | L_RESOLVE_NO_SYMLINKS | L_RESOLVE_NO_MAGICLINKS
                    | L_RESOLVE_NO_XDEV;
        long fd = syscall(SYS_openat2, dirfd, name, &how, sizeof how);
        if (fd >= 0)
            return (int)fd;
        if (errno == ENOSYS)
            have_openat2 = 0;           /* kernel older than 5.6 */
        else if (errno != EPERM)        /* EPERM: forbidden by a sandbox */
            return -1;
    }
    /* older kernels: one plain component, no link followed - and the mount
     * point check that openat2 would have made is made by hand */
    int fd = openat(dirfd, name, flags);
    if (fd >= 0 && !l_same_mount(dirfd, fd)) {
        close(fd);
        errno = EXDEV;
        return -1;
    }
    return fd;
}

/* --- directories ------------------------------------------------------ */

static void pal_dir_close(pal_dir *d)
{
    if (d == NULL)
        return;
    close(d->fd);
    free(d);
}

/* Is the directory on a file system that forgets identities or ignores case? */
static int l_fs_traits(int fd)
{
    struct statfs sfs;
    long flags = 0;
    int traits = 0;
    if (fstatfs(fd, &sfs) == 0) {
        switch ((unsigned long)sfs.f_type) {
        case 0x4d44ul:          /* FAT        */
        case 0x2011BAB0ul:      /* exFAT      */
        case 0x517Bul:          /* SMB        */
        case 0xFF534D42ul:      /* CIFS       */
        case 0xFE534D42ul:      /* SMB2       */
        case 0x786f4256ul:      /* VirtualBox */
            traits = PAL_FS_VOLATILE_IDS | PAL_FS_IGNORES_CASE;
            break;
        case 0x65735546ul:      /* FUSE       */
        case 0x01021997ul:      /* 9P         */
            traits = PAL_FS_VOLATILE_IDS;
            break;
        case 0x5346544eul:      /* NTFS       */
        case 0x7366746eul:      /* NTFS3      */
        case 0x4244ul:          /* HFS        */
        case 0x482bul:          /* HFS+       */
            traits = PAL_FS_IGNORES_CASE;
            break;
        default:
            break;
        }
    }
    if (ioctl(fd, FS_IOC_GETFLAGS, &flags) == 0 && (flags & L_CASEFOLD_FLAG) != 0)
        traits |= PAL_FS_IGNORES_CASE;  /* a "casefold" directory */
    return traits;
}

static pal_dir *l_dir_wrap(int fd, int *err)
{
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISDIR(st.st_mode)) {
        *err = pal_map_error(errno != 0 ? errno : ENOTDIR);
        close(fd);
        return NULL;
    }
    pal_dir *d = xcalloc(1, sizeof *d);
    d->fd = fd;
    d->dev = st.st_dev;
    d->ino = st.st_ino;
    d->mode = (unsigned)st.st_mode & 0777u;
    d->traits = l_fs_traits(fd);
    *err = PAL_OK;
    return d;
}

/* The path the kernel knows an open descriptor by, or NULL. */
static char *l_fd_path(int fd)
{
    char link[64];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    for (size_t cap = 256; cap <= 65536; cap *= 2) {
        char *buf = xmalloc(cap);
        ssize_t n = readlink(link, buf, cap - 1);
        if (n < 0) {
            free(buf);
            return NULL;
        }
        if ((size_t)n < cap - 1) {
            buf[n] = '\0';
            return buf;
        }
        free(buf);
    }
    return NULL;
}

/*
 * Open a directory named by the user or by a log. *CANON gets its physical
 * path (links resolved). The path is taken from the open descriptor, not
 * resolved a second time, and checked to name that same directory.
 */
static pal_dir *pal_dir_open_root(const char *path, char **canon, int *err)
{
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOCTTY);
    if (fd < 0) {
        *err = pal_map_error(errno);
        return NULL;
    }
    pal_dir *d = l_dir_wrap(fd, err);
    if (d == NULL || canon == NULL)
        return d;

    char *real = l_fd_path(fd);
    if (real == NULL)
        real = realpath(path, NULL);    /* no /proc: the classic way */
    struct stat st;
    if (real == NULL || real[0] != '/' || stat(real, &st) != 0
        || st.st_dev != d->dev || st.st_ino != d->ino) {
        free(real);
        pal_dir_close(d);
        snprintf(pal_errbuf, sizeof pal_errbuf, "its path cannot be resolved");
        *err = PAL_EOTHER;
        return NULL;
    }
    *canon = real;
    return d;
}

/* Open the sub-directory NAME of PARENT; a link or a mount point is refused. */
static pal_dir *pal_dir_open_child(pal_dir *parent, const char *name, int *err)
{
    if (!name_is_plain(name)) {
        *err = PAL_EINVAL;
        return NULL;
    }
    int fd = l_open_beneath(parent->fd, name, O_RDONLY | O_DIRECTORY);
    if (fd < 0) {
        int e = errno;
        *err = pal_map_error(e);
        if (e == ELOOP || e == ENOTDIR) {
            /* tell a link from an ordinary non-directory */
            struct stat st;
            if (fstatat(parent->fd, name, &st, AT_SYMLINK_NOFOLLOW) == 0)
                *err = S_ISLNK(st.st_mode) ? PAL_ELINK : PAL_ENOTDIR;
        }
        return NULL;
    }
    return l_dir_wrap(fd, err);
}

/* Names of all entries. *BAD is unused on Linux: every name is usable. */
static int pal_dir_list(pal_dir *d, strlist *out, unsigned long *bad)
{
    (void)bad;
    /* a second descriptor: closedir() must not close the pinned one */
    int fd = openat(d->fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOCTTY);
    if (fd < 0)
        return pal_map_error(errno);
    DIR *dp = fdopendir(fd);
    if (dp == NULL) {
        int e = errno;
        close(fd);
        return pal_map_error(e);
    }
    int rc = PAL_OK;
    for (;;) {
        errno = 0;
        struct dirent *ent = readdir(dp);
        if (ent == NULL) {
            if (errno != 0)
                rc = pal_map_error(errno);
            break;
        }
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
            continue;
        if (out->count >= MAX_DIR_ENTRIES) {
            snprintf(pal_errbuf, sizeof pal_errbuf, "too many entries");
            rc = PAL_EOTHER;
            break;
        }
        sl_push(out, xstrdup(ent->d_name));
    }
    closedir(dp);
    return rc;
}

static void l_fill_stat(const struct stat *in, pal_stat *st)
{
    memset(st, 0, sizeof *st);
    if (S_ISREG(in->st_mode))
        st->type = PAL_T_FILE;
    else if (S_ISDIR(in->st_mode))
        st->type = PAL_T_DIR;
    else if (S_ISLNK(in->st_mode))
        st->type = PAL_T_LINK;
    else
        st->type = PAL_T_OTHER;
    st->size = in->st_size > 0 ? (uint64_t)in->st_size : 0;
    st->mtime_sec = (int64_t)in->st_mtim.tv_sec;
    st->mtime_nsec = (uint32_t)in->st_mtim.tv_nsec;
    st->ctime_sec = (int64_t)in->st_ctim.tv_sec;
    st->ctime_nsec = (uint32_t)in->st_ctim.tv_nsec;
    st->id_hi = (uint64_t)in->st_dev;
    st->id_lo = (uint64_t)in->st_ino;
    st->has_id = 1;
    st->nlink = (unsigned long)in->st_nlink;
}

/* lstat() relative to D: a link is reported as a link, never followed. */
static int pal_stat_child(pal_dir *d, const char *name, pal_stat *st)
{
    struct stat s;
    memset(st, 0, sizeof *st);
    if (!name_is_plain(name))
        return PAL_EINVAL;
    if (fstatat(d->fd, name, &s, AT_SYMLINK_NOFOLLOW) != 0)
        return pal_map_error(errno);
    l_fill_stat(&s, st);
    return PAL_OK;
}

/* Create the folder NAME: for the owner only, or with the access of the
 * directory being sorted (LIKE). The umask can only restrict it further. */
static int pal_mkdir_child(pal_dir *d, const char *name, const pal_dir *like)
{
    if (!name_is_plain(name))
        return PAL_EINVAL;
    mode_t mode = like != NULL ? (mode_t)(like->mode & 0777u) : (mode_t)0700;
    return mkdirat(d->fd, name, mode) == 0 ? PAL_OK : pal_map_error(errno);
}

static int l_same_file(const struct stat *a, const pal_stat *b)
{
    return S_ISREG(a->st_mode) && b->has_id
        && (uint64_t)a->st_dev == b->id_hi && (uint64_t)a->st_ino == b->id_lo
        && (uint64_t)a->st_size == b->size
        && (int64_t)a->st_mtim.tv_sec == b->mtime_sec
        && (uint32_t)a->st_mtim.tv_nsec == b->mtime_nsec
        && (int64_t)a->st_ctim.tv_sec == b->ctime_sec       /* untouched since it was examined */
        && (uint32_t)a->st_ctim.tv_nsec == b->ctime_nsec;
}

/*
 * Move SD/SNAME to DD/DNAME: atomically, only if DNAME is free, and only
 * if SNAME still is the file EXPECT (the one that was examined).
 *
 *   1. The file is pinned (O_PATH): its identity cannot be given to another
 *      file while this function runs, and it is compared with EXPECT.
 *   2. renameat2(RENAME_NOREPLACE): one system call; the kernel refuses to
 *      replace an existing name. There is no fallback: a method that could
 *      overwrite or delete is never used.
 *   3. What arrived under the new name must be the pinned file. If another
 *      file had been put under the old name at the last moment, it is taken
 *      back to where it was and PAL_ECHANGED is returned.
 *
 * *AFTER gets the state of the file at its new place.
 */
static int pal_move_noreplace(pal_dir *sd, const char *sname, pal_dir *dd, const char *dname,
                              const pal_stat *expect, pal_stat *after)
{
    struct stat pinned, arrived;
    if (!name_is_plain(sname) || !name_is_plain(dname))
        return PAL_EINVAL;
    int pin = l_open_beneath(sd->fd, sname, O_PATH);
    if (pin < 0)
        return pal_map_error(errno);
    if (fstat(pin, &pinned) != 0 || !l_same_file(&pinned, expect)) {
        close(pin);
        return PAL_ECHANGED;
    }
    /* a read lease for the time of the rename: it is refused while a program
     * has the file open for writing, and makes one that tries to wait */
    int lease = l_open_beneath(sd->fd, sname, O_RDONLY | O_NONBLOCK);
    if (lease < 0) {
        close(pin);
        return PAL_EBUSY;               /* no lease, no proof that nobody writes to it */
    } else {
        struct stat ls;
        if (fstat(lease, &ls) != 0 || ls.st_dev != pinned.st_dev || ls.st_ino != pinned.st_ino) {
            close(lease);
            close(pin);
            return PAL_ECHANGED;
        }
        if (fcntl(lease, F_SETLEASE, F_RDLCK) != 0) {
            close(lease);
            close(pin);
            return PAL_EBUSY;           /* in use, or its state cannot be told */
        }
    }
    if (syscall(SYS_renameat2, sd->fd, sname, dd->fd, dname, RENAME_NOREPLACE) != 0) {
        int e = errno;
        close(lease);
        close(pin);
        if (e == ENOSYS || e == EINVAL) {
            snprintf(pal_errbuf, sizeof pal_errbuf,
                     "this file system cannot move a file without the risk of overwriting");
            return PAL_ENOTSUP;
        }
        return pal_map_error(e);
    }
    int rc = PAL_OK;
    if (fstatat(dd->fd, dname, &arrived, AT_SYMLINK_NOFOLLOW) != 0) {
        rc = PAL_ESTRAY;                /* gone again: nothing to take back */
    } else if (arrived.st_dev != pinned.st_dev || arrived.st_ino != pinned.st_ino) {
        /* a stranger was moved: this rename is taken back at once */
        rc = syscall(SYS_renameat2, dd->fd, dname, sd->fd, sname, RENAME_NOREPLACE) == 0
                 ? PAL_ECHANGED : PAL_ESTRAY;
    } else if (fstat(pin, &pinned) == 0) {
        l_fill_stat(&pinned, after);    /* the same file, at its new place */
    } else {
        l_fill_stat(&arrived, after);
    }
    close(lease);                       /* gives the lease back */
    close(pin);
    return rc;
}

static int pal_dir_writable(pal_dir *d)
{
    return faccessat(d->fd, ".", W_OK | X_OK, AT_EACCESS) == 0;
}

static int pal_dir_same_fs(const pal_dir *a, const pal_dir *b) { return a->dev == b->dev; }
static int pal_dir_same(const pal_dir *a, const pal_dir *b)
{
    return a->dev == b->dev && a->ino == b->ino;
}
static int pal_dir_traits(const pal_dir *d) { return d->traits; }

/* Bits of access that group and others have to the directory. */
static void l_perm_from(const struct stat *st, pal_perm *p)
{
    p->other_x = (st->st_mode & S_IXOTH) != 0;
    p->other_r = (st->st_mode & S_IROTH) != 0;
    p->group_x = (st->st_mode & S_IXGRP) != 0;
    p->group_r = (st->st_mode & S_IRGRP) != 0;
    p->uid = (unsigned long)st->st_uid;
    p->gid = (unsigned long)st->st_gid;
}

/* Who may pass through, and list, the directory. */
static void pal_dir_perm(const pal_dir *d, pal_perm *p)
{
    struct stat st;
    memset(p, 0, sizeof *p);
    p->applies = 1;
    p->acl = 1;                         /* until proven otherwise: unknown rules */
    if (fstat(d->fd, &st) != 0)
        return;                         /* asked every time: permissions can change */
    l_perm_from(&st, p);
    p->acl = fgetxattr(d->fd, "system.posix_acl_access", NULL, 0) > 0;
}

/*
 * The same for the directory PATH, which is not kept open. RAW gets a line
 * that changes whenever the permissions, the owner, the group or the access
 * control list of the directory change.
 */
static void pal_path_perm(const char *path, pal_perm *p, sbuf *raw)
{
    struct stat st;
    unsigned char acl[1024];
    memset(p, 0, sizeof *p);
    p->applies = 1;
    p->acl = 1;
    if (stat(path, &st) != 0) {
        sb_addf(raw, "?%d;", errno);
        return;
    }
    l_perm_from(&st, p);
    ssize_t n = getxattr(path, "system.posix_acl_access", acl, sizeof acl);
    p->acl = n > 0 || (n < 0 && errno != ENODATA && errno != ENOTSUP);
    sb_addf(raw, "%o:%lu:%lu:", (unsigned)st.st_mode & 07777u, (unsigned long)st.st_uid, (unsigned long)st.st_gid);
    for (ssize_t i = 0; i < n; i++)
        sb_addf(raw, "%02x", acl[i]);
    sb_addf(raw, "%s;", n < 0 && p->acl ? "!" : "");
}

static unsigned long pal_user_id(void) { return (unsigned long)geteuid(); }

/* Does PATH still lead to this very directory? */
static int pal_dir_at_path(const pal_dir *d, const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 && st.st_dev == d->dev && st.st_ino == d->ino;
}

/*
 * Identities as they are written to a log. A device number may change from
 * one boot to the next, so only the inode number is recorded: everything a
 * transaction touches is on the file system of its directory.
 */
static void pal_dir_log_id(const pal_dir *d, uint64_t *hi, uint64_t *lo)
{
    *hi = 0;
    *lo = (uint64_t)d->ino;
}

static void pal_stat_log_id(const pal_stat *st, uint64_t *hi, uint64_t *lo)
{
    *hi = 0;
    *lo = st->id_lo;
}

/* Is the entry on the file system of ROOT? */
static int pal_stat_on_fs(const pal_stat *st, const pal_dir *root)
{
    return st->has_id && st->id_hi == (uint64_t)root->dev;
}

static int l_sync_fd(int fd)
{
    for (;;) {
        if (fsync(fd) == 0)
            return 0;
        if (errno == EINTR)
            continue;
        if (errno == EINVAL || errno == ENOTSUP || errno == ENOSYS) {
            pal_sync_unproven = 1;      /* never reported as flushed */
            if (cfg.durable != DURABLE_STRICT)
                return 0;
            snprintf(pal_errbuf, sizeof pal_errbuf, "this file system cannot flush to the disk");
            return -1;                  /* strict: not proven is not done */
        }
        pal_map_error(errno);
        return -1;
    }
}

/* Make the renames done in this directory survive a power failure. 0 or -1. */
static int pal_dir_sync(pal_dir *d)
{
    return l_sync_fd(d->fd);
}

/*
 * One autosort at a time per directory, whatever its configuration: an
 * advisory lock on the directory itself, released by the kernel when the
 * process ends. 0: acquired, 1: held by another process, -1: cannot lock.
 */
static int pal_dir_lock(pal_dir *d)
{
    if (flock(d->fd, LOCK_EX | LOCK_NB) == 0)
        return 0;
    if (errno == EWOULDBLOCK)
        return 1;
    pal_map_error(errno);
    return -1;
}

/*
 * Is the file open for writing in another program? A read lease is only
 * granted by the kernel when nobody has the file open for writing; it is
 * given back at once. 0 also when this cannot be told (not the owner, a
 * file system without leases).
 */
static int pal_file_in_use(pal_dir *d, const char *name)
{
    if (!name_is_plain(name))
        return 2;
    int fd = l_open_beneath(d->fd, name, O_RDONLY | O_NONBLOCK);
    if (fd < 0)
        return 2;                       /* cannot be opened: cannot be told */
    int state = 2;
    if (fcntl(fd, F_SETLEASE, F_RDLCK) == 0) {
        (void)fcntl(fd, F_SETLEASE, F_UNLCK);
        state = 0;
    } else if (errno == EAGAIN) {
        state = 1;
    }
    close(fd);
    return state;
}

/* --- files ------------------------------------------------------------ */

/* MAX_LINKS: 1 for a file that is written to (it must have one name only). */
static pal_file *l_file_wrap(int fd, nlink_t max_links, int *err)
{
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || (max_links != 0 && st.st_nlink > max_links)) {
        close(fd);
        snprintf(pal_errbuf, sizeof pal_errbuf, "not a regular file with a single name");
        *err = PAL_EINVAL;
        return NULL;
    }
    pal_file *f = xmalloc(sizeof *f);
    f->fd = fd;
    *err = PAL_OK;
    return f;
}

/* Open the regular file NAME of D for reading; links are refused.
 * O_NONBLOCK: a FIFO put in its place must not block the program. */
static pal_file *pal_dir_open_file(pal_dir *d, const char *name, int *err)
{
    if (!name_is_plain(name)) {
        *err = PAL_EINVAL;
        return NULL;
    }
    int fd = l_open_beneath(d->fd, name, O_RDONLY | O_NONBLOCK);
    if (fd < 0) {
        *err = pal_map_error(errno);
        return NULL;
    }
    return l_file_wrap(fd, 0, err);
}

/*
 * Open a file of the configuration or of the history by its path. A file
 * that is written to is either new (created exclusively) or an existing
 * regular file with a single name, opened for appending; no link is
 * followed and nothing is ever truncated.
 */
static pal_file *pal_file_open(const char *path, int mode, int *err)
{
    int flags = O_CLOEXEC | O_NOCTTY;
    switch (mode) {
    case PAL_F_READ:        flags |= O_RDONLY | O_NONBLOCK; break;
    case PAL_F_CREATE_EXCL: flags |= O_WRONLY | O_APPEND | O_CREAT | O_EXCL | O_NOFOLLOW; break;
    default:                flags |= O_WRONLY | O_APPEND | O_NOFOLLOW; break;   /* PAL_F_APPEND */
    }
    int fd = open(path, flags, 0600);
    if (fd < 0) {
        *err = pal_map_error(errno);
        return NULL;
    }
    return l_file_wrap(fd, mode == PAL_F_READ ? 0 : 1, err);
}

/* Bytes read (0 at the end of the file), or -1. */
static int pal_file_read(pal_file *f, void *buf, size_t n)
{
    for (;;) {
        ssize_t got = read(f->fd, buf, n > IO_CHUNK ? IO_CHUNK : n);
        if (got >= 0)
            return (int)got;
        if (errno != EINTR) {
            pal_map_error(errno);
            return -1;
        }
    }
}

/* Writes everything, or fails. */
static int pal_file_write(pal_file *f, const void *buf, size_t n)
{
    const char *p = buf;
    while (n > 0) {
        ssize_t put = write(f->fd, p, n);
        if (put < 0) {
            if (errno == EINTR)
                continue;
            pal_map_error(errno);
            return -1;
        }
        p += put;
        n -= (size_t)put;
    }
    return 0;
}

/* Flush the file to the disk. 0 or -1. */
static int pal_file_sync(pal_file *f)
{
    for (;;) {
        if (fdatasync(f->fd) == 0)
            return 0;
        if (errno == EINTR)
            continue;
        if (errno == EINVAL || errno == ENOTSUP || errno == ENOSYS)
            return l_sync_fd(f->fd);    /* the other way to flush, or "cannot" */
        pal_map_error(errno);
        return -1;
    }
}

static void pal_file_close(pal_file *f)
{
    if (f == NULL)
        return;
    close(f->fd);
    free(f);
}

/* --- paths of the configuration and state directories ----------------- */

/*
 * What is at PATH? PAL_OK with *TYPE (PAL_T_NONE when nothing is there;
 * a link is followed: configuration files may be links). Any other failure
 * - no permission, an I/O error - is returned as such: "cannot be read" must
 * never be taken for "does not exist".
 */
static int pal_path_probe(const char *path, int *type)
{
    struct stat st;
    pal_stat ps;
    *type = PAL_T_NONE;
    if (stat(path, &st) != 0) {
        if (errno == ENOENT) {
            /* nothing there - or a link that leads nowhere */
            if (lstat(path, &st) == 0)
                *type = PAL_T_LINK;
            else if (errno != ENOENT)
                return pal_map_error(errno);
            return PAL_OK;
        }
        return pal_map_error(errno);
    }
    l_fill_stat(&st, &ps);
    *type = ps.type;
    return PAL_OK;
}

static int pal_path_is_link(const char *path)
{
    struct stat st;
    return lstat(path, &st) == 0 && S_ISLNK(st.st_mode);
}

/*
 * Why a file or directory of autosort must not be relied on, or NULL: its
 * content decides which files are moved, so nobody else may be able to
 * change it. STRICT (the history): not even the group.
 */
/* The N-th field (from 0) of a line of /etc/passwd or /etc/group; "" if absent. */
static const char *l_field(char *line, int n)
{
    char *p = line;
    while (n-- > 0 && p != NULL) {
        p = strchr(p, ':');
        if (p != NULL)
            p++;
    }
    if (p == NULL)
        return "";
    p[strcspn(p, ":\n")] = '\0';
    return p;
}

/*
 * Is GID the private group of the user: his own primary group, with nobody
 * else in it? Many systems give every user such a group and a umask that
 * leaves his files writable by it. Only the local user database is
 * consulted; what cannot be proven is not assumed.
 */
static int l_private_group(gid_t gid)
{
    char line[4096], copy[4096], me[256] = "";
    int others = 0, found = 0;
    uint64_t v;
    if (gid != getegid())
        return 0;
    FILE *f = fopen("/etc/passwd", "re");
    if (f == NULL)
        return 0;
    while (fgets(line, sizeof line, f) != NULL) {
        if (strchr(line, '\n') == NULL) {
            others = 1;                 /* a line too long to be understood */
            break;
        }
        memcpy(copy, line, sizeof copy);
        int is_me = parse_u64(l_field(copy, 2), 10, &v) && v == (uint64_t)geteuid();
        memcpy(copy, line, sizeof copy);
        int in_group = parse_u64(l_field(copy, 3), 10, &v) && v == (uint64_t)gid;
        if (is_me && me[0] == '\0')
            snprintf(me, sizeof me, "%.200s", l_field(line, 0));
        else if (in_group && !is_me)
            others = 1;
    }
    fclose(f);
    if (others || me[0] == '\0' || (f = fopen("/etc/group", "re")) == NULL)
        return 0;
    while (fgets(line, sizeof line, f) != NULL && !others) {
        if (strchr(line, '\n') == NULL) {
            others = 1;
            break;
        }
        memcpy(copy, line, sizeof copy);
        if (!parse_u64(l_field(copy, 2), 10, &v) || v != (uint64_t)gid)
            continue;
        found = 1;
        for (const char *m = l_field(line, 3); *m != '\0';) {      /* its other members */
            size_t n = strcspn(m, ",");
            if (n != strlen(me) || memcmp(m, me, n) != 0)
                others = 1;
            m += n + (m[n] == ',' ? 1u : 0u);
        }
    }
    fclose(f);
    return found && !others;
}

/*
 * Does the access control list of PATH let anybody else write to it? The
 * list is read as the kernel stores it: a 4-byte version, then entries of
 * tag (2 bytes), permissions (2) and ID (4), little-endian. A named user
 * other than the user himself, or any named group, with write permission
 * (as far as the mask allows) is a reason; so is a list that cannot be read.
 */
static const char *l_acl_grants_write(const char *path)
{
    enum { TAG_USER = 2, TAG_GROUP = 8, TAG_MASK = 0x10, PERM_WRITE = 2 };
    unsigned char acl[4096];
    ssize_t n = getxattr(path, "system.posix_acl_access", acl, sizeof acl);
    if (n < 0)
        return errno == ENODATA || errno == ENOTSUP ? NULL : "its access control list cannot be read";
    if (n < 4 || (n - 4) % 8 != 0)
        return n == 0 ? NULL : "its access control list cannot be understood";
    int named_write = 0, mask_write = 1;
    for (ssize_t i = 4; i + 8 <= n; i += 8) {
        unsigned tag = (unsigned)acl[i] | ((unsigned)acl[i + 1] << 8);
        unsigned perm = (unsigned)acl[i + 2] | ((unsigned)acl[i + 3] << 8);
        uint32_t id = (uint32_t)acl[i + 4] | ((uint32_t)acl[i + 5] << 8) | ((uint32_t)acl[i + 6] << 16)
                    | ((uint32_t)acl[i + 7] << 24);
        if (tag == TAG_MASK)
            mask_write = (perm & PERM_WRITE) != 0;
        else if ((perm & PERM_WRITE) != 0
                 && (tag == TAG_GROUP || (tag == TAG_USER && id != (uint32_t)geteuid() && id != 0)))
            named_write = 1;
    }
    return named_write && mask_write ? "its access control list lets other users modify it" : NULL;
}

static const char *pal_path_untrusted(const char *path, int strict)
{
    struct stat st;
    if (stat(path, &st) != 0)
        return NULL;                    /* absent or unreadable: handled by the caller */
    if (st.st_uid != geteuid() && st.st_uid != 0)
        return "it belongs to another user";
    if ((st.st_mode & S_IWOTH) != 0)
        return "every user of this computer can modify it";
    if (strict && (st.st_mode & S_IWGRP) != 0 && !l_private_group(st.st_gid))
        return "other users (its group) can modify it";
    return l_acl_grants_write(path);
}

/* Flush the directory that holds PATH. 0 or -1. */
static int pal_sync_parent(const char *path)
{
    const char *slash = strrchr(path, '/');
    if (slash == NULL)
        return 0;
    char *dir = (slash == path) ? xstrdup("/") : xstrndup(path, (size_t)(slash - path));
    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    free(dir);
    if (fd < 0) {
        pal_map_error(errno);
        return -1;
    }
    int rc = l_sync_fd(fd);
    close(fd);
    return rc;
}

/* Atomically put FROM in the place of TO. 0: done; -1: not done. */
static int pal_path_replace(const char *from, const char *to)
{
    if (rename(from, to) != 0) {
        pal_map_error(errno);
        return -1;
    }
    return 0;
}

static int pal_path_remove(const char *path)
{
    if (unlink(path) != 0) {
        pal_map_error(errno);
        return -1;
    }
    return 0;
}

/* Create PATH and its missing parents, readable by the owner only. */
static int pal_mkdir_private(const char *path)
{
    if (path[0] != '/')
        return -1;
    char *copy = xstrdup(path);
    for (char *p = copy + 1;; p++) {
        char c = *p;
        if (c == '/' || c == '\0') {
            *p = '\0';
            if (mkdir(copy, 0700) != 0 && errno != EEXIST) {
                pal_map_error(errno);
                free(copy);
                return -1;
            }
            *p = c;
        }
        if (c == '\0')
            break;
    }
    struct stat st;
    int ok = stat(copy, &st) == 0 && S_ISDIR(st.st_mode);
    free(copy);
    return ok ? 0 : -1;
}

/* Unpredictable bytes, for the names of temporary files. */
static void pal_random_bytes(unsigned char *buf, size_t n)
{
    size_t got = 0;
#ifdef SYS_getrandom
    while (got < n) {
        long r = syscall(SYS_getrandom, buf + got, n - got, 0);
        if (r <= 0)
            break;
        got += (size_t)r;
    }
#endif
    if (got < n) {
        int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd >= 0) {
            ssize_t r = read(fd, buf + got, n - got);
            if (r > 0)
                got += (size_t)r;
            close(fd);
        }
    }
    /* last resort; the file is created exclusively in any case */
    static uint64_t counter;
    uint64_t mix = (uint64_t)time(NULL) ^ ((uint64_t)getpid() << 32) ^ ++counter;
    for (; got < n; got++) {
        mix = mix * UINT64_C(6364136223846793005) + UINT64_C(1442695040888963407);
        buf[got] = (unsigned char)(mix >> 33);
    }
}

/* --- one writer at a time --------------------------------------------- */

static int l_lock_fd = -1;

/* 0: acquired, 1: another autosort is running, -1: error. The kernel
 * releases the lock when the process ends, however it ends. */
static int pal_lock_acquire(const char *path)
{
    int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NOCTTY, 0600);
    if (fd < 0) {
        pal_map_error(errno);
        return -1;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        int e = errno;
        close(fd);
        if (e == EWOULDBLOCK)
            return 1;
        pal_map_error(e);
        return -1;
    }
    l_lock_fd = fd;
    return 0;
}

static void pal_lock_release(void)
{
    if (l_lock_fd >= 0) {
        close(l_lock_fd);
        l_lock_fd = -1;
    }
}

/* --- console, environment, clock, signals ----------------------------- */

static int pal_isatty(int which) { return isatty(which == 2 ? 2 : 1); }
static int pal_enable_colors(void) { return 1; }

static int pal_std_write(int which, const char *s, size_t n)
{
    int fd = which == 2 ? 2 : 1;
    while (n > 0) {
        ssize_t put = write(fd, s, n);
        if (put < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        s += put;
        n -= (size_t)put;
    }
    return 0;
}

/* Value of an environment variable (caller frees), or NULL. */
static char *pal_getenv(const char *name)
{
    const char *v = getenv(name);
    return v != NULL ? xstrdup(v) : NULL;
}

/* Seconds since 1970; *LOCAL gets the local date and time. */
/* The year and month, in local time, of a time stamp. 0 if it cannot be told. */
static int pal_local_month(int64_t sec, int64_t *year, int *month)
{
    static int zone_known;
    time_t t = (time_t)sec;
    struct tm tmv;
    if (!zone_known) {
        tzset();                        /* localtime_r need not read the time zone itself */
        zone_known = 1;
    }
    if ((int64_t)t != sec || localtime_r(&t, &tmv) == NULL)
        return 0;                       /* beyond what this system's clock can express */
    *year = (int64_t)tmv.tm_year + 1900;
    *month = tmv.tm_mon + 1;
    return 1;
}

static int64_t pal_now(pal_tm *local)
{
    time_t t = time(NULL);
    if (local != NULL) {
        struct tm tmv;
        memset(local, 0, sizeof *local);
        if (localtime_r(&t, &tmv) != NULL) {
            local->year = tmv.tm_year + 1900;
            local->mon = tmv.tm_mon + 1;
            local->day = tmv.tm_mday;
            local->hour = tmv.tm_hour;
            local->min = tmv.tm_min;
            local->sec = tmv.tm_sec;
        }
    }
    return (int64_t)t;
}

static void l_on_signal(int sig)
{
    (void)sig;
    g_interrupted = 1;      /* the current move is finished, then the run stops */
}

static void pal_install_signals(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sigemptyset(&sa.sa_mask);
    sa.sa_handler = l_on_signal;
    sa.sa_flags = SA_RESTART;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
    sa.sa_handler = SIG_IGN;        /* a closed pipe is a write error, not a kill */
    sigaction(SIGPIPE, &sa, NULL);
    sigaction(SIGIO, &sa, NULL);    /* a lease being broken is not a kill either */
}

static int pal_is_admin(void) { return geteuid() == 0; }

/*
 * Desktop notification through notify-send, when it is installed. The
 * program is started directly - no shell is involved - with a fixed
 * argument list. 0: sent, -1: not available.
 */
static int pal_notify(const char *title, const char *text)
{
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        int null_fd = open("/dev/null", O_RDWR);
        if (null_fd >= 0) {
            dup2(null_fd, 0);
            dup2(null_fd, 1);
            dup2(null_fd, 2);
        }
        execlp("notify-send", "notify-send", "--", title, text, (char *)NULL);
        _exit(127);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR)
            return -1;
    }
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

/* --- user directories, identity of the program, arguments ------------- */

static char *l_abs_env(const char *name)
{
    const char *v = getenv(name);
    return (v != NULL && v[0] == '/') ? xstrdup(v) : NULL;
}

/* Home, configuration root and state root (XDG); NULL when unknown. */
static void pal_user_dirs(char **home, char **conf_root, char **state_root)
{
    *home = l_abs_env("HOME");
    *conf_root = l_abs_env("XDG_CONFIG_HOME");
    *state_root = l_abs_env("XDG_STATE_HOME");
    if (*home != NULL) {
        if (*conf_root == NULL)
            *conf_root = path_join(*home, ".config");
        if (*state_root == NULL) {
            char *local = path_join(*home, ".local");
            *state_root = path_join(local, "state");
            free(local);
        }
    }
}

static struct { int known; dev_t dev; ino_t ino; } l_self;

static void pal_self_init(void)
{
    struct stat st;
    if (stat("/proc/self/exe", &st) == 0) {
        l_self.known = 1;
        l_self.dev = st.st_dev;
        l_self.ino = st.st_ino;
    }
}

/* Is D/NAME this very program? */
static int pal_is_self(pal_dir *d, const char *name, const pal_stat *st)
{
    (void)d; (void)name;
    return l_self.known && st->id_hi == (uint64_t)l_self.dev && st->id_lo == (uint64_t)l_self.ino;
}

/* Names are compared byte by byte on Linux: only ASCII letters are folded. */
static char *pal_lower_dup(const char *s) { return ascii_lower_dup(s); }

static void pal_get_args(int *argc, char ***argv) { (void)argc; (void)argv; }

#endif /* PLATFORM_LINUX */

/* ======================================================================
 * 7. Output and messages
 * ==================================================================== */

static sbuf g_out;              /* standard output not written yet */
static int  g_out_tty = -1;
static int  g_out_broken;       /* standard output was closed (a pipe) */

static void out_flush(void)
{
    if (g_out.len > 0 && !g_out_broken
        && pal_std_write(1, g_out.data, g_out.len) != 0) {
        g_out_broken = 1;
        g_interrupted = 1;      /* nobody is listening: stop cleanly */
    }
    sb_reset(&g_out);
}

static void out_write(const char *s, size_t n)
{
    if (g_out_tty < 0)
        g_out_tty = pal_isatty(1);
    sb_add(&g_out, s, n);
    if (g_out_tty || g_out.len >= 16384)
        out_flush();
}

static void err_write(const char *s, size_t n)
{
    out_flush();                /* keep both streams in order */
    (void)pal_std_write(2, s, n);
}

/* printf to standard output. */
static void outf(const char *fmt, ...) PRINTF_LIKE(1, 2);
static void outf(const char *fmt, ...)
{
    sbuf b = { 0 };
    va_list ap;
    va_start(ap, fmt);
    sb_vaddf(&b, fmt, ap);
    va_end(ap);
    out_write(sb_str(&b), b.len);
    sb_free(&b);
}

/* One line on standard output, unless -q was given. */
static void say(const char *fmt, ...) PRINTF_LIKE(1, 2);
static void say(const char *fmt, ...)
{
    if (opt.quiet)
        return;
    sbuf b = { 0 };
    va_list ap;
    va_start(ap, fmt);
    sb_vaddf(&b, fmt, ap);
    va_end(ap);
    sb_addc(&b, '\n');
    out_write(sb_str(&b), b.len);
    sb_free(&b);
}

static void tagged_line(int to_stderr, const char *color, const char *tag, const char *fmt, va_list ap)
{
    sbuf b = { 0 };
    sb_addf(&b, "  %s%-9s%s ", color, tag, C_OFF);
    sb_vaddf(&b, fmt, ap);
    sb_addc(&b, '\n');
    if (to_stderr)
        err_write(sb_str(&b), b.len);
    else
        out_write(sb_str(&b), b.len);
    sb_free(&b);
}

/* "  sorted    a.pdf -> ..." : what happened to one file. */
static void line(const char *color, const char *tag, const char *fmt, ...) PRINTF_LIKE(3, 4);
static void line(const char *color, const char *tag, const char *fmt, ...)
{
    if (opt.quiet)
        return;
    va_list ap;
    va_start(ap, fmt);
    tagged_line(0, color, tag, fmt, ap);
    va_end(ap);
}

/* The same, shown with -V only. */
static void vline(const char *tag, const char *fmt, ...) PRINTF_LIKE(2, 3);
static void vline(const char *tag, const char *fmt, ...)
{
    if (!opt.verbose)
        return;
    va_list ap;
    va_start(ap, fmt);
    tagged_line(0, "", tag, fmt, ap);
    va_end(ap);
}

static void message(const char *kind, const char *fmt, va_list ap)
{
    sbuf b = { 0 };
    sb_addf(&b, "%s: %s", PROG, kind);
    sb_vaddf(&b, fmt, ap);
    sb_addc(&b, '\n');
    err_write(sb_str(&b), b.len);
    sb_free(&b);
}

static void warn(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    message("warning: ", fmt, ap);
    va_end(ap);
}

static void die(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    message("error: ", fmt, ap);
    va_end(ap);
    exit(1);
}

static void usage_die(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    message("error: ", fmt, ap);
    va_end(ap);
    static const char hint[] = "Try '" PROG " -h' for more information.\n";
    err_write(hint, sizeof hint - 1);
    exit(2);
}

/* A file that could not be handled; counted, the run goes on. */
static void fail(const char *name, const char *fmt, ...) PRINTF_LIKE(2, 3);
static void fail(const char *name, const char *fmt, ...)
{
    sbuf b = { 0 };
    va_list ap;
    cnt.errors++;
    sb_addf(&b, "  %s%-9s%s %s (", C_ERR, "FAILED", C_OFF, name);
    va_start(ap, fmt);
    sb_vaddf(&b, fmt, ap);
    va_end(ap);
    sb_adds(&b, ")\n");
    err_write(sb_str(&b), b.len);
    sb_free(&b);
}

static void init_colors(void)
{
    if (cfg.color == 2)
        return;
    if (cfg.color == 0) {
        if (!pal_isatty(1) || !pal_isatty(2))
            return;
        char *no_color = pal_getenv("NO_COLOR");
        int off = no_color != NULL && no_color[0] != '\0';
        free(no_color);
#ifdef PLATFORM_LINUX
        char *term = pal_getenv("TERM");
        if (term == NULL || term[0] == '\0' || strcmp(term, "dumb") == 0)
            off = 1;
        free(term);
#endif
        if (off)
            return;
    }
    if (!pal_enable_colors())
        return;
    C_OK = "\033[32m";
    C_WARN = "\033[33m";
    C_SKIP = "\033[36m";
    C_ERR = "\033[31m";
    C_BOLD = "\033[1m";
    C_OFF = "\033[0m";
}

/* Text of a platform result code, for messages. */
static const char *pal_strerror(int code)
{
    switch (code) {
    case PAL_ENOENT:    return "no such file or directory";
    case PAL_EEXIST:    return "the name is already taken";
    case PAL_ELINK:     return "it is a symbolic link";
    case PAL_ENOTDIR:   return "not a directory";
    case PAL_EXDEV:     return "it is on another file system";
    case PAL_EBUSY:     return "it is in use by another program";
    case PAL_ENOTEMPTY: return "directory not empty";
    case PAL_EINVAL:    return "invalid name";
    case PAL_ECHANGED:  return "it was replaced or changed while it was being moved";
    case PAL_ESTRAY:    return "another file took its place and could not be put back";
    default:            return pal_errtext();   /* the system's own words */
    }
}

static void human_size(uint64_t bytes, char *out, size_t out_size)
{
    static const char *const units[] = { "B", "KB", "MB", "GB", "TB" };
    double n = (double)bytes;
    int i = 0;
    while (n >= 1024.0 && i < 4) {
        n /= 1024.0;
        i++;
    }
    if (i == 0)
        snprintf(out, out_size, "%u B", (unsigned)bytes);
    else
        snprintf(out, out_size, "%.1f %s", n, units[i]);
}

/* ======================================================================
 * 8. Line reader
 * ==================================================================== */

typedef struct {
    pal_file *f;
    char     *buf;
    size_t    len, pos;
    sbuf      line;
    int       eof;
    int       error;    /* read error, overlong line or NUL byte: damaged */
    int       terminated; /* the line returned last ended with a line feed */
    int       lenient;  /* return a damaged line (bad == 1) instead of failing */
    int       bad;      /* the line returned last was too long or held NUL bytes */
} linereader;

static void lr_init(linereader *r, pal_file *f)
{
    memset(r, 0, sizeof *r);
    r->f = f;
    r->buf = xmalloc(IO_CHUNK);
}

/* Open PATH for reading; 0 or -1. */
static int lr_open(linereader *r, const char *path)
{
    int e;
    pal_file *f = pal_file_open(path, PAL_F_READ, &e);
    if (f == NULL)
        return -1;
    lr_init(r, f);
    return 0;
}

/*
 * Next line without its line feed, or NULL at the end. A last line that
 * does not end in a line feed is returned too (terminated == 0). A line
 * that is too long or holds NUL bytes is an error - or, for a LENIENT
 * reader, is returned as "" with bad == 1, so that the caller can decide.
 * The result is valid until the next call.
 */
static const char *lr_next(linereader *r)
{
    int complete = 0, overlong = 0;
    sb_reset(&r->line);
    r->bad = 0;
    while (!complete) {
        if (r->pos == r->len) {
            if (r->eof)
                break;
            int n = pal_file_read(r->f, r->buf, IO_CHUNK);
            if (n <= 0) {
                r->eof = 1;
                r->error |= (n < 0);
                break;
            }
            r->len = (size_t)n;
            r->pos = 0;
        }
        const char *start = r->buf + r->pos;
        size_t avail = r->len - r->pos;
        const char *nl = memchr(start, '\n', avail);
        size_t take = nl != NULL ? (size_t)(nl - start) : avail;
        if (r->line.len + take > MAX_LINE)
            overlong = 1;               /* the rest of the line is skipped */
        if (!overlong)
            sb_add(&r->line, start, take);
        r->pos += take + (nl != NULL ? 1u : 0u);
        complete = (nl != NULL);
    }
    r->terminated = complete;
    if (!complete && r->line.len == 0 && !overlong)
        return NULL;
    if (overlong || (r->line.len > 0 && memchr(r->line.data, '\0', r->line.len) != NULL)) {
        r->bad = 1;
        if (!r->lenient) {
            r->error = 1;
            r->eof = 1;
            return NULL;
        }
        sb_reset(&r->line);
    }
    return sb_str(&r->line);
}

static void lr_close(linereader *r)
{
    pal_file_close(r->f);
    free(r->buf);
    sb_free(&r->line);
    memset(r, 0, sizeof *r);
}

/* ======================================================================
 * 9. SHA-256 (FIPS 180-4): log chain, file checksums, duplicate report
 * ==================================================================== */

typedef struct {
    uint32_t state[8];
    uint64_t length;        /* bytes hashed so far */
    uint8_t  block[64];
    size_t   used;
} sha256_ctx;

static const uint32_t SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static uint32_t rotr32(uint32_t x, unsigned n) { return (x >> n) | (x << (32 - n)); }

static void sha256_block(sha256_ctx *c, const uint8_t *p)
{
    uint32_t w[64], s[8];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[4 * i] << 24) | ((uint32_t)p[4 * i + 1] << 16)
             | ((uint32_t)p[4 * i + 2] << 8) | (uint32_t)p[4 * i + 3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    memcpy(s, c->state, sizeof s);
    for (int i = 0; i < 64; i++) {
        uint32_t e1 = rotr32(s[4], 6) ^ rotr32(s[4], 11) ^ rotr32(s[4], 25);
        uint32_t ch = (s[4] & s[5]) ^ (~s[4] & s[6]);
        uint32_t t1 = s[7] + e1 + ch + SHA256_K[i] + w[i];
        uint32_t e0 = rotr32(s[0], 2) ^ rotr32(s[0], 13) ^ rotr32(s[0], 22);
        uint32_t maj = (s[0] & s[1]) ^ (s[0] & s[2]) ^ (s[1] & s[2]);
        uint32_t t2 = e0 + maj;
        s[7] = s[6]; s[6] = s[5]; s[5] = s[4]; s[4] = s[3] + t1;
        s[3] = s[2]; s[2] = s[1]; s[1] = s[0]; s[0] = t1 + t2;
    }
    for (int i = 0; i < 8; i++)
        c->state[i] += s[i];
}

static void sha256_init(sha256_ctx *c)
{
    static const uint32_t init[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    memcpy(c->state, init, sizeof init);
    c->length = 0;
    c->used = 0;
}

static void sha256_update(sha256_ctx *c, const void *data, size_t n)
{
    const uint8_t *p = data;
    c->length += n;
    while (n > 0) {
        size_t take = 64 - c->used;
        if (take > n)
            take = n;
        memcpy(c->block + c->used, p, take);
        c->used += take;
        p += take;
        n -= take;
        if (c->used == 64) {
            sha256_block(c, c->block);
            c->used = 0;
        }
    }
}

static void sha256_final(sha256_ctx *c, uint8_t out[32])
{
    uint64_t bits = c->length * 8;
    uint8_t pad[72] = { 0x80 };
    size_t pad_len = (c->used < 56) ? 56 - c->used : 120 - c->used;
    uint8_t len_be[8];
    for (int i = 0; i < 8; i++)
        len_be[i] = (uint8_t)(bits >> (56 - 8 * i));
    sha256_update(c, pad, pad_len);
    sha256_update(c, len_be, 8);
    for (int i = 0; i < 8; i++) {
        out[4 * i] = (uint8_t)(c->state[i] >> 24);
        out[4 * i + 1] = (uint8_t)(c->state[i] >> 16);
        out[4 * i + 2] = (uint8_t)(c->state[i] >> 8);
        out[4 * i + 3] = (uint8_t)c->state[i];
    }
}

/* ======================================================================
 * 10. Wildcard matching:  *  ?  [abc]  [a-z]  [!abc]  [[:digit:]]
 *
 * Works on characters, not bytes; "*" also matches "/". A pattern is only
 * ever compared with a name: it is never expanded against the file system.
 * The time needed is bounded by (pattern length x name length).
 * ==================================================================== */

static int glob_class(const char *name, size_t len, uint32_t cp)
{
    if (cp >= 128)
        return 0;
    int c = (int)cp;
    int lower = (c >= 'a' && c <= 'z'), upper = (c >= 'A' && c <= 'Z'), digit = (c >= '0' && c <= '9');
#define CLASS_IS(s) (len == sizeof(s) - 1 && memcmp(name, s, len) == 0)
    if (CLASS_IS("alpha")) return lower || upper;
    if (CLASS_IS("digit")) return digit;
    if (CLASS_IS("alnum")) return lower || upper || digit;
    if (CLASS_IS("lower")) return lower;
    if (CLASS_IS("upper")) return upper;
    if (CLASS_IS("space")) return c == ' ' || (c >= '\t' && c <= '\r');
    if (CLASS_IS("punct")) return c > ' ' && c < 127 && !lower && !upper && !digit;
    if (CLASS_IS("xdigit")) return digit || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
#undef CLASS_IS
    return 0;
}

/*
 * PAT points at "[". Returns the length of the bracket expression and
 * whether CP is matched by it; 0 when there is no closing "]" (the "[" is
 * then an ordinary character).
 */
static size_t glob_bracket(const unsigned char *pat, size_t plen, uint32_t cp, int *matched)
{
    size_t i = 1;
    int negate = 0, found = 0, first = 1;

    if (i < plen && (pat[i] == '!' || pat[i] == '^')) {
        negate = 1;
        i++;
    }
    for (;;) {
        if (i >= plen)
            return 0;
        if (pat[i] == ']' && !first) {
            i++;
            break;
        }
        first = 0;
        if (pat[i] == '[' && i + 1 < plen && pat[i + 1] == ':') {
            size_t j = i + 2;
            while (j + 1 < plen && !(pat[j] == ':' && pat[j + 1] == ']'))
                j++;
            if (j + 1 < plen) {
                found |= glob_class((const char *)pat + i + 2, j - (i + 2), cp);
                i = j + 2;
                continue;
            }
        }
        uint32_t lo, hi;
        i += utf8_next(pat + i, plen - i, &lo);
        if (i + 1 < plen && pat[i] == '-' && pat[i + 1] != ']') {
            i += 1;
            i += utf8_next(pat + i, plen - i, &hi);
            found |= (cp >= lo && cp <= hi);
        } else {
            found |= (cp == lo);
        }
    }
    *matched = (found != negate);
    return i;
}

static int glob_match(const char *pattern, const char *string)
{
    const unsigned char *p = (const unsigned char *)pattern;
    const unsigned char *s = (const unsigned char *)string;
    size_t pn = strlen(pattern), sn = strlen(string);
    size_t pi = 0, si = 0;
    size_t star_pi = SIZE_MAX, star_si = 0;     /* where to resume after a "*" */

    while (si < sn) {
        if (pi < pn && p[pi] == '*') {
            star_pi = ++pi;
            star_si = si;
            continue;
        }
        uint32_t sc;
        size_t slen = utf8_next(s + si, sn - si, &sc);
        size_t plen = 0;
        int ok = 0;
        if (pi < pn) {
            if (p[pi] == '?') {
                ok = 1;
                plen = 1;
            } else if (p[pi] == '[' && (plen = glob_bracket(p + pi, pn - pi, sc, &ok)) != 0) {
                /* decided by the bracket expression */
            } else {
                uint32_t pc;
                plen = utf8_next(p + pi, pn - pi, &pc);
                ok = (pc == sc);
            }
        }
        if (ok) {
            pi += plen;
            si += slen;
        } else if (star_pi != SIZE_MAX) {
            /* let the last "*" take one more character and try again */
            uint32_t skipped;
            star_si += utf8_next(s + star_si, sn - star_si, &skipped);
            si = star_si;
            pi = star_pi;
        } else {
            return 0;
        }
    }
    while (pi < pn && p[pi] == '*')
        pi++;
    return pi == pn;
}

/* ======================================================================
 * 11. Paths of the configuration and settings
 * ==================================================================== */

static void init_paths(void)
{
    char *home = NULL, *conf = NULL, *state = NULL;
    pal_user_dirs(&home, &conf, &state);
    if (home == NULL || conf == NULL || state == NULL) {
#ifdef PLATFORM_WINDOWS
        die("cannot locate the user profile (APPDATA, LOCALAPPDATA)");
#else
        die("HOME is not set to an absolute path");
#endif
    }
    P.conf_root = path_join(conf, PROG);
    if (opt.profile != NULL) {
        char *profiles = path_join(P.conf_root, "profiles");
        P.conf_dir = path_join(profiles, opt.profile);
        free(profiles);
    } else {
        P.conf_dir = xstrdup(P.conf_root);
    }
    P.conf_file = path_join(P.conf_dir, "autosort.conf");
    P.ext_file = path_join(P.conf_dir, "extensions.conf");
    P.ignore_file = path_join(P.conf_dir, "ignore.conf");
    P.state_dir = path_join(state, PROG);
    P.journal_dir = path_join(P.state_dir, "journal");
    P.lock_file = path_join(P.state_dir, "autosort.lock");

    /* the physical path of the home directory, as targets are compared */
    int e;
    char *canon = NULL;
    pal_dir *d = pal_dir_open_root(home, &canon, &e);
    if (d != NULL) {
        pal_dir_close(d);
        P.home = canon;
        free(home);
    } else {
        P.home = home;
    }
    free(conf);
    free(state);
}

static void make_private_dir(const char *path)
{
    if (pal_mkdir_private(path) != 0)
        die("cannot create directory: %s", show(path));
}

/* A file or directory that decides what autosort does must be ours alone. */
static void require_trusted(const char *path, int strict)
{
    const char *why = pal_path_untrusted(path, strict);
    if (why != NULL)
        die("refusing to use %s: %s (make it yours alone, for example: chmod go-w, and run %s again)",
            show(path), why, PROG);
}

/*
 * What is at PATH (PAL_T_NONE: nothing). A path that exists but cannot be
 * examined stops the program: "cannot be read" must never be taken for
 * "is not there", or a rule that protects files would silently be dropped.
 */
static int path_type_or_die(const char *path)
{
    int type;
    int e = pal_path_probe(path, &type);
    if (e != PAL_OK)
        die("cannot access %s (%s): refusing to go on without it", show(path), pal_strerror(e));
    return type;
}

/*
 * Open the configuration file PATH for reading. Returns 0 when there is no
 * such file; every other obstacle is fatal.
 */
static int conf_open(linereader *r, const char *path)
{
    int type = path_type_or_die(path);
    if (type == PAL_T_NONE)
        return 0;
    if (type != PAL_T_FILE)
        die("%s is not a regular file", show(path));
    require_trusted(P.conf_dir, 1);     /* settings decide what is moved: the user's alone */
    require_trusted(path, 1);
    if (lr_open(r, path) != 0)
        die("cannot read %s (%s)", show(path), pal_errtext());
    return 1;
}

static int g_lock_held;

/* One writer at a time per user. */
static void lock_acquire(void)
{
    if (g_lock_held)
        return;
    make_private_dir(P.state_dir);
    require_trusted(P.state_dir, 1);
    int rc = pal_lock_acquire(P.lock_file);
    if (rc == 1)
        die("another %s is running", PROG);
    if (rc != 0)
        die("cannot create the lock %s (%s)", show(P.lock_file), pal_errtext());
    g_lock_held = 1;
}

static void require_not_admin(void)
{
    if (!pal_is_admin())
        return;
    char *allow = pal_getenv("AUTOSORT_ALLOW_ROOT");
    int ok = allow != NULL && strcmp(allow, "1") == 0;
    free(allow);
    if (!ok)
        die("refusing to run as root (set AUTOSORT_ALLOW_ROOT=1 to override)");
}

/*
 * Atomically put the file FROM in the place of TO and make the change
 * last. 0: done; 1: done, but it could not be flushed to the disk;
 * -1: not done.
 */
static int replace_durably(const char *from, const char *to)
{
    if (pal_path_replace(from, to) != 0)
        return -1;
    return (cfg.durable == DURABLE_NO || pal_sync_parent(to) == 0) ? 0 : 1;
}

/* 16 random hexadecimal digits, for the name of a temporary file. */
static void random_suffix(char out[17])
{
    unsigned char raw[8];
    pal_random_bytes(raw, sizeof raw);
    for (size_t i = 0; i < sizeof raw; i++)
        snprintf(out + 2 * i, 3, "%02x", raw[i]);
}

/*
 * Create a new, empty file next to PATH for writing: its name is random and
 * it is created exclusively, so that an existing file - or a link planted
 * under a guessed name - is never opened, let alone truncated. Returns the
 * file and its name in *TMP_PATH, or NULL.
 */
static pal_file *create_beside(const char *path, char **tmp_path)
{
    for (int attempt = 0; attempt < 16; attempt++) {
        char suffix[17];
        int e;
        random_suffix(suffix);
        char *tmp = xasprintf("%s.tmp-%s", path, suffix);
        pal_file *f = pal_file_open(tmp, PAL_F_CREATE_EXCL, &e);
        if (f != NULL) {
            *tmp_path = tmp;
            return f;
        }
        free(tmp);
        if (e != PAL_EEXIST)
            break;
    }
    *tmp_path = NULL;
    return NULL;
}

/*
 * Replace the content of PATH: written to a new file beside it, flushed,
 * then renamed over the old file, so that a crash leaves either the old or
 * the new version. A link is never written through. Returns NULL, or what
 * went wrong.
 */
static const char *write_file_atomic(const char *path, const char *data, size_t len)
{
    char *tmp;
    if (pal_path_is_link(path))
        return "it is a link; autosort does not write through links (edit the file it points to)";
    pal_file *f = create_beside(path, &tmp);
    if (f == NULL)
        return pal_errtext();
    int rc = pal_file_write(f, data, len);
    if (rc == 0)
        rc = pal_file_sync(f);
    pal_file_close(f);
    if (rc == 0)
        rc = replace_durably(tmp, path);
    if (rc < 0)
        (void)pal_path_remove(tmp);     /* the file created above, nothing else */
    free(tmp);
    if (rc > 0)
        return "it was written, but could not be flushed to the disk";
    return rc == 0 ? NULL : pal_errtext();
}

static int parse_bool(const char *v, int *out)
{
    if (!strcmp(v, "yes") || !strcmp(v, "true") || !strcmp(v, "on") || !strcmp(v, "1")) {
        *out = 1;
        return 1;
    }
    if (!strcmp(v, "no") || !strcmp(v, "false") || !strcmp(v, "off") || !strcmp(v, "0")) {
        *out = 0;
        return 1;
    }
    return 0;
}

/* One of the words of CHOICES ("auto always never"); *OUT gets its position. */
static int parse_choice(const char *v, const char *choices, int *out)
{
    strlist words = { 0 };
    int found = 0;
    for (const char *p = choices; *p != '\0';) {
        const char *end = strchr(p, ' ');
        size_t n = end != NULL ? (size_t)(end - p) : strlen(p);
        sl_push(&words, xstrndup(p, n));
        p += n + (end != NULL ? 1u : 0u);
    }
    for (size_t i = 0; i < words.count; i++) {
        if (strcmp(v, words.items[i]) == 0) {
            *out = (int)i;
            found = 1;
        }
    }
    sl_free(&words);
    return found;
}

/* Number in [LO, HI] made of at most MAX_DIGITS digits. */
static int parse_setting_number(const char *v, size_t max_digits, int lo, int hi, int *out)
{
    uint64_t n;
    if (!parse_u64(v, max_digits, &n) || n < (uint64_t)lo || n > (uint64_t)hi)
        return 0;
    *out = (int)n;
    return 1;
}

/* autosort.conf: "name = value" lines, read as text. */
static void load_config(void)
{
    linereader r;
    if (!conf_open(&r, P.conf_file))
        return;

    const char *raw, *problem = NULL;
    char *file = xstrdup(show(P.conf_file));
    char unknown[160], message[700];
    unsigned long n = 0;
    while (problem == NULL && (raw = lr_next(&r)) != NULL) {
        n++;
        char *text = trim_dup(raw, strlen(raw));
        const char *eq = strchr(text, '=');
        if (text[0] == '\0' || text[0] == '#') {
            free(text);
            continue;
        }
        if (eq == NULL) {
            free(text);
            problem = "expected 'name = value'";
            break;
        }
        char *key = trim_dup(text, (size_t)(eq - text));
        char *val_raw = trim_dup(eq + 1, strlen(eq + 1));
        char *val = ascii_lower_dup(val_raw);
        int inherit = 0;

        if (strcmp(key, "use_sorted_dir") == 0) {
            if (!parse_bool(val, &cfg.use_sorted))
                problem = "use_sorted_dir must be yes or no";
        } else if (strcmp(key, "notify") == 0) {
            if (!parse_bool(val, &cfg.notify))
                problem = "notify must be yes or no";
        } else if (strcmp(key, "durable") == 0) {
            int yes;
            if (parse_bool(val, &yes))
                cfg.durable = yes ? DURABLE_YES : DURABLE_NO;
            else if (strcmp(val, "strict") == 0)
#ifdef PLATFORM_WINDOWS
            {   /* Windows offers no way to flush a folder: nothing is promised that cannot be kept */
                warn("%s:%lu: durable = strict is not available on Windows; using durable = yes", file, n);
                cfg.durable = DURABLE_YES;
            }
#else
                cfg.durable = DURABLE_STRICT;
#endif
            else
                problem = "durable must be yes, strict or no";
        } else if (strcmp(key, "checksum") == 0) {
            if (!parse_choice(val, "auto always never", &cfg.checksum))
                problem = "checksum must be auto, always or never";
        } else if (strcmp(key, "new_folders") == 0) {
            if (!parse_choice(val, "private inherit", &inherit))
                problem = "new_folders must be private or inherit";
            cfg.private_dirs = !inherit;
        } else if (strcmp(key, "color") == 0) {
            if (!parse_choice(val, "auto always never", &cfg.color))
                problem = "color must be auto, always or never";
        } else if (strcmp(key, "min_age_seconds") == 0) {
            if (!parse_setting_number(val, 5, 0, 86400, &cfg.min_age))
                problem = "min_age_seconds must be a number from 0 to 86400";
        } else if (strcmp(key, "history_keep") == 0) {
            if (!parse_setting_number(val, 4, 1, 1000, &cfg.keep))
                problem = "history_keep must be a number from 1 to 1000";
        } else {
            snprintf(unknown, sizeof unknown, "unknown setting '%s'", show(key));
            problem = unknown;
        }
        free(key);
        free(val_raw);
        free(val);
        free(text);
    }
    /* everything is released before an error ends the program */
    if (problem != NULL)
        snprintf(message, sizeof message, "%s:%lu: %s", file, n, problem);
    else if (r.error)
        snprintf(message, sizeof message, "cannot read %s (damaged or not a text file)", file);
    else
        message[0] = '\0';
    lr_close(&r);
    free(file);
    if (message[0] != '\0')
        die("%s", message);
}

/* ======================================================================
 * 12. Extension map
 *
 * extension -> folder. A user entry wins over the built-in one; a user
 * folder of "-" switches a built-in extension off.
 * ==================================================================== */

typedef struct {
    char *ext;
    char *user_dir;     /* NULL: no user entry; "-": disabled */
    char *builtin_dir;  /* NULL: not a built-in extension      */
} ext_entry;

static strmap ext_map;          /* extension -> ext_entry *           */
static strmap known_dirs;       /* every folder name of the map       */
static ext_entry **ext_all;     /* all entries, for listing           */
static size_t ext_count, ext_cap;

/* One segment of an extension: "gz", "7z", "c++". */
static int valid_segment(const char *s, size_t n)
{
    if (n == 0 || n > 24)
        return 0;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        int alnum = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
        if (!alnum && (i == 0 || (c != '_' && c != '+' && c != '-')))
            return 0;
    }
    return 1;
}

/* One to three dot-separated segments: "gz", "tar.gz", "pkg.tar.zst". */
static int valid_ext(const char *ext)
{
    int segments = 0;
    for (const char *p = ext;;) {
        const char *dot = strchr(p, '.');
        size_t n = dot != NULL ? (size_t)(dot - p) : strlen(p);
        if (!valid_segment(p, n) || ++segments > 3)
            return 0;
        if (dot == NULL)
            return 1;
        p = dot + 1;
    }
}

/* Names that are devices on Windows, whatever their extension. */
static int is_reserved_name(const char *s)
{
    if (!ascii_casecmp(s, "con") || !ascii_casecmp(s, "prn") || !ascii_casecmp(s, "aux")
        || !ascii_casecmp(s, "nul"))
        return 1;
    if (strlen(s) == 4 && s[3] >= '0' && s[3] <= '9') {
        char head[4] = { s[0], s[1], s[2], '\0' };
        return !ascii_casecmp(head, "com") || !ascii_casecmp(head, "lpt");
    }
    return 0;
}

/*
 * Folder names: lower-case letters, digits and single underscores, at most
 * 64 characters, no device name. This is what keeps "/", "\", ".." and
 * drive letters out of every destination path.
 */
static int valid_dirname(const char *s)
{
    size_t n = strlen(s);
    if (n == 0 || n > 64 || s[0] == '_' || s[n - 1] == '_' || strstr(s, "__") != NULL)
        return 0;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'))
            return 0;
    }
    return !is_reserved_name(s);
}

/* "tar.gz" -> "tar_gz": the extension as the first part of a folder name. */
static char *ext_prefix(const char *ext)
{
    char *r = xstrdup(ext);
    for (char *p = r; *p != '\0'; p++)
        if (!((*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') || *p == '_'))
            *p = '_';
    return r;
}

static void map_add(const char *ext, const char *dir, int user)
{
    ext_entry *e = map_find(&ext_map, ext);
    if (e == NULL) {
        e = xcalloc(1, sizeof *e);
        e->ext = xstrdup(ext);
        map_put(&ext_map, ext, e);
        if (ext_count == ext_cap) {
            ext_cap = ext_cap != 0 ? size_mul(ext_cap, 2) : 1024;
            ext_all = xrealloc(ext_all, size_mul(ext_cap, sizeof *ext_all));
        }
        ext_all[ext_count++] = e;
    }
    char **slot = user ? &e->user_dir : &e->builtin_dir;
    free(*slot);
    *slot = xstrdup(dir);
    if (strcmp(dir, "-") != 0)
        map_put(&known_dirs, dir, e);
}

/* Folder of EXT, or NULL when it is not registered (or switched off). */
static const char *map_get(const char *ext, const char **origin)
{
    const ext_entry *e = map_find(&ext_map, ext);
    const char *dir = NULL, *src = "";
    if (e != NULL && e->user_dir != NULL) {
        if (strcmp(e->user_dir, "-") != 0) {
            dir = e->user_dir;
            src = "user";
        }
    } else if (e != NULL && e->builtin_dir != NULL) {
        dir = e->builtin_dir;
        src = "built-in";
    }
    if (origin != NULL)
        *origin = src;
    return dir;
}

static const char *map_builtin(const char *ext)
{
    const ext_entry *e = map_find(&ext_map, ext);
    return e != NULL ? e->builtin_dir : NULL;
}

/* Is NAME the folder of some registered extension? (Case is ignored.) */
static int dirname_known(const char *name)
{
    char *lower = ascii_lower_dup(name);
    int known = map_find(&known_dirs, lower) != NULL;
    free(lower);
    return known;
}

/*
 * Built-in table: "<category> <extension>..." gives "<extension>_<category>";
 * "alias" lines hold "<extension>=<folder>" pairs that share a folder.
 */
static const char *const BUILTIN_TABLE[] = {
    "images jpg png gif bmp webp tif ico icns cur heic heif avif jxl jp2 tga pcx ppm pgm pbm pnm xpm xbm dds exr hdr psd xcf kra ora raw cr2 cr3 nef arw dng orf rw2 raf pef srw",
    "vectors svg svgz eps ai cdr wmf emf",
    "audio mp3 wav flac ogg oga opus m4a m4b aac wma aiff aif ape wv mka amr ac3 dts mpc au ra weba caf",
    "music mid kar mod xm s3m it mscz mscx musicxml mxl gp gp3 gp4 gp5 ly abc sf2 sfz",
    "playlists m3u m3u8 pls xspf wpl",
    "lyrics lrc",
    "videos mp4 mkv avi mov wmv flv webm m4v mpg 3gp 3g2 ogv ogm m2ts mts vob rm rmvb asf divx f4v mxf",
    "subtitles srt sub ass ssa vtt idx smi",
    "documents pdf txt doc docx docm dotx odt ott rtf md rst adoc org tex bib ps xps oxps pages wpd wps abw chm log nfo",
    "spreadsheets xls xlsx xlsm xlsb xlt xltx ods ots csv tsv numbers gnumeric",
    "presentations ppt pptx pptm pps ppsx pot potx odp otp",
    "ebooks epub mobi azw azw3 kfx fb2 lit prc pdb djvu djv lrf",
    "comics cbr cbz cb7 cbt cba",
    "archives zip rar 7z tar gz bz2 xz zst lz lzma lz4 lzo tgz tbz tbz2 txz tzst z cab arj ace lzh lha cpio ar zipx sit sitx br",
    "archives tar.gz tar.bz2 tar.xz tar.zst tar.lz tar.lzma tar.lz4 tar.lzo tar.z tar.br",
    "packages deb udeb rpm snap flatpak flatpakref flatpakrepo xbps eopkg tcz apk xapk apks aab ipa pkg pkg.tar.zst pkg.tar.xz pkg.tar.gz",
    "programs exe msi msix appimage run",
    "scripts sh bash zsh fish csh ksh bat cmd ps1 awk sed vbs ahk",
    "code c h cc cpp cxx hpp hxx cs java kt kts scala groovy go rs py pyw rb php pl pm lua tcl r jl swift m mm dart hs erl ex exs clj cljs lisp el scm ml fs vb pas d nim zig asm s f90 js mjs cjs jsx ts tsx vue svelte coffee patch diff cmake mk gradle proto thrift graphql gql tf hcl",
    "web html xhtml mhtml mht css scss sass less webmanifest har",
    "data json jsonl ndjson json5 xml xsd xsl xslt dtd yaml toml parquet avro orc feather arrow hdf5 h5 hdf npy npz pkl pickle mat sav dta rds rdata sas7bdat dat nc",
    "config ini conf cfg cnf env properties plist reg service rc",
    "databases db sqlite sqlite3 db3 mdb accdb dbf sql dump odb fdb duckdb",
    "notebooks ipynb rmd qmd",
    "fonts ttf otf ttc woff woff2 eot pfb pfm afm fon bdf pcf psf",
    "downloads torrent metalink meta4 nzb magnet",
    "3d blend obj stl fbx 3ds dae gltf glb ply 3mf x3d wrl usd usdz max c4d ma mb skp gcode",
    "cad dwg dxf step stp iges igs scad f3d fcstd",
    "disks iso img nrg mdf mds cue ccd vhd vhdx vmdk vdi qcow qcow2 ova ovf dmg toast",
    "certificates crt cer der pem p12 pfx p7b p7c csr crl",
    "keys key gpg pgp asc pub ppk kdbx kdb keystore jks",
    "signatures sig sign minisig",
    "checksums md5 sha1 sha256 sha512 sfv md5sum sha1sum sha256sum sha512sum",
    "vpn ovpn",
    "emails eml msg mbox emlx pst ost",
    "contacts vcf vcard",
    "calendars ics ical",
    "maps kml kmz gpx geojson shp osm mbtiles tcx fit",
    "roms nes sfc smc gb gbc gba n64 z64 v64 nds gen smd sms gg pce a26 a78 nsp xci cia",
    "backups bak old orig backup bkp",
    "links url webloc lnk desktop",
    "binaries bin o a so ko dll sys elf out class pyc pyo wasm dylib lib",
    "java jar war ear",
    "firmware hex uf2 rom fw dfu",
    "models onnx pt pth safetensors gguf ggml ckpt tflite pb mlmodel",
    "design fig sketch xd indd afdesign afphoto",
    "diagrams drawio dia vsd vsdx puml plantuml mmd graphml gv dot",
    "alias jpeg=jpg_images jpe=jpg_images tiff=tif_images htm=html_web midi=mid_music mpeg=mpg_videos yml=yaml_data markdown=md_documents",
    NULL
};

/* Split LINE at blanks; the list owns the words. */
static void split_words(const char *line, strlist *words)
{
    const char *p = line;
    for (;;) {
        while (is_blank(*p))
            p++;
        if (*p == '\0')
            return;
        const char *start = p;
        while (*p != '\0' && !is_blank(*p))
            p++;
        sl_push(words, xstrndup(start, (size_t)(p - start)));
    }
}

static void load_builtin(void)
{
    for (size_t i = 0; BUILTIN_TABLE[i] != NULL; i++) {
        strlist words = { 0 };
        split_words(BUILTIN_TABLE[i], &words);
        for (size_t w = 1; w < words.count; w++) {
            char *item = words.items[w];
            char *eq = strchr(item, '=');
            if (eq != NULL) {
                *eq = '\0';
                map_add(item, eq + 1, 0);
            } else {
                char *prefix = ext_prefix(item);
                char *dir = xasprintf("%s_%s", prefix, words.items[0]);
                map_add(item, dir, 0);
                free(prefix);
                free(dir);
            }
        }
        sl_free(&words);
    }
}

/*
 * User file: "<extension> <folder>" per line. Invalid lines are reported
 * and ignored; later lines win over earlier ones.
 */
static void load_user(void)
{
    linereader r;
    if (!conf_open(&r, P.ext_file))
        return;

    const char *raw;
    unsigned long n = 0;
    while ((raw = lr_next(&r)) != NULL) {
        strlist words = { 0 };
        n++;
        split_words(raw, &words);
        if (words.count > 0 && words.items[0][0] != '#') {
            char *ext = ascii_lower_dup(words.items[0] + (words.items[0][0] == '.'));
            if (words.count != 2 || !valid_ext(ext))
                warn("%s:%lu: line ignored (expected: <extension> <folder>)", show(P.ext_file), n);
            else if (strcmp(words.items[1], "-") != 0 && !valid_dirname(words.items[1]))
                warn("%s:%lu: line ignored (invalid folder name)", show(P.ext_file), n);
            else
                map_add(ext, words.items[1], 1);
            free(ext);
        }
        sl_free(&words);
    }
    if (r.error)
        die("cannot read %s (damaged or not a text file)", show(P.ext_file));
    lr_close(&r);
}

static void load_map(void)
{
    load_builtin();
    load_user();
}

/*
 * edit_file: rewrite a configuration file. Lines whose key equals MATCH are
 * dropped (BY_KEY: the first word without a leading dot; otherwise the
 * whole trimmed line), ADD is appended when given, HEADER starts a new
 * file. Returns the number of lines dropped.
 */
static unsigned long edit_file(const char *file, int by_key, const char *match, const char *add,
                               const char *header)
{
    sbuf out = { 0 };
    unsigned long dropped = 0;
    linereader r;

    make_private_dir(P.conf_dir);
    if (conf_open(&r, file)) {
        const char *raw;
        while ((raw = lr_next(&r)) != NULL) {
            char *key = trim_dup(raw, strlen(raw));
            if (by_key) {
                size_t n = 0;
                while (key[n] != '\0' && !is_blank(key[n]))
                    n++;
                key[n] = '\0';
                if (key[0] == '.')
                    memmove(key, key + 1, strlen(key));
                for (char *p = key; *p != '\0'; p++)
                    *p = ascii_lower(*p);
            }
            int drop = match != NULL && strcmp(key, match) == 0;
            free(key);
            if (drop) {
                dropped++;
            } else {
                sb_adds(&out, raw);
                sb_addc(&out, '\n');
            }
        }
        if (r.error)
            die("cannot read %s (damaged or not a text file)", show(file));
        lr_close(&r);
    } else {
        sb_adds(&out, header);
        sb_addc(&out, '\n');
    }
    if (add != NULL) {
        sb_adds(&out, add);
        sb_addc(&out, '\n');
    }
    const char *problem = write_file_atomic(file, sb_str(&out), out.len);
    if (problem != NULL)
        die("cannot write %s: %s", show(file), problem);
    sb_free(&out);
    return dropped;
}

static const char EXT_HEADER[] =
    "# " PROG " - extensions and categories\n"
    "# One entry per line:  <extension> <folder>\n"
    "# A folder of \"-\" disables a built-in extension.\n"
    "# Maintained by \"" PROG " -a | -e | -r\"; hand edits are fine.";

static const char IGNORE_HEADER[] =
    "# " PROG " - permanent exclusion rules (one per line)\n"
    "#\n"
    "#   manual.pdf       a file name          *.iso  or  .iso   an extension\n"
    "#   backup_*         wildcards * ? [..]   Personal/         a folder\n"
    "#   01_inbox/*.zip   a path below the sorted directory\n"
    "#\n"
    "# A matching file is never moved. Upper/lower case is ignored.\n"
    "# Maintained by \"" PROG " -i | -I\"; hand edits are fine.";

/* ".Blend" -> "blend" */
static char *normalize_ext(const char *arg)
{
    char *ext = ascii_lower_dup(arg + (arg[0] == '.'));
    if (!valid_ext(ext)) {
        free(ext);
        ext = NULL;
        usage_die("invalid extension: '%s'", show(arg));
    }
    return ext;
}

/* Folder name for EXT and the CATEGORY typed by the user. */
static char *resolve_dirname(const char *ext, const char *category)
{
    char *cat = ascii_lower_dup(category);
    char *prefix = ext_prefix(ext);
    char *with_sep = xasprintf("%s_", prefix);
    char *dir;

    int bad_category = !valid_dirname(cat), no_category = !bad_category && strcmp(cat, prefix) == 0;
    if (bad_category || no_category)
        dir = NULL;
    else if (starts_with(cat, with_sep) || dirname_known(cat))
        dir = xstrdup(cat);
    else
        dir = xasprintf("%s_%s", prefix, cat);
    /* everything is released before an error ends the program */
    char example[80], shown[160];
    snprintf(example, sizeof example, "%s_files", prefix);
    snprintf(shown, sizeof shown, "%s", dir != NULL ? show(dir) : "");
    int bad_folder = dir != NULL && !valid_dirname(dir);
    free(cat);
    free(prefix);
    free(with_sep);
    if (bad_folder) {
        free(dir);
        dir = NULL;
    }
    if (bad_category)
        usage_die("invalid category '%s': use lower-case letters, digits and single underscores only",
                  show(category));
    if (no_category)
        usage_die("category missing after the extension (example: %s)", example);
    if (bad_folder)
        usage_die("folder name too long or not allowed: %s", shown);
    return dir;
}

/* Write the smallest user entry that makes EXT go to DIR. */
static void store_ext(const char *ext, const char *dir)
{
    const char *builtin = map_builtin(ext);
    if (builtin != NULL && strcmp(builtin, dir) == 0) {
        edit_file(P.ext_file, 1, ext, NULL, EXT_HEADER);
    } else {
        char *entry = xasprintf("%s %s", ext, dir);
        edit_file(P.ext_file, 1, ext, entry, EXT_HEADER);
        free(entry);
    }
}

static int do_add(void)
{
    char *ext = normalize_ext(opt.ext);
    load_map();
    char *dir = resolve_dirname(ext, opt.cat);
    const char *current = map_get(ext, NULL);
    if (current != NULL && strcmp(current, dir) != 0)
        die(".%s is already registered as %s (use -e to change it)", ext, current);
    if (current != NULL) {
        say(".%s is already registered: %s", ext, current);
    } else {
        lock_acquire();
        store_ext(ext, dir);
        say("registered: .%s -> %s", ext, dir);
    }
    free(ext);
    free(dir);
    return 0;
}

static int do_edit(void)
{
    char *ext = normalize_ext(opt.ext);
    load_map();
    const char *current = map_get(ext, NULL);
    if (current == NULL)
        die(".%s is not registered (use -a to register it)", ext);
    char *old = xstrdup(current);
    char *dir = resolve_dirname(ext, opt.cat);
    if (strcmp(old, dir) == 0) {
        say(".%s is unchanged: %s", ext, dir);
    } else {
        lock_acquire();
        store_ext(ext, dir);
        say("changed: .%s -> %s (was %s)", ext, dir, old);
        say("note: folders that already exist are not renamed");
    }
    free(ext);
    free(old);
    free(dir);
    return 0;
}

static int do_remove(void)
{
    char *ext = normalize_ext(opt.ext);
    load_map();
    const char *current = map_get(ext, NULL);
    if (current == NULL)
        die(".%s is not registered", ext);
    char *old = xstrdup(current);
    lock_acquire();
    if (map_builtin(ext) != NULL) {
        char *entry = xasprintf("%s -", ext);
        edit_file(P.ext_file, 1, ext, entry, EXT_HEADER);
        free(entry);
    } else {
        edit_file(P.ext_file, 1, ext, NULL, EXT_HEADER);
    }
    say("removed: .%s (was %s); such files now go to %s", ext, old, UNKNOWN_DIR);
    free(ext);
    free(old);
    return 0;
}

static int cmp_entry(const void *a, const void *b)
{
    const ext_entry *x = *(const ext_entry *const *)a, *y = *(const ext_entry *const *)b;
    return strcmp(x->ext, y->ext);
}

static int do_list(void)
{
    load_map();
    qsort(ext_all, ext_count, sizeof *ext_all, cmp_entry);
    outf("%-18s %-30s %s\n", "EXTENSION", "FOLDER", "SOURCE");
    for (size_t i = 0; i < ext_count && !g_interrupted; i++) {
        const char *origin;
        const char *dir = map_get(ext_all[i]->ext, &origin);
        if (dir != NULL) {
            char *dotted = xasprintf(".%s", ext_all[i]->ext);
            outf("%-18s %-30s %s\n", dotted, dir, origin);
            free(dotted);
        }
    }
    return 0;
}

static int do_show(void)
{
    char *ext = normalize_ext(opt.ext);
    const char *origin;
    load_map();
    const char *dir = map_get(ext, &origin);
    if (dir == NULL)
        outf(".%s is not registered (such files go to %s)\n", ext, UNKNOWN_DIR);
    else if (cfg.use_sorted)
        outf(".%s -> %s/%s (%s)\n", ext, SORTED_DIR, dir, origin);
    else
        outf(".%s -> %s (%s)\n", ext, dir, origin);
    free(ext);
    return dir != NULL ? 0 : 1;
}

/* ======================================================================
 * 13. Exclusion and include rules
 *
 * Rules are data. A rule is only ever used as a wildcard pattern compared
 * with a name: nothing is expanded against the file system and nothing is
 * executed.   origin: b built-in, g ignore.conf, l .autosortignore,
 *                     c command line
 * Every directory may have its own .autosortignore; its rules hold for that
 * directory and everything below it, and its paths are relative to it.
 * ==================================================================== */

typedef struct {
    char  origin;
    char *raw;      /* as typed                                            */
    char *pat;      /* lower case, ready for matching                      */
    char *scope;    /* "" or "sub/dir/": the directory the rule belongs to */
} rule;
typedef struct { rule *items; size_t count, cap; } rulelist;

enum { PT_NAME, PT_PATH, PT_DIRNAME, PT_DIRPATH };

static rulelist RX[4];                  /* exclusions, one list per PT_*   */
static rulelist RI_NAME, RI_PATH;       /* -f: only these                  */
static strlist  cli_exclude, cli_include;   /* as typed                    */

/* partial downloads and temporary files: never moved */
static const char *const BUILTIN_RULES[] = {
    "*.part", "*.partial", "*.crdownload", "*.download", "*.opdownload", "*.fdmdownload",
    "*.aria2", "*.filepart", "*.dtapart", "*.tmp", "*.temp", "*.swp", "*.!qb", "*.!ut", "*.bc!",
    NULL
};

/* a download of "name" is still in progress when "name.<one of these>" exists */
static const char *const PARTIAL_SUFFIXES[] = {
    ".part", ".crdownload", ".aria2", ".partial", ".filepart", ".!qB", NULL
};

/* what marks a directory as a software project: never sorted, never entered */
static const char *const PROJECT_MARKS[] = {
    ".git", ".hg", ".svn", ".bzr", "Makefile", "makefile", "CMakeLists.txt", "configure",
    "meson.build", "package.json", "node_modules", "Cargo.toml", "go.mod", "pyproject.toml",
    "setup.py", "pom.xml", "build.gradle", "composer.json", "Gemfile", NULL
};

static void rules_push(rulelist *l, char origin, const char *raw, const char *pat, const char *scope)
{
    if (l->count >= MAX_RULES)
        die("too many exclusion rules (more than %u)", MAX_RULES);
    if (l->count == l->cap) {
        l->cap = l->cap != 0 ? size_mul(l->cap, 2) : 16;
        l->items = xrealloc(l->items, size_mul(l->cap, sizeof *l->items));
    }
    l->items[l->count].origin = origin;
    l->items[l->count].raw = xstrdup(raw);
    l->items[l->count].pat = xstrdup(pat);
    l->items[l->count].scope = xstrdup(scope);
    l->count++;
}

/* The rules of a sub-directory are forgotten when it is left. */
typedef struct { size_t count[4]; } rule_mark;

static rule_mark rules_mark(void)
{
    rule_mark m = { { 0, 0, 0, 0 } };
    for (int i = 0; i < 4; i++)
        m.count[i] = RX[i].count;
    return m;
}

static void rules_restore(const rule_mark *m)
{
    for (int i = 0; i < 4; i++) {
        while (RX[i].count > m->count[i]) {
            rule *r = &RX[i].items[--RX[i].count];
            free(r->raw);
            free(r->pat);
            free(r->scope);
        }
    }
}

/* Does the "/"-separated path P have a ".." component? */
static int has_dotdot(const char *p)
{
    while (p != NULL) {
        if (p[0] == '.' && p[1] == '.' && (p[2] == '/' || p[2] == '\0'))
            return 1;
        p = strchr(p, '/');
        if (p != NULL)
            p++;
    }
    return 0;
}

/*
 * Check and normalise the rule RAW. On success returns NULL and sets *PAT
 * (lower case, ready for matching), *TRIMMED (as typed) and *TYPE; otherwise
 * returns the reason. The caller frees *PAT and *TRIMMED.
 */
static const char *norm_pattern(const char *raw, char **pat, char **trimmed, int *type)
{
    char *text = trim_dup(raw, strlen(raw));
    *pat = NULL;
    *trimmed = text;

    if (text[0] == '\0')
        return "empty pattern";
    if (has_control_chars(text))
        return "control characters are not allowed in a pattern";
#ifdef PLATFORM_WINDOWS
    for (char *p = text; *p != '\0'; p++)   /* "\" separates folders on Windows */
        if (*p == '\\')
            *p = '/';
#else
    if (strchr(text, '\\') != NULL)
        return "backslashes are not supported in a pattern";
#endif
    if (text[0] == '!')
        return "negated rules (!pattern) are not supported";
    if (text[0] == '#')
        return "a pattern cannot start with #";
    if (strlen(text) > MAX_PATTERN)
        return "pattern too long";

    char *lower = pal_lower_dup(text);
    char *p = lower;
    size_t n;
    int dir = 0, anchored = 0;
    while (p[0] == '.' && p[1] == '/')
        p += 2;
    n = strlen(p);
    while (n > 0 && p[n - 1] == '/') {
        p[--n] = '\0';
        dir = 1;
    }
    while (p[0] == '/') {
        p++;
        anchored = 1;
    }
    const char *problem = NULL;
    if (p[0] == '\0')
        problem = "empty pattern";
    else if (has_dotdot(p))
        problem = "\"..\" is not allowed in a pattern";
    if (problem != NULL) {
        free(lower);
        return problem;
    }
    if (strchr(p, '/') != NULL || anchored) {
        *type = dir ? PT_DIRPATH : PT_PATH;
        *pat = xstrdup(p);
    } else if (dir) {
        *type = PT_DIRNAME;
        *pat = xstrdup(p);
    } else {
        /* ".pdf" is shorthand for "*.pdf" (hidden files are never touched) */
        int is_ext = p[0] == '.' && ((p[1] >= 'a' && p[1] <= 'z') || (p[1] >= '0' && p[1] <= '9'))
                     && strpbrk(p, "*?[") == NULL;
        *type = PT_NAME;
        *pat = is_ext ? xasprintf("*%s", p) : xstrdup(p);
    }
    free(lower);
    return NULL;
}

/* Add a rule. KIND 'x' excludes, 'i' includes. Returns NULL or the reason. */
static const char *add_rule(char kind, char origin, const char *raw, const char *scope)
{
    char *pat, *trimmed;
    int type;
    const char *problem = norm_pattern(raw, &pat, &trimmed, &type);
    if (problem == NULL) {
        if (kind == 'x')
            rules_push(&RX[type], origin, trimmed, pat, scope);
        else if (type == PT_NAME)
            rules_push(&RI_NAME, origin, trimmed, pat, scope);
        else if (type == PT_PATH)
            rules_push(&RI_PATH, origin, trimmed, pat, scope);
        else
            problem = "a folder pattern (ending in /) cannot be used with -f";
    }
    free(pat);
    free(trimmed);
    return problem;
}

/*
 * First rule of LIST that matches, or NULL. LNAME and LREL are the name
 * and the path (below the target) of the entry, in lower case. A rule only
 * applies inside its own directory; BY_PATH rules are compared with the
 * path relative to that directory.
 */
static const rule *match_any(const rulelist *list, const char *lname, const char *lrel, int by_path)
{
    for (size_t i = 0; i < list->count; i++) {
        const rule *r = &list->items[i];
        size_t n = strlen(r->scope);
        if (strncmp(lrel, r->scope, n) != 0)
            continue;
        if (glob_match(r->pat, by_path ? lrel + n : lname))
            return r;
    }
    return NULL;
}

/* The exclusion rule that applies to a file, or NULL. */
static const rule *file_excluded(const char *lname, const char *lrel)
{
    const rule *r = match_any(&RX[PT_NAME], lname, lrel, 0);
    return r != NULL ? r : match_any(&RX[PT_PATH], lname, lrel, 1);
}

/* Is the file selected by -f (always, when no -f was given)? */
static int file_selected(const char *lname, const char *lrel)
{
    return RI_NAME.count + RI_PATH.count == 0 || match_any(&RI_NAME, lname, lrel, 0) != NULL
        || match_any(&RI_PATH, lname, lrel, 1) != NULL;
}

/* The exclusion rule that matches the directory NAME (path REL), or NULL. */
static const rule *dir_excluded(const char *name, const char *rel)
{
    char *lname = pal_lower_dup(name), *lrel = pal_lower_dup(rel);
    const rule *r = match_any(&RX[PT_NAME], lname, lrel, 0);
    if (r == NULL) r = match_any(&RX[PT_DIRNAME], lname, lrel, 0);
    if (r == NULL) r = match_any(&RX[PT_PATH], lname, lrel, 1);
    if (r == NULL) r = match_any(&RX[PT_DIRPATH], lname, lrel, 1);
    free(lname);
    free(lrel);
    return r;
}

/* A rule, described for a message. */
static const char *rule_text(const rule *r)
{
    static sbuf b;
    sb_reset(&b);
    switch (r->origin) {
    case 'b': sb_addf(&b, "built-in rule %s", r->raw); break;
    case 'g': sb_addf(&b, "rule \"%s\" in ignore.conf", show(r->raw)); break;
    case 'l': sb_addf(&b, "rule \"%s\" in %s%s", show(r->raw), show(r->scope), LOCAL_IGNORE); break;
    default:  sb_addf(&b, "-x \"%s\"", show(r->raw)); break;
    }
    return sb_str(&b);
}

/*
 * Read the rules of one file. Returns NULL, or what is wrong with it (the
 * caller frees the text). A rule that cannot be honoured is never silently
 * dropped: the caller must stop, or leave the directory alone.
 */
static char *read_ignore_rules(linereader *r, const char *label, char origin, const char *scope)
{
    const char *raw;
    char *problem = NULL;
    unsigned long n = 0;
    while (problem == NULL && (raw = lr_next(r)) != NULL) {
        n++;
        char *text = trim_dup(raw, strlen(raw));
        if (text[0] != '\0' && text[0] != '#') {
            const char *why = add_rule('x', origin, text, scope);
            if (why != NULL)
                problem = xasprintf("%s:%lu: %s", label, n, why);
        }
        free(text);
    }
    if (problem == NULL && r->error)
        problem = xasprintf("%s cannot be read (damaged or not a text file)", label);
    return problem;
}

/*
 * Add the rules of the .autosortignore of DIR (REL: its path below the
 * target, "" for the target itself). Returns NULL, or why the file cannot
 * be used (caller frees); the file is never reached through a link.
 */
static char *load_local_rules(pal_dir *dir, const char *rel)
{
    pal_stat st;
    int e = pal_stat_child(dir, LOCAL_IGNORE, &st);
    char *label = rel_join(rel, LOCAL_IGNORE), *problem = NULL;
    if (e == PAL_OK) {
        pal_file *f = st.type == PAL_T_FILE ? pal_dir_open_file(dir, LOCAL_IGNORE, &e) : NULL;
        if (f == NULL) {
            problem = xasprintf("%s cannot be read (it must be a regular file)", show(label));
        } else {
            char *scope_raw = rel[0] != '\0' ? xasprintf("%s/", rel) : xstrdup("");
            char *scope = pal_lower_dup(scope_raw);
            linereader r;
            lr_init(&r, f);
            problem = read_ignore_rules(&r, show(label), 'l', scope);
            lr_close(&r);
            free(scope_raw);
            free(scope);
        }
    } else if (e != PAL_ENOENT) {
        problem = xasprintf("%s cannot be read (%s)", show(label), pal_strerror(e));
    }
    free(label);
    return problem;
}

/* ======================================================================
 * 14. Target directory checks
 * ==================================================================== */

static struct {
    char       *root;       /* physical, absolute path                    */
    pal_dir    *dir;        /* the directory itself, pinned               */
    const char *dest_base;  /* "" or "00_sorted": parent of the folders   */
} T;

/* Number of components of PATH below BASE; 0 when equal, -1 when outside. */
static int depth_below(const char *path, const char *base)
{
    size_t n = strlen(base);
    while (n > 1 && base[n - 1] == NATIVE_SEP)
        n--;
    if (strncmp(path, base, n) != 0)
        return -1;
    if (path[n] == '\0')
        return 0;
    if (path[n] != NATIVE_SEP)
        return -1;
    int depth = 0;
    for (const char *p = path + n; *p != '\0'; p++)
        if (*p == NATIVE_SEP && p[1] != '\0' && p[1] != NATIVE_SEP)
            depth++;
    return depth;
}

/* Does PATH contain a component for which TEST is true? */
static int any_component(const char *path, int (*test)(const char *))
{
    const char *p = path;
    while (*p != '\0') {
        while (*p == NATIVE_SEP)
            p++;
        const char *end = strchr(p, NATIVE_SEP);
        size_t n = end != NULL ? (size_t)(end - p) : strlen(p);
        if (n > 0) {
            char *part = xstrndup(p, n);
            int hit = test(part);
            free(part);
            if (hit)
                return 1;
        }
        p += n;
    }
    return 0;
}

static int is_hidden_component(const char *s) { return s[0] == '.'; }

static int is_managed_name(const char *s)
{
    return !ascii_casecmp(s, SORTED_DIR) || !ascii_casecmp(s, INBOX_DIR)
        || !ascii_casecmp(s, UNKNOWN_DIR);
}

#ifdef PLATFORM_WINDOWS

static int is_system_component(const char *s)
{
    return s[0] == '$' || !ascii_casecmp(s, "System Volume Information");
}

/* PATH is DIR_ENV (an environment variable naming a directory) or inside it. */
static int under_env_dir(const char *lower_path, const char *env)
{
    char *value = pal_getenv(env);
    if (value == NULL || value[0] == '\0') {
        free(value);
        return 0;
    }
    char *lower = pal_lower_dup(value);
    int inside = depth_below(lower_path, lower) >= 0;
    free(value);
    free(lower);
    return inside;
}

static const char *platform_protected_reason(const char *root)
{
    char *lower = pal_lower_dup(root);
    char *home = pal_lower_dup(P.home);
    const char *reason = NULL;
    size_t len = strlen(root);

    if (len <= 3 && len >= 2 && root[1] == ':') {
        reason = "it is the root of a drive (choose a sub-directory)";
    } else if (root[0] == '\\' && root[1] == '\\') {
        /* "\\server\share" itself: only two components */
        int parts = 1;
        for (const char *p = root + 2; *p != '\0'; p++)
            if (*p == '\\' && p[1] != '\0')
                parts++;
        if (parts <= 2)
            reason = "it is the root of a network share (choose a sub-directory)";
    }
    if (reason == NULL && any_component(root + (root[0] == '\\' ? 2 : 0), is_system_component))
        reason = "it is a system directory";
    if (reason == NULL) {
        static const char *const system_envs[] = {
            "SystemRoot", "windir", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432",
            "ProgramData", "ALLUSERSPROFILE", NULL
        };
        for (size_t i = 0; system_envs[i] != NULL && reason == NULL; i++)
            if (under_env_dir(lower, system_envs[i]))
                reason = "it is a system directory";
    }
    if (reason == NULL && home[0] != '\0') {
        char *users = xstrdup(home);
        char *sep = strrchr(users, '\\');
        if (sep != NULL)
            *sep = '\0';
        char *appdata = path_join(home, "appdata");
        if (strcmp(lower, home) == 0)
            reason = "it is your home directory (choose a sub-directory such as Downloads)";
        else if (sep != NULL && depth_below(lower, users) >= 0 && depth_below(lower, users) <= 1)
            reason = "it is a user profile directory (choose a sub-directory)";
        else if (depth_below(lower, appdata) >= 0)
            reason = "it holds application data";
        free(users);
        free(appdata);
    }
    if (reason == NULL && (under_env_dir(lower, "APPDATA") || under_env_dir(lower, "LOCALAPPDATA")))
        reason = "it holds application data";
    free(lower);
    free(home);
    return reason;
}

#else /* PLATFORM_LINUX */

static const char *platform_protected_reason(const char *root)
{
    /* user data that happens to live below a system path */
    static const struct { const char *base; int min_depth; } user_areas[] = {
        { "/var/home", 2 }, { "/var/tmp", 1 }, { "/var/mnt", 1 }, { "/run/media", 2 }
    };
    static const char *const system_dirs[] = {
        "/bin", "/boot", "/dev", "/efi", "/etc", "/gnu", "/lib", "/lib32", "/lib64", "/libx32",
        "/lost+found", "/nix", "/opt", "/ostree", "/proc", "/run", "/sbin", "/snap", "/sys",
        "/sysroot", "/usr", "/var", NULL
    };
    static const char *const shared_dirs[] = { "/home", "/root", "/mnt", "/media", "/srv", "/tmp", NULL };

    if (strcmp(root, "/") == 0)
        return "it is the root of the file system";
    if (P.home[0] != '\0' && strcmp(root, P.home) == 0)
        return "it is your home directory (choose a sub-directory such as ~/Downloads)";

    int user_area = 0;
    for (size_t i = 0; i < sizeof user_areas / sizeof user_areas[0]; i++)
        if (depth_below(root, user_areas[i].base) >= user_areas[i].min_depth)
            user_area = 1;
    if (!user_area)
        for (size_t i = 0; system_dirs[i] != NULL; i++)
            if (depth_below(root, system_dirs[i]) >= 0)
                return "it is a system directory";
    for (size_t i = 0; shared_dirs[i] != NULL; i++)
        if (strcmp(root, shared_dirs[i]) == 0)
            return "it is a shared top-level directory (choose a sub-directory)";
    if (depth_below(root, "/home") == 1)
        return "it is a home directory (choose a sub-directory)";
    return NULL;
}

#endif

/* Two spellings of the same directory? */
static int same_path(const char *a, const char *b)
{
#ifdef PLATFORM_WINDOWS
    char *la = pal_lower_dup(a), *lb = pal_lower_dup(b);
    int same = strcmp(la, lb) == 0;
    free(la);
    free(lb);
    return same;
#else
    return strcmp(a, b) == 0;
#endif
}

/* The entry that makes D look like a software project, or NULL. */
static const char *project_mark(pal_dir *d)
{
    for (size_t i = 0; PROJECT_MARKS[i] != NULL; i++) {
        pal_stat st;
        if (pal_stat_child(d, PROJECT_MARKS[i], &st) == PAL_OK)
            return PROJECT_MARKS[i];
    }
    return NULL;
}

/* Has PATH no folder above it worth looking at ("/", "C:", "\\server\share")? */
static int is_top_level(const char *path)
{
#ifdef PLATFORM_WINDOWS
    if (path[0] == '\\' && path[1] == '\\')
        return strchr(path + 2, '\\') == NULL || strchr(strchr(path + 2, '\\') + 1, '\\') == NULL;
    return strlen(path) <= 3;
#else
    return path[0] == '\0' || strcmp(path, "/") == 0;
#endif
}

/*
 * Why ROOT is, or is part of, a software project - or NULL. Sorting the
 * sources of a project would break it. The directory itself is examined
 * and every folder above it, up to (not including) the home directory.
 */
static const char *project_reason(const char *root, pal_dir *dir)
{
    static char reason[256];
    const char *mark = project_mark(dir);
    if (mark != NULL) {
        snprintf(reason, sizeof reason, "it looks like a software project (%s found in it)", mark);
        return reason;
    }
    char *path = xstrdup(root);
    const char *found = NULL;
    while (found == NULL) {
        char *sep = strrchr(path, NATIVE_SEP);
        if (sep == NULL)
            break;
        *sep = '\0';
        if (is_top_level(path) || (P.home[0] != '\0' && same_path(path, P.home)))
            break;
        int e;
        pal_dir *up = pal_dir_open_root(path, NULL, &e);
        if (up != NULL) {
            mark = project_mark(up);
            if (mark != NULL) {
                snprintf(reason, sizeof reason, "it is inside a software project (%s found in %s)",
                         mark, show(path));
                found = reason;
            }
            pal_dir_close(up);
        }
    }
    free(path);
    return found;
}

/*
 * Why ROOT must not be sorted, or NULL. FOR_UNDO: only the checks that
 * depend on where the directory is, not on what it contains - they apply
 * to every operation: sorting, undo and the repair of an interrupted run.
 */
static const char *protected_reason(const char *root, pal_dir *dir, int for_undo)
{
    static char reason_buf[128];
    const char *reason;

    if (any_component(root, is_hidden_component))
        return "it is, or is inside, a hidden directory";
    reason = platform_protected_reason(root);
    if (reason != NULL || for_undo)
        return reason;
    if (any_component(root, is_managed_name)) {
        snprintf(reason_buf, sizeof reason_buf,
                 "it is managed by %s (run %s on its parent directory)", PROG, PROG);
        return reason_buf;
    }
    return project_reason(root, dir);
}

/* Does ROOT contain the configuration or the state directory of autosort? */
static int holds_own_files(const char *root)
{
    const char *const own[] = { P.conf_root, P.state_dir };
    int inside = 0;
    char *lroot = pal_lower_dup(root);
    for (size_t i = 0; i < 2; i++) {
        char *lown = pal_lower_dup(own[i]);
#ifdef PLATFORM_WINDOWS
        inside |= depth_below(lown, lroot) >= 0;
#else
        inside |= depth_below(own[i], root) >= 0;
#endif
        free(lown);
    }
    free(lroot);
    return inside;
}

/* Open the directory given with -d and pin it: T.root, T.dir. */
static void resolve_target(const char *arg)
{
    int e;
    if (arg[0] == '\0')
        usage_die("empty directory name");
    if (has_control_chars(arg))
        die("directory name contains control characters");
    T.dir = pal_dir_open_root(arg, &T.root, &e);
    if (T.dir == NULL) {
        if (e == PAL_ENOENT)
            die("no such directory: %s", show(arg));
        if (e == PAL_ENOTDIR)
            die("not a directory: %s", show(arg));
        die("cannot enter directory: %s (%s)", show(arg), pal_strerror(e));
    }
    if (has_control_chars(T.root))
        die("directory name contains control characters");
}

/* A managed folder must be a real directory, or not exist yet. */
static void require_real_dir_or_absent(const char *name)
{
    pal_stat st;
    int e = pal_stat_child(T.dir, name, &st);
    if (e == PAL_ENOENT)
        return;
    if (e != PAL_OK)
        die("cannot examine %s (%s)", name, pal_strerror(e));
    if (st.type == PAL_T_LINK)
        die("%s is a symbolic link; refusing to use it", name);
    if (st.type != PAL_T_DIR)
        die("%s exists but is not a directory", name);
}

/* Everything a sort, a duplicate scan or a report needs. */
static void open_target(void)
{
    resolve_target(opt.dir);
    const char *reason = protected_reason(T.root, T.dir, 0);
    if (reason != NULL)
        die("refusing to work on %s: %s", show(T.root), reason);
    if (holds_own_files(T.root))
        die("refusing to work on %s: it contains the settings or the history of %s", show(T.root), PROG);
    T.dest_base = cfg.use_sorted ? SORTED_DIR : "";
    if (cfg.use_sorted)
        require_real_dir_or_absent(SORTED_DIR);
    require_real_dir_or_absent(UNKNOWN_DIR);
}

/* One autosort at a time in a directory, whatever its configuration. */
static void lock_directory(pal_dir *dir, const char *path)
{
    int rc = pal_dir_lock(dir);
    if (rc > 0)
        die("another %s is working on %s", PROG, show(path));
    if (rc < 0)
        die("cannot lock %s (%s): refusing to work without the lock", show(path), pal_errtext());
}

/* The rules of every source, in the documented order. An invalid rule
 * stops the run before anything is changed. */
static void load_rules(void)
{
    char *problem;
    linereader r;

    for (size_t i = 0; BUILTIN_RULES[i] != NULL; i++)
        if (add_rule('x', 'b', BUILTIN_RULES[i], "") != NULL)
            die("internal error: built-in rule %s", BUILTIN_RULES[i]);
    if (conf_open(&r, P.ignore_file)) {
        problem = read_ignore_rules(&r, show(P.ignore_file), 'g', "");
        lr_close(&r);
        if (problem != NULL)
            die("%s - fix or remove this rule (nothing was changed)", problem);
    }
    if (T.dir != NULL) {
        problem = load_local_rules(T.dir, "");
        if (problem != NULL)
            die("%s - fix or remove this rule (nothing was changed)", problem);
    }
    for (size_t i = 0; i < cli_exclude.count; i++) {
        const char *why = add_rule('x', 'c', cli_exclude.items[i], "");
        if (why != NULL)
            usage_die("invalid pattern '%s': %s", show(cli_exclude.items[i]), why);
    }
    for (size_t i = 0; i < cli_include.count; i++) {
        const char *why = add_rule('i', 'c', cli_include.items[i], "");
        if (why != NULL)
            usage_die("invalid pattern '%s': %s", show(cli_include.items[i]), why);
    }
}

/* ======================================================================
 * 15. Classification
 * ==================================================================== */

typedef struct {
    char       *ext;        /* extension used for the decision ("" = none) */
    const char *dir;        /* destination folder (NULL = not registered)  */
    size_t      stem_len;   /* NAME[0..stem_len) is the stem; the rest is  */
                            /* the suffix a clash counter is put before    */
} classification;

/*
 * The longest registered extension wins: "a.tar.gz" is "tar.gz", not "gz".
 * LNAME is NAME with ASCII letters in lower case (same byte offsets).
 */
static void classify(const char *lname, classification *c)
{
    size_t len = strlen(lname);
    c->ext = xstrdup("");
    c->dir = NULL;
    c->stem_len = len;

    const char *dot1 = strrchr(lname, '.');
    if (dot1 == NULL || dot1 == lname || !valid_segment(dot1 + 1, strlen(dot1 + 1)))
        return;
    free(c->ext);
    c->ext = xstrdup(dot1 + 1);
    c->stem_len = (size_t)(dot1 - lname);

    /* second and third segment from the right, when there are any */
    const char *dot2 = NULL, *dot3 = NULL;
    for (const char *p = dot1 - 1; p > lname; p--) {
        if (*p == '.') {
            dot2 = p;
            break;
        }
    }
    if (dot2 != NULL && valid_segment(dot2 + 1, (size_t)(dot1 - dot2 - 1))) {
        for (const char *p = dot2 - 1; p > lname; p--) {
            if (*p == '.') {
                dot3 = p;
                break;
            }
        }
        if (dot3 != NULL && valid_segment(dot3 + 1, (size_t)(dot2 - dot3 - 1))) {
            const char *dir = map_get(dot3 + 1, NULL);
            if (dir != NULL) {
                free(c->ext);
                c->ext = xstrdup(dot3 + 1);
                c->dir = dir;
                c->stem_len = (size_t)(dot3 - lname);
                return;
            }
        }
        const char *dir = map_get(dot2 + 1, NULL);
        if (dir != NULL) {
            free(c->ext);
            c->ext = xstrdup(dot2 + 1);
            c->dir = dir;
            c->stem_len = (size_t)(dot2 - lname);
            return;
        }
    }
    c->dir = map_get(dot1 + 1, NULL);
}

/*
 * -b date|name|size: the folder for a file, decided by its time stamp, its
 * name or its size instead of its extension. The folder name is built here
 * from a fixed vocabulary - a number, a letter - and never from text taken
 * from the file or the command line. 0 if it cannot be built.
 *
 *   date   date_2026_12        year and month of the last modification,
 *          date_unknown        local time (a year outside 1601-9999)
 *   name   name_a ... name_z   first character of the name (ASCII letters,
 *          name_0_9            upper or lower case), a digit,
 *          name_other          or anything else
 *   size   size_0_empty        0 bytes
 *          size_1_under_1mb    less than 1 MiB
 *          size_2_under_100mb  less than 100 MiB
 *          size_3_under_1gb    less than 1 GiB
 *          size_4_1gb_or_more
 */
static int by_folder(int by, const char *lname, const pal_stat *st, char out[40])
{
    const uint64_t MIB = (uint64_t)1 << 20;
    out[0] = '\0';
    if (by == BY_DATE) {
        int64_t year;
        int month;
        if (!pal_local_month(st->mtime_sec, &year, &month))
            civil_from_epoch(st->mtime_sec, &year, &month);     /* no local time: UTC */
        if (year < 1601 || year > 9999 || month < 1 || month > 12)
            snprintf(out, 40, "date_unknown");
        else
            snprintf(out, 40, "date_%04d_%02d", (int)year, month);
    } else if (by == BY_NAME) {
        char c = lname[0];
        if (c >= 'A' && c <= 'Z')
            c = (char)(c - 'A' + 'a');
        if (c >= 'a' && c <= 'z')
            snprintf(out, 40, "name_%c", c);
        else if (c >= '0' && c <= '9')
            snprintf(out, 40, "name_0_9");
        else
            snprintf(out, 40, "name_other");
    } else if (by == BY_SIZE) {
        snprintf(out, 40, "%s", st->size == 0 ? "size_0_empty"
                              : st->size < MIB ? "size_1_under_1mb"
                              : st->size < 100 * MIB ? "size_2_under_100mb"
                              : st->size < 1024 * MIB ? "size_3_under_1gb" : "size_4_1gb_or_more");
    }
    return valid_dirname(out);          /* the same rule as for every other folder */
}
/* ======================================================================
 * 16. Transaction log
 *
 * One log per run, in the journal directory:
 *   <ID>.open      being written (left behind only by a crash)
 *   <ID>.journal   finished, can be undone
 *   <ID>.partial   undone, but some files had to stay
 *   <ID>.undone    undone
 *
 * After the header line every line is one record:
 *       <chain> <number> <tag> <text>
 * <number> counts the records from 1. <chain> is SHA-256(previous chain,
 * number, tag and text) in hexadecimal: a record that
 * was damaged, removed, inserted or reordered breaks the chain, and a log
 * with a broken chain is never acted upon.
 *
 *   I id / B begin / T <identity> stable|volatile <audience> <permissions> <directory>
 *   K <identity> folder      a folder that was created
 *   X reason path            a file or folder that was left alone
 *   S source                 \  written, and flushed to the disk,
 *   F state before            > before the file is moved
 *   D destination            /  (repeated if the name was taken meanwhile)
 *   C state after            the move was done and verified
 *   N reason                 the move was not done
 *   A reason                 what happened could not be established
 *   E key=value ...          end of the run
 *   P date                   an undo begins
 *   R number                 the move recorded as <number> is about to be undone
 *   Y number state           it was undone          Z number reason   it was not
 *   U key=value ...          end of the undo
 *
 * Paths are relative to the directory, "/"-separated, with "\", line feed
 * and carriage return written as "\\", "\n", "\r". A state is
 *   <identity> <size> <mtime s> <mtime ns> <ctime s> <ctime ns> <sha-256 | ->
 * and an identity is "<volume>:<file number>" in hexadecimal.
 * ==================================================================== */

/* --- the state of a file, as recorded ---------------------------------- */

typedef struct {
    uint64_t id_hi, id_lo;      /* identity, in its lasting form            */
    uint64_t size;
    int64_t  mtime_sec, ctime_sec;
    uint32_t mtime_nsec, ctime_nsec;
    char     hash[65];          /* SHA-256 in hexadecimal, "" = not recorded */
} filestate;

static void state_from_stat(filestate *fs, const pal_stat *st)
{
    memset(fs, 0, sizeof *fs);
    pal_stat_log_id(st, &fs->id_hi, &fs->id_lo);
    fs->size = st->size;
    fs->mtime_sec = st->mtime_sec;
    fs->mtime_nsec = st->mtime_nsec;
    fs->ctime_sec = st->ctime_sec;
    fs->ctime_nsec = st->ctime_nsec;
}

static void sb_add_hex64(sbuf *b, uint64_t v)
{
    char tmp[CHAIN_LEN + 1];
    size_t i = sizeof tmp;
    do {
        tmp[--i] = "0123456789abcdef"[v & 15u];
        v >>= 4;
    } while (v != 0);
    sb_add(b, tmp + i, sizeof tmp - i);
}

static int parse_hex64(const char *s, size_t n, uint64_t *out)
{
    uint64_t v = 0;
    if (n == 0 || n > 16)
        return 0;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        unsigned d;
        if (c >= '0' && c <= '9')
            d = (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f')
            d = (unsigned)(c - 'a') + 10u;
        else
            return 0;
        v = (v << 4) | d;
    }
    *out = v;
    return 1;
}

static void id_format(sbuf *b, uint64_t hi, uint64_t lo)
{
    sb_add_hex64(b, hi);
    sb_addc(b, ':');
    sb_add_hex64(b, lo);
}

/* "<hi>:<lo>" at the start of S, followed by a blank or the end. Returns
 * the number of characters used, 0 when it is not an identity. */
static size_t id_parse(const char *s, uint64_t *hi, uint64_t *lo)
{
    const char *colon = strchr(s, ':');
    size_t tail = colon != NULL ? strcspn(colon + 1, " ") : 0;
    if (colon == NULL || !parse_hex64(s, (size_t)(colon - s), hi) || !parse_hex64(colon + 1, tail, lo))
        return 0;
    return (size_t)(colon - s) + 1 + tail;
}

static void state_format(sbuf *b, const filestate *fs)
{
    id_format(b, fs->id_hi, fs->id_lo);
    sb_addc(b, ' ');
    sb_add_u64(b, fs->size);
    sb_addc(b, ' ');
    sb_add_i64(b, fs->mtime_sec);
    sb_addc(b, ' ');
    sb_add_u64(b, fs->mtime_nsec);
    sb_addc(b, ' ');
    sb_add_i64(b, fs->ctime_sec);
    sb_addc(b, ' ');
    sb_add_u64(b, fs->ctime_nsec);
    sb_addc(b, ' ');
    sb_adds(b, fs->hash[0] != '\0' ? fs->hash : "-");
}

/* Strict: the text must be exactly what state_format() writes. */
static int state_parse(const char *text, filestate *fs)
{
    strlist w = { 0 };
    uint64_t mns = 0, cns = 0;
    int ok;
    memset(fs, 0, sizeof *fs);
    split_words(text, &w);
    ok = w.count == 7 && id_parse(w.items[0], &fs->id_hi, &fs->id_lo) == strlen(w.items[0])
         && parse_u64(w.items[1], 20, &fs->size)
         && parse_i64(w.items[2], &fs->mtime_sec) && parse_u64(w.items[3], 9, &mns)
         && parse_i64(w.items[4], &fs->ctime_sec) && parse_u64(w.items[5], 9, &cns);
    if (ok && strcmp(w.items[6], "-") != 0) {
        ok = strlen(w.items[6]) == 64 && strspn(w.items[6], "0123456789abcdef") == 64;
        if (ok)
            memcpy(fs->hash, w.items[6], 65);
    }
    sl_free(&w);
    if (ok) {
        sbuf again = { 0 };
        fs->mtime_nsec = (uint32_t)mns;
        fs->ctime_nsec = (uint32_t)cns;
        state_format(&again, fs);
        ok = strcmp(sb_str(&again), text) == 0;     /* one spelling only */
        sb_free(&again);
    }
    return ok;
}

/* SHA-256 of the regular file NAME of D, in hexadecimal. 0, or -1. */
static int sha256_of(pal_dir *d, const char *name, char hex[65])
{
    int e, n, rc = -1;
    pal_file *f = pal_dir_open_file(d, name, &e);
    if (f != NULL) {
        sha256_ctx ctx;
        uint8_t digest[32];
        char *buf = xmalloc(IO_CHUNK);
        sha256_init(&ctx);
        while ((n = pal_file_read(f, buf, IO_CHUNK)) > 0 && !g_interrupted)
            sha256_update(&ctx, buf, (size_t)n);
        if (n == 0) {
            sha256_final(&ctx, digest);
            for (int i = 0; i < 32; i++)
                snprintf(hex + 2 * i, 3, "%02x", digest[i]);
            rc = 0;
        }
        free(buf);
        pal_file_close(f);
    }
    return rc;
}

/*
 * Is the file NAME of D (as it is NOW) the file recorded as REC?
 *   - A recorded checksum decides: the content must be the same.
 *   - Otherwise the file must be the same object (identity), with the same
 *     size and modification time, to the nanosecond. UNTOUCHED: its change
 *     time must be the recorded one as well - the system updates it on every
 *     modification of the file and no program can set it back.
 * Size and date alone are never accepted as proof.
 */
static int state_matches(const filestate *rec, pal_dir *d, const char *name, const pal_stat *now,
                         int untouched)
{
    if (now->type != PAL_T_FILE || now->size != rec->size)
        return 0;
    if (rec->hash[0] != '\0') {
        char hex[65];
        return !now->offline && sha256_of(d, name, hex) == 0 && strcmp(hex, rec->hash) == 0;
    }
    uint64_t hi, lo;
    if (!now->has_id)
        return 0;
    pal_stat_log_id(now, &hi, &lo);
    if (hi != rec->id_hi || lo != rec->id_lo || now->mtime_sec != rec->mtime_sec
        || now->mtime_nsec != rec->mtime_nsec)
        return 0;
    return !untouched || (now->ctime_sec == rec->ctime_sec && now->ctime_nsec == rec->ctime_nsec);
}

/* --- paths in a log ---------------------------------------------------- */

static void enc_path(sbuf *b, const char *s)
{
    for (; *s != '\0'; s++) {
        if (*s == '\\')
            sb_adds(b, "\\\\");
        else if (*s == '\n')
            sb_adds(b, "\\n");
        else if (*s == '\r')
            sb_adds(b, "\\r");
        else
            sb_addc(b, *s);
    }
}

/* The reverse of enc_path(); the caller frees the result. */
static char *dec_path(const char *s)
{
    sbuf b = { 0 };
    for (; *s != '\0'; s++) {
        if (*s == '\\' && s[1] == 'n') {
            sb_addc(&b, '\n');
            s++;
        } else if (*s == '\\' && s[1] == 'r') {
            sb_addc(&b, '\r');
            s++;
        } else if (*s == '\\' && s[1] == '\\') {
            sb_addc(&b, '\\');
            s++;
        } else {
            sb_addc(&b, *s);
        }
    }
    return sb_detach(&b);
}

/* Does no component of REL begin with a dot? */
static int no_hidden_part(const char *rel)
{
    const char *p = rel;
    while (p != NULL) {
        if (p[0] == '.')
            return 0;
        p = strchr(p, '/');
        if (p != NULL)
            p++;
    }
    return 1;
}

/* Number of components of REL, each returned in PARTS (the list owns them). */
static size_t split_rel_parts(const char *rel, strlist *parts)
{
    for (const char *p = rel;;) {
        const char *slash = strchr(p, '/');
        size_t n = slash != NULL ? (size_t)(slash - p) : strlen(p);
        sl_push(parts, xstrndup(p, n));
        if (slash == NULL)
            return parts->count;
        p = slash + 1;
    }
}

/* Is DERIVED the name ORIG with a clash counter: "a.pdf" -> "a_7.pdf"? */
static int is_clash_name(const char *orig, const char *derived)
{
    size_t ol = strlen(orig), dl = strlen(derived);
    if (dl < ol + 2 || dl > ol + 5)
        return 0;
    size_t digits = dl - ol - 1;
    for (size_t k = 1; k <= ol; k++) {
        if (memcmp(derived, orig, k) != 0 || derived[k] != '_' || derived[k + 1] == '0')
            continue;
        if (strspn(derived + k + 1, "0123456789") >= digits && strcmp(derived + k + 1 + digits, orig + k) == 0)
            return 1;
    }
    return 0;
}

/*
 * The checks below are what makes a log data and not trust: whatever a log
 * says, it can only describe moves that a sort could have made - a visible
 * file, taken from an ordinary place below the directory, put into one of
 * the folders autosort manages, under its own name or with a clash counter.
 */

/* A place a file can have been taken from. */
static int valid_source_rel(const char *rel)
{
    strlist parts = { 0 };
    int ok = rel_is_safe(rel) && no_hidden_part(rel);
    if (ok) {
        size_t n = split_rel_parts(rel, &parts);
        if (ascii_casecmp(parts.items[0], SORTED_DIR) == 0)
            ok = 0;                                     /* never taken out of 00_sorted */
        else if (ascii_casecmp(parts.items[0], UNKNOWN_DIR) == 0)
            ok = (n == 2);                              /* 99_unknown/<file> only */
    }
    sl_free(&parts);
    return ok;
}

/* A place the file SRC can have been put. */
static int valid_destination_rel(const char *src, const char *dst)
{
    strlist parts = { 0 };
    const char *sname = strrchr(src, '/') != NULL ? strrchr(src, '/') + 1 : src;
    const char *dname = NULL;
    int ok = rel_is_safe(dst) && no_hidden_part(dst);
    if (ok) {
        size_t n = split_rel_parts(dst, &parts);
        if (n == 3 && strcmp(parts.items[0], SORTED_DIR) == 0 && valid_dirname(parts.items[1])) {
            dname = parts.items[2];
        } else if (n == 2 && strcmp(parts.items[0], UNKNOWN_DIR) == 0) {
            dname = parts.items[1];
        } else if (n == 2 && valid_dirname(parts.items[0]) && !is_managed_name(parts.items[0])) {
            dname = parts.items[1];
        }
        ok = dname != NULL && (strcmp(dname, sname) == 0 || is_clash_name(sname, dname));
        /* never within one folder */
        if (ok) {
            size_t sdir = (size_t)(sname - src), ddir = strlen(dst) - strlen(dname);
            char *a = xstrndup(src, sdir), *b = xstrndup(dst, ddir);
            ok = ascii_casecmp(a, b) != 0;
            free(a);
            free(b);
        }
    }
    sl_free(&parts);
    return ok;
}

/* A folder autosort can have created. */
static int valid_created_rel(const char *rel)
{
    strlist parts = { 0 };
    int ok = rel_is_safe(rel);
    if (ok) {
        size_t n = split_rel_parts(rel, &parts);
        if (n == 1)
            ok = strcmp(rel, SORTED_DIR) == 0 || strcmp(rel, UNKNOWN_DIR) == 0
                 || (valid_dirname(rel) && !is_managed_name(rel));
        else
            ok = n == 2 && strcmp(parts.items[0], SORTED_DIR) == 0 && valid_dirname(parts.items[1]);
    }
    sl_free(&parts);
    return ok;
}

/* --- writing ----------------------------------------------------------- */

static void chain_next(const char *prev, unsigned long seq, const char *body, char out[CHAIN_LEN + 1])
{
    sha256_ctx c;
    uint8_t digest[32];
    char number[24];
    snprintf(number, sizeof number, " %lu ", seq);
    sha256_init(&c);
    sha256_update(&c, prev, CHAIN_LEN);
    sha256_update(&c, number, strlen(number));
    sha256_update(&c, body, strlen(body));
    sha256_final(&c, digest);
    for (int i = 0; i < CHAIN_LEN / 2; i++)
        snprintf(out + 2 * i, 3, "%02x", digest[i]);
}

/* Where the next record of a log goes. */
typedef struct {
    pal_file     *f;
    unsigned long seq;          /* number of the last record written */
    char          chain[CHAIN_LEN + 1];    /* its chain value                   */
} logwriter;

/* Append the record BODY ("<tag> <text>") to TEXT, continuing the chain. */
static void chain_append(sbuf *text, unsigned long *seq, char chain[CHAIN_LEN + 1], const char *body)
{
    char next[CHAIN_LEN + 1];
    chain_next(chain, *seq + 1, body, next);
    sb_addf(text, "%s %lu %s\n", next, *seq + 1, body);
    memcpy(chain, next, CHAIN_LEN + 1);
    (*seq)++;
}

/*
 * Write one record. SYNC: it must be on the disk before the next step is
 * taken. Returns 0, or -1 when the log cannot be written - the caller must
 * then stop: nothing may be done that the log does not know about.
 */
static int lw_write(logwriter *w, int sync, const char *body)
{
    sbuf line = { 0 };
    unsigned long seq = w->seq;
    char chain[CHAIN_LEN + 1];
    memcpy(chain, w->chain, CHAIN_LEN + 1);
    chain_append(&line, &seq, chain, body);
    int rc = pal_file_write(w->f, sb_str(&line), line.len);
    if (rc == 0 && sync && cfg.durable != DURABLE_NO)
        rc = pal_file_sync(w->f);
    if (rc == 0) {
        w->seq = seq;
        memcpy(w->chain, chain, CHAIN_LEN + 1);
    }
    sb_free(&line);
    return rc;
}

/* The log of the running sort. */
static struct {
    logwriter     w;        /* w.f is NULL in a preview                  */
    char         *id;
    char         *path;
    unsigned long changes;  /* moves and created folders                 */
    int           unsynced; /* something could not be flushed to the disk */
    unsigned long anomalies;/* moves whose outcome could not be established */
    size_t        bytes;    /* size of the log so far                   */
    char          error[256]; /* why the log could not be written        */
} J;

static strmap touched_dirs;     /* directories whose entries were changed */

/*
 * Add a record to the log of the running sort; PATH, when given, is
 * appended in its one-line form. On failure the run is marked as broken:
 * no further file is moved and the log stays open for the next run.
 */
static int jlog(int sync, const char *tag_and_text, const char *path)
{
    if (J.w.f == NULL)
        return 0;               /* a preview keeps no log */
    if (g_log_broken)
        return -1;
    sbuf body = { 0 };
    sb_adds(&body, tag_and_text);
    if (path != NULL)
        enc_path(&body, path);
    int rc = lw_write(&J.w, sync, sb_str(&body));
    J.bytes += body.len + 24;
    sb_free(&body);
    if (rc != 0) {
        g_log_broken = 1;
        snprintf(J.error, sizeof J.error, "%s", pal_errtext());
    } else if (tag_and_text[0] == 'A') {
        J.anomalies++;          /* such a log is never thrown away */
    }
    if (J.bytes > MAX_SORT_LOG_BYTES && !g_log_full) {
        g_log_full = 1;         /* a log must stay small enough to be read back and undone */
        warn("this run has reached the size limit of a transaction log; run %s again for the rest", PROG);
    }
    return rc;
}

/* --- reading ----------------------------------------------------------- */

enum { MV_PENDING, MV_DONE, MV_NOT, MV_ANOMALY };       /* what became of a move */
enum { UN_NONE, UN_PENDING, UN_RESTORED, UN_KEPT };     /* ... and of its undo   */

typedef struct {
    unsigned long seq;          /* number of its S record */
    char         *src, *dst;
    filestate     before, after;
    uint64_t      sdir_hi, sdir_lo;     /* identity of the folder it was taken from */
    uint64_t      ddir_hi, ddir_lo;     /* ... and of the folder it was put into    */
    char          origin[48];   /* who could reach it there (see audience_format)  */
    filestate     restored;     /* its state when an undo put it back              */
    char          kept_code[16];/* why the last undo left it where it is           */
    int           stage;        /* 1: S read, 2: F read, 3: D read */
    int           outcome, undo;
    char         *note;         /* text of its N or A record */
} log_move;

typedef struct { char *rel; uint64_t id_hi, id_lo; } log_dir;

/* A transaction log, read and verified. */
typedef struct {
    char         *id, *begin, *root;
    uint64_t      root_hi, root_lo;     /* identity of the directory           */
    char          base_origin[48];      /* who could reach the directory itself */
    char          base_fp[17];          /* its permissions and those above it  */
    int           volatile_ids;         /* ... which may not survive a remount */
    log_move     *moves;
    size_t        n_moves, cap_moves;
    log_dir      *dirs;
    size_t        n_dirs, cap_dirs;
    strlist       skipped;              /* "reason path" of every X record     */
    int           phase;                /* 0-2: header, 3: sorting, 4: ended   */
    int           interrupted;          /* the run did not complete            */
    long          scanned;
    unsigned long errors;
    int           undo_passes, undo_open;
    char         *last_undo;            /* text of the last U record           */
    unsigned long seq;
    char          chain[CHAIN_LEN + 1];
    sbuf          text;                 /* every verified line, as it was read */
    int           torn;                 /* a damaged last line was left out    */
} txn_log;

static void log_free(txn_log *log)
{
    for (size_t i = 0; i < log->n_moves; i++) {
        free(log->moves[i].src);
        free(log->moves[i].dst);
        free(log->moves[i].note);
    }
    for (size_t i = 0; i < log->n_dirs; i++)
        free(log->dirs[i].rel);
    free(log->moves);
    free(log->dirs);
    free(log->id);
    free(log->begin);
    free(log->root);
    free(log->last_undo);
    sl_free(&log->skipped);
    sb_free(&log->text);
    memset(log, 0, sizeof *log);
}

/* "20261205-104500-001": digits in three groups. */
static int valid_id(const char *s)
{
    size_t n = strlen(s), groups = 1;
    if (n < 5 || n > 40 || s[0] == '-' || s[n - 1] == '-')
        return 0;
    for (size_t i = 0; i < n; i++) {
        if (s[i] == '-') {
            if (s[i - 1] == '-')
                return 0;
            groups++;
        } else if (s[i] < '0' || s[i] > '9') {
            return 0;
        }
    }
    return groups == 3;
}

/* "<ID>.<kind>" -> kind, or NULL when NAME is not a log of ours. */
static const char *log_kind(const char *name)
{
    /* open: being written, or interrupted;  journal: finished;  partial:
     * partly undone;  undone;  review: undone as far as possible, with
     * moves whose outcome is unknown - kept until the user removes it */
    static const char *const kinds[] = { "open", "journal", "partial", "undone", "review", NULL };
    const char *dot = strchr(name, '.');
    if (dot == NULL)
        return NULL;
    char *id = xstrndup(name, (size_t)(dot - name));
    int ok = valid_id(id);
    free(id);
    for (size_t i = 0; ok && kinds[i] != NULL; i++)
        if (strcmp(dot + 1, kinds[i]) == 0)
            return kinds[i];
    return NULL;
}

static char *log_path(const char *name)
{
    return path_join(P.journal_dir, name);
}

/* The move whose S record has the number SEQ, or NULL. */
static log_move *log_find_move(txn_log *log, unsigned long seq)
{
    size_t lo = 0, hi = log->n_moves;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (log->moves[mid].seq == seq)
            return &log->moves[mid];
        if (log->moves[mid].seq < seq)
            lo = mid + 1;
        else
            hi = mid;
    }
    return NULL;
}

/* "<number>" or "<number> <rest>": the move it names; *REST gets the rest. */
static log_move *log_move_ref(txn_log *log, const char *text, const char **rest)
{
    size_t n = strspn(text, "0123456789");
    uint64_t seq;
    char *digits = xstrndup(text, n);
    int ok = parse_u64(digits, 12, &seq) && (text[n] == '\0' || text[n] == ' ');
    free(digits);
    if (!ok)
        return NULL;
    *rest = text[n] == ' ' ? text + n + 1 : text + n;
    return log_find_move(log, (unsigned long)seq);
}

/*
 * Take one verified record into LOG. Returns NULL, or why the record is
 * not acceptable where it stands: the records of a log must tell a story
 * that a run of autosort can have written, in that order.
 */
/* The word that says who could reach a file: -  O  P[uid]  G<gid>.[uid] */
static int valid_audience_word(const char *s, size_t n)
{
    size_t i = 1, digits = 0;
    if (n == 0 || n >= sizeof ((log_move *)0)->origin || strchr("-OPG", s[0]) == NULL)
        return 0;
    if (s[0] == '-' || s[0] == 'O')
        return n == 1;
    if (s[0] == 'G') {
        for (; i < n && s[i] >= '0' && s[i] <= '9'; i++)
            digits++;
        if (digits == 0 || digits > 10 || i == n || s[i] != '.')
            return 0;
        i++;
    }
    for (digits = 0; i < n && s[i] >= '0' && s[i] <= '9'; i++)
        digits++;
    return i == n && digits <= 10;
}

static const char *log_apply(txn_log *log, char tag, const char *text, const char *file_id)
{
    log_move *m = (log->n_moves > 0 && log->moves[log->n_moves - 1].outcome == MV_PENDING)
                      ? &log->moves[log->n_moves - 1] : NULL;     /* the move being described */
    uint64_t hi, lo;
    size_t used;

    switch (tag) {
    case 'I':
        if (log->phase != 0 || !valid_id(text) || strcmp(text, file_id) != 0)
            return "unexpected or wrong transaction ID";
        log->id = xstrdup(text);
        log->phase = 1;
        return NULL;
    case 'B':
        if (log->phase != 1)
            return "misplaced date";
        log->begin = xstrdup(text);
        log->phase = 2;
        return NULL;
    case 'T':
        used = id_parse(text, &log->root_hi, &log->root_lo);
        if (log->phase != 2 || used == 0)
            return "misplaced or malformed directory record";
        if (strncmp(text + used, " stable ", 8) == 0)
            log->volatile_ids = 0;
        else if (strncmp(text + used, " volatile ", 10) == 0)
            log->volatile_ids = 1;
        else
            return "malformed directory record";
        {   /* <audience> <16 hex digits> <path> */
            const char *word = strchr(text + used + 1, ' ') + 1, *space = strchr(word, ' ');
            if (space == NULL || !valid_audience_word(word, (size_t)(space - word))
                || strspn(space + 1, "0123456789abcdef") != 16 || space[17] != ' ')
                return "malformed directory record";
            memcpy(log->base_origin, word, (size_t)(space - word));
            memcpy(log->base_fp, space + 1, 16);
            log->root = dec_path(space + 18);
        }
        if (log->root[0] == '\0' || has_control_chars(log->root))
            return "invalid directory name";
        log->phase = 3;
        return NULL;
    default:
        break;
    }
    if (log->phase < 3)
        return "record before the end of the header";

    if (log->phase == 3) {
        switch (tag) {
        case 'K': {
            used = id_parse(text, &hi, &lo);
            if (m != NULL || used == 0 || text[used] != ' ')
                return "misplaced or malformed folder record";
            char *rel = dec_path(text + used + 1);
            if (!valid_created_rel(rel)) {
                free(rel);
                return "a folder that autosort does not create";
            }
            if (log->n_dirs == log->cap_dirs) {
                log->cap_dirs = log->cap_dirs != 0 ? size_mul(log->cap_dirs, 2) : 16;
                log->dirs = xrealloc(log->dirs, size_mul(log->cap_dirs, sizeof *log->dirs));
            }
            log->dirs[log->n_dirs].rel = rel;
            log->dirs[log->n_dirs].id_hi = hi;
            log->dirs[log->n_dirs].id_lo = lo;
            log->n_dirs++;
            return NULL;
        }
        case 'X':
            if (m != NULL)
                return "misplaced record";
            sl_push(&log->skipped, xstrdup(text));
            return NULL;
        case 'S': {
            char *src = dec_path(text);
            if (m != NULL || !valid_source_rel(src)) {
                free(src);
                return "misplaced source, or a place files are not taken from";
            }
            if (log->n_moves == log->cap_moves) {
                log->cap_moves = log->cap_moves != 0 ? size_mul(log->cap_moves, 2) : 64;
                log->moves = xrealloc(log->moves, size_mul(log->cap_moves, sizeof *log->moves));
            }
            m = &log->moves[log->n_moves++];
            memset(m, 0, sizeof *m);
            m->seq = log->seq + 1;
            m->src = src;
            m->stage = 1;
            return NULL;
        }
        case 'F':
            if (m == NULL || m->stage != 1 || !state_parse(text, &m->before))
                return "misplaced or malformed state";
            m->stage = 2;
            return NULL;
        case 'D': {
            /* D <source folder> <destination folder> <audience> <path> */
            uint64_t shi, slo;
            const char *p = text, *word, *space;
            if (m == NULL || m->stage < 2)
                return "misplaced destination";
            if ((used = id_parse(p, &shi, &slo)) == 0 || p[used] != ' ')
                return "malformed destination";
            p += used + 1;
            if ((used = id_parse(p, &hi, &lo)) == 0 || p[used] != ' ')
                return "malformed destination";
            word = p + used + 1;
            space = strchr(word, ' ');
            if (space == NULL || !valid_audience_word(word, (size_t)(space - word)))
                return "malformed destination";
            char *dst = dec_path(space + 1);
            if (!valid_destination_rel(m->src, dst)) {
                free(dst);
                return "a place files are not put";
            }
            free(m->dst);
            m->dst = dst;
            m->sdir_hi = shi;
            m->sdir_lo = slo;
            m->ddir_hi = hi;
            m->ddir_lo = lo;
            memcpy(m->origin, word, (size_t)(space - word));
            m->origin[space - word] = '\0';
            m->stage = 3;
            return NULL;
        }
        case 'C':
            if (m == NULL || m->stage != 3 || !state_parse(text, &m->after))
                return "misplaced or malformed confirmation";
            m->outcome = MV_DONE;
            return NULL;
        case 'N':
        case 'A':
            if (m == NULL)
                return "misplaced record";
            m->outcome = tag == 'N' ? MV_NOT : MV_ANOMALY;
            m->note = xstrdup(text);
            return NULL;
        case 'W': {
            /* the last confirmation is withdrawn: the file was found back at
             * its old place (not-moved), or could not be found (unknown) */
            log_move *last = log->n_moves > 0 ? &log->moves[log->n_moves - 1] : NULL;
            int back = strcmp(text, "not-moved") == 0;
            if (m != NULL || last == NULL || last->outcome != MV_DONE || (!back && strcmp(text, "unknown") != 0))
                return "misplaced record";
            last->outcome = back ? MV_NOT : MV_ANOMALY;
            free(last->note);
            last->note = xstrdup(back ? "confirmed, then taken back" : "confirmed, but not found afterwards");
            return NULL;
        }
        case 'E': {
            strlist w = { 0 };
            if (m != NULL)
                return "the run ends in the middle of a move";
            log->scanned = -1;
            split_words(text, &w);
            for (size_t i = 0; i < w.count; i++) {
                const char *kv = w.items[i];
                uint64_t num;
                if (strcmp(kv, "status=INTERRUPTED") == 0)
                    log->interrupted = 1;
                else if (starts_with(kv, "scanned=") && parse_u64(kv + 8, 9, &num))
                    log->scanned = (long)num;
                else if (starts_with(kv, "errors=") && parse_u64(kv + 7, 9, &num))
                    log->errors = (unsigned long)num;
            }
            sl_free(&w);
            log->phase = 4;
            return NULL;
        }
        default:
            return "unknown or misplaced record";
        }
    }

    /* after the end of the run: the records of its undo */
    const char *rest = "";
    switch (tag) {
    case 'P':
        if (log->undo_open)
            return "an undo begins inside another";
        log->undo_open = 1;
        log->undo_passes++;
        for (size_t i = 0; i < log->n_moves; i++)       /* what had to stay is tried again */
            if (log->moves[i].undo == UN_KEPT)
                log->moves[i].undo = UN_NONE;
        return NULL;
    case 'R':
        m = log_move_ref(log, text, &rest);
        if (!log->undo_open || m == NULL || m->outcome != MV_DONE || m->undo == UN_RESTORED || rest[0] != '\0')
            return "misplaced undo record";
        m->undo = UN_PENDING;
        return NULL;
    case 'Y': {
        filestate state;
        m = log_move_ref(log, text, &rest);
        if (!log->undo_open || m == NULL || m->outcome != MV_DONE || m->undo == UN_RESTORED
            || !state_parse(rest, &state))
            return "misplaced undo record";
        m->restored = state;
        m->undo = UN_RESTORED;
        return NULL;
    }
    case 'Z':
        m = log_move_ref(log, text, &rest);
        /* "lost" takes a restoration back that did not survive a power failure */
        if (!log->undo_open || m == NULL || m->outcome != MV_DONE
            || (m->undo == UN_RESTORED && strcmp(rest, "lost") != 0))
            return "misplaced undo record";
        m->undo = UN_KEPT;
        snprintf(m->kept_code, sizeof m->kept_code, "%s", rest);
        return NULL;
    case 'U':
        if (!log->undo_open)
            return "misplaced end of undo";
        log->undo_open = 0;
        free(log->last_undo);
        log->last_undo = xstrdup(text);
        return NULL;
    default:
        return "unknown or misplaced record";
    }
}

/* "<chain> <number> <tag>[ <text>]": split and check against the chain. */
static int log_parse_line(const char *line, const txn_log *log, char *tag, const char **text,
                          char chain[CHAIN_LEN + 1])
{
    const char *rest = line + CHAIN_LEN + 1;
    if (strlen(line) < CHAIN_LEN + 4 || strspn(line, "0123456789abcdef") != CHAIN_LEN || line[CHAIN_LEN] != ' ')
        return 0;
    size_t digits = strspn(rest, "0123456789");
    const char *body = rest + digits + 1;
    uint64_t seq;
    char *number = xstrndup(rest, digits);
    int ok = parse_u64(number, 12, &seq) && number[0] != '0' && rest[digits] == ' '
             && seq == (uint64_t)log->seq + 1 && body[0] != '\0' && (body[1] == ' ' || body[1] == '\0');
    free(number);
    if (!ok)
        return 0;
    chain_next(log->chain, log->seq + 1, body, chain);
    if (memcmp(chain, line, CHAIN_LEN) != 0)
        return 0;
    *tag = body[0];
    *text = body[1] == ' ' ? body + 2 : body + 1;
    return 1;
}

/*
 * Read and verify the whole log NAME before anything is done with it.
 * Returns NULL and fills LOG, or says what is wrong (LOG is then empty).
 *
 * Every record must continue the chain and make sense where it stands. One
 * exception: a last line that is incomplete or damaged - what a crash in
 * the middle of a write leaves behind - is left out (LOG->torn). A log that
 * was not finished (".open") may also end in the middle of a move.
 */
static const char *log_load(const char *name, txn_log *log)
{
    static char problem[200];
    const char *kind = log_kind(name), *line, *why = NULL;
    char *path = log_path(name), *file_id = NULL;
    unsigned long line_no = 1;
    linereader r;

    memset(log, 0, sizeof *log);
    memcpy(log->chain, LOG_CHAIN_START, CHAIN_LEN + 1);
    if (kind == NULL || lr_open(&r, path) != 0) {
        free(path);
        return "it cannot be read";
    }
    free(path);
    file_id = xstrndup(name, (size_t)(strchr(name, '.') - name));

    r.lenient = 1;
    line = lr_next(&r);
    if (line == NULL || (!r.terminated && starts_with(LOG_HEADER, line))) {
        /* a crash while the very first line was written: nothing is recorded */
        if (strcmp(kind, "open") == 0)
            log->torn = 1;
        else
            why = "it is empty";
    } else if (!r.terminated || r.bad || strcmp(line, LOG_HEADER) != 0) {
        why = starts_with(line, "# ") ? "it was written by another version of autosort"
                                      : "it is not a transaction log";
    } else {
        sb_addf(&log->text, "%s\n", line);
        while ((line = lr_next(&r)) != NULL) {
            char tag = 0, chain[CHAIN_LEN + 1];
            const char *text = "";
            line_no++;
            if (log->text.len > MAX_LOG_BYTES) {
                why = "it is too large";
                break;
            }
            if (!r.terminated || r.bad || !log_parse_line(line, log, &tag, &text, chain)) {
                /* damaged: acceptable only as the very last line */
                int last = lr_next(&r) == NULL && !r.error;
                if (last)
                    log->torn = 1;
                else
                    why = "a record is damaged or does not continue the chain";
                break;
            }
            why = log_apply(log, tag, text, file_id);
            if (why != NULL)
                break;
            sb_addf(&log->text, "%s\n", line);
            log->seq++;
            memcpy(log->chain, chain, CHAIN_LEN + 1);
        }
        if (why == NULL && r.error)
            why = "it cannot be read to the end";
        if (why == NULL && strcmp(kind, "open") != 0 && log->phase != 4)
            why = "it is incomplete";
    }
    lr_close(&r);
    free(file_id);
    if (why == NULL)
        return NULL;
    snprintf(problem, sizeof problem, "%s (line %lu)", why, line_no);
    log_free(log);
    return problem;
}

/* How a log is shown: its status. */
static const char *log_status(const txn_log *log, const char *kind)
{
    if (strcmp(kind, "open") == 0)
        return "INTERRUPTED";
    if (strcmp(kind, "undone") == 0)
        return "UNDONE";
    if (strcmp(kind, "review") == 0)
        return "NEEDS REVIEW";
    if (log->undo_open)
        return "UNDO PENDING";
    if (strcmp(kind, "partial") == 0)
        return "PARTLY UNDONE";
    return log->interrupted ? "INTERRUPTED" : "COMPLETED";
}

static unsigned long log_count(const txn_log *log, int outcome)
{
    unsigned long n = 0;
    for (size_t i = 0; i < log->n_moves; i++)
        n += log->moves[i].outcome == outcome;
    return n;
}

/* --- the journal directory --------------------------------------------- */

/*
 * Names of the logs in the journal directory, oldest first. A journal
 * directory that exists but cannot be read stops the program: an
 * interrupted transaction must not be overlooked.
 */
static void journal_list(strlist *names)
{
    int e, type = path_type_or_die(P.journal_dir);
    unsigned long bad = 0;
    strlist all = { 0 };
    if (type == PAL_T_NONE)
        return;
    require_trusted(P.journal_dir, 1);
    pal_dir *d = type == PAL_T_DIR ? pal_dir_open_root(P.journal_dir, NULL, &e) : NULL;
    if (d == NULL || (e = pal_dir_list(d, &all, &bad)) != PAL_OK)
        die("cannot read the history in %s: refusing to go on without it", show(P.journal_dir));
    pal_dir_close(d);
    for (size_t i = 0; i < all.count; i++) {
        if (log_kind(all.items[i]) != NULL) {
            sl_push(names, all.items[i]);
            all.items[i] = NULL;
        }
    }
    sl_free(&all);
    sl_sort(names);     /* a transaction name starts with its date */
}

/*
 * Keep the newest cfg.keep finished logs. Only what is settled is ever
 * removed: an undone transaction, or a completed one with nothing left to
 * look at. Interrupted, partly undone, unconfirmed or unreadable logs stay
 * until the user has dealt with them.
 */
static void journal_prune(void)
{
    strlist names = { 0 };
    journal_list(&names);
    /* which logs are settled: only those count, and only those may go */
    char *settled = xcalloc(names.count + 1, 1);
    size_t total = 0;
    for (size_t i = 0; i < names.count; i++) {
        const char *kind = log_kind(names.items[i]);
        txn_log log;
        if (strcmp(kind, "journal") != 0 && strcmp(kind, "undone") != 0)
            continue;
        if (log_load(names.items[i], &log) != NULL)
            continue;           /* unreadable: not ours to throw away */
        /* undone, or completed with nothing left to look at: a run that was
         * interrupted, or whose undo was begun, stays until it is undone */
        settled[i] = log_count(&log, MV_ANOMALY) == 0
                     && (strcmp(kind, "undone") == 0
                         || (log.undo_passes == 0 && !log.torn && !log.interrupted));
        total += settled[i] != 0;
        log_free(&log);
    }
    size_t excess = total > (size_t)cfg.keep ? total - (size_t)cfg.keep : 0;
    for (size_t i = 0; i < names.count && excess > 0; i++) {    /* the oldest first */
        if (!settled[i])
            continue;
        char *path = log_path(names.items[i]);
        (void)pal_path_remove(path);
        free(path);
        excess--;
    }
    free(settled);
    sl_free(&names);
}

/* BASE: who can reach the directory itself, and its permissions (see base_access). */
static void txn_begin(const char *base)
{
    pal_tm tm;
    strlist names = { 0 };
    int e = PAL_OK;
    uint64_t hi, lo;

    make_private_dir(P.journal_dir);
    require_trusted(P.journal_dir, 1);
    journal_list(&names);
    pal_now(&tm);
    /* IDs grow with time: the next number after the highest one of this second */
    char *stamp = xasprintf("%04d%02d%02d-%02d%02d%02d-", tm.year, tm.mon, tm.day, tm.hour, tm.min, tm.sec);
    int first = 1;
    for (size_t i = 0; i < names.count; i++) {
        uint64_t used;
        char *digits = xstrndup(names.items[i] + strlen(stamp), strcspn(names.items[i] + strlen(stamp), "."));
        if (starts_with(names.items[i], stamp) && parse_u64(digits, 9, &used) && used >= (uint64_t)first)
            first = (int)used + 1;
        free(digits);
    }
    sl_free(&names);
    for (int seq = first; seq <= 999 && J.w.f == NULL; seq++) {
        char *id = xasprintf("%s%03d", stamp, seq);
        char *file = xasprintf("%s.open", id);
        char *path = log_path(file);
        free(file);
        J.w.f = pal_file_open(path, PAL_F_CREATE_EXCL, &e);     /* never reuses a file */
        if (J.w.f != NULL) {
            J.id = id;
            J.path = path;
            break;
        }
        if (e != PAL_EEXIST)
            die("cannot create the transaction log: %s (%s)", show(path), pal_strerror(e));
        free(path);
        free(id);
    }
    free(stamp);
    if (J.w.f == NULL)
        die("too many transactions in one second");

    sbuf b = { 0 };
    int rc = pal_file_write(J.w.f, LOG_HEADER "\n", strlen(LOG_HEADER) + 1);
    memcpy(J.w.chain, LOG_CHAIN_START, CHAIN_LEN + 1);
    sb_addf(&b, "I %s", J.id);
    rc = rc == 0 ? lw_write(&J.w, 0, sb_str(&b)) : rc;
    sb_reset(&b);
    sb_addf(&b, "B %04d-%02d-%02d %02d:%02d:%02d", tm.year, tm.mon, tm.day, tm.hour, tm.min, tm.sec);
    rc = rc == 0 ? lw_write(&J.w, 0, sb_str(&b)) : rc;
    sb_reset(&b);
    pal_dir_log_id(T.dir, &hi, &lo);
    sb_adds(&b, "T ");
    id_format(&b, hi, lo);
    sb_adds(&b, (pal_dir_traits(T.dir) & PAL_FS_VOLATILE_IDS) != 0 ? " volatile " : " stable ");
    sb_addf(&b, "%s ", base);
    enc_path(&b, T.root);
    rc = rc == 0 ? lw_write(&J.w, 1, sb_str(&b)) : rc;
    sb_free(&b);
    if (rc != 0 || (cfg.durable != DURABLE_NO && pal_sync_parent(J.path) != 0))
        die("cannot write the transaction log: %s (%s)", show(J.path), pal_errtext());
    J.changes = 0;
}

static pal_dir *open_rel_dir(pal_dir *root, const char *rel, int *owned, int *err);

/* Make the renames of this run survive a power failure. A directory that
 * cannot be flushed is an error: durability is not claimed without it. */
static void sync_touched(void)
{
    if (cfg.durable == DURABLE_NO)
        return;
    for (size_t i = 0; i < touched_dirs.cap; i++) {
        if (touched_dirs.keys[i] == NULL)
            continue;
        int owned, e;
        pal_dir *d = open_rel_dir(T.dir, touched_dirs.keys[i], &owned, &e);
        if ((d == NULL || pal_dir_sync(d) != 0) && !J.unsynced) {     /* not flushed is not flushed */
            J.unsynced = 1;
            cnt.errors++;
            warn("cannot flush %s to the disk (%s): the result may not survive a power failure",
                 touched_dirs.keys[i][0] != '\0' ? show(touched_dirs.keys[i]) : show(T.root),
                 pal_errtext());
        }
        if (owned)
            pal_dir_close(d);
    }
}

/*
 * Close the log. A run that changed nothing leaves none. A log that could
 * not be written to the end stays open: the next run reads what is on the
 * disk and establishes what was done.
 */
static void txn_end(const char *status)
{
    pal_tm tm;
    int64_t epoch = pal_now(&tm);
    sbuf b = { 0 };

    sync_touched();
    if (pal_sync_unproven && cfg.durable != DURABLE_NO && !J.unsynced) {
        J.unsynced = 1;         /* never reported as flushed */
        cnt.errors++;
        warn("this file system cannot flush to the disk: the result is not protected against a power "
             "failure (set durable = no to accept that)");
    }
    sb_addf(&b, "E status=%s scanned=%lu moved=%lu sorted=%lu unknown=%lu skipped=%lu excluded=%lu "
                "errors=%lu duplicates=%lu synced=%s epoch=",
            status, cnt.scanned, cnt.sorted + cnt.unknown, cnt.sorted, cnt.unknown,
            cnt.excluded + cnt.protected_, cnt.excluded, cnt.errors, cnt.dupes,
            J.unsynced || pal_sync_unproven || cfg.durable == DURABLE_NO ? "no" : "yes");
    sb_add_i64(&b, epoch);
    sb_addf(&b, " end=%04d-%02d-%02dT%02d:%02d:%02d", tm.year, tm.mon, tm.day, tm.hour, tm.min, tm.sec);
    (void)jlog(1, sb_str(&b), NULL);
    sb_free(&b);
    pal_file_close(J.w.f);
    J.w.f = NULL;

    if (g_log_broken) {
        cnt.errors++;
        warn("the transaction log %s could not be written (%s); it stays open and the next run of "
             "%s will establish what was done", show(J.path), J.error, PROG);
        return;
    }
    if (J.changes == 0 && J.anomalies == 0) {
        (void)pal_path_remove(J.path);  /* nothing was changed and nothing is in doubt */
        free(J.id);
        J.id = NULL;
    } else {
        char *done = swap_suffix(J.path, strlen(".open"), ".journal");
        if (replace_durably(J.path, done) != 0) {
            cnt.errors++;
            warn("cannot close the transaction log: %s (%s)", show(J.path), pal_errtext());
        }
        free(done);
    }
    journal_prune();
}

/* ======================================================================
 * 17. Sorting
 * ==================================================================== */

/*
 * What group and other users may do in a chain of folders below the
 * target: the permission bits they have in every folder of the chain, and
 * whether one of the folders has rules of its own (an access control list).
 * A file is often protected by the folder it is in, not by its own bits.
 */
/*
 * Who can reach the files of a folder. Only what the modes, owners and
 * groups of the folders on the way prove is used, in the direction that
 * errs on the side of refusing: for the place a file comes from, the
 * fewest users that surely have access (LO); for the place it would go
 * to, the most that might (HI).
 */
typedef struct {
    int           open;         /* every folder lets everybody through          */
    int           owner_only;   /* a folder lets nobody but its owner through   */
    int           has_gid, gid_mixed, has_uid, uid_mixed;
    unsigned long gid, uid;     /* group and owner of the folders that are not open */
} reach;

typedef struct {
    int   none;                 /* access does not depend on folders (Windows)  */
    int   acl;                  /* rules that are not looked into               */
    reach lo, hi;
} dir_access;

static const dir_access ACCESS_OPEN = { 0, 0, { 1, 0, 0, 0, 0, 0, 0, 0 }, { 1, 0, 0, 0, 0, 0, 0, 0 } };

static void reach_add(reach *r, int other, int group, const pal_perm *p)
{
    if (other)
        return;
    r->open = 0;
    if (!group) {
        r->owner_only = 1;
    } else if (!r->has_gid) {
        r->gid = p->gid;
        r->has_gid = 1;
    } else if (r->gid != p->gid) {
        r->gid_mixed = 1;
    }
    if (!r->has_uid) {
        r->uid = p->uid;
        r->has_uid = 1;
    } else if (r->uid != p->uid) {
        r->uid_mixed = 1;
    }
}

/* The access to a folder with the permissions P inside OUTER. */
static dir_access access_add(const dir_access *outer, const pal_perm *p)
{
    dir_access a = *outer;
    if (!p->applies) {
        a.none = 1;
        return a;
    }
    a.acl |= p->acl;
    reach_add(&a.lo, p->other_x && p->other_r, p->group_x && p->group_r, p);
    reach_add(&a.hi, p->other_x || p->other_r, p->group_x || p->group_r, p);
    return a;
}

static dir_access access_below(const dir_access *outer, const pal_dir *d)
{
    pal_perm p;
    pal_dir_perm(d, &p);
    return access_add(outer, &p);
}

/* The users a place is open to: (O) everybody, (G) one group and an owner,
 * (P) an owner, (M) cannot be told, (-) not a matter of folders. */
typedef struct { char kind; unsigned long gid, uid; int uid_known; } audience;

/* ... the fewest that surely have access */
static audience audience_lower(const dir_access *a)
{
    audience au = { 'P', 0, 0, 0 };
    const reach *r = &a->lo;
    if (a->none) {
        au.kind = '-';
    } else if (a->acl) {
        au.kind = 'P';
    } else if (r->open) {
        au.kind = 'O';
    } else {
        au.uid = r->uid;
        au.uid_known = r->has_uid && !r->uid_mixed;
        if (!r->owner_only && !r->gid_mixed && r->has_gid) {
            au.kind = 'G';
            au.gid = r->gid;
        }
    }
    return au;
}

/* ... the most that might have access */
static audience audience_upper(const dir_access *a)
{
    audience au = { 'M', 0, 0, 0 };
    const reach *r = &a->hi;
    if (a->none) {
        au.kind = '-';
    } else if (a->acl) {
        au.kind = 'M';
    } else if (r->open) {
        au.kind = 'O';
    } else if (!r->uid_mixed && r->has_uid && (r->owner_only || (!r->gid_mixed && r->has_gid))) {
        au.kind = r->owner_only ? 'P' : 'G';
        au.gid = r->gid;
        au.uid = r->uid;
        au.uid_known = 1;
    }
    return au;
}

/* May a file that FROM (at least) can reach go where TO (at most) can? */
static int audience_allows(const audience *from, const audience *to)
{
    if (from->kind == '-' || to->kind == '-' || from->kind == 'O')
        return 1;
    if (to->kind == 'M' || to->kind == 'O')
        return 0;
    if (to->uid != pal_user_id() && !(from->uid_known && to->uid == from->uid))
        return 0;               /* a folder of somebody else */
    return to->kind == 'P' || (from->kind == 'G' && from->gid == to->gid);
}

/* A number that is not NUL-terminated. */
static int parse_u64_n(const char *s, size_t n, uint64_t *out)
{
    char buf[24];
    if (n == 0 || n >= sizeof buf)
        return 0;
    memcpy(buf, s, n);
    buf[n] = '\0';
    return parse_u64(buf, 19, out);
}

/* An audience as one word of a log record: -  O  P  P<uid>  G<gid>.  G<gid>.<uid> */
static void audience_format(sbuf *b, const audience *au)
{
    sb_addc(b, au->kind);
    if (au->kind == 'G')
        sb_addf(b, "%lu.", au->gid);
    if ((au->kind == 'G' || au->kind == 'P') && au->uid_known)
        sb_addf(b, "%lu", au->uid);
}

static int audience_parse(const char *s, size_t n, audience *au)
{
    uint64_t v;
    memset(au, 0, sizeof *au);
    if (n == 0 || n > 44 || strchr("-OPG", s[0]) == NULL)
        return 0;
    au->kind = s[0];
    s++;
    n--;
    if (au->kind == '-' || au->kind == 'O')
        return n == 0;
    if (au->kind == 'G') {
        const char *dot = memchr(s, '.', n);
        if (dot == NULL || !parse_u64_n(s, (size_t)(dot - s), &v))
            return 0;
        au->gid = (unsigned long)v;
        n -= (size_t)(dot - s) + 1;
        s = dot + 1;
    }
    if (n == 0)
        return 1;
    if (!parse_u64_n(s, n, &v))
        return 0;
    au->uid = (unsigned long)v;
    au->uid_known = 1;
    return 1;
}

/*
 * Who can reach the folder REL of ROOT at this moment - asked again every
 * time, because permissions can be changed while the program runs. 0 if
 * the folder cannot be opened.
 */
static int rel_access(pal_dir *root, const char *rel, dir_access *out)
{
    pal_dir *cur = root;
    *out = ACCESS_OPEN;
    for (const char *p = rel; *p != '\0';) {
        const char *slash = strchr(p, '/');
        size_t n = slash != NULL ? (size_t)(slash - p) : strlen(p);
        char *part = xstrndup(p, n);
        int e;
        pal_dir *next = pal_dir_open_child(cur, part, &e);
        free(part);
        if (cur != root)
            pal_dir_close(cur);
        if (next == NULL)
            return 0;
        cur = next;
        *out = access_below(out, cur);
        p += n + (slash != NULL ? 1u : 0u);
    }
    if (cur != root)
        pal_dir_close(cur);
    return 1;
}

/*
 * Who can reach the directory PATH itself: its own permissions and those
 * of every directory above it. FP gets 16 hexadecimal digits that change
 * whenever any of these permissions, owners, groups or access control
 * lists change.
 */
static void base_access(const char *path, dir_access *out, char fp[17])
{
    sbuf raw = { 0 };
    size_t n = strlen(path);
    pal_perm p;
    sha256_ctx c;
    uint8_t digest[32];
    *out = ACCESS_OPEN;
    if (n > 0 && strchr(NATIVE_SEPS, path[0]) != NULL) {
        char top[2] = { path[0], '\0' };
        pal_path_perm(top, &p, &raw);
        *out = access_add(out, &p);
    }
    for (size_t i = 1; i <= n; i++) {
        if ((i < n && strchr(NATIVE_SEPS, path[i]) == NULL) || strchr(NATIVE_SEPS, path[i - 1]) != NULL)
            continue;
        char *prefix = xstrndup(path, i);
        pal_path_perm(prefix, &p, &raw);
        *out = access_add(out, &p);
        free(prefix);
    }
    sha256_init(&c);
    sha256_update(&c, sb_str(&raw), raw.len);
    sha256_final(&c, digest);
    for (int i = 0; i < 8; i++)
        snprintf(fp + 2 * i, 3, "%02x", digest[i]);
    sb_free(&raw);
}

/* Would a file taken from FROM be within reach of more users in TO? */
static int would_expose(const dir_access *from, const dir_access *to)
{
    audience have = audience_lower(from), get = audience_upper(to);
    return !audience_allows(&have, &get);
}

static strmap dry_planned;      /* names promised so far by a preview      */
static strmap unk_counts;       /* unregistered extension -> counter       */
static strlist unk_order;       /* ... in order of appearance              */
static int hash_moves;          /* record the SHA-256 of every moved file  */

static struct { char *rel; pal_dir *dir; dir_access access; } dest_cache[DEST_CACHE];
static unsigned dest_next;
static char ensure_err[512];    /* why a destination cannot be used        */

/*
 * Open the directory REL below ROOT, one component at a time, without
 * following a link or crossing a mount point. *OWNED: the caller must
 * close the result (it is not ROOT itself).
 */
static pal_dir *open_rel_dir(pal_dir *root, const char *rel, int *owned, int *err)
{
    pal_dir *cur = root;
    *owned = 0;
    *err = PAL_OK;
    for (const char *p = rel; *p != '\0';) {
        const char *slash = strchr(p, '/');
        size_t n = slash != NULL ? (size_t)(slash - p) : strlen(p);
        char *part = xstrndup(p, n);
        pal_dir *next = pal_dir_open_child(cur, part, err);
        free(part);
        if (cur != root)
            pal_dir_close(cur);
        if (next == NULL)
            return NULL;
        cur = next;
        p += n + (slash != NULL ? 1u : 0u);
    }
    *owned = (cur != root);
    return cur;
}

/*
 * Is the open directory D still what is found at REL below the target? A
 * directory can be moved elsewhere - even out of the target - by another
 * program while it is open here; files must not follow it there.
 */
static int dir_in_place(pal_dir *d, const char *rel)
{
    int owned, e;
    if (!pal_dir_at_path(T.dir, T.root))
        return 0;               /* the target itself was moved or replaced */
    pal_dir *now = open_rel_dir(T.dir, rel, &owned, &e);
    int same = now != NULL && pal_dir_same(now, d);
    if (owned)
        pal_dir_close(now);
    return same;
}

static void dest_cache_clear(void)
{
    for (size_t i = 0; i < DEST_CACHE; i++) {
        pal_dir_close(dest_cache[i].dir);
        free(dest_cache[i].rel);
        dest_cache[i].dir = NULL;
        dest_cache[i].rel = NULL;
    }
}

/*
 * Open, or create, the folder NAME of PARENT (REL is its path, for
 * messages and the log). Anything that is not a real, writable directory
 * on the file system of the target is refused. Returns 0 with *OUT set
 * (NULL in a preview when the folder does not exist yet), or -1 with
 * ensure_err set.
 */
static int ensure_dir(pal_dir *parent, const char *name, const char *rel, pal_dir **out)
{
    int e;
    pal_dir *d = pal_dir_open_child(parent, name, &e);
    *out = NULL;
    if (d == NULL && e == PAL_ENOENT) {
        if (opt.dry_run)
            return 0;
        if (g_log_broken) {
            snprintf(ensure_err, sizeof ensure_err, "cannot write the transaction log; stopping");
            return -1;
        }
        e = pal_mkdir_child(parent, name, cfg.private_dirs ? NULL : T.dir);
        if (e != PAL_OK && e != PAL_EEXIST) {
            snprintf(ensure_err, sizeof ensure_err, "cannot create %s: %s", show(rel), pal_strerror(e));
            return -1;
        }
        int created = (e == PAL_OK);
        d = pal_dir_open_child(parent, name, &e);
        if (d != NULL && e == PAL_OK && created && J.w.f != NULL) {
            /* record the folder with its identity. Only a folder that this run
             * really created is recorded: one that another program made in the
             * meantime is not ours, and no undo may ever remove it. */
            sbuf rec = { 0 };
            uint64_t hi, lo;
            pal_dir_log_id(d, &hi, &lo);
            sb_adds(&rec, "K ");
            id_format(&rec, hi, lo);
            sb_addc(&rec, ' ');
            int rc = jlog(0, sb_str(&rec), rel);
            sb_free(&rec);
            if (rc != 0) {
                pal_dir_close(d);      /* the empty folder stays: removing is never forced */
                snprintf(ensure_err, sizeof ensure_err, "cannot write the transaction log; stopping");
                return -1;
            }
            J.changes++;
            map_put(&touched_dirs, rel, &touched_dirs);
        }
    }
    if (d == NULL) {
        if (e == PAL_ELINK)
            snprintf(ensure_err, sizeof ensure_err, "%s is a symbolic link", show(rel));
        else if (e == PAL_ENOTDIR)
            snprintf(ensure_err, sizeof ensure_err, "%s exists but is not a directory", show(rel));
        else if (e == PAL_EXDEV)
            snprintf(ensure_err, sizeof ensure_err, "%s is on another file system", show(rel));
        else
            snprintf(ensure_err, sizeof ensure_err, "cannot open %s: %s", show(rel), pal_strerror(e));
        return -1;
    }
    if (!pal_dir_writable(d)) {
        snprintf(ensure_err, sizeof ensure_err, "%s is not writable", show(rel));
    } else if (!pal_dir_same_fs(T.dir, d)) {
        snprintf(ensure_err, sizeof ensure_err, "%s is on another file system", show(rel));
    } else {
        *out = d;
        return 0;
    }
    pal_dir_close(d);
    return -1;
}

/*
 * The destination folder REL ("00_sorted/pdf_documents"), kept open for
 * the next files, and who has access to it. Same result convention as
 * ensure_dir().
 */
static int get_dest(const char *rel, pal_dir **out, dir_access *access)
{
    for (size_t i = 0; i < DEST_CACHE; i++) {
        if (dest_cache[i].rel != NULL && strcmp(dest_cache[i].rel, rel) == 0) {
            *out = dest_cache[i].dir;
            *access = dest_cache[i].access;
            return 0;
        }
    }
    const char *slash = strrchr(rel, '/');
    pal_dir *parent = T.dir;
    dir_access outer = ACCESS_OPEN;
    *out = NULL;
    /* a folder that a real run would create: private, or like the target */
    pal_perm planned;
    pal_dir_perm(T.dir, &planned);
    if (cfg.private_dirs && planned.applies) {
        memset(&planned, 0, sizeof planned);
        planned.applies = 1;
        planned.uid = pal_user_id();
    }
    if (slash != NULL) {
        char *parent_rel = xstrndup(rel, (size_t)(slash - rel));
        int rc = get_dest(parent_rel, &parent, &outer);
        free(parent_rel);
        if (rc != 0 || parent == NULL) {
            *access = access_add(&outer, &planned);     /* a preview: the folder it would create */
            return rc;
        }
    }
    pal_dir *d;
    if (ensure_dir(parent, slash != NULL ? slash + 1 : rel, rel, &d) != 0)
        return -1;
    *access = access_add(&outer, &planned);
    if (d != NULL) {
        unsigned slot = dest_next;
        dest_next = (dest_next + 1) % DEST_CACHE;
        pal_dir_close(dest_cache[slot].dir);
        free(dest_cache[slot].rel);
        dest_cache[slot].dir = d;
        dest_cache[slot].rel = xstrdup(rel);
        dest_cache[slot].access = access_below(&outer, d);
        *access = dest_cache[slot].access;
    }
    *out = d;
    return 0;
}

/* A file left alone by a safety rule. */
static void protect(const char *shown, const char *code, const char *reason, const char *rel)
{
    char *tag = xasprintf("X %s ", code);
    cnt.protected_++;
    (void)jlog(0, tag, rel);
    free(tag);
    line(C_SKIP, "skipped", "%s (%s)", shown, reason);
}

/* Another program changed the directory under our feet: stop the run. */
static void tampered(const char *shown, const char *what)
{
    g_tampered = 1;
    fail(shown, "%s; stopping, because another program is changing this directory", what);
}

static void note_unregistered(const char *ext)
{
    if (ext[0] == '\0') {
        cnt.noext++;
        return;
    }
    unsigned long *count = map_find(&unk_counts, ext);
    if (count == NULL) {
        count = xcalloc(1, sizeof *count);
        map_put(&unk_counts, ext, count);
        sl_push(&unk_order, xstrdup(ext));
    }
    (*count)++;
}

/* Is a download of D/NAME still in progress? */
static int has_partial_sibling(pal_dir *d, const char *name)
{
    for (size_t i = 0; PARTIAL_SUFFIXES[i] != NULL; i++) {
        pal_stat st;
        char *sibling = xasprintf("%s%s", name, PARTIAL_SUFFIXES[i]);
        int e = pal_stat_child(d, sibling, &st);
        free(sibling);
        if (e == PAL_OK)
            return 1;
    }
    return 0;
}

/* Modified within the last cfg.min_age seconds? A time well in the future
 * is a clock problem, not a file being written. */
static int is_recent(const pal_stat *st)
{
    if (cfg.min_age <= 0)
        return 0;
    int64_t now = pal_now(NULL);
    return st->mtime_sec > now - cfg.min_age && st->mtime_sec <= now + FUTURE_SLACK;
}

/* Do A/ANAME and B/BNAME hold the same bytes? (Read only, links refused.) */
static int same_content(pal_dir *a, const char *aname, pal_dir *b, const char *bname)
{
    int e, same = 0;
    pal_file *fa = pal_dir_open_file(a, aname, &e);
    pal_file *fb = fa != NULL ? pal_dir_open_file(b, bname, &e) : NULL;
    if (fa != NULL && fb != NULL) {
        char *ba = xmalloc(IO_CHUNK), *bb = xmalloc(IO_CHUNK);
        same = 1;
        while (same && !g_interrupted) {
            /* a short read is not the end: fill both buffers the same way */
            size_t la = 0, lb = 0;
            int n;
            while (la < IO_CHUNK && (n = pal_file_read(fa, ba + la, IO_CHUNK - la)) != 0) {
                if (n < 0) { same = 0; break; }
                la += (size_t)n;
            }
            while (same && lb < IO_CHUNK && (n = pal_file_read(fb, bb + lb, IO_CHUNK - lb)) != 0) {
                if (n < 0) { same = 0; break; }
                lb += (size_t)n;
            }
            if (!same || la != lb || memcmp(ba, bb, la) != 0)
                same = 0;
            else if (la < IO_CHUNK)
                break;      /* both ended, all equal */
        }
        if (g_interrupted)
            same = 0;
        free(ba);
        free(bb);
    }
    pal_file_close(fa);
    pal_file_close(fb);
    return same;
}

/* Same object, untouched: same size, same modification and change time? */
static int same_stat(const pal_stat *a, const pal_stat *b)
{
    return a->has_id && b->has_id && a->id_hi == b->id_hi && a->id_lo == b->id_lo
        && a->size == b->size && a->mtime_sec == b->mtime_sec && a->mtime_nsec == b->mtime_nsec
        && a->ctime_sec == b->ctime_sec && a->ctime_nsec == b->ctime_nsec;
}

/*
 * The move of one file, between the records S and C of the log.
 *
 * Before:  the folders on both sides must still be where they belong.
 * Move:    under a free name (name, name_1, name_2, ...); each attempt is
 *          announced in the log - and flushed - before it is made, and the
 *          platform layer moves the file only if it still is BEFORE.
 * After:   the folders are checked again, and the move is confirmed.
 * Whenever a step cannot be completed the file is put back where it was,
 * the record of the move is closed (N, or A when its fate is unknown) and
 * the caller is told not to count it.
 *
 * Returns 1 with *TNAME (the name the file has now, caller frees) and
 * *DUPLICATE, or 0.
 */
static int move_file(pal_dir *dir, const char *dir_rel, const char *name, const char *shown,
                     pal_dir *dest, const char *dest_rel, size_t stem_len, const pal_stat *before,
                     const char *hash, const dir_access *from, char **tname_out, int *clash_out,
                     int *duplicate)
{
    char *tname = NULL, *target_rel = NULL;
    pal_stat after, back;
    sbuf rec = { 0 };
    int moved = 0, clash = 0, e;

    memset(&after, 0, sizeof after);
    *duplicate = 0;
    *tname_out = NULL;
    for (unsigned n = 0; !moved; n++) {
        pal_stat ts;
        int taken = 0;
        if (n > MAX_CLASH) {
            (void)jlog(0, "N too-many-names", NULL);
            fail(shown, "too many files of that name in %s", show(dest_rel));
            goto out;
        }
        free(tname);
        free(target_rel);
        tname = n == 0 ? xstrdup(name) : xasprintf("%.*s_%u%s", (int)stem_len, name, n, name + stem_len);
        target_rel = rel_join(dest_rel, tname);

        e = dest != NULL ? pal_stat_child(dest, tname, &ts) : PAL_ENOENT;
        if (e != PAL_OK && e != PAL_ENOENT) {
            (void)jlog(0, "N cannot-examine", NULL);
            fail(shown, "cannot examine %s: %s", show(target_rel), pal_strerror(e));
            goto out;
        }
        taken = (e == PAL_OK);
        if (!taken && opt.dry_run) {
            /* remember the names promised so far, so that the preview shows the
             * same clash suffixes as the real run - compared the way the file
             * system compares names */
            char *key = (pal_dir_traits(T.dir) & PAL_FS_IGNORES_CASE) != 0 ? pal_lower_dup(target_rel)
                                                                             : xstrdup(target_rel);
            taken = map_find(&dry_planned, key) != NULL;
            if (!taken)
                map_put(&dry_planned, key, &dry_planned);
            free(key);
            moved = !taken;
        } else if (!taken) {
            /* write-ahead: the intent is on the disk before the rename - with
             * the identity of both folders and who could reach the file, so
             * that an undo can tell whether it puts the file back where, and
             * as private as, it was */
            uint64_t hi, lo;
            audience had = audience_lower(from);
            sb_reset(&rec);
            sb_adds(&rec, "D ");
            pal_dir_log_id(dir, &hi, &lo);
            id_format(&rec, hi, lo);
            sb_addc(&rec, ' ');
            pal_dir_log_id(dest, &hi, &lo);
            id_format(&rec, hi, lo);
            sb_addc(&rec, ' ');
            audience_format(&rec, &had);
            sb_addc(&rec, ' ');
            if (jlog(1, sb_str(&rec), target_rel) != 0) {
                fail(shown, "cannot write the transaction log; stopping");
                goto out;
            }
            e = pal_move_noreplace(dir, name, dest, tname, before, &after);
            if (e == PAL_OK) {
                moved = 1;
            } else if (e == PAL_EEXIST) {
                taken = 1;      /* the name was taken in the meantime */
            } else if (e == PAL_EBUSY) {
                (void)jlog(0, "N in-use", NULL);
                cnt.protected_++;
                line(C_SKIP, "skipped", "%s (open in another program)", shown);
                goto out;
            } else if (e == PAL_ECHANGED) {
                (void)jlog(0, "N changed", NULL);
                tampered(shown, "it was replaced or changed at the last moment and was left alone");
                goto out;
            } else if (e == PAL_ESTRAY) {
                (void)jlog(0, "A another file took its place and could not be put back", NULL);
                tampered(shown, pal_strerror(e));
                goto out;
            } else {
                (void)jlog(0, "N failed", NULL);
                fail(shown, "%s", pal_strerror(e));
                goto out;
            }
        }
        if (taken) {
            if (n == 0 && dest != NULL && pal_stat_child(dest, name, &ts) == PAL_OK
                && ts.type == PAL_T_FILE && ts.size == before->size && !before->offline && !ts.offline
                && same_content(dir, name, dest, name))
                *duplicate = 1;
            clash = 1;
        }
    }
    if (opt.dry_run)
        goto done;
    sb_reset(&rec);

    /* with checksums: what arrived must be the content that was recorded */
    if (hash[0] != '\0') {
        char arrived[65];
        if (sha256_of(dest, tname, arrived) != 0 || strcmp(arrived, hash) != 0) {
            if (pal_move_noreplace(dest, tname, dir, name, &after, &back) == PAL_OK) {
                (void)jlog(0, "N changed", NULL);
                tampered(shown, "its content changed while it was being sorted; it was put back");
            } else {
                (void)jlog(0, "A its content changed while it was being sorted", NULL);
                tampered(shown, "its content changed while it was being sorted and it could not be put back");
            }
            moved = 0;
            goto out;
        }
    }

    /* the folders must not have been moved away while the file travelled */
    if (!dir_in_place(dir, dir_rel) || !dir_in_place(dest, dest_rel)) {
        if (pal_move_noreplace(dest, tname, dir, name, &after, &back) == PAL_OK) {
            (void)jlog(0, "N folder-moved", NULL);
            tampered(shown, "a folder was moved or replaced while it was being sorted; it was put back");
        } else {
            (void)jlog(0, "A a folder was moved while the file was being sorted", NULL);
            tampered(shown, "a folder was moved or replaced while it was being sorted and it could "
                            "not be put back");
        }
        moved = 0;
        goto out;
    }
    {   /* ... and nobody may have opened a folder to more users meanwhile */
        dir_access a, b;
        if (!rel_access(T.dir, dir_rel, &a) || !rel_access(T.dir, dest_rel, &b) || would_expose(&a, &b)) {
            if (pal_move_noreplace(dest, tname, dir, name, &after, &back) == PAL_OK) {
                (void)jlog(0, "N permissions-changed", NULL);
                tampered(shown, "the permissions of a folder were changed while it was being sorted; it was put back");
            } else {
                (void)jlog(0, "A the permissions of a folder were changed while the file was being sorted", NULL);
                tampered(shown, "the permissions of a folder were changed while it was being sorted and it "
                                "could not be put back");
            }
            moved = 0;
            goto out;
        }
    }
    if (cfg.durable == DURABLE_STRICT && (pal_dir_sync(dir) != 0 || pal_dir_sync(dest) != 0)
        && !J.unsynced) {
        J.unsynced = 1;
        cnt.errors++;
        warn("cannot flush the folders to the disk (%s): the result may not survive a power failure",
             pal_errtext());
    }

    /* confirm; a move that cannot be recorded is taken back */
    filestate state;
    state_from_stat(&state, &after);
    snprintf(state.hash, sizeof state.hash, "%s", hash);
    sb_adds(&rec, "C ");
    state_format(&rec, &state);
    if (jlog(cfg.durable == DURABLE_STRICT, sb_str(&rec), NULL) != 0) {
        int put_back = pal_move_noreplace(dest, tname, dir, name, &after, &back) == PAL_OK;
        fail(shown, "cannot write the transaction log; %s", put_back
                 ? "the file was put back" : "the file stays at its new place until the next run");
        moved = 0;
        goto out;
    }
    J.changes++;
    map_put(&touched_dirs, dir_rel, &touched_dirs);
    map_put(&touched_dirs, dest_rel, &touched_dirs);
done:
    *tname_out = tname;
    *clash_out = clash;
    tname = NULL;
out:
    sb_free(&rec);
    free(tname);
    free(target_rel);
    return moved;
}

/*
 * sort_file: decide what to do with DIR/NAME (DIR_REL is the path of DIR
 * below the target, FROM who has access to it) and do it. KNOWN_ONLY: only
 * move a file whose extension is registered by now (files parked in
 * 99_unknown).
 * Order of decisions: exclusion rules, include filter, safety checks,
 * destination, move.
 */
static void sort_file(pal_dir *dir, const char *dir_rel, const char *name, const pal_stat *st0,
                      int known_only, const dir_access *from)
{
    char *rel = rel_join(dir_rel, name);
    char *aname = ascii_lower_dup(name);        /* for the extension      */
    char *lname = pal_lower_dup(name);          /* for the rules          */
    char *lrel = pal_lower_dup(rel);
    char *dest_rel = NULL, *tname = NULL, *shown = NULL;
    char hash[65] = "";
    sbuf rec = { 0 };
    classification c;
    const rule *r;

    char by_dir[40];
    classify(aname, &c);
    if (opt.by != BY_TYPE) {
        /* -b: the date, the name or the size decides; every file has a folder */
        if (!known_only && by_folder(opt.by, aname, st0, by_dir))
            dest_rel = rel_join(T.dest_base, by_dir);
    } else if (c.dir != NULL) {
        dest_rel = rel_join(T.dest_base, c.dir);
    } else if (!known_only) {
        dest_rel = xstrdup(UNKNOWN_DIR);
    }
    if (dest_rel == NULL || ascii_casecmp(dir_rel, dest_rel) == 0)
        goto done;              /* nothing to do, or already in its folder */

    cnt.scanned++;
    shown = xstrdup(show(rel));

    if (pal_is_self(dir, name, st0)) {
        protect(shown, "self", "this is " PROG " itself", rel);
        goto done;
    }

    /* 1. exclusion rules have priority over everything else */
    if ((r = file_excluded(lname, lrel)) != NULL) {
        if (r->origin == 'b') {
            protect(shown, "partial", "partial or temporary file", rel);
        } else {
            cnt.excluded++;
            (void)jlog(0, "X excluded ", rel);
            line(C_SKIP, "excluded", "%s (%s)", shown, rule_text(r));
        }
        goto done;
    }

    /* 2. include filter */
    if (!file_selected(lname, lrel)) {
        cnt.unselected++;
        vline("kept", "%s (not selected by -f)", shown);
        goto done;
    }

    /* 3. safety checks */
    if (has_partial_sibling(dir, name)) {
        protect(shown, "partial", "its download is still in progress", rel);
        goto done;
    }
    if (is_recent(st0)) {
        char *why = xasprintf("modified less than %ds ago, may still be written", cfg.min_age);
        protect(shown, "recent", why, rel);
        free(why);
        goto done;
    }
    int in_use = pal_file_in_use(dir, name);
    if (in_use != 0) {
        protect(shown, in_use == 1 ? "in-use" : "use-unknown",
                in_use == 1 ? "open in another program"
                            : "cannot tell whether another program is using it (not your file, or not readable)",
                rel);
        goto done;
    }

    /* 4. destination */
    pal_dir *dest = NULL;
    dir_access to = ACCESS_OPEN;
    if (get_dest(dest_rel, &dest, &to) != 0) {
        fail(shown, "%s", ensure_err);
        goto done;
    }
    if (dest != NULL && pal_dir_same(dest, dir)) {
        cnt.scanned--;          /* the same folder under another name */
        goto done;
    }
    if (dest == NULL && !opt.dry_run) {
        fail(shown, "internal error: no destination folder");
        goto done;
    }
    if (would_expose(from, &to)) {
        protect(shown, "private", "its folder is private: moving it would let other users reach it", rel);
        goto done;
    }

    /* 5. the file as it is now: this, and nothing else, is what gets moved */
    pal_stat before;
    if (pal_stat_child(dir, name, &before) == PAL_OK && before.type == PAL_T_FILE && !before.has_id) {
        fail(shown, "it cannot be identified (no access to it)");
        goto done;
    }
    if (pal_stat_child(dir, name, &before) != PAL_OK || before.type != PAL_T_FILE
        || !same_stat(&before, st0)) {
        protect(shown, "changing", "it is being changed right now", rel);
        goto done;
    }
    if (!pal_stat_on_fs(&before, T.dir)) {
        fail(shown, "it is on another file system");
        goto done;
    }
    if (before.nlink > 1) {
        /* moving one name changes the state of the file under all its names:
         * the others could not be recognised by an undo any more */
        protect(shown, "hard-link", "it has more than one name (hard links)", rel);
        goto done;
    }
    dir_access from_now = *from;
    if (!opt.dry_run) {
        /* the permissions as they are at this moment decide, not those seen earlier */
        dir_access to_now;
        if (!rel_access(T.dir, dir_rel, &from_now) || !rel_access(T.dir, dest_rel, &to_now)
            || would_expose(&from_now, &to_now)) {
            protect(shown, "private", "its folder is private: moving it would let other users reach it", rel);
            goto done;
        }
        int want_hash = hash_moves || (cfg.checksum == CHECKSUM_AUTO && before.size <= CHECKSUM_AUTO_MAX);
        if (want_hash && !before.offline && sha256_of(dir, name, hash) != 0) {
            if (!g_interrupted)
                fail(shown, "cannot read it to record its checksum");
            goto done;
        }
        if (!dir_in_place(dir, dir_rel) || !dir_in_place(dest, dest_rel)) {
            tampered(shown, "a folder was moved or replaced; the file was left alone");
            goto done;
        }
        filestate state;
        state_from_stat(&state, &before);
        memcpy(state.hash, hash, sizeof hash);
        sb_adds(&rec, "S ");
        enc_path(&rec, rel);
        if (jlog(0, sb_str(&rec), NULL) != 0) {
            fail(shown, "cannot write the transaction log; stopping");     /* no log, no move */
            goto done;
        }
        sb_reset(&rec);
        sb_adds(&rec, "F ");
        state_format(&rec, &state);
        if (jlog(0, sb_str(&rec), NULL) != 0) {
            fail(shown, "cannot write the transaction log; stopping");
            goto done;
        }
    }

    /* 6. the move */
    int clash = 0, duplicate = 0;
    if (!move_file(dir, dir_rel, name, shown, dest, dest_rel, c.stem_len, &before, hash, &from_now, &tname,
                   &clash, &duplicate))
        goto done;

    char *target_rel = rel_join(dest_rel, tname);
    char *note = xstrdup("");
    if (clash && duplicate) {
        cnt.dupes++;
        free(note);
        note = xasprintf(" (duplicate: same content as the existing %s)", show(name));
    }
    if (c.dir != NULL || opt.by != BY_TYPE) {
        cnt.sorted++;
        line(C_OK, "sorted", "%s -> %s%s", shown, show(target_rel), note);
    } else {
        cnt.unknown++;
        note_unregistered(c.ext);
        line(C_WARN, "unknown", "%s -> %s%s", shown, show(target_rel), note);
    }
    free(note);
    free(target_rel);

done:
    sb_free(&rec);
    free(shown);
    free(c.ext);
    free(tname);
    free(dest_rel);
    free(lrel);
    free(lname);
    free(aname);
    free(rel);
}

/* May -R take files from the sub-directory NAME of a directory at DEPTH? */
static int dir_allowed(const char *name, const char *rel, int depth)
{
    if (!ascii_casecmp(name, SORTED_DIR) || !ascii_casecmp(name, UNKNOWN_DIR))
        return 0;
    if (depth == 0) {
        if (!ascii_casecmp(name, INBOX_DIR))
            return 0;           /* sorted separately */
        if (!cfg.use_sorted && dirname_known(name))
            return 0;           /* one of our own folders */
    }
    const rule *r = dir_excluded(name, rel);
    if (r != NULL) {
        cnt.dirs_skipped++;
        (void)jlog(0, "X excluded-dir ", rel);
        line(C_SKIP, "excluded", "%s/ (%s)", show(rel), rule_text(r));
        return 0;
    }
    return 1;
}

static void walk(pal_dir *dir, const char *dir_rel, int depth, int known_only, const dir_access *from);

/*
 * Take files from the folder NAME of PARENT (path REL): one of the folders
 * autosort manages, or a sub-directory with -R (SKIP_PROJECTS: not if it
 * looks like a software project). Every folder is entered
 * the same way: never through a link, never across a mount point, and with
 * its own .autosortignore in force - a rule file that cannot be honoured
 * leaves the whole folder alone.
 */
static void enter_dir(pal_dir *parent, const char *name, const char *rel, int depth, int known_only,
                      int skip_projects, const dir_access *outer)
{
    int e;
    pal_dir *sub = pal_dir_open_child(parent, name, &e);
    const char *mark;

    if (sub == NULL) {
        if (e == PAL_EXDEV) {
            cnt.dirs_skipped++;
            line(C_SKIP, "skipped", "%s/ (on another file system)", show(rel));
        } else if (e != PAL_ENOENT) {
            warn("cannot enter %s (%s); skipped", show(rel), pal_strerror(e));
        }
        return;
    }
    if (!pal_dir_same_fs(T.dir, sub)) {
        cnt.dirs_skipped++;
        line(C_SKIP, "skipped", "%s/ (on another file system)", show(rel));
    } else if (skip_projects && (mark = project_mark(sub)) != NULL) {
        cnt.dirs_skipped++;
        (void)jlog(0, "X project ", rel);
        line(C_SKIP, "skipped", "%s/ (looks like a project: %s found)", show(rel), mark);
    } else {
        rule_mark mark_rules = rules_mark();
        char *problem = load_local_rules(sub, rel);
        if (problem != NULL) {
            fail(show(rel), "%s; this folder was left alone", problem);
            free(problem);
        } else {
            dir_access access = access_below(outer, sub);
            walk(sub, rel, depth, known_only, &access);
        }
        rules_restore(&mark_rules);
    }
    pal_dir_close(sub);
}

/*
 * walk: handle the entries of DIR. Hidden entries are not looked at;
 * symbolic links are never followed; devices, sockets and FIFOs are
 * ignored; sub-directories are only entered with -R.
 */
static void walk(pal_dir *dir, const char *dir_rel, int depth, int known_only, const dir_access *from)
{
    strlist names = { 0 };
    const char *label = dir_rel[0] != '\0' ? dir_rel : ".";

    if (!pal_dir_writable(dir)) {
        cnt.dirs_skipped++;
        line(C_SKIP, "skipped", "%s/ (folder not writable: its files cannot be moved)", show(label));
        return;
    }
    int e = pal_dir_list(dir, &names, &cnt.bad_names);
    if (e != PAL_OK) {
        warn("cannot read %s (%s); skipped", show(label), pal_strerror(e));
        sl_free(&names);
        return;
    }
    sl_sort(&names);

    for (size_t i = 0; i < names.count && !g_interrupted && !g_log_broken && !g_tampered && !g_log_full; i++) {
        const char *name = names.items[i];
        pal_stat st;
        if (name[0] == '.')
            continue;                       /* hidden: never touched */
        int examined = pal_stat_child(dir, name, &st);
        if (examined == PAL_ENOENT)
            continue;                       /* gone in the meantime */
        char *rel = rel_join(dir_rel, name);
        if (examined != PAL_OK) {           /* an error is an error, not an absence */
            fail(show(rel), "cannot examine it: %s", pal_strerror(examined));
            free(rel);
            continue;
        }

        if (st.hidden) {
            vline("kept", "%s (hidden or system file)", show(rel));
        } else if (st.type == PAL_T_LINK) {
            if (!known_only) {
                cnt.scanned++;
                protect(show(rel), "symlink", "symbolic link", rel);
            }
        } else if (st.type == PAL_T_DIR) {
            if (opt.recursive && !known_only && dir_allowed(name, rel, depth)) {
                if (depth >= MAX_DEPTH)
                    warn("%s: too deep, not entered", show(rel));
                else
                    enter_dir(dir, name, rel, depth + 1, 0, 1, from);
            }
        } else if (st.type != PAL_T_FILE) {
            vline("kept", "%s (not a regular file)", show(rel));
        } else {
            sort_file(dir, dir_rel, name, &st, known_only, from);
        }
        free(rel);
    }
    sl_free(&names);
}

/* Sort one of the folders autosort manages itself (01_inbox, 99_unknown). */
static void sort_managed(const char *name, int known_only)
{
    pal_stat st;
    int e = pal_stat_child(T.dir, name, &st);
    if (e == PAL_OK && st.type == PAL_T_LINK) {
        warn("%s is a symbolic link; not sorted", name);
    } else if (e == PAL_OK && st.type == PAL_T_DIR && !g_interrupted && !g_log_broken && !g_tampered
               && !g_log_full) {
        const rule *r = dir_excluded(name, name);
        if (r != NULL) {
            cnt.dirs_skipped++;
            (void)jlog(0, "X excluded-dir ", name);
            line(C_SKIP, "excluded", "%s/ (%s)", name, rule_text(r));
        } else {
            enter_dir(T.dir, name, name, 1, known_only, 0, &ACCESS_OPEN);
        }
    }
}

static void send_notification(const char *text)
{
    if (!opt.notify && !cfg.notify)
        return;
    if (pal_notify(PROG, text) != 0 && opt.notify) {
#ifdef PLATFORM_WINDOWS
        warn("desktop notifications are not available on Windows");
#else
        warn("notify-send was not found or failed: no desktop notification");
#endif
    }
}

static unsigned long g_unrecovered;     /* interrupted transactions that could not be repaired */
static void recover_open(void);

static int do_sort(void)
{
    open_target();
    load_map();
    load_rules();
    if (!opt.dry_run && !pal_dir_writable(T.dir))
        die("directory is not writable: %s", show(T.root));
    pal_self_init();
    hash_moves = cfg.checksum == CHECKSUM_ALWAYS
                 || (cfg.checksum == CHECKSUM_AUTO && (pal_dir_traits(T.dir) & PAL_FS_VOLATILE_IDS) != 0);

    if (opt.dry_run) {
        say("%sPreview of %s - nothing will be changed%s", C_BOLD, show(T.root), C_OFF);
    } else {
        lock_acquire();
        lock_directory(T.dir, T.root);
        recover_open();
        {   /* who can reach the directory itself goes into the log, for the undo */
            dir_access base;
            char fp[17];
            sbuf word = { 0 };
            base_access(T.root, &base, fp);
            audience had = audience_lower(&base);
            audience_format(&word, &had);
            sb_addf(&word, " %s", fp);
            txn_begin(sb_str(&word));
            sb_free(&word);
        }
        say("%sSorting %s%s", C_BOLD, show(T.root), C_OFF);
    }

    walk(T.dir, "", 0, 0, &ACCESS_OPEN);
    sort_managed(INBOX_DIR, 0);         /* the drop folder */
    sort_managed(UNKNOWN_DIR, 1);       /* files whose extension was registered since */
    dest_cache_clear();

    int stopped = g_interrupted || g_log_broken || g_tampered || g_log_full;
    const char *status = stopped ? "INTERRUPTED" : "COMPLETED";
    if (!opt.dry_run)
        txn_end(status);

    unsigned long moved = cnt.sorted + cnt.unknown;
    if (cnt.bad_names > 0)
        warn("%lu file(s) whose names are not valid Unicode were left alone", cnt.bad_names);
    if (!opt.quiet) {
        outf("\n");
        if (opt.dry_run)
            outf("Transaction: (preview)\n");
        else if (g_log_broken)
            outf("Transaction: %s (left open: its log could not be written)\n", J.id);
        else if (J.id != NULL)
            outf("Transaction: %s\n", J.id);
        else
            outf("Transaction: (none: nothing was moved)\n");
        outf("Directory:   %s\n", show(T.root));
        if (opt.by != BY_TYPE)
            outf("Sorted by:   %s\n", opt.by == BY_DATE ? "date (month of the last modification)"
                                     : opt.by == BY_NAME ? "name (first character)" : "size");
        outf("Scanned:     %lu\n", cnt.scanned);
        outf("%s  %lu (%lu sorted, %lu unknown)\n", opt.dry_run ? "Would move:" : "Moved:     ",
             moved, cnt.sorted, cnt.unknown);
        outf("Skipped:     %lu (%lu excluded by a rule, %lu protected)\n",
             cnt.excluded + cnt.protected_, cnt.excluded, cnt.protected_);
        if (cnt.unselected > 0)
            outf("Not selected: %lu (did not match -f)\n", cnt.unselected);
        if (cnt.dirs_skipped > 0)
            outf("Folders:     %lu left alone\n", cnt.dirs_skipped);
        if (cnt.dupes > 0)
            outf("Duplicates:  %lu (kept under a new name; see %s -D)\n", cnt.dupes, PROG);
        outf("Errors:      %lu\n", cnt.errors);
        if (J.anomalies > 0)
            outf("Unconfirmed: %lu (what became of these files could not be established: see %s -H %s -V)\n",
                 J.anomalies, PROG, J.id != NULL ? J.id : "");
        outf("Status:      %s%s\n", status,
             J.unsynced ? " (could not be flushed to the disk)" : "");
        if (unk_order.count > 0) {
            outf("Unregistered extensions:");
            for (size_t i = 0; i < unk_order.count; i++) {
                const unsigned long *count = map_find(&unk_counts, unk_order.items[i]);
                outf(" .%s (%lu)", unk_order.items[i], count != NULL ? *count : 0ul);
            }
            outf("\n  Register one with '%s -a .%s <category>' and run %s again.\n", PROG,
                 unk_order.items[0], PROG);
        }
        if (J.id != NULL && !g_log_broken)
            outf("Undo with:   %s -u\n", PROG);
        if (stopped)
            outf("Interrupted: the files not handled yet were left where they are.\n");
    }

    if (!opt.dry_run && (moved > 0 || cnt.errors > 0)) {
        char *text = cnt.errors > 0
            ? xasprintf("%s: %lu file(s) moved, %lu error(s)", T.root, moved, cnt.errors)
            : xasprintf("%s: %lu file(s) moved", T.root, moved);
        send_notification(text);
        free(text);
    }
    if (J.anomalies > 0)
        return EXIT_REVIEW;
    if (g_unrecovered > 0)
        return 1;               /* an older transaction is still waiting to be repaired */
    return cnt.errors == 0 && !g_log_broken && !g_tampered && !g_log_full ? 0 : 1;
}

/* ======================================================================
 * 18. Crash recovery
 *
 * A log that is still ".open" belongs to a run that died. Recovery never
 * moves, renames or deletes anything in the directory: it looks at the one
 * move that was in flight, records what it finds and closes the log. When
 * what happened cannot be established beyond doubt, it says so (record A)
 * and leaves the matter to the user.
 * ==================================================================== */

/* "a/b/c" -> directory "a/b" (caller frees) and name "c" (inside REL). */
static const char *split_rel(const char *rel, char **dir_rel)
{
    const char *slash = strrchr(rel, '/');
    if (slash == NULL) {
        *dir_rel = xstrdup("");
        return rel;
    }
    *dir_rel = xstrndup(rel, (size_t)(slash - rel));
    return slash + 1;
}

/*
 * Open the directory a log was written for, for a repair or an undo. The
 * same rules apply as for sorting, and it must still be the directory that
 * was sorted: the same path, leading to the same place, and - where the
 * file system keeps identities - the very same directory, not another one
 * that was given its name. Returns NULL and the reason in *WHY.
 */
static pal_dir *open_logged_root(const txn_log *log, const char **why)
{
    int e;
    char *canon = NULL;
    uint64_t hi, lo;
    pal_dir *root = pal_dir_open_root(log->root, &canon, &e);
    if (root == NULL) {
        *why = "it is not available";
        return NULL;
    }
    pal_dir_log_id(root, &hi, &lo);
    *why = protected_reason(canon, root, 1);    /* protected, whatever the log says */
    if (*why == NULL && !same_path(canon, log->root))
        *why = "its path now leads to another place";
    if (*why == NULL && !log->volatile_ids && (hi != log->root_hi || lo != log->root_lo))
        *why = "another directory has taken its place";
    if (*why == NULL && !(T.dir != NULL && pal_dir_same(T.dir, root))) {
        int locked = pal_dir_lock(root);
        if (locked != 0)
            *why = locked > 0 ? "another " PROG " is working on it" : "it cannot be locked";
    }
    free(canon);
    if (*why != NULL) {
        pal_dir_close(root);
        return NULL;
    }
    return root;
}

enum { FA_ABSENT, FA_MATCH, FA_OTHER };

/*
 * Is the file recorded as STATE now at REL, in the folder with the recorded
 * identity? FA_MATCH (*NOW gets its state), FA_ABSENT (nothing has that
 * name, or its folder is gone), FA_OTHER (something else, another folder,
 * or it cannot be told).
 */
static int file_is_at(pal_dir *root, const txn_log *log, const char *rel, const filestate *state,
                      uint64_t dir_hi, uint64_t dir_lo, int untouched, pal_stat *now)
{
    char *dir_rel;
    const char *name = split_rel(rel, &dir_rel);
    int owned = 0, e, result = FA_OTHER;
    pal_dir *d = open_rel_dir(root, dir_rel, &owned, &e);
    pal_stat st;
    memset(&st, 0, sizeof st);
    if (d == NULL) {
        result = e == PAL_ENOENT ? FA_ABSENT : FA_OTHER;
    } else {
        uint64_t hi, lo;
        pal_dir_log_id(d, &hi, &lo);
        e = pal_stat_child(d, name, &st);
        if (!log->volatile_ids && (hi != dir_hi || lo != dir_lo))
            result = FA_OTHER;          /* another folder has taken that name */
        else if (e == PAL_ENOENT)
            result = FA_ABSENT;
        else if (e == PAL_OK && pal_stat_on_fs(&st, root) && state_matches(state, d, name, &st, untouched))
            result = FA_MATCH;
    }
    if (owned)
        pal_dir_close(d);
    free(dir_rel);
    if (now != NULL)
        *now = st;
    return result;
}

enum { RM_DONE, RM_NOT_DONE, RM_UNKNOWN };

/*
 * What became of the move M that was in flight when a run died?
 *   RM_NOT_DONE  the file is still at its old place, untouched (same
 *                identity and change time, or same checksum);
 *   RM_DONE      the file is at its new place and no longer at the old one,
 *                and its recorded checksum proves that the content is the
 *                one that was examined;
 *   RM_UNKNOWN   anything else. Without a checksum the identity of a file
 *                at its new place does not prove that its content was not
 *                changed since: nothing is certified, the move is recorded
 *                as unconfirmed.
 */
static int recover_move(pal_dir *root, const txn_log *log, const log_move *m, pal_stat *after)
{
    pal_stat ds;
    int at_src = file_is_at(root, log, m->src, &m->before, m->sdir_hi, m->sdir_lo, 1, NULL);
    int at_dst = file_is_at(root, log, m->dst, &m->before, m->ddir_hi, m->ddir_lo, 0, &ds);
    if (at_dst == FA_MATCH && at_src == FA_ABSENT && m->before.hash[0] != '\0') {
        *after = ds;
        return RM_DONE;
    }
    return at_src == FA_MATCH && at_dst != FA_MATCH ? RM_NOT_DONE : RM_UNKNOWN;
}

/*
 * Write TEXT as the log NAME (replacing a file of that name atomically):
 * a new file is created beside it, flushed and renamed. 0 or -1.
 */
static int log_store(const char *name, const sbuf *text)
{
    char *path = log_path(name), *tmp = NULL;
    pal_file *f = create_beside(path, &tmp);
    int rc = -1;
    if (f != NULL) {
        rc = pal_file_write(f, sb_str(text), text->len);
        if (rc == 0)
            rc = pal_file_sync(f);
        pal_file_close(f);
        if (rc == 0)
            rc = replace_durably(tmp, path) == 0 ? 0 : -1;
        if (rc != 0)
            (void)pal_path_remove(tmp);
    }
    free(tmp);
    free(path);
    return rc;
}

/* Close the log NAME that a crash left open. */
static void recover_one(const char *name)
{
    txn_log log;
    const char *problem = log_load(name, &log);
    char *path = log_path(name);
    if (problem != NULL) {
        warn("the interrupted transaction log %s cannot be used: %s; it is left as it is",
             show(name), problem);
        free(path);
        return;
    }
    if (log.phase < 3) {        /* died before anything was recorded */
        (void)pal_path_remove(path);
        goto out;
    }
    /* closed already, by a repair that died before it could remove this file */
    static const char *const CLOSED[] = { "journal", "partial", "undone", "review", NULL };
    for (size_t i = 0; CLOSED[i] != NULL; i++) {
        char *file = xasprintf("%s.%s", log.id, CLOSED[i]);
        char *closed = log_path(file);
        int exists = path_type_or_die(closed) != PAL_T_NONE;
        free(file);
        free(closed);
        if (exists) {
            (void)pal_path_remove(path);
            goto out;
        }
    }

    sbuf text = { 0 }, rec = { 0 };
    unsigned long seq = log.seq, moved = log_count(&log, MV_DONE);
    unsigned long unsure = log_count(&log, MV_ANOMALY);
    char chain[CHAIN_LEN + 1];
    memcpy(chain, log.chain, CHAIN_LEN + 1);
    sb_add(&text, sb_str(&log.text), log.text.len);

    log_move *last = log.n_moves > 0 ? &log.moves[log.n_moves - 1] : NULL;
    log_move *m = (last != NULL && last->outcome == MV_PENDING) ? last : NULL;
    if (log.phase == 4)
        goto store;             /* the run had ended: only its name was not changed yet */
    if (m == NULL && last != NULL && last->outcome == MV_DONE && log.undo_passes == 0) {
        /* The last confirmation may be the one whose flush failed, after
         * which the file was taken back: it is believed unless the file is
         * found, untouched, at its old place and not at the new one. */
        const char *why;
        pal_dir *root = open_logged_root(&log, &why);
        if (root == NULL) {
            warn("transaction %s was interrupted, but its directory %s cannot be examined now (%s); "
                 "it stays open and will be repaired later", log.id, show(log.root), why);
            sb_free(&text);
            goto out;
        }
        if (file_is_at(root, &log, last->src, &last->before, last->sdir_hi, last->sdir_lo, 0, NULL) == FA_MATCH
            && file_is_at(root, &log, last->dst, &last->after, last->ddir_hi, last->ddir_lo, 0, NULL) != FA_MATCH) {
            chain_append(&text, &seq, chain, "W not-moved");
            moved--;
        }
        pal_dir_close(root);
    }
    if (m != NULL && m->stage < 3) {
        chain_append(&text, &seq, chain, "N interrupted");     /* no move had been announced */
    } else if (m != NULL) {
        const char *why;
        pal_stat after;
        memset(&after, 0, sizeof after);
        pal_dir *root = open_logged_root(&log, &why);
        if (root == NULL) {
            warn("transaction %s was interrupted, but its directory %s cannot be examined now (%s); "
                 "it stays open and will be repaired later", log.id, show(log.root), why);
            sb_free(&text);
            goto out;
        }
        switch (recover_move(root, &log, m, &after)) {
        case RM_DONE: {
            filestate state;
            state_from_stat(&state, &after);
            memcpy(state.hash, m->before.hash, sizeof state.hash);
            sb_adds(&rec, "C ");
            state_format(&rec, &state);
            chain_append(&text, &seq, chain, sb_str(&rec));
            moved++;
            break;
        }
        case RM_NOT_DONE:
            chain_append(&text, &seq, chain, "N interrupted");
            break;
        default:
            chain_append(&text, &seq, chain, "A interrupted; the file could not be identified at its "
                                              "old or new place");
            unsure++;
            warn("transaction %s: cannot establish what became of %s (it was about to be moved to %s); "
                 "nothing was touched - please look at these two places", log.id, show(m->src),
                 show(m->dst));
            break;
        }
        pal_dir_close(root);
    }

    {
        pal_tm tm;
        int64_t epoch = pal_now(&tm);
        sb_reset(&rec);
        sb_addf(&rec, "E status=INTERRUPTED moved=%lu skipped=%lu errors=0 synced=no epoch=", moved,
            (unsigned long)log.skipped.count);
        sb_add_i64(&rec, epoch);
        sb_addf(&rec, " end=%04d-%02d-%02dT%02d:%02d:%02d recovered=yes",
                tm.year, tm.mon, tm.day, tm.hour, tm.min, tm.sec);
        chain_append(&text, &seq, chain, sb_str(&rec));
    }
store:
    sb_free(&rec);

    if (moved + unsure + log.n_dirs == 0) {
        (void)pal_path_remove(path);        /* nothing was changed: nothing to keep */
    } else {
        char *done = xasprintf("%s.journal", log.id);
        if (log_store(done, &text) != 0) {
            warn("cannot close the transaction log: %s (%s)", show(path), pal_errtext());
        } else {
            (void)pal_path_remove(path);
            warn("recovered the interrupted transaction %s (%lu file(s) had been moved; "
                 "undo with: %s -u %s)", log.id, moved, PROG, log.id);
        }
        free(done);
    }
    sb_free(&text);
out:
    log_free(&log);
    free(path);
}

/* Called with the lock held: any open log belongs to a run that died. */
/* Repair what can be repaired; g_unrecovered counts what could not be. */
static void recover_open(void)
{
    strlist names = { 0 };
    journal_list(&names);
    for (size_t i = 0; i < names.count; i++)
        if (strcmp(log_kind(names.items[i]), "open") == 0)
            recover_one(names.items[i]);
    sl_free(&names);
    journal_list(&names);
    g_unrecovered = 0;
    for (size_t i = 0; i < names.count; i++)
        g_unrecovered += strcmp(log_kind(names.items[i]), "open") == 0;
    sl_free(&names);
}

/* ======================================================================
 * 19. Undo
 *
 * An undo is a transaction of its own, recorded in the log it undoes: an
 * intent (R) is written and flushed before a file is put back and a
 * confirmation (Y) after it. An undo that was interrupted is continued by
 * running it again; what had been put back is not touched twice.
 * ==================================================================== */

static struct {
    pal_dir      *root;
    logwriter     w;        /* w.f is NULL in a preview */
    unsigned long restored, inplace, kept;
    int           stop;     /* the log cannot be written, or the directory is being changed */
    const char   *root_path;/* where the directory must still be found  */
    int           volatile_ids;
    int           unsynced; /* something could not be flushed to the disk */
    strmap        touched;  /* folders whose entries were changed       */
    const txn_log *log;     /* the transaction being undone             */
    unsigned long unproven; /* back already, but not provably untouched */
} U;

/* What an undo needs to know about a folder files are put back into. */
typedef struct {
    dir_access  access;     /* who can reach it now                     */
    const char *project;    /* the entry that makes it part of a project */
} folder_info;

/*
 * The folder REL of the directory being undone: who can reach it, and
 * whether it - or a folder above it - has become a software project. Asked
 * again for every file: both can change while the undo runs.
 */
static void undo_folder(const char *rel, folder_info *info)
{
    info->access = ACCESS_OPEN;
    info->project = NULL;
    pal_dir *cur = U.root;
    for (const char *p = rel; *p != '\0' && cur != NULL;) {
        const char *slash = strchr(p, '/');
        size_t n = slash != NULL ? (size_t)(slash - p) : strlen(p);
        char *part = xstrndup(p, n);
        int e;
        pal_dir *next = pal_dir_open_child(cur, part, &e);
        free(part);
        if (cur != U.root)
            pal_dir_close(cur);
        cur = next;
        if (cur != NULL) {
            info->access = access_below(&info->access, cur);
            if (info->project == NULL)
                info->project = project_mark(cur);
        }
        p += n + (slash != NULL ? 1u : 0u);
    }
    if (cur != NULL && cur != U.root)
        pal_dir_close(cur);
}

/*
 * Is the directory itself (and everything above it) no more open than when
 * the files were sorted? Unchanged permissions are always fine; changed
 * ones only if they provably admit nobody new.
 */
static int undo_base_ok(void)
{
    dir_access base;
    char fp[17];
    audience was, now;
    base_access(U.root_path, &base, fp);
    if (strcmp(fp, U.log->base_fp) == 0)
        return 1;
    now = audience_upper(&base);
    return audience_parse(U.log->base_origin, strlen(U.log->base_origin), &was) && audience_allows(&was, &now);
}

/* Flush the folders an undo changed. */
static void undo_sync(void)
{
    if (cfg.durable == DURABLE_NO)
        return;
    for (size_t i = 0; i < U.touched.cap; i++) {
        if (U.touched.keys[i] == NULL)
            continue;
        int owned, e;
        pal_dir *d = open_rel_dir(U.root, U.touched.keys[i], &owned, &e);
        if ((d == NULL || pal_dir_sync(d) != 0) && !U.unsynced) {      /* not flushed is not flushed */
            U.unsynced = 1;
            warn("cannot flush %s to the disk (%s): the undo may not survive a power failure",
                 U.touched.keys[i][0] != '\0' ? show(U.touched.keys[i]) : show(U.root_path), pal_errtext());
        }
        if (owned && d != NULL)
            pal_dir_close(d);
    }
}

/* Record the outcome of one undo step. 0 or -1 (and U.stop). */
static int undo_log(int sync, char tag, const log_move *m, const char *text)
{
    if (U.w.f == NULL)
        return 0;
    char *body = text != NULL ? xasprintf("%c %lu %s", tag, m->seq, text) : xasprintf("%c %lu", tag, m->seq);
    int rc = lw_write(&U.w, sync, body);
    free(body);
    if (rc != 0) {
        U.stop = 1;
        g_log_broken = 1;
    }
    return rc;
}

/* A file that has to stay where it is, and why. */
static void undo_keep(const log_move *m, const char *code, const char *fmt, ...) PRINTF_LIKE(3, 4);
static void undo_keep(const log_move *m, const char *code, const char *fmt, ...)
{
    sbuf b = { 0 };
    va_list ap;
    va_start(ap, fmt);
    sb_vaddf(&b, fmt, ap);
    va_end(ap);
    U.kept++;
    if (strcmp(m->kept_code, code) != 0)        /* said once: the log must not grow with every attempt */
        (void)undo_log(0, 'Z', m, code);
    line(C_WARN, "kept", "%s", sb_str(&b));
    sb_free(&b);
}

/* Is the open directory D still found at REL below ROOT? */
static int undo_dir_in_place(pal_dir *d, const char *rel)
{
    int owned, e;
    if (!pal_dir_at_path(U.root, U.root_path))
        return 0;               /* the directory itself was moved or replaced */
    pal_dir *now = open_rel_dir(U.root, rel, &owned, &e);
    int same = now != NULL && pal_dir_same(now, d);
    if (owned)
        pal_dir_close(now);
    return same;
}

/*
 * Put the file of the move M back where it was taken from - if, and only
 * if, it is beyond doubt the file that was moved and has not been touched
 * since; its old name is free; its old folder is still there. Otherwise it
 * stays, and the reason is given.
 */
static void undo_one(const log_move *m)
{
    char *sdir_rel, *ddir_rel;
    const char *sname = split_rel(m->src, &sdir_rel), *dname = split_rel(m->dst, &ddir_rel);
    char *from = xstrdup(show(m->dst)), *to = xstrdup(show(m->src));
    int s_owned = 0, d_owned = 0, e;
    pal_dir *dd = open_rel_dir(U.root, ddir_rel, &d_owned, &e);
    pal_dir *sd = open_rel_dir(U.root, sdir_rel, &s_owned, &e);
    pal_stat ds, ss, after, again;
    memset(&after, 0, sizeof after);
    int dst_state = dd != NULL ? pal_stat_child(dd, dname, &ds) : PAL_ENOENT;
    int src_state = sd != NULL ? pal_stat_child(sd, sname, &ss) : PAL_ENOENT;
    /* the folders must be the very ones of the sort, not others of the same name */
    uint64_t hi, lo;
    int dd_same = 0, sd_same = 0;
    if (dd != NULL) {
        pal_dir_log_id(dd, &hi, &lo);
        dd_same = U.volatile_ids || (hi == m->ddir_hi && lo == m->ddir_lo);
    }
    if (sd != NULL) {
        pal_dir_log_id(sd, &hi, &lo);
        sd_same = U.volatile_ids || (hi == m->sdir_hi && lo == m->sdir_lo);
    }
    folder_info home_now, *home = sd != NULL ? &home_now : NULL;
    audience was, now;
    memset(&was, 0, sizeof was);
    memset(&now, 0, sizeof now);
    if (home != NULL) {
        undo_folder(sdir_rel, home);
        now = audience_upper(&home->access);
        if (!audience_parse(m->origin, strlen(m->origin), &was))
            was.kind = 'P';             /* cannot happen with a verified log: assume private */
    }

    if (dst_state == PAL_OK && ds.type == PAL_T_FILE && dd_same) {
        if (!pal_stat_on_fs(&ds, U.root) || !state_matches(&m->after, dd, dname, &ds, 1)) {
            undo_keep(m, "changed", "%s (changed since it was sorted, or not the file that was moved)", from);
        } else if (ds.hidden) {
            undo_keep(m, "hidden", "%s (it is hidden now)", from);
        } else if (sd == NULL) {
            undo_keep(m, "no-folder", "%s (the original folder of %s is gone)", from, to);
        } else if (!sd_same) {
            undo_keep(m, "other-folder", "%s (the original folder of %s was replaced by another one)", from, to);
        } else if (home->project != NULL) {
            undo_keep(m, "project", "%s (the original folder of %s is now part of a software project: "
                      "%s found; move it back by hand if that is what you want)", from, to, home->project);
        } else if (!undo_base_ok()) {
            U.stop = 1;
            undo_keep(m, "private", "%s (more users can reach this directory now than when it was sorted; "
                      "stopping)", from);
        } else if (!audience_allows(&was, &now)) {
            undo_keep(m, "private", "%s (more users can reach the original folder of %s now than when "
                      "it was sorted)", from, to);
        } else if (src_state != PAL_ENOENT) {
            undo_keep(m, "exists", "%s (%s exists again)", from, to);
        } else if (opt.dry_run) {
            U.restored++;
            line(C_OK, "restore", "%s -> %s", from, to);
        } else if (undo_log(1, 'R', m, NULL) == 0) {
            /* the intent is on the disk: now the move itself */
            e = pal_move_noreplace(dd, dname, sd, sname, &ds, &after);
            if (e == PAL_OK) {          /* the permissions are asked again: they can change meanwhile */
                undo_folder(sdir_rel, home);
                now = audience_upper(&home->access);
            }
            if (e == PAL_OK && (!undo_base_ok() || !audience_allows(&was, &now))) {
                int put_back = pal_move_noreplace(sd, sname, dd, dname, &after, &again) == PAL_OK;
                U.stop = 1;
                undo_keep(m, "private", "%s (the permissions of a folder were changed meanwhile%s; stopping)", from,
                          put_back ? "" : " and the file could not be taken back");
            } else if (e == PAL_OK && (!undo_dir_in_place(sd, sdir_rel) || !undo_dir_in_place(dd, ddir_rel))) {
                int put_back = pal_move_noreplace(sd, sname, dd, dname, &after, &again) == PAL_OK;
                U.stop = 1;
                undo_keep(m, "folder-moved", "%s (a folder was moved or replaced meanwhile%s; stopping)", from,
                          put_back ? "" : " and the file went with it");
            } else if (e == PAL_OK) {
                filestate state;
                sbuf rec = { 0 };
                state_from_stat(&state, &after);
                state_format(&rec, &state);
                U.restored++;
                map_put(&U.touched, sdir_rel, &U.touched);
                map_put(&U.touched, ddir_rel, &U.touched);
                /* strict: the restoration is on the disk before it is confirmed */
                if (cfg.durable == DURABLE_STRICT && (pal_dir_sync(sd) != 0 || pal_dir_sync(dd) != 0)
                    && !U.unsynced) {
                    U.unsynced = 1;
                    warn("cannot flush the folders to the disk (%s): the undo may not survive a power "
                         "failure", pal_errtext());
                }
                (void)undo_log(cfg.durable == DURABLE_STRICT, 'Y', m, sb_str(&rec));
                sb_free(&rec);
                line(C_OK, "restored", "%s -> %s", from, to);
            } else if (e == PAL_EEXIST) {
                undo_keep(m, "exists", "%s (%s exists again)", from, to);
            } else if (e == PAL_EBUSY) {
                undo_keep(m, "in-use", "%s (open in another program)", from);
            } else if (e == PAL_ECHANGED || e == PAL_ESTRAY) {
                U.stop = 1;
                undo_keep(m, "changed", "%s (%s; stopping)", from, pal_strerror(e));
            } else {
                undo_keep(m, "failed", "%s (%s)", from, pal_strerror(e));
            }
        }
    } else if (dst_state == PAL_OK && ds.type == PAL_T_FILE) {
        undo_keep(m, "other-folder", "%s (its folder was replaced by another one)", from);
    } else if (src_state == PAL_OK && sd_same && pal_stat_on_fs(&ss, U.root) && m->after.hash[0] != '\0'
               && state_matches(&m->after, sd, sname, &ss, 0)) {
        /* already back, and its checksum proves that it is the content that
         * was sorted: by an undo that was interrupted, or by hand */
        filestate state;
        sbuf rec = { 0 };
        state_from_stat(&state, &ss);
        state_format(&rec, &state);
        U.inplace++;
        map_put(&U.touched, sdir_rel, &U.touched);
        map_put(&U.touched, ddir_rel, &U.touched);
        if (cfg.durable == DURABLE_STRICT && (pal_dir_sync(sd) != 0 || (dd != NULL && pal_dir_sync(dd) != 0))
            && !U.unsynced) {
            U.unsynced = 1;
            warn("cannot flush the folders to the disk (%s): the undo may not survive a power failure",
                 pal_errtext());
        }
        (void)undo_log(cfg.durable == DURABLE_STRICT, 'Y', m, sb_str(&rec));
        sb_free(&rec);
    } else if (src_state == PAL_OK && sd_same && pal_stat_on_fs(&ss, U.root) && m->undo == UN_PENDING
               && m->after.hash[0] == '\0' && state_matches(&m->after, sd, sname, &ss, 0)) {
        /* An interrupted undo had announced this step and the same file (by
         * its identity) is back - but without a checksum nothing proves that
         * its content was not changed since. Not certified: for the user. */
        U.unproven++;
        if (strcmp(m->kept_code, "unproven") != 0)
            (void)undo_log(0, 'Z', m, "unproven");
        line(C_WARN, "check", "%s (it is back at %s, but that it was not changed in between cannot be "
             "proven: please look at it)", from, to);
    } else if (src_state == PAL_OK) {
        undo_keep(m, "missing", "%s (no longer there; the file now at %s was not put there by %s and "
                  "cannot be proven to be the same)", from, to, PROG);
    } else {
        undo_keep(m, "missing", "%s (no longer there)", from);
    }
    if (s_owned)
        pal_dir_close(sd);
    if (d_owned)
        pal_dir_close(dd);
    free(sdir_rel);
    free(ddir_rel);
    free(from);
    free(to);
}

/*
 * The log file of ID, or - without ID - the newest transaction that is not
 * fully undone: one that was partly undone comes before older ones, so
 * that "undo" continues what it began. Returns its name (caller frees) or
 * NULL.
 */
static char *find_txn(const char *id)
{
    static const char *const order[] = { "journal", "partial", "undone", "review", "open", NULL };
    strlist names = { 0 };
    char *found = NULL;

    journal_list(&names);
    if (id != NULL) {
        if (!valid_id(id))
            usage_die("not a transaction ID: %s (see %s -H)", show(id), PROG);
        for (size_t k = 0; order[k] != NULL && found == NULL; k++) {
            char *want = xasprintf("%s.%s", id, order[k]);
            for (size_t i = 0; i < names.count && found == NULL; i++)
                if (strcmp(names.items[i], want) == 0)
                    found = xstrdup(want);
            free(want);
        }
    } else {
        /* an undo that is not finished comes first (the newest of them),
         * then the newest transaction that was not undone */
        static const char *const first[] = { "partial", "journal", NULL };
        /* ... and before both, an undo that was cut short (its log says so) */
        for (size_t i = names.count; i-- > 0 && found == NULL;) {
            const char *kind = log_kind(names.items[i]);
            txn_log log;
            if (strcmp(kind, "partial") != 0 && strcmp(kind, "journal") != 0)
                continue;
            if (log_load(names.items[i], &log) != NULL)
                continue;
            if (log.undo_open)
                found = xstrdup(names.items[i]);
            log_free(&log);
        }
        for (size_t k = 0; first[k] != NULL && found == NULL; k++)
            for (size_t i = names.count; i-- > 0 && found == NULL;)
                if (strcmp(log_kind(names.items[i]), first[k]) == 0)
                    found = xstrdup(names.items[i]);
    }
    sl_free(&names);
    return found;
}

/* Release what an undo held and pass its exit status on. */
static int undo_finish(txn_log *log, char *id, char *name, char *path, int status)
{
    map_free(&U.touched);
    pal_dir_close(U.root);
    log_free(log);
    free(id);
    free(name);
    free(path);
    return status;
}

static int do_undo(void)
{
    if (!opt.dry_run) {
        lock_acquire();
        recover_open();
    }
    char *name = find_txn(opt.id);
    if (name == NULL) {
        if (opt.id != NULL)
            die("no such transaction: %s (see %s -H)", opt.id, PROG);
        if (g_unrecovered > 0) {
            say("Nothing can be undone now: %lu interrupted transaction(s) could not be repaired "
                "(see the warnings above and %s -H).", g_unrecovered, PROG);
            return 1;
        }
        say("Nothing to undo.");
        return 0;
    }
    const char *kind = log_kind(name);
    char *id = xstrndup(name, (size_t)(strchr(name, '.') - name));
    if (strcmp(kind, "undone") == 0) {
        say("Transaction %s has already been undone.", id);
        free(id);
        free(name);
        return 0;
    }
    if (strcmp(kind, "review") == 0) {
        say("Transaction %s was undone as far as possible, but what became of some of its files could "
            "never be established: see '%s -H %s -V'. It is kept until you remove its log yourself.",
            id, PROG, id);
        free(id);
        free(name);
        return EXIT_REVIEW;
    }
    if (strcmp(kind, "open") == 0)
        die("transaction %s was interrupted and is not repaired yet%s", id,
            opt.dry_run ? " (run the command without -p to repair and undo it)" : "");

    /* the whole log is read and verified before anything is changed */
    txn_log log;
    const char *problem = log_load(name, &log);
    if (problem != NULL)
        die("transaction %s cannot be undone: its log %s (nothing was changed)", id, problem);
    const char *why;
    U.root = open_logged_root(&log, &why);
    if (U.root == NULL)
        die("transaction %s cannot be undone in %s: %s (nothing was changed)", id, show(log.root), why);
    why = project_reason(log.root, U.root);
    if (why != NULL)
        die("transaction %s cannot be undone in %s: %s (nothing was changed)", id, show(log.root), why);
    if (!opt.dry_run && log.text.len > MAX_LOG_BYTES - (8u << 20))
        die("transaction %s cannot be undone: its log has no room left for the record of an undo", id);
    U.root_path = log.root;
    U.volatile_ids = log.volatile_ids;
    U.log = &log;
    if (!undo_base_ok())
        die("transaction %s cannot be undone in %s: more users can reach this directory now than when "
            "it was sorted (nothing was changed)", id, show(log.root));
    if (log.last_undo != NULL && strstr(log.last_undo, "synced=no") != NULL) {
        /* the last undo could not be flushed: every folder is flushed again */
        for (size_t i = 0; i < log.n_moves; i++) {
            char *dir_rel;
            if (log.moves[i].outcome != MV_DONE)
                continue;
            (void)split_rel(log.moves[i].src, &dir_rel);
            map_put(&U.touched, dir_rel, &U.touched);
            free(dir_rel);
            (void)split_rel(log.moves[i].dst, &dir_rel);
            map_put(&U.touched, dir_rel, &U.touched);
            free(dir_rel);
        }
    }

    char *path = log_path(name);
    if (opt.dry_run) {
        say("%sPreview: undo of transaction %s in %s - nothing will be changed%s", C_BOLD, log.id,
            show(log.root), C_OFF);
    } else {
        int e;
        pal_tm tm;
        pal_now(&tm);
        /* a damaged last line is dropped before anything is appended */
        if (log.torn && log_store(name, &log.text) != 0)
            die("cannot repair the transaction log %s (%s)", show(path), pal_errtext());
        U.w.f = pal_file_open(path, PAL_F_APPEND, &e);
        U.w.seq = log.seq;
        memcpy(U.w.chain, log.chain, CHAIN_LEN + 1);
        char *begin = xasprintf("P %04d-%02d-%02dT%02d:%02d:%02d", tm.year, tm.mon, tm.day,
                                tm.hour, tm.min, tm.sec);
        if (U.w.f == NULL || (!log.undo_open && lw_write(&U.w, 1, begin) != 0))
            die("cannot write the transaction log %s (%s): nothing was changed", show(path), pal_errtext());
        free(begin);
        say("%sUndoing transaction %s in %s%s", C_BOLD, log.id, show(log.root), C_OFF);
    }

    unsigned long unsure = 0;
    for (size_t i = 0; i < log.n_moves && !g_interrupted && !U.stop; i++) {
        const log_move *m = &log.moves[i];
        if (m->outcome == MV_ANOMALY)
            unsure++;
        if (m->outcome != MV_DONE)
            continue;                   /* never moved: nothing to put back */
        if (m->undo == UN_RESTORED) {
            /* Put back by an earlier undo - which is believed unless the disk
             * says otherwise: after a power failure the file can be found at
             * its sorted place again, untouched. Then it is put back again. */
            int lost = file_is_at(U.root, &log, m->dst, &m->after, m->ddir_hi, m->ddir_lo, 0, NULL) == FA_MATCH
                    && file_is_at(U.root, &log, m->src, &m->restored, m->sdir_hi, m->sdir_lo, 0, NULL) == FA_ABSENT;
            if (!lost) {
                U.inplace++;
                continue;
            }
            if (undo_log(1, 'Z', m, "lost") != 0)
                break;
        }
        undo_one(m);
    }
    int complete = !g_interrupted && !U.stop;

    if (opt.dry_run) {
        say("%s", "");
        say("Would restore %lu file(s); %lu already in place, %lu would stay where they are.",
            U.restored, U.inplace, U.kept);
        return undo_finish(&log, id, name, path, U.kept == 0 && complete ? 0 : 1);
    }

    /* The folders the run created are left in place: they are empty, they
     * are reused, and no system call can remove a folder only if it still
     * is the one that was created. */
    unsure += U.unproven;
    undo_sync();
    if (g_log_broken) {
        pal_file_close(U.w.f);
        warn("the transaction log %s could not be written (%s); run '%s -u %s' again to finish",
             show(path), pal_errtext(), PROG, log.id);
        return undo_finish(&log, id, name, path, 1);
    }
    pal_tm tm;
    pal_now(&tm);
    char *record = xasprintf("U restored=%lu inplace=%lu kept=%lu complete=%s synced=%s "
                             "end=%04d-%02d-%02dT%02d:%02d:%02d",
                             U.restored, U.inplace, U.kept, complete ? "yes" : "no",
                             U.unsynced || pal_sync_unproven || cfg.durable == DURABLE_NO ? "no" : "yes",
                             tm.year, tm.mon, tm.day, tm.hour, tm.min, tm.sec);
    int closed = lw_write(&U.w, 1, record) == 0;
    free(record);
    pal_file_close(U.w.f);
    if (!closed) {
        warn("the transaction log %s could not be written (%s); run '%s -u %s' again to finish",
             show(path), pal_errtext(), PROG, log.id);
        return undo_finish(&log, id, name, path, 1);
    }
    /* undone: everything is back, and on the disk. review: everything that
     * could be put back is, but the fate of some moves was never known - such
     * a log is kept. partial: something is left to do; -u continues it. */
    int all_back = complete && U.kept == 0 && !U.unsynced;
    int status = !all_back ? 1 : unsure > 0 ? EXIT_REVIEW : 0;
    char *renamed = swap_suffix(path, strlen(kind), !all_back ? "partial" : unsure > 0 ? "review" : "undone");
    if (strcmp(path, renamed) != 0 && replace_durably(path, renamed) != 0) {
        warn("cannot update the transaction log: %s (%s)", show(path), pal_errtext());
        status = 1;
    }
    free(renamed);
    journal_prune();

    say("%s", "");
    say("Restored %lu file(s); %lu already in place, %lu left where they are.",
        U.restored, U.inplace, U.kept);
    if (unsure > 0)
        say("%lu move(s) of this transaction were never confirmed and were not touched: look at them "
            "(%s -H %s -V). The log is kept.", unsure, PROG, log.id);
    if (U.unsynced)
        say("The result could not be flushed to the disk; run '%s -u %s' again.", PROG, log.id);
    if (!complete)
        say("Stopped before the end; run '%s -u %s' again to finish.", PROG, log.id);
    else if (U.kept > 0)
        say("Nothing was overwritten. Retry with '%s -u %s'. An undo that is not finished comes first: "
            "to undo another transaction give its ID (see %s -H).", PROG, log.id, PROG);
    char *text = xasprintf("%s: %lu file(s) restored", log.root, U.restored);
    send_notification(text);
    free(text);
    return undo_finish(&log, id, name, path, status);
}

/* ======================================================================
 * 20. History, statistics, configuration report
 * ==================================================================== */

/* Is another autosort working right now? */
static int another_is_running(void)
{
    if (g_lock_held || path_type_or_die(P.state_dir) != PAL_T_DIR)
        return 0;
    int rc = pal_lock_acquire(P.lock_file);
    if (rc == 0)
        pal_lock_release();
    return rc == 1;
}

/* One line of the history. */
typedef struct {
    char *id, *begin, *root;
    unsigned long moved, skipped, errors, restored, unsure;
    const char *status;
} log_brief;

static void brief_free(log_brief *b)
{
    free(b->id);
    free(b->begin);
    free(b->root);
}

/*
 * What can be said about the log NAME. A log that cannot be verified - it
 * is damaged, or was written by another version - is still listed, with
 * what a plain reading of its lines gives, and is marked as such.
 */
static void brief_of(const char *name, log_brief *b)
{
    txn_log log;
    const char *kind = log_kind(name), *problem = log_load(name, &log);
    memset(b, 0, sizeof *b);
    b->id = xstrndup(name, (size_t)(strchr(name, '.') - name));
    if (problem == NULL) {
        b->begin = xstrdup(log.begin != NULL ? log.begin : "-");
        b->root = xstrdup(log.root != NULL ? log.root : "");
        b->moved = log_count(&log, MV_DONE);
        b->unsure = log_count(&log, MV_ANOMALY);
        b->skipped = (unsigned long)log.skipped.count;
        b->errors = log.errors;
        for (size_t i = 0; i < log.n_moves; i++)
            b->restored += log.moves[i].undo == UN_RESTORED;
        b->status = log_status(&log, kind);
        log_free(&log);
        return;
    }
    /* not verified: show its B, T and C lines as they are */
    char *path = log_path(name);
    linereader r;
    const char *l;
    int first = 1, foreign = 0;
    if (lr_open(&r, path) == 0) {
        r.lenient = 1;
        while ((l = lr_next(&r)) != NULL) {
            if (first)
                foreign = starts_with(l, "# ") && strcmp(l, LOG_HEADER) != 0;
            first = 0;
            if (strspn(l, "0123456789abcdef") == 16 && l[16] == ' ') {
                l += 17;                            /* past the chain value ... */
                l += strspn(l, "0123456789");       /* ... and the record number */
                l += (*l == ' ');
            }
            if (l[0] == '\0' || l[1] != ' ')
                continue;
            if (l[0] == 'B' && b->begin == NULL)
                b->begin = xstrdup(l + 2);
            else if (l[0] == 'T' && b->root == NULL)
                b->root = dec_path(l + 2);
            else if (l[0] == 'C')
                b->moved++;
        }
        lr_close(&r);
    }
    free(path);
    if (b->begin == NULL)
        b->begin = xstrdup("-");
    if (b->root == NULL)
        b->root = xstrdup("");
    b->status = foreign ? "OTHER VERSION" : "DAMAGED";
}

static int do_history(void)
{
    if (opt.id != NULL) {
        char *name = find_txn(opt.id);
        txn_log log;
        if (name == NULL)
            die("no such transaction: %s (see %s -H)", opt.id, PROG);
        const char *problem = log_load(name, &log);
        if (problem != NULL)
            die("the log of transaction %s cannot be shown: %s", opt.id, problem);
        unsigned long unsure = log_count(&log, MV_ANOMALY);
        outf("Transaction: %s\n", log.id != NULL ? log.id : opt.id);
        outf("Date:        %s\n", show(log.begin != NULL ? log.begin : "-"));
        outf("Directory:   %s\n", show(log.root != NULL ? log.root : ""));
        if (log.scanned >= 0)
            outf("Scanned:     %ld\n", log.scanned);
        else
            outf("Scanned:     -\n");
        outf("Moved:       %lu\n", log_count(&log, MV_DONE));
        outf("Skipped:     %lu\n", (unsigned long)log.skipped.count);
        outf("Errors:      %lu\n", log.errors);
        if (unsure > 0)
            outf("Unconfirmed: %lu (what became of these files could not be established)\n", unsure);
        outf("Status:      %s\n", log_status(&log, log_kind(name)));
        if (log.last_undo != NULL)
            outf("Undo:        %s\n", show(log.last_undo));
        if (!opt.verbose) {
            outf("Add -V to list the files.\n");
            log_free(&log);
            free(name);
            return 0;
        }
        outf("\n");
        for (size_t i = 0; i < log.n_moves && !g_interrupted; i++) {
            const log_move *m = &log.moves[i];
            if (m->outcome == MV_DONE)
                outf("  %-11s %s -> %s%s\n", "moved", show(m->src), show(m->dst),
                     m->undo == UN_RESTORED ? "  [put back]" : "");
            else if (m->outcome == MV_ANOMALY)
                outf("  %-11s %s -> %s (%s)\n", "unconfirmed", show(m->src),
                     show(m->dst != NULL ? m->dst : "?"), show(m->note != NULL ? m->note : ""));
        }
        for (size_t i = 0; i < log.skipped.count && !g_interrupted; i++) {
            const char *item = log.skipped.items[i], *sp = strchr(item, ' ');
            if (sp != NULL) {
                char *code = xstrndup(item, (size_t)(sp - item));
                char *what = dec_path(sp + 1);
                outf("  %-11s %s (%s)\n", "skipped", show(what), show(code));
                free(code);
                free(what);
            }
        }
        log_free(&log);
        free(name);
        return 0;
    }

    strlist names = { 0 };
    journal_list(&names);
    if (names.count == 0) {
        say("No transactions recorded yet.");
        return 0;
    }
    int running = -1;
    outf("%-20s %-19s %6s %7s %6s  %-13s %s\n", "TRANSACTION", "DATE", "MOVED", "SKIPPED", "ERRORS",
         "STATUS", "DIRECTORY");
    for (size_t i = names.count; i-- > 0 && !g_interrupted;) {     /* newest first */
        log_brief b;
        brief_of(names.items[i], &b);
        const char *status = b.status;
        if (strcmp(log_kind(names.items[i]), "open") == 0) {
            if (running < 0)
                running = another_is_running();
            if (running)
                status = "RUNNING";
        }
        outf("%-20s %-19s %6lu %7lu %6lu  %-13s %s\n", b.id, show(b.begin), b.moved, b.skipped,
             b.errors, status, show(b.root));
        brief_free(&b);
    }
    sl_free(&names);
    outf("\nDetails: %s -H ID [-V]    Undo: %s -u [ID]\n", PROG, PROG);
    return 0;
}

/* Regular, non-hidden files directly inside the folder NAME of PARENT. */
static unsigned long count_files(pal_dir *parent, const char *name)
{
    int e;
    unsigned long count = 0, bad = 0;
    strlist names = { 0 };
    pal_dir *d = name != NULL ? pal_dir_open_child(parent, name, &e) : parent;
    if (d == NULL)
        return 0;
    if (pal_dir_list(d, &names, &bad) == PAL_OK) {
        for (size_t i = 0; i < names.count; i++) {
            pal_stat st;
            if (names.items[i][0] != '.' && pal_stat_child(d, names.items[i], &st) == PAL_OK
                && st.type == PAL_T_FILE && !st.hidden)
                count++;
        }
    }
    sl_free(&names);
    if (d != parent)
        pal_dir_close(d);
    return count;
}

static int do_stats(void)
{
    load_map();
    if (opt.have_dir) {
        open_target();
        outf("Folders of %s\n", show(T.root));
        int e, owned = 0;
        unsigned long total = 0, bad = 0;
        strlist names = { 0 };
        pal_dir *base = open_rel_dir(T.dir, T.dest_base, &owned, &e);
        if (base != NULL && pal_dir_list(base, &names, &bad) == PAL_OK) {
            sl_sort(&names);
            for (size_t i = 0; i < names.count; i++) {
                pal_stat st;
                const char *name = names.items[i];
                if (name[0] == '.' || pal_stat_child(base, name, &st) != PAL_OK
                    || st.type != PAL_T_DIR || st.hidden)
                    continue;
                if (!cfg.use_sorted && !dirname_known(name))
                    continue;
                unsigned long count = count_files(base, name);
                char *rel = rel_join(T.dest_base, name);
                total += count;
                outf("  %-44s %6lu\n", show(rel), count);
                free(rel);
            }
        }
        sl_free(&names);
        if (owned)
            pal_dir_close(base);
        outf("  %-44s %6lu\n", "total sorted", total);
        outf("  %-44s %6lu\n", UNKNOWN_DIR, count_files(T.dir, UNKNOWN_DIR));
        outf("  %-44s %6lu\n", INBOX_DIR, count_files(T.dir, INBOX_DIR));
        outf("  %-44s %6lu\n", "not sorted yet (loose files)", count_files(T.dir, NULL));
        return 0;
    }

    static const char *const order[] = { "journal", "undone", "partial", "open" };
    unsigned long kinds[4] = { 0 }, total = 0, moved = 0, restored = 0, unreadable = 0;
    strlist names = { 0 };
    journal_list(&names);
    for (size_t i = 0; i < names.count; i++) {
        log_brief b;
        brief_of(names.items[i], &b);
        total++;
        moved += b.moved;
        restored += b.restored;
        unreadable += strcmp(b.status, "DAMAGED") == 0 || strcmp(b.status, "OTHER VERSION") == 0;
        for (size_t k = 0; k < 4; k++)
            if (strcmp(log_kind(names.items[i]), order[k]) == 0)
                kinds[k]++;
        brief_free(&b);
    }
    sl_free(&names);

    unsigned long registered = 0, yours = 0;
    for (size_t i = 0; i < ext_count; i++) {
        const char *origin;
        if (map_get(ext_all[i]->ext, &origin) != NULL) {
            registered++;
            yours += strcmp(origin, "user") == 0;
        }
    }
    outf("History (%s)\n", show(P.journal_dir));
    outf("  %-28s %lu\n", "transactions kept", total);
    outf("  %-28s %lu\n", "  can be undone", kinds[0]);
    outf("  %-28s %lu\n", "  undone", kinds[1]);
    outf("  %-28s %lu\n", "  partly undone", kinds[2]);
    outf("  %-28s %lu\n", "  interrupted", kinds[3]);
    if (unreadable > 0)
        outf("  %-28s %lu\n", "  damaged or other version", unreadable);
    outf("  %-28s %lu\n", "files moved", moved);
    outf("  %-28s %lu\n", "files restored by undo", restored);
    outf("Extensions\n");
    outf("  %-28s %lu\n", "registered", registered);
    outf("  %-28s %lu\n", "  of which yours", yours);
    return 0;
}

/* Number of rules in an ignore file. */
static unsigned long count_rules(const char *path)
{
    linereader r;
    const char *raw;
    unsigned long n = 0;
    if (!conf_open(&r, path))
        return 0;
    while ((raw = lr_next(&r)) != NULL) {
        char *text = trim_dup(raw, strlen(raw));
        n += (text[0] != '\0' && text[0] != '#');
        free(text);
    }
    lr_close(&r);
    return n;
}

static int do_config(void)
{
    static const char *const colors[] = { "auto", "always", "never" };
    static const char *const durables[] = { "no", "yes", "strict" };
    static const char *const checksums[] = { "auto", "always", "never" };
    unsigned long yours = 0;
    load_map();
    for (size_t i = 0; i < ext_count; i++)
        yours += ext_all[i]->user_dir != NULL;

    outf("# %s %s - configuration in force (this output is valid autosort.conf syntax)\n", PROG, VERSION);
    outf("#\n");
    outf("# profile:     %s\n", opt.profile != NULL ? opt.profile : "(default)");
    outf("# settings:    %s (%s)\n", show(P.conf_file),
         path_type_or_die(P.conf_file) == PAL_T_FILE ? "loaded" : "defaults in use, file not created");
    outf("# extensions:  %s (%lu of yours)\n", show(P.ext_file), yours);
    outf("# exclusions:  %s (%lu rule(s))\n", show(P.ignore_file), count_rules(P.ignore_file));
    outf("# history:     %s\n", show(P.journal_dir));

    char *profiles_dir = path_join(P.conf_root, "profiles");
    sbuf found = { 0 };
    int e;
    pal_dir *d = pal_dir_open_root(profiles_dir, NULL, &e);
    if (d != NULL) {
        strlist names = { 0 };
        unsigned long bad = 0;
        if (pal_dir_list(d, &names, &bad) == PAL_OK) {
            sl_sort(&names);
            for (size_t i = 0; i < names.count; i++) {
                pal_stat st;
                if (pal_stat_child(d, names.items[i], &st) == PAL_OK && st.type == PAL_T_DIR)
                    sb_addf(&found, " %s", show(names.items[i]));
            }
        }
        sl_free(&names);
        pal_dir_close(d);
    }
    if (found.len > 0)
        outf("# profiles:   %s\n", sb_str(&found));
    else
        outf("# profiles:    (none; create one by making the folder %s%cNAME)\n", show(profiles_dir),
             NATIVE_SEP);
    sb_free(&found);
    free(profiles_dir);

    outf("\n# yes: sort into DIR/%s/<ext>_<category>/   no: into DIR/<ext>_<category>/\n", SORTED_DIR);
    outf("use_sorted_dir = %s\n", cfg.use_sorted ? "yes" : "no");
    outf("\n# leave alone files modified less than this many seconds ago (0 = off)\n");
    outf("min_age_seconds = %d\n", cfg.min_age);
    outf("\n# number of finished transactions kept for -H and -u\n");
    outf("history_keep = %d\n", cfg.keep);
    outf("\n# yes:    the log is flushed to the disk before every move, the folders at the end\n");
    outf("# strict: the folders are flushed after every move as well (slowest, safest)\n");
    outf("# no:     nothing is flushed (a power failure may make a run impossible to undo)\n");
    outf("durable = %s\n", durables[cfg.durable]);
    outf("\n# record the SHA-256 of every moved file, so that undo can prove it is the same file\n");
    outf("# auto: files up to 64 MiB - and every file where the file system does not keep file\n");
    outf("#       identities (FAT, exFAT, network); always; never\n");
    outf("checksum = %s\n", checksums[cfg.checksum]);
    outf("\n# folders created by %s: private (owner only) or inherit (like the sorted directory)\n", PROG);
    outf("new_folders = %s\n", cfg.private_dirs ? "private" : "inherit");
    outf("\n# desktop notification after each run (Linux: needs notify-send)\n");
    outf("notify = %s\n", cfg.notify ? "yes" : "no");
    outf("\n# auto, always or never\n");
    outf("color = %s\n", colors[cfg.color]);
    return 0;
}

/* --- permanent exclusions: -L, -i, -I ---------------------------------- */

/* The rules read from R, as written; invalid ones are pointed out. */
static void print_rules(linereader *r)
{
    const char *raw;
    unsigned long n = 0;
    while (r != NULL && (raw = lr_next(r)) != NULL) {
        char *text = trim_dup(raw, strlen(raw));
        if (text[0] != '\0' && text[0] != '#') {
            char *pat, *trimmed;
            int type;
            const char *problem = norm_pattern(text, &pat, &trimmed, &type);
            n++;
            if (problem == NULL)
                outf("  %s\n", show(text));
            else
                outf("  %s    <- INVALID: %s\n", show(text), problem);
            free(pat);
            free(trimmed);
        }
        free(text);
    }
    if (n == 0)
        outf("  (none)\n");
}

static int do_ignore_list(void)
{
    linereader r;
    outf("Built-in safety rules (always on):\n");
    outf("  hidden files and folders, symbolic links, devices, sockets and FIFOs\n");
    if (cfg.min_age > 0)
        outf("  files modified less than %d second(s) ago (may still be written)\n", cfg.min_age);
    outf("  files with a partial download next to them (name.part, name.crdownload, ...)\n");
    outf("  files that are open in another program; files in a private folder that would\n"
         "  become reachable by other users\n");
    outf(" ");
    for (size_t i = 0; BUILTIN_RULES[i] != NULL; i++)
        outf(" %s", BUILTIN_RULES[i]);
    outf("\n\nGlobal rules (%s):\n", show(P.ignore_file));
    if (conf_open(&r, P.ignore_file)) {
        print_rules(&r);
        lr_close(&r);
    } else {
        print_rules(NULL);
    }
    if (opt.have_dir) {
        int e;
        resolve_target(opt.dir);
        outf("\nRules of this directory (%s%c%s):\n", show(T.root), NATIVE_SEP, LOCAL_IGNORE);
        pal_file *f = pal_dir_open_file(T.dir, LOCAL_IGNORE, &e);
        if (f != NULL) {
            lr_init(&r, f);
            print_rules(&r);
            lr_close(&r);
        } else {
            print_rules(NULL);
        }
        outf("\nEvery folder below it may have its own %s (used with -R).\n", LOCAL_IGNORE);
    } else {
        outf("\nA directory can have its own rules in a %s file (shown with -L -d DIR).\n", LOCAL_IGNORE);
    }
    return 0;
}

/* Is RULE (trimmed) a line of the global ignore file? */
static int ignore_has(const char *wanted)
{
    linereader r;
    const char *raw;
    int found = 0;
    if (!conf_open(&r, P.ignore_file))
        return 0;
    while (!found && (raw = lr_next(&r)) != NULL) {
        char *text = trim_dup(raw, strlen(raw));
        found = strcmp(text, wanted) == 0;
        free(text);
    }
    lr_close(&r);
    return found;
}

static int do_ignore_add(void)
{
    char *pat, *trimmed;
    int type;
    const char *problem = norm_pattern(opt.rule, &pat, &trimmed, &type);
    if (problem != NULL)
        usage_die("invalid pattern '%s': %s", show(opt.rule), problem);
    free(pat);
    if (ignore_has(trimmed)) {
        say("already ignored: %s", show(trimmed));
    } else {
        lock_acquire();
        edit_file(P.ignore_file, 0, NULL, trimmed, IGNORE_HEADER);
        say("ignored from now on: %s", show(trimmed));
    }
    free(trimmed);
    return 0;
}

static int do_ignore_remove(void)
{
    char *wanted = trim_dup(opt.rule, strlen(opt.rule));
    if (wanted[0] == '\0' || wanted[0] == '#' || has_control_chars(wanted))
        usage_die("invalid pattern '%s'", show(opt.rule));
    lock_acquire();
    if (!ignore_has(wanted))
        die("no such rule: %s (see %s -L)", show(wanted), PROG);
    edit_file(P.ignore_file, 0, wanted, NULL, IGNORE_HEADER);
    say("no longer ignored: %s", show(wanted));
    free(wanted);
    return 0;
}

/* ======================================================================
 * 21. Duplicates (report only: nothing is ever changed)
 * ==================================================================== */

typedef struct {
    uint64_t size;
    uint64_t id_hi, id_lo;      /* identity: two names of one file are not duplicates */
    int      has_id;
    char    *rel;
    char     hash[65];          /* "" until computed */
} dup_entry;

static dup_entry *dups;
static size_t dup_count, dup_cap;
static unsigned long dup_offline;   /* files whose content is not on this computer */

/* Collect every candidate file of DIR. */
static void dup_scan(pal_dir *dir, const char *dir_rel, int recurse, int depth)
{
    strlist names = { 0 };
    unsigned long bad = 0;
    rule_mark mark = rules_mark();
    char *problem = dir_rel[0] != '\0' ? load_local_rules(dir, dir_rel) : NULL;

    if (problem != NULL) {
        warn("%s; this folder was not compared", problem);
        cnt.errors++;
        free(problem);
        rules_restore(&mark);
        return;
    }
    if (pal_dir_list(dir, &names, &bad) != PAL_OK) {
        sl_free(&names);
        rules_restore(&mark);
        return;
    }
    sl_sort(&names);
    for (size_t i = 0; i < names.count && !g_interrupted; i++) {
        const char *name = names.items[i];
        pal_stat st;
        if (name[0] == '.' || pal_stat_child(dir, name, &st) != PAL_OK || st.hidden
            || st.type == PAL_T_LINK)
            continue;
        char *rel = rel_join(dir_rel, name);
        if (st.type == PAL_T_DIR) {
            int e;
            pal_dir *sub;
            if (recurse && depth < MAX_DEPTH && dir_excluded(name, rel) == NULL
                && (sub = pal_dir_open_child(dir, name, &e)) != NULL) {
                dup_scan(sub, rel, 1, depth + 1);
                pal_dir_close(sub);
            }
        } else if (st.type == PAL_T_FILE && st.size > 0) {
            char *lname = pal_lower_dup(name), *lrel = pal_lower_dup(rel);
            int wanted = file_excluded(lname, lrel) == NULL && file_selected(lname, lrel);
            free(lname);
            free(lrel);
            if (wanted && st.offline) {
                dup_offline++;      /* reading it would download it */
            } else if (wanted) {
                if (dup_count == dup_cap) {
                    dup_cap = dup_cap != 0 ? size_mul(dup_cap, 2) : 256;
                    dups = xrealloc(dups, size_mul(dup_cap, sizeof *dups));
                }
                memset(&dups[dup_count], 0, sizeof *dups);
                dups[dup_count].size = st.size;
                dups[dup_count].id_hi = st.id_hi;
                dups[dup_count].id_lo = st.id_lo;
                dups[dup_count].has_id = st.has_id;
                dups[dup_count].rel = rel;
                dup_count++;
                cnt.scanned++;
                rel = NULL;
            }
        }
        free(rel);
    }
    sl_free(&names);
    rules_restore(&mark);
}

/* SHA-256 of the file REL below the target. 0, or -1 when unreadable. */
static int hash_file(const char *rel, char hex[65])
{
    char *dir_rel;
    const char *name = split_rel(rel, &dir_rel);
    int owned = 0, e;
    pal_dir *d = open_rel_dir(T.dir, dir_rel, &owned, &e);
    int rc = d != NULL ? sha256_of(d, name, hex) : -1;
    if (owned)
        pal_dir_close(d);
    free(dir_rel);
    return rc;
}

/* Largest first; then files without a checksum last, by checksum, by
 * identity (the names of one file together), by path. */
static int cmp_dup(const void *a, const void *b)
{
    const dup_entry *x = a, *y = b;
    if (x->size != y->size)
        return x->size > y->size ? -1 : 1;
    int hx = x->hash[0] != '\0', hy = y->hash[0] != '\0';
    if (hx != hy)
        return hy - hx;
    int c = strcmp(x->hash, y->hash);
    if (c == 0 && x->id_hi != y->id_hi)
        c = x->id_hi < y->id_hi ? -1 : 1;
    if (c == 0 && x->id_lo != y->id_lo)
        c = x->id_lo < y->id_lo ? -1 : 1;
    return c != 0 ? c : strcmp(x->rel, y->rel);
}

static int same_object(const dup_entry *a, const dup_entry *b)
{
    return a->has_id && b->has_id && a->id_hi == b->id_hi && a->id_lo == b->id_lo;
}

static int do_duplicates(void)
{
    int e;
    open_target();
    load_map();
    load_rules();

    if (opt.recursive) {
        dup_scan(T.dir, "", 1, 0);
    } else {
        static const char *const fixed[] = { INBOX_DIR, UNKNOWN_DIR, NULL };
        dup_scan(T.dir, "", 0, 0);
        for (size_t i = 0; fixed[i] != NULL; i++) {
            pal_dir *d = pal_dir_open_child(T.dir, fixed[i], &e);
            if (d != NULL) {
                dup_scan(d, fixed[i], 0, 1);
                pal_dir_close(d);
            }
        }
        /* the category folders */
        int owned = 0;
        unsigned long bad = 0;
        strlist names = { 0 };
        pal_dir *base = open_rel_dir(T.dir, T.dest_base, &owned, &e);
        if (base != NULL && pal_dir_list(base, &names, &bad) == PAL_OK) {
            sl_sort(&names);
            for (size_t i = 0; i < names.count; i++) {
                const char *name = names.items[i];
                if (name[0] == '.' || is_managed_name(name) || (!cfg.use_sorted && !dirname_known(name)))
                    continue;
                pal_dir *d = pal_dir_open_child(base, name, &e);
                if (d != NULL) {
                    char *rel = rel_join(T.dest_base, name);
                    dup_scan(d, rel, 0, 2);
                    free(rel);
                    pal_dir_close(d);
                }
            }
        }
        sl_free(&names);
        if (owned)
            pal_dir_close(base);
    }
    if (g_interrupted)
        return 1;

    /* 1. only sizes that occur more than once can be duplicates: checksum those */
    if (dup_count > 1)
        qsort(dups, dup_count, sizeof *dups, cmp_dup);
    for (size_t i = 0; i < dup_count && !g_interrupted; i++) {
        int twin = (i > 0 && dups[i - 1].size == dups[i].size)
                || (i + 1 < dup_count && dups[i + 1].size == dups[i].size);
        if (twin && hash_file(dups[i].rel, dups[i].hash) != 0) {
            dups[i].hash[0] = '\0';
            if (!g_interrupted)
                cnt.errors++;
        }
    }
    if (g_interrupted)
        return 1;

    /*
     * 2. same size and same SHA-256: the same content. Several names of one
     * and the same file (hard links) are shown, but are not copies: removing
     * one of them frees nothing.
     */
    if (dup_count > 1)
        qsort(dups, dup_count, sizeof *dups, cmp_dup);
    say("%sDuplicate files in %s%s (compared %lu file(s))", C_BOLD, show(T.root), C_OFF, cnt.scanned);
    unsigned long groups = 0, redundant = 0;
    uint64_t wasted = 0;
    for (size_t i = 0; i < dup_count;) {
        size_t j = i + 1, copies = 1;
        while (dups[i].hash[0] != '\0' && j < dup_count && dups[j].size == dups[i].size
               && strcmp(dups[j].hash, dups[i].hash) == 0) {
            copies += !same_object(&dups[j - 1], &dups[j]);
            j++;
        }
        if (copies >= 2) {
            char human[32];
            human_size(dups[i].size, human, sizeof human);
            groups++;
            redundant += (unsigned long)(copies - 1);
            wasted += dups[i].size * (uint64_t)(copies - 1);
            outf("%s%lu identical files%s, %s each:\n", C_BOLD, (unsigned long)copies, C_OFF, human);
            for (size_t k = i; k < j; k++)
                outf("  %s%s\n", show(dups[k].rel),
                     k > i && same_object(&dups[k - 1], &dups[k]) ? "   (another name of the file above)" : "");
        }
        i = j;
    }
    if (groups == 0) {
        outf("No duplicates found.\n");
    } else {
        char human[32];
        human_size(wasted, human, sizeof human);
        outf("\n%lu group(s), %lu redundant file(s), %s could be freed.\n", groups, redundant, human);
        outf("Nothing was changed: decide for yourself which copies to keep.\n");
    }
    if (cnt.errors > 0)
        warn("%lu unreadable file(s) or folder(s) were not compared", cnt.errors);
    if (dup_offline > 0)
        warn("%lu online-only file(s) were not compared (they would have to be downloaded)", dup_offline);
    return cnt.errors > 0 ? 1 : 0;      /* a report with gaps is not a clean result */
}

/* ======================================================================
 * 22. Self-test: checks the built-in algorithms on this machine
 * ==================================================================== */

static unsigned long st_passed, st_failed;

static void st_check(int ok, const char *what)
{
    if (ok) {
        st_passed++;
    } else {
        st_failed++;
        outf("self-test FAILED: %s\n", what);
    }
}

static int st_sha256_is(const char *text, size_t repeat, const char *hex)
{
    sha256_ctx c;
    uint8_t digest[32];
    char got[65];
    sha256_init(&c);
    for (size_t i = 0; i < repeat; i++)
        sha256_update(&c, text, strlen(text));
    sha256_final(&c, digest);
    for (int i = 0; i < 32; i++)
        snprintf(got + 2 * i, 3, "%02x", digest[i]);
    return strcmp(got, hex) == 0;
}

static int st_class_is(const char *name, const char *dir, size_t stem_len)
{
    classification c;
    char *lower = ascii_lower_dup(name);
    classify(lower, &c);
    int ok = ((dir == NULL) == (c.dir == NULL)) && (dir == NULL || strcmp(dir, c.dir) == 0)
             && c.stem_len == stem_len;
    free(lower);
    free(c.ext);
    return ok;
}

static int st_roundtrip(const char *s)
{
    sbuf b = { 0 };
    enc_path(&b, s);
    char *back = dec_path(sb_str(&b));
    int ok = strcmp(back, s) == 0 && strchr(sb_str(&b), '\n') == NULL && strchr(sb_str(&b), '\r') == NULL;
    free(back);
    sb_free(&b);
    return ok;
}

static int st_pattern_ok(const char *raw)
{
    char *pat, *trimmed;
    int type;
    int ok = norm_pattern(raw, &pat, &trimmed, &type) == NULL;
    free(pat);
    free(trimmed);
    return ok;
}

static int do_self_test(void)
{
    uint64_t u;
    uint32_t cp;

    /* SHA-256, FIPS 180-4 test vectors */
    st_check(st_sha256_is("", 1, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"), "sha256 empty");
    st_check(st_sha256_is("abc", 1, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"), "sha256 abc");
    st_check(st_sha256_is("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 1,
                          "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"), "sha256 448 bits");
    st_check(st_sha256_is("a", 1000000, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"),
             "sha256 one million a");

    /* wildcards */
    st_check(glob_match("*.pdf", "report.pdf"), "glob *.pdf");
    st_check(!glob_match("*.pdf", "report.pdfx"), "glob *.pdf exact end");
    st_check(glob_match("backup_*", "backup_2024.zip"), "glob prefix");
    st_check(glob_match("a?c", "abc") && !glob_match("a?c", "ac"), "glob ?");
    st_check(glob_match("a?c", "a\xc3\xa9" "c"), "glob ? matches one UTF-8 character");
    st_check(glob_match("[a-c]x", "bx") && !glob_match("[a-c]x", "dx"), "glob range");
    st_check(glob_match("[!a-c]x", "dx") && !glob_match("[!a-c]x", "ax"), "glob negated range");
    st_check(glob_match("[[:digit:]]*", "7z") && !glob_match("[[:digit:]]*", "z7"), "glob class");
    st_check(glob_match("[abc", "[abc") && !glob_match("[abc", "a"), "glob unclosed bracket");
    st_check(glob_match("*a*b*c*", "xxaxxbxxcxx") && !glob_match("*a*b*c*", "xxaxxcxxbxx"), "glob stars");
    st_check(glob_match("01_inbox/*.iso", "01_inbox/a.iso"), "glob path");
    st_check(glob_match("", "") && !glob_match("", "a") && glob_match("*", ""), "glob empty");
    st_check(!glob_match("a*a*a*a*a*a*a*a*a*a*b", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), "glob no blow-up");

    /* names and paths */
    st_check(name_is_plain("a.txt") && !name_is_plain("") && !name_is_plain(".") && !name_is_plain("..")
             && !name_is_plain("a/b"), "plain names");
#ifdef PLATFORM_WINDOWS
    st_check(!name_is_plain("a\\b") && !name_is_plain("a:b") && !name_is_plain("a*"), "plain names (Windows)");
#endif
    st_check(rel_is_safe("a/b/c.txt") && !rel_is_safe("../x") && !rel_is_safe("a/../x") && !rel_is_safe("/a")
             && !rel_is_safe("a//b") && !rel_is_safe("a/") && !rel_is_safe(""), "safe relative paths");
    st_check(valid_dirname("pdf_documents") && !valid_dirname("../x") && !valid_dirname("/etc")
             && !valid_dirname("C:\\Windows") && !valid_dirname("con") && !valid_dirname("nul")
             && !valid_dirname("com1") && !valid_dirname("lpt9") && !valid_dirname("_x") && !valid_dirname("x_")
             && !valid_dirname("a__b") && !valid_dirname("Abc") && !valid_dirname(""), "folder names");
    st_check(valid_ext("gz") && valid_ext("tar.gz") && valid_ext("pkg.tar.zst") && !valid_ext("a.b.c.d")
             && !valid_ext("") && !valid_ext(".") && !valid_ext("a..b") && !valid_ext("-x") && !valid_ext("a/b"),
             "extensions");
    st_check(valid_id("20260101-120000-001") && !valid_id("../x") && !valid_id("2026") && !valid_id("a-b-c")
             && !valid_id("1--2-3") && !valid_id("-1-2-3"), "transaction ids");
    st_check(st_roundtrip("plain") && st_roundtrip("a\\b") && st_roundtrip("line\nfeed\r") && st_roundtrip("\\n")
             && st_roundtrip("") && st_roundtrip("\\\\\n\\"), "log path encoding");

    /* patterns */
    st_check(st_pattern_ok("*.iso") && st_pattern_ok("Personal/") && st_pattern_ok("01_inbox/*.zip")
             && !st_pattern_ok("") && !st_pattern_ok("../x") && !st_pattern_ok("a/../b") && !st_pattern_ok("!x")
             && !st_pattern_ok("#x") && !st_pattern_ok("a\tb"), "pattern validation");

    /* numbers */
    st_check(parse_u64("18446744073709551615", 20, &u) && u == UINT64_MAX, "parse max u64");
    st_check(!parse_u64("18446744073709551616", 20, &u) && !parse_u64("", 5, &u) && !parse_u64("12x", 5, &u)
             && !parse_u64("123456", 5, &u) && !parse_u64("-1", 5, &u), "parse rejects");

    /* UTF-8 */
    st_check(utf8_next((const unsigned char *)"\xe2\x82\xac", 3, &cp) == 3 && cp == 0x20AC, "utf8 euro");
    st_check(utf8_next((const unsigned char *)"\xf0\x9f\x98\x80", 4, &cp) == 4 && cp == 0x1F600, "utf8 emoji");
    st_check(utf8_next((const unsigned char *)"\xc0\xaf", 2, &cp) == 1 && cp >= 0x110000, "utf8 overlong");
    st_check(utf8_next((const unsigned char *)"\xed\xa0\x80", 3, &cp) == 1 && cp >= 0x110000, "utf8 surrogate");
    st_check(utf8_next((const unsigned char *)"\xe2\x82", 2, &cp) == 1 && cp >= 0x110000, "utf8 truncated");
    st_check(strcmp(show("a\033[31mb\nc"), "a?[31mb?c") == 0, "terminal escapes are neutralised");
    st_check(strcmp(show("x\xe2\x80\xaey"), "x?y") == 0, "text-direction override is neutralised");
    st_check(strcmp(show("caf\xc3\xa9 \xe6\x97\xa5\xe6\x9c\xac"), "caf\xc3\xa9 \xe6\x97\xa5\xe6\x9c\xac") == 0,
             "ordinary Unicode is kept");

    /* the transaction log: states, chain, and what a log may describe */
    {
        filestate a, b;
        sbuf text = { 0 };
        char c1[CHAIN_LEN + 1], c2[CHAIN_LEN + 1], c3[CHAIN_LEN + 1];
        memset(&a, 0, sizeof a);
        a.id_hi = 0x1f; a.id_lo = UINT64_MAX; a.size = 12345; a.mtime_sec = -5; a.mtime_nsec = 999999999;
        a.ctime_sec = 1700000000; a.ctime_nsec = 1;
        state_format(&text, &a);
        st_check(state_parse(sb_str(&text), &b) && memcmp(&a, &b, sizeof a) == 0, "state round trip");
        st_check(!state_parse("1:2 3 4 5 6 7", &b) && !state_parse("1:2 3 4 5 6 7 -  ", &b)
                 && !state_parse("1:2 03 4 5 6 7 -", &b) && !state_parse("1:2 3 4 1000000000 6 7 -", &b)
                 && !state_parse("1:G 3 4 5 6 7 -", &b) && !state_parse("1:2 3 4 5 6 7 abc", &b)
                 && !state_parse("", &b), "malformed states are rejected");
        sb_free(&text);
        chain_next(LOG_CHAIN_START, 1, "I 20260101-120000-001", c1);
        chain_next(LOG_CHAIN_START, 1, "I 20260101-120000-002", c2);
        chain_next(c1, 2, "B x", c3);
        st_check(strlen(c1) == CHAIN_LEN && strcmp(c1, c2) != 0 && strcmp(c1, c3) != 0, "chain depends on content");
        chain_next(LOG_CHAIN_START, 2, "I 20260101-120000-001", c2);
        st_check(strcmp(c1, c2) != 0, "chain depends on the record number");
    }
    st_check(is_clash_name("a.pdf", "a_1.pdf") && is_clash_name("a.tar.gz", "a_9999.tar.gz")
             && is_clash_name("noext", "noext_12") && !is_clash_name("a.pdf", "a_0.pdf")
             && !is_clash_name("a.pdf", "a_01.pdf") && !is_clash_name("a.pdf", "b_1.pdf")
             && !is_clash_name("a.pdf", "a_1.txt") && !is_clash_name("a.pdf", "a_10000.pdf")
             && !is_clash_name("a.pdf", "a_.pdf") && !is_clash_name("a.pdf", "a.pdf"), "clash names");
    st_check(valid_source_rel("a.pdf") && valid_source_rel("sub/deep/a.pdf") && valid_source_rel("01_inbox/a.pdf")
             && valid_source_rel("99_unknown/a.pdf") && !valid_source_rel("99_unknown/x/a.pdf")
             && !valid_source_rel("00_sorted/pdf_documents/a.pdf") && !valid_source_rel(".secret")
             && !valid_source_rel("sub/.hidden/a") && !valid_source_rel("../a") && !valid_source_rel("/a")
             && !valid_source_rel(""), "places a file can be taken from");
    st_check(valid_destination_rel("a.pdf", "00_sorted/pdf_documents/a.pdf")
             && valid_destination_rel("sub/a.pdf", "00_sorted/pdf_documents/a_3.pdf")
             && valid_destination_rel("x", "99_unknown/x") && valid_destination_rel("a.pdf", "pdf_documents/a.pdf")
             && valid_destination_rel("99_unknown/a.pdf", "00_sorted/pdf_documents/a.pdf")
             && !valid_destination_rel("a.pdf", "00_sorted/pdf_documents/b.pdf")
             && !valid_destination_rel("a.pdf", "00_sorted/../a.pdf")
             && !valid_destination_rel("a.pdf", "Personal/x/a.pdf")
             && !valid_destination_rel("a.pdf", "00_sorted/Bad Name/a.pdf")
             && !valid_destination_rel("a.pdf", "a.pdf") && !valid_destination_rel("a.pdf", "a_1.pdf")
             && !valid_destination_rel("a", ".secret") && !valid_destination_rel(".x", "99_unknown/.x")
             && !valid_destination_rel("99_unknown/a", "99_unknown/a_1")
             && !valid_destination_rel("a.pdf", "00_sorted/con/a.pdf"), "places a file can be put");
    st_check(valid_created_rel("00_sorted") && valid_created_rel("00_sorted/pdf_documents")
             && valid_created_rel("99_unknown") && valid_created_rel("pdf_documents")
             && !valid_created_rel("Personal") && !valid_created_rel("00_sorted/a/b")
             && !valid_created_rel("../x") && !valid_created_rel("01_inbox"), "folders autosort creates");

    /* -b: folders by date, name and size */
    {
        static const struct { int64_t sec; int64_t year; int month; } DATES[] = {
            { 0, 1970, 1 }, { -1, 1969, 12 }, { 951782400, 2000, 2 }, { 951868800, 2000, 3 },
            { 1709164800, 2024, 2 }, { 1709251200, 2024, 3 }, { 4107542400LL, 2100, 3 },
            { 253402300799LL, 9999, 12 }, { -11644473600LL, 1601, 1 }, { -62135596800LL, 1, 1 },
            { 1798761599, 2026, 12 }, { 1798761600, 2027, 1 }
        };
        int dates_ok = 1;
        for (size_t i = 0; i < sizeof DATES / sizeof DATES[0]; i++) {
            int64_t year;
            int month;
            civil_from_epoch(DATES[i].sec, &year, &month);
            dates_ok &= year == DATES[i].year && month == DATES[i].month;
        }
        st_check(dates_ok, "calendar: year and month of a time stamp");
        pal_stat st;
        char dir[40];
        memset(&st, 0, sizeof st);
        int names_ok = by_folder(BY_NAME, "report.pdf", &st, dir) && strcmp(dir, "name_r") == 0
                    && by_folder(BY_NAME, "Zebra", &st, dir) && strcmp(dir, "name_z") == 0
                    && by_folder(BY_NAME, "7zip.exe", &st, dir) && strcmp(dir, "name_0_9") == 0
                    && by_folder(BY_NAME, "-rf", &st, dir) && strcmp(dir, "name_other") == 0
                    && by_folder(BY_NAME, "\xc3\x89t\xc3\xa9", &st, dir) && strcmp(dir, "name_other") == 0
                    && by_folder(BY_NAME, "..", &st, dir) && strcmp(dir, "name_other") == 0
                    && by_folder(BY_NAME, "con", &st, dir) && strcmp(dir, "name_c") == 0;
        st_check(names_ok, "-b name: folder from the first character");
        int sizes_ok = by_folder(BY_SIZE, "x", &st, dir) && strcmp(dir, "size_0_empty") == 0;
        st.size = 1;
        sizes_ok &= by_folder(BY_SIZE, "x", &st, dir) && strcmp(dir, "size_1_under_1mb") == 0;
        st.size = ((uint64_t)1 << 20) - 1;
        sizes_ok &= by_folder(BY_SIZE, "x", &st, dir) && strcmp(dir, "size_1_under_1mb") == 0;
        st.size = (uint64_t)1 << 20;
        sizes_ok &= by_folder(BY_SIZE, "x", &st, dir) && strcmp(dir, "size_2_under_100mb") == 0;
        st.size = (uint64_t)100 << 20;
        sizes_ok &= by_folder(BY_SIZE, "x", &st, dir) && strcmp(dir, "size_3_under_1gb") == 0;
        st.size = (uint64_t)1 << 30;
        sizes_ok &= by_folder(BY_SIZE, "x", &st, dir) && strcmp(dir, "size_4_1gb_or_more") == 0;
        st.size = UINT64_MAX;
        sizes_ok &= by_folder(BY_SIZE, "x", &st, dir) && strcmp(dir, "size_4_1gb_or_more") == 0;
        st_check(sizes_ok, "-b size: folder from the size");
        st.mtime_sec = INT64_MAX;
        int odd_ok = by_folder(BY_DATE, "x", &st, dir) && strcmp(dir, "date_unknown") == 0;
        st.mtime_sec = INT64_MIN;
        odd_ok &= by_folder(BY_DATE, "x", &st, dir) && strcmp(dir, "date_unknown") == 0;
        st.mtime_sec = 1700000000;
        odd_ok &= by_folder(BY_DATE, "x", &st, dir) && strncmp(dir, "date_2023_11", 12) == 0
                  && valid_destination_rel("a.pdf", "00_sorted/date_2023_11/a.pdf")
                  && valid_created_rel("00_sorted/size_4_1gb_or_more") && !by_folder(99, "x", &st, dir);
        st_check(odd_ok, "-b date: folder from the time stamp, impossible dates included");
    }

    /* who can reach a folder */
    {
        pal_perm open_dir = { 1, 1, 1, 1, 1, 10, 100, 0 }, group_dir = { 1, 0, 0, 1, 1, 10, 100, 0 };
        pal_perm other_group = { 1, 0, 0, 1, 1, 10, 200, 0 }, private_dir = { 1, 0, 0, 0, 0, 10, 100, 0 };
        pal_perm with_acl = { 1, 1, 1, 1, 1, 10, 100, 1 }, traverse_only = { 1, 1, 0, 1, 0, 10, 100, 0 };
        dir_access everybody = access_add(&ACCESS_OPEN, &open_dir), group = access_add(&ACCESS_OPEN, &group_dir);
        dir_access group2 = access_add(&ACCESS_OPEN, &other_group), owner = access_add(&ACCESS_OPEN, &private_dir);
        dir_access ruled = access_add(&ACCESS_OPEN, &with_acl), narrow = access_add(&ACCESS_OPEN, &traverse_only);
        dir_access nested = access_add(&group, &other_group);
        audience au, lower = audience_lower(&group);
        sbuf word = { 0 };
        st_check(!would_expose(&everybody, &group) && !would_expose(&everybody, &everybody)
                 && !would_expose(&group, &group) && would_expose(&group, &everybody)
                 && would_expose(&group, &group2) && would_expose(&owner, &group)
                 && would_expose(&owner, &everybody) && would_expose(&group, &ruled)
                 && would_expose(&ruled, &everybody) && would_expose(&narrow, &everybody)
                 && would_expose(&group, &nested) && !would_expose(&everybody, &nested),
                 "a move never widens who can reach a file");
        audience_format(&word, &lower);
        st_check(strcmp(sb_str(&word), "G100.10") == 0 && audience_parse("G100.10", 7, &au) && au.kind == 'G'
                 && au.gid == 100 && au.uid == 10 && au.uid_known && audience_parse("P", 1, &au) && !au.uid_known
                 && audience_parse("O", 1, &au) && audience_parse("-", 1, &au) && !audience_parse("G.1", 3, &au)
                 && !audience_parse("X", 1, &au) && !audience_parse("O1", 2, &au)
                 && valid_audience_word("G100.10", 7) && valid_audience_word("P7", 2) && valid_audience_word("O", 1)
                 && !valid_audience_word("G100", 4) && !valid_audience_word("O1", 2)
                 && !valid_audience_word("P12345678901", 12) && !valid_audience_word("", 0),
                 "audience words of the log");
        sb_free(&word);
    }

    /* classification */
    load_builtin();
    st_check(st_class_is("a.tar.gz", "tar_gz_archives", 1), "classify tar.gz");
    st_check(st_class_is("photo.JPG", "jpg_images", 5), "classify upper case");
    st_check(st_class_is("x.pkg.tar.zst", "pkg_tar_zst_packages", 1), "classify three segments");
    st_check(st_class_is("v1.2.pdf", "pdf_documents", 4), "classify dotted stem");
    st_check(st_class_is("README", NULL, 6) && st_class_is(".bashrc", NULL, 7)
             && st_class_is("odd.name here", NULL, 13), "classify without extension");
    st_check(st_class_is("x.unknownext", NULL, 1), "classify unregistered");

    if (st_failed == 0)
        outf("self-test: all %lu checks passed (%s %s)\n", st_passed, PROG, VERSION);
    else
        outf("self-test: %lu of %lu checks FAILED\n", st_failed, st_passed + st_failed);
    return st_failed == 0 ? 0 : 1;
}

/* ======================================================================
 * 23. Command line
 * ==================================================================== */

static void usage(void)
{
#ifdef PLATFORM_WINDOWS
#  define EX_DIR "%%USERPROFILE%%\\Downloads"
#else
#  define EX_DIR "~/Downloads"
#endif
    outf("%s %s - sort the files of a directory into per-extension folders\n\n", PROG, VERSION);
    outf("SORT\n"
         "  " PROG " -d DIR                 sort the files found in DIR\n"
         "  " PROG " -d DIR -p              preview: show what would happen, change nothing\n"
         "  " PROG " -d DIR -x PATTERN      leave matching files alone (repeatable)\n"
         "  " PROG " -d DIR -f PATTERN      sort only matching files (repeatable)\n"
         "  " PROG " -d DIR -R              also take files from sub-directories\n"
         "  " PROG " -d DIR -b date         sort by month of last change (date_2026_12)\n"
         "  " PROG " -d DIR -b name         sort by first letter (name_a ... name_0_9)\n"
         "  " PROG " -d DIR -b size         sort by size (size_0_empty ... five folders)\n\n");
    outf("UNDO AND HISTORY\n"
         "  " PROG " -u [ID]                undo the last sort, or the transaction ID\n"
         "  " PROG " -H [ID]                list the transactions, or show one (-V: files)\n\n");
    outf("EXTENSIONS\n"
         "  " PROG " -a .EXT CATEGORY       register an extension\n"
         "  " PROG " -e .EXT CATEGORY       change the category of an extension\n"
         "  " PROG " -r .EXT                unregister an extension\n"
         "  " PROG " -l                     list the registered extensions\n"
         "  " PROG " -s .EXT                show where an extension goes\n\n");
    outf("PERMANENT EXCLUSIONS\n"
         "  " PROG " -i PATTERN             add a rule to ignore.conf\n"
         "  " PROG " -I PATTERN             remove a rule from ignore.conf\n"
         "  " PROG " -L [-d DIR]            list every exclusion rule in force\n\n");
    outf("REPORTS\n"
         "  " PROG " -D -d DIR [-R]         report duplicate files (nothing is changed)\n"
         "  " PROG " -S [-d DIR]            statistics: history, or the folders of DIR\n"
         "  " PROG " -c                     show the configuration and where it is stored\n"
         "  " PROG " --self-test            check the built-in algorithms on this machine\n\n");
    outf("OPTIONS\n"
         "  -d, --directory DIR    -p, --preview       -x, --exclude PATTERN\n"
         "  -f, --include PATTERN  -R, --recursive     -u, --undo [ID]\n"
         "  -b, --by type|date|name|size  (default: type, the extension)\n"
         "  -H, --history [ID]     -a, --add           -e, --edit\n"
         "  -r, --remove           -l, --list          -s, --search\n"
         "  -i, --ignore-add       -I, --ignore-remove -L, --ignore-list\n"
         "  -D, --duplicates       -S, --stats         -c, --config\n"
         "  -P, --profile NAME     -n, --notify        -q, --quiet\n"
         "  -V, --verbose          -v, --version       -h, --help\n\n");
    outf("PATTERNS (-x, -f, -i, ignore.conf, " LOCAL_IGNORE ")\n"
         "  manual.pdf      a file name            *.pdf  or  .pdf    an extension\n"
         "  backup_*        wildcards * ? [..]     Personal/          a folder\n"
         "  01_inbox/*.iso  a path below DIR       # text             a comment\n"
         "  Patterns ignore upper/lower case. A matching file is never moved, renamed\n"
         "  or overwritten. Exclusions always win over -f and over every category.\n"
         "  A " LOCAL_IGNORE " file may sit in DIR and in any folder below it; its\n"
         "  rules hold for that folder and everything inside.\n\n");
    outf("RESULT\n"
         "  DIR/" SORTED_DIR "/<ext>_<category>/   files with a registered extension\n"
         "  DIR/" UNKNOWN_DIR "/                   files with no or an unregistered extension\n"
         "  DIR/" INBOX_DIR "/                     optional drop folder, sorted when present\n"
         "  Files in " UNKNOWN_DIR " are picked up again once their extension is registered.\n\n");
    outf("SAFETY\n"
         "  Only regular files are moved, always by an atomic rename inside DIR that\n"
         "  cannot replace an existing file; nothing is copied, overwritten, deleted or\n"
         "  modified. Hidden files, links, partial downloads and files still being\n"
         "  written are left alone. System, home and hidden directories and software\n"
         "  projects are refused. A file system that cannot rename without the risk\n"
         "  of replacing a file is refused too. Every move is logged before it is\n"
         "  made; an interrupted run is repaired by the next one. Undo puts a file\n"
         "  back only when it is provably the file that was moved (same identity,\n"
         "  untouched since) and its old name is free; the log is verified as a\n"
         "  whole (hash chain) before anything is changed.\n\n");
    outf("EXAMPLES\n"
         "  " PROG " -p -d " EX_DIR "                    preview\n"
         "  " PROG " -d " EX_DIR " -x \"*.iso\"            everything except ISO images\n"
         "  " PROG " -d " EX_DIR " -f \"*.cbr\" -f \"*.cbz\" only comics\n"
         "  " PROG " -d " EX_DIR " -f \"*.pdf\" -x \"important*\"\n"
         "  " PROG " -i \"passwords.txt\"                   never touch this file again\n"
         "  " PROG " -H                                   what was done, and when\n"
         "  " PROG " -u                                   put the last run back\n\n");
    outf("EXIT STATUS\n"
         "  0  done                       1  an error, or something was left alone\n"
         "  2  wrong usage                3  the fate of a file could not be established:\n"
         "  130  interrupted (Ctrl-C)       look at it (" PROG " -H ID -V); its log is kept\n\n");
    outf("FILES\n  %s\n  %s\n  %s\n  %s%c\n", show(P.conf_file), show(P.ext_file), show(P.ignore_file),
         show(P.journal_dir), NATIVE_SEP);
#undef EX_DIR
}

/* "--name" -> option letter, or 0. */
static int long_to_short(const char *name)
{
    static const struct { const char *name; char letter; } table[] = {
        { "--directory", 'd' }, { "--add", 'a' }, { "--edit", 'e' }, { "--remove", 'r' },
        { "--list", 'l' }, { "--search", 's' }, { "--exclude", 'x' }, { "--include", 'f' },
        { "--only", 'f' }, { "--ignore-add", 'i' }, { "--ignore-remove", 'I' },
        { "--ignore-list", 'L' }, { "--preview", 'p' }, { "--dry-run", 'p' }, { "--undo", 'u' },
        { "--recursive", 'R' }, { "--by", 'b' }, { "--history", 'H' }, { "--stats", 'S' }, { "--duplicates", 'D' },
        { "--config", 'c' }, { "--profile", 'P' }, { "--notify", 'n' }, { "--quiet", 'q' },
        { "--verbose", 'V' }, { "--version", 'v' }, { "--help", 'h' }, { "--self-test", 'T' }
    };
    for (size_t i = 0; i < sizeof table / sizeof table[0]; i++)
        if (strcmp(name, table[i].name) == 0)
            return table[i].letter;
    return 0;
}

enum { ARITY_NONE, ARITY_ONE, ARITY_TWO, ARITY_OPTIONAL, ARITY_UNKNOWN };

/* How many values an option takes. "T" (--self-test) has no short form. */
static int opt_arity(int letter, int is_long)
{
    if (letter == 'T')
        return is_long ? ARITY_NONE : ARITY_UNKNOWN;
    if (letter != 0 && strchr("drsxfiIPb", letter) != NULL)
        return ARITY_ONE;
    if (letter != 0 && strchr("ae", letter) != NULL)
        return ARITY_TWO;
    if (letter != 0 && strchr("uH", letter) != NULL)
        return ARITY_OPTIONAL;
    if (letter != 0 && strchr("lLpRDScnqVvh", letter) != NULL)
        return ARITY_NONE;
    return ARITY_UNKNOWN;
}

static void set_action(int letter, const char *label)
{
    if (opt.action != 0 && opt.action != letter)
        usage_die("%s and %s cannot be combined", opt.action_label, label);
    opt.action = letter;
    opt.action_label = xstrdup(label);
}

static void apply_opt(int letter, const char *v1, const char *v2, const char *label)
{
    const char *id = v1;        /* optional: may be NULL */
    if (v1 == NULL)
        v1 = "";
    if (v2 == NULL)
        v2 = "";
    switch (letter) {
    case 'd':
        if (opt.have_dir)
            usage_die("%s given twice: one directory at a time", label);
        opt.dir = xstrdup(v1);
        opt.have_dir = 1;
        break;
    case 'a': case 'e':
        set_action(letter, label);
        opt.ext = xstrdup(v1);
        opt.cat = xstrdup(v2);
        break;
    case 'r': case 's':
        set_action(letter, label);
        opt.ext = xstrdup(v1);
        break;
    case 'i': case 'I':
        set_action(letter, label);
        opt.rule = xstrdup(v1);
        break;
    case 'u': case 'H':
        set_action(letter, label);
        opt.id = id != NULL ? xstrdup(id) : NULL;
        break;
    case 'l': case 'L': case 'D': case 'S': case 'c': case 'T':
        set_action(letter, label);
        break;
    case 'x': case 'f':
        if (v1[0] == '\0')
            usage_die("%s needs a pattern", label);
        if (has_control_chars(v1))
            usage_die("%s: control characters are not allowed in a pattern", label);
        sl_push(letter == 'x' ? &cli_exclude : &cli_include, xstrdup(v1));
        break;
    case 'P': {
        size_t n = strlen(v1);
        int ok = n > 0 && n <= 32 && v1[0] != '-';
        for (size_t i = 0; ok && i < n; i++) {
            char c = v1[i];
            ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                 || c == '_' || c == '-';
        }
        if (!ok || is_reserved_name(v1))
            usage_die("invalid profile name '%s': use up to 32 letters, digits, - and _", show(v1));
        opt.profile = xstrdup(v1);
        break;
    }
    case 'b': {
        /* a fixed list: the value never becomes part of a path */
        static const char *const kinds[] = { "type", "date", "name", "size", NULL };
        int kind = -1;
        for (int i = 0; kinds[i] != NULL; i++)
            if (strcmp(v1, kinds[i]) == 0)
                kind = i;
        if (kind < 0)
            usage_die("%s must be followed by type, date, name or size (not '%s')", label, show(v1));
        if (opt.have_by && opt.by != kind)
            usage_die("%s given twice: one way of sorting at a time", label);
        opt.by = kind;
        opt.have_by = 1;
        break;
    }
    case 'p': opt.dry_run = 1; break;
    case 'R': opt.recursive = 1; break;
    case 'n': opt.notify = 1; break;
    case 'q': opt.quiet = 1; break;
    case 'V': opt.verbose = 1; break;
    case 'v':
        outf("%s %s\n", PROG, VERSION);
        out_flush();
        exit(0);
    case 'h': opt.want_help = 1; break;
    default: break;
    }
}

/* POSIX-style options: clusters (-pq), attached values (-dDIR), long
 * options (--directory DIR, --directory=DIR), "--" ends the options. */
static void parse_args(int argc, char **argv)
{
    int i = 1;
    while (i < argc) {
        const char *arg = argv[i++];
        const char *inline_value = NULL, *queue;
        char long_name[40] = "", letters[2] = "";
        int is_long = 0;

        if (strcmp(arg, "--") == 0) {
            if (i < argc)
                usage_die("unexpected argument: %s", show(argv[i]));
            break;
        }
        if (arg[0] == '-' && arg[1] == '-') {
            const char *eq = strchr(arg, '=');
            size_t n = eq != NULL ? (size_t)(eq - arg) : strlen(arg);
            if (n < sizeof long_name)
                memcpy(long_name, arg, n);
            letters[0] = (char)long_to_short(long_name);
            if (letters[0] == '\0')
                usage_die("unknown option: %s", show(arg));
            if (eq != NULL)
                inline_value = eq + 1;
            is_long = 1;
            queue = letters;
        } else if (arg[0] == '-' && arg[1] != '\0') {
            queue = arg + 1;
        } else {
            usage_die("unexpected argument: %s", show(arg));
        }

        while (*queue != '\0') {
            int letter = (unsigned char)*queue++;
            char short_label[3] = { '-', (char)letter, '\0' };
            const char *label = is_long ? long_name : short_label;
            const char *v1 = NULL, *v2 = NULL;

            switch (opt_arity(letter < 128 ? letter : 0, is_long)) {
            case ARITY_NONE:
                if (inline_value != NULL)
                    usage_die("option %s takes no value", label);
                break;
            case ARITY_ONE:
            case ARITY_TWO:
                if (inline_value != NULL) {
                    v1 = inline_value;
                } else if (!is_long && *queue != '\0') {
                    v1 = queue;                 /* -dDIR */
                    queue = "";
                } else if (i < argc) {
                    v1 = argv[i++];
                } else {
                    usage_die("option %s requires an argument", label);
                }
                if (opt_arity(letter, is_long) == ARITY_TWO) {
                    if (i >= argc)
                        usage_die("option %s requires two arguments: .EXT CATEGORY", label);
                    v2 = argv[i++];
                }
                break;
            case ARITY_OPTIONAL:
                /* an ID starts with a digit; anything else is the next option */
                if (inline_value != NULL)
                    v1 = inline_value;
                else if (*queue == '\0' && i < argc && argv[i][0] >= '0' && argv[i][0] <= '9')
                    v1 = argv[i++];
                break;
            default:
                usage_die("unknown option: %s", show(label));
            }
            apply_opt(letter, v1, v2, label);
        }
    }
}

static void at_exit(void)
{
    out_flush();
    pal_lock_release();
    g_finished = 1;
}

int main(int argc, char **argv)
{
    int rc;

    pal_get_args(&argc, &argv);     /* Windows: the command line as UTF-8 */
    atexit(at_exit);
    parse_args(argc, argv);
    init_paths();
    if (opt.want_help) {
        usage();
        return 0;
    }

    /* what goes together */
    if (opt.action == 0) {
        if (!opt.have_dir)
            usage_die("nothing to do: give a directory with -d, or see -h");
        opt.action = 'd';
        opt.action_label = "-d";
    }
    if (opt.action == 'D' && !opt.have_dir)
        usage_die("%s needs a directory: -d DIR", opt.action_label);
    if (opt.have_dir && strchr("dDSL", opt.action) == NULL)
        usage_die("-d cannot be combined with %s", opt.action_label);
    if (opt.dry_run && opt.action != 'd' && opt.action != 'u')
        usage_die("-p only applies to sorting (-d) and undoing (-u)");
    if (opt.have_by && opt.action != 'd')
        usage_die("-b only applies to sorting (-d)");
    if (opt.action != 'd' && opt.action != 'D') {
        if (opt.recursive)
            usage_die("-R only applies to -d and -D");
        if (cli_exclude.count + cli_include.count > 0)
            usage_die("-x and -f only apply to -d and -D");
    }
    if (opt.quiet && opt.verbose)
        usage_die("-q and -V cannot be combined");

    load_config();
    init_colors();
    if (opt.profile != NULL && path_type_or_die(P.conf_dir) != PAL_T_DIR
        && strchr("dDSL", opt.action) != NULL)
        die("profile '%s' does not exist (create the folder %s)", opt.profile, show(P.conf_dir));

    pal_install_signals();
    if (strchr("duaeriI", opt.action) != NULL)
        require_not_admin();        /* everything that changes something */

    switch (opt.action) {
    case 'd': rc = do_sort(); break;
    case 'u': rc = do_undo(); break;
    case 'a': rc = do_add(); break;
    case 'e': rc = do_edit(); break;
    case 'r': rc = do_remove(); break;
    case 'i': rc = do_ignore_add(); break;
    case 'I': rc = do_ignore_remove(); break;
    case 'l': rc = do_list(); break;
    case 's': rc = do_show(); break;
    case 'L': rc = do_ignore_list(); break;
    case 'H': rc = do_history(); break;
    case 'S': rc = do_stats(); break;
    case 'D': rc = do_duplicates(); break;
    case 'c': rc = do_config(); break;
    case 'T': rc = do_self_test(); break;
    default:  rc = 2; break;
    }
    out_flush();
    return g_interrupted ? 130 : rc;
}
