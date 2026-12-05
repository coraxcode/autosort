/*
 * faultshim - fault injection for the autosort test suite (Linux only).
 *
 *   gcc -shared -fPIC -O2 -o faultshim.so tests/faultshim.c -ldl
 *   LD_PRELOAD=./faultshim.so SHIM_MODE=crash-after SHIM_AT=3 ./autosort -d DIR
 *
 * It sits between autosort and the C library and makes chosen calls fail,
 * kills the process around them, or runs a command at the worst possible
 * moment - exactly what a crash, a full disk, a failing drive or another
 * program working in the same directory would do. It is not part of
 * autosort and is never loaded by it.
 *
 * SHIM_MODE
 *   enosys          renameat2 is "not implemented" (old kernel)
 *   einval          renameat2 "not supported by this file system" (NFS, FUSE)
 *   crash-before    die just before the SHIM_AT-th renameat2
 *   crash-after     die just after it
 *   cmd-before      run SHIM_CMD (with sh) just before the SHIM_AT-th renameat2:
 *                   after the file was examined and pinned, before it moves
 *   cmd-after       run SHIM_CMD just after it
 *   write-fail      the SHIM_AT-th log record with the tag SHIM_TAG cannot be
 *                   written: "no space left on device"
 *   cmd-mkdir       SHIM_CMD is run just before the SHIM_AT-th mkdirat
 *   sync-unsupported  flushing a file or a folder is not supported (EINVAL)
 *   stat-fail       examining the entry named SHIM_NAME fails with an I/O error
 *   fsync-fail      flushing a directory fails with an I/O error, from the
 *                   SHIM_AT-th call on
 *   sync-fail       the SHIM_AT-th log record with the tag SHIM_TAG is written,
 *                   but flushing it to the disk fails
 *   fdatasync-fail  flushing the log fails with an I/O error (SHIM_AT-th call)
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

static long renames;    /* renameat2 calls seen so far                */
static long tagged;     /* log records with the wanted tag seen so far */
static long datasyncs;
static int fail_next_sync;

static int mode_is(const char *name)
{
    const char *m = getenv("SHIM_MODE");
    return m != NULL && strcmp(m, name) == 0;
}

static long target(void)
{
    const char *at = getenv("SHIM_AT");
    return at != NULL ? atol(at) : 0;
}

static void run_command(void)
{
    const char *cmd = getenv("SHIM_CMD");
    if (cmd != NULL) {
        char *copy = strdup(cmd);       /* the environment is about to change */
        unsetenv("LD_PRELOAD");
        if (copy != NULL && system(copy) != 0) {
            /* the test checks the result itself */
        }
        free(copy);
    }
}

long syscall(long number, ...)
{
    static long (*real)(long, ...);
    long a[6];
    va_list ap;

    va_start(ap, number);
    for (int i = 0; i < 6; i++)
        a[i] = va_arg(ap, long);
    va_end(ap);
#ifdef SYS_openat2
    if (number == SYS_openat2 && getenv("SHIM_NO_OPENAT2") != NULL) {
        errno = ENOSYS;                 /* behave like a kernel older than 5.6 */
        return -1;
    }
#endif
    if (real == NULL)
        real = (long (*)(long, ...))dlsym(RTLD_NEXT, "syscall");

#ifdef SYS_renameat2
    if (number == SYS_renameat2) {
        if (mode_is("enosys")) {
            errno = ENOSYS;
            return -1;
        }
        if (mode_is("einval")) {
            errno = EINVAL;
            return -1;
        }
        int hit = ++renames == target();
        if (hit && mode_is("crash-before"))
            _exit(137);
        if (hit && mode_is("cmd-before"))
            run_command();
        long rc = real(number, a[0], a[1], a[2], a[3], a[4], a[5]);
        if (hit && mode_is("crash-after"))
            _exit(137);
        if (hit && mode_is("cmd-after")) {
            int saved = errno;
            run_command();
            errno = saved;
        }
        return rc;
    }
#endif
    return real(number, a[0], a[1], a[2], a[3], a[4], a[5]);
}

/* The tag of a log record "<16 hex> <number> <tag> ...", or 0. */
static char record_tag(const char *buf, size_t n)
{
    size_t i = 0;
    while (i < n && strchr("0123456789abcdef", buf[i]) != NULL)
        i++;                    /* the chain value */
    if (i < 16 || i >= n || buf[i] != ' ')
        return 0;
    i++;
    while (i < n && buf[i] >= '0' && buf[i] <= '9')
        i++;
    return (i + 1 < n && buf[i] == ' ') ? buf[i + 1] : 0;
}

ssize_t write(int fd, const void *buf, size_t n)
{
    static ssize_t (*real)(int, const void *, size_t);
    if (real == NULL)
        real = (ssize_t (*)(int, const void *, size_t))dlsym(RTLD_NEXT, "write");
    const char *tag = getenv("SHIM_TAG");
    if (mode_is("sync-fail") && tag != NULL && record_tag(buf, n) == tag[0] && ++tagged == target())
        fail_next_sync = 1;     /* the record is written; its flush will fail */
    if (mode_is("write-fail") && tag != NULL && record_tag(buf, n) == tag[0] && ++tagged == target()) {
        errno = ENOSPC;
        return -1;
    }
    return real(fd, buf, n);
}

int fsync(int fd)
{
    static int (*real)(int);
    if (real == NULL)
        real = (int (*)(int))dlsym(RTLD_NEXT, "fsync");
    static long fsyncs;
    if (mode_is("sync-unsupported")) {
        errno = EINVAL;
        return -1;
    }
    if (mode_is("fsync-fail") && ++fsyncs >= target()) {
        errno = EIO;
        return -1;
    }
    return real(fd);
}

int fdatasync(int fd)
{
    static int (*real)(int);
    if (real == NULL)
        real = (int (*)(int))dlsym(RTLD_NEXT, "fdatasync");
    if (fail_next_sync) {
        fail_next_sync = 0;
        errno = EIO;
        return -1;
    }
    if (mode_is("sync-unsupported")) {
        errno = EINVAL;                 /* a file system that cannot flush */
        return -1;
    }
    if (mode_is("fdatasync-fail") && ++datasyncs == target()) {
        errno = EIO;
        return -1;
    }
    return real(fd);
}

/* cmd-mkdir: run SHIM_CMD just before the SHIM_AT-th folder is created. */
int mkdirat(int dirfd, const char *path, mode_t mode)
{
    static int (*real)(int, const char *, mode_t);
    static long mkdirs;
    if (real == NULL)
        real = (int (*)(int, const char *, mode_t))dlsym(RTLD_NEXT, "mkdirat");
    if (mode_is("cmd-mkdir") && ++mkdirs == target())
        run_command();
    return real(dirfd, path, mode);
}

/* stat-fail: examining the entry named SHIM_NAME fails with an I/O error. */
static int stat_fails(const char *path)
{
    const char *name = getenv("SHIM_NAME");
    return mode_is("stat-fail") && name != NULL && path != NULL && strcmp(path, name) == 0;
}

int fstatat(int dirfd, const char *path, struct stat *st, int flags)
{
    static int (*real)(int, const char *, struct stat *, int);
    if (real == NULL)
        real = (int (*)(int, const char *, struct stat *, int))dlsym(RTLD_NEXT, "fstatat");
    if (stat_fails(path)) {
        errno = EIO;
        return -1;
    }
    return real(dirfd, path, st, flags);
}

int fstatat64(int dirfd, const char *path, struct stat64 *st, int flags)
{
    static int (*real)(int, const char *, struct stat64 *, int);
    if (real == NULL)
        real = (int (*)(int, const char *, struct stat64 *, int))dlsym(RTLD_NEXT, "fstatat64");
    if (stat_fails(path)) {
        errno = EIO;
        return -1;
    }
    return real(dirfd, path, st, flags);
}
