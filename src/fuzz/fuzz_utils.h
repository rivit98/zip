/*
 * Harness plumbing shared by every build: test case dispatch (T/T2/G and TC
 * selection), allocation failure arming, the in-memory file helpers, the
 * oracle report, artifact reading, and the engine-free main() of fuzz2 and
 * fuzz_cov.
 */

#ifndef FUZZ_UTILS_H
#define FUZZ_UTILS_H

#ifndef _GNU_SOURCE
#error "_GNU_SOURCE must be defined before the first #include (memfd_create)"
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <time.h>
#include <fcntl.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>

#include "fuzz_flags.h"
#include "fuzz_alloc_fail.h"

#define CHECK(cond) do { if (!(cond)) goto out; } while(0)

/*
 * Consume a value the harness does not inspect - and keep the call that
 * produced it. A `(void)` cast does not stop clang -O2 from deleting a call
 * to an inline function whose result is unused; an asm operand does.
 */
#define USE(expr) \
  do { __typeof__(expr) _use_tmp = (expr); __asm__ volatile("" : "+m"(_use_tmp)); } while (0)

/*
 * An oracle violation: a property the library promises (a round trip, an
 * extraction that stays in its directory) did not hold. Reported the way a
 * sanitizer reports, so triage.sh and the triage-crash skill classify it by
 * its SUMMARY line, then abort() - AFL saves it as a crash.
 */
#define ORACLE(name, ...) do { \
  fprintf(stderr, "==ERROR: zip-fuzz oracle: " __VA_ARGS__); \
  fprintf(stderr, "\nSUMMARY: oracle: %s in %s\n", name, __func__); \
  abort(); \
} while (0)

/////////////////////////////

static char *nullterminated(const char *data, size_t size) {
  char *newdata = fuzz_malloc(size + 1);

  memcpy(newdata, data, size);
  newdata[size] = '\0';
  return newdata;
}

static void sprintf_artifact_as_hexstr(char *out, size_t out_size,
                                       const char *buf, size_t buf_size)
{
    size_t pos = 0;

    for (size_t i = 0; i < buf_size; i++) {
        int written = snprintf(out + pos,
                               (pos < out_size) ? out_size - pos : 0,
                               "\\x%02x",
                               (unsigned char)buf[i]);

        if (written < 0 || (size_t)written >= out_size - pos)
            break; // truncated or full

        pos += (size_t)written;
    }

    if (pos < out_size)
        out[pos] = '\0';
    else
        out[out_size - 1] = '\0';
}

/*
 * mmap the artifact in full, seed prefix included, so the caller sees
 * exactly the bytes the fuzzer wrote. Caller must munmap(*out_buf, return
 * value) instead of free()ing it.
 */
static int read_artifact_raw(const char *filename, char **out_buf) {
  int fd = open(filename, O_RDONLY);
  if (fd < 0) {
    perror("open");
    exit(1);
  }

  struct stat st;
  if (fstat(fd, &st) < 0) {
    perror("fstat");
    exit(1);
  }
  size_t size = (size_t)st.st_size;

  if (size == 0) {
    close(fd);
    *out_buf = NULL;
    return 0;
  }

  void *map = mmap(NULL, size, PROT_READ, MAP_PRIVATE, fd, 0);
  close(fd);
  if (map == MAP_FAILED) {
    perror("mmap");
    exit(1);
  }

  *out_buf = map;
  return (int)size;
}

/* ── in-memory files ───────────────────────────────────────────────────────── */

/*
 * The file-shaped APIs (zip_open, zip_entry_fwrite/fread, zip_create,
 * zip_extract) get memfd_create() files, addressed as /proc/self/fd/<n>: each
 * fopen() of that path is a fresh open of the same in-memory file, so "w"
 * truncates and "r+b" reads back what the last writer left - real file
 * semantics, no disk. The caller close()s the fd; nothing else to clean up.
 */
static int make_memfd(const char *tag, const void *data, size_t size,
                      char *path_out, size_t path_out_size) {
  int fd = memfd_create(tag, MFD_CLOEXEC);
  if (fd < 0)
    return -1;

  size_t written = 0;
  while (written < size) {
    ssize_t n = write(fd, (const char *)data + written, size - written);
    if (n <= 0) {
      close(fd);
      return -1;
    }
    written += (size_t)n;
  }
  lseek(fd, 0, SEEK_SET);
  snprintf(path_out, path_out_size, "/proc/self/fd/%d", fd);
  return fd;
}

/* The whole file behind @fd; *out_size 0 and NULL when empty. fuzz_malloc()ed. */
static void *read_all_fd(int fd, size_t *out_size) {
  struct stat st;
  size_t got = 0;
  char *buf;

  *out_size = 0;
  if (fstat(fd, &st) != 0 || st.st_size <= 0)
    return NULL;

  buf = fuzz_malloc((size_t)st.st_size);
  while (got < (size_t)st.st_size) {
    ssize_t n = pread(fd, buf + got, (size_t)st.st_size - got, (off_t)got);
    if (n <= 0)
      break;
    got += (size_t)n;
  }
  *out_size = got;
  return buf;
}

/* ── scratch directories ───────────────────────────────────────────────────── */

/*
 * Extraction needs a real directory tree. It goes under /dev/shm (tmpfs), one
 * directory per call, named after the pid and a counter - AFL lanes and the
 * forked children of one lane never share one.
 */
static const char *tmpfs_base(void) {
  struct stat st;
  const char *tmpdir;

  if (stat("/dev/shm", &st) == 0 && S_ISDIR(st.st_mode) && access("/dev/shm", W_OK) == 0)
    return "/dev/shm";
  tmpdir = getenv("TMPDIR");
  return (tmpdir && *tmpdir) ? tmpdir : "/tmp";
}

static void unique_tmp_dir(char *buf, size_t bufsize, const char *tag) {
  static unsigned long counter;

  snprintf(buf, bufsize, "%s/zipfuzz-%d-%lu-%s", tmpfs_base(), (int)getpid(),
           ++counter, tag);
}

/*
 * rm -rf that never follows a symlink, and that first gives every directory
 * u+rwx back: an archive's mode bits (zip_extract restores them) can leave a
 * directory unreadable or unwritable, and its contents would be left behind.
 */
static void remove_recursive(const char *path) {
  struct stat st;
  DIR *dir;
  struct dirent *ent;
  char child[PATH_MAX];

  if (lstat(path, &st) != 0)
    return;
  if (!S_ISDIR(st.st_mode)) {
    unlink(path);
    return;
  }

  chmod(path, 0700);
  dir = opendir(path);
  if (dir) {
    while ((ent = readdir(dir)) != NULL) {
      if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
        continue;
      if (snprintf(child, sizeof(child), "%s/%s", path, ent->d_name) >= (int)sizeof(child))
        continue;
      remove_recursive(child);
    }
    closedir(dir);
  }
  rmdir(path);
}

/* ── the extraction oracle ─────────────────────────────────────────────────── */

/*
 * An extraction jail:
 *
 *   <jail>/            the per-call scratch directory
 *   <jail>/out/        what zip_extract()/zip_stream_extract() is given
 *   <jail>/sentinel    a file the archive must never reach, mode 0600
 *
 * After the extraction - successful or not - jail_check() asserts that the
 * archive stayed inside out/: the jail holds exactly out/ and the unchanged
 * sentinel, nothing in out/ carries a setuid/setgid/sticky bit (zip.c strips
 * them, ZIP_SETID_MASK), and every symlink in out/ resolves inside out/.
 */
struct jail {
  char root[PATH_MAX];
  char out[PATH_MAX];
  char sentinel[PATH_MAX];
  char out_real[PATH_MAX];
};

static const char jail_sentinel_data[] = "zip-fuzz sentinel\n";

static bool jail_create(struct jail *j, const char *tag) {
  int fd;

  unique_tmp_dir(j->root, sizeof(j->root), tag);
  snprintf(j->out, sizeof(j->out), "%s/out", j->root);
  snprintf(j->sentinel, sizeof(j->sentinel), "%s/sentinel", j->root);

  remove_recursive(j->root); /* a stale one from a killed run of this pid */
  if (mkdir(j->root, 0700) != 0 || mkdir(j->out, 0700) != 0)
    return false;
  fd = open(j->sentinel, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  if (fd < 0)
    return false;
  if (write(fd, jail_sentinel_data, sizeof(jail_sentinel_data) - 1) < 0) {
    close(fd);
    return false;
  }
  close(fd);
  if (!realpath(j->out, j->out_real))
    return false;
  return true;
}

/*
 * Lexically resolve the symlink target @target, relative to the physical
 * directory @dir_real, and say whether it stays under @root_real. Components
 * of the target that are themselves symlinks are not followed: each of those
 * is a link inside out/ and gets checked in its own right.
 */
static bool jail_target_inside(const char *dir_real, const char *target,
                               const char *root_real) {
  char buf[PATH_MAX * 2];
  size_t len, rootlen = strlen(root_real);
  const char *p = target;

  if (target[0] == '/')
    snprintf(buf, sizeof(buf), "/");
  else
    snprintf(buf, sizeof(buf), "%s", dir_real);
  len = strlen(buf);

  while (*p) {
    const char *seg = p;
    size_t sl = 0;

    while (*p && *p != '/') {
      p++;
      sl++;
    }
    while (*p == '/')
      p++;
    if (sl == 0 || (sl == 1 && seg[0] == '.'))
      continue;
    if (sl == 2 && seg[0] == '.' && seg[1] == '.') {
      while (len > 1 && buf[len - 1] != '/')
        len--;
      if (len > 1)
        len--;
      buf[len] = '\0';
      /* leaving the root, even to come back, means the kernel resolves the
       * rest outside of it */
      if (len < rootlen || strncmp(buf, root_real, rootlen) != 0)
        return false;
      continue;
    }
    if (len + 1 + sl + 1 >= sizeof(buf))
      return false;
    if (len > 1)
      buf[len++] = '/';
    memcpy(buf + len, seg, sl);
    len += sl;
    buf[len] = '\0';
  }

  return strncmp(buf, root_real, rootlen) == 0 &&
         (buf[rootlen] == '\0' || buf[rootlen] == '/');
}

static void jail_check_tree(struct jail *j, const char *path, int depth) {
  struct stat st;
  DIR *dir;
  struct dirent *ent;
  char child[PATH_MAX];

  if (depth > 64 || lstat(path, &st) != 0)
    return;

  if (st.st_mode & (S_ISUID | S_ISGID | S_ISVTX))
    ORACLE("setid bit", "%s has mode %o after extraction", path, (unsigned)st.st_mode);

  if (S_ISLNK(st.st_mode)) {
    char target[PATH_MAX], dir_real[PATH_MAX], parent[PATH_MAX];
    ssize_t n = readlink(path, target, sizeof(target) - 1);
    char *slash;

    if (n < 0)
      return;
    target[n] = '\0';
    snprintf(parent, sizeof(parent), "%s", path);
    slash = strrchr(parent, '/');
    if (slash)
      *slash = '\0';
    if (!realpath(parent, dir_real))
      return;
    if (!jail_target_inside(dir_real, target, j->out_real))
      ORACLE("symlink escape", "%s -> %s resolves outside %s", path, target, j->out_real);
    /* the kernel's answer, for a link whose target exists: catches a path
     * through another in-tree link (a -> ., then b -> a/../x) */
    {
      char real[PATH_MAX];
      size_t rl = strlen(j->out_real);
      if (realpath(path, real) &&
          !(strncmp(real, j->out_real, rl) == 0 && (real[rl] == '\0' || real[rl] == '/')))
        ORACLE("symlink escape", "%s -> %s resolves to %s, outside %s", path, target, real, j->out_real);
    }
    return;
  }

  if (!S_ISDIR(st.st_mode))
    return;

  chmod(path, 0700);
  dir = opendir(path);
  if (!dir)
    return;
  while ((ent = readdir(dir)) != NULL) {
    if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
      continue;
    if (snprintf(child, sizeof(child), "%s/%s", path, ent->d_name) >= (int)sizeof(child))
      continue;
    jail_check_tree(j, child, depth + 1);
  }
  closedir(dir);
}

static void jail_check(struct jail *j) {
  struct stat st;
  DIR *dir;
  struct dirent *ent;
  char buf[sizeof(jail_sentinel_data)];
  int fd;
  ssize_t n;

  /* the jail itself: out/ and the sentinel, nothing else */
  dir = opendir(j->root);
  if (dir) {
    while ((ent = readdir(dir)) != NULL) {
      if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0 ||
          strcmp(ent->d_name, "out") == 0 || strcmp(ent->d_name, "sentinel") == 0)
        continue;
      ORACLE("write outside extraction dir", "%s/%s was created next to the extraction directory",
             j->root, ent->d_name);
    }
    closedir(dir);
  }

  if (lstat(j->sentinel, &st) != 0 || !S_ISREG(st.st_mode))
    ORACLE("write outside extraction dir", "%s was replaced or removed", j->sentinel);
  if ((st.st_mode & 07777) != 0600)
    ORACLE("chmod outside extraction dir", "%s mode changed to %o", j->sentinel,
           (unsigned)(st.st_mode & 07777));
  fd = open(j->sentinel, O_RDONLY | O_CLOEXEC);
  n = fd >= 0 ? read(fd, buf, sizeof(buf)) : -1;
  if (fd >= 0)
    close(fd);
  if (n != (ssize_t)sizeof(jail_sentinel_data) - 1 || memcmp(buf, jail_sentinel_data, (size_t)n) != 0)
    ORACLE("write outside extraction dir", "%s content changed", j->sentinel);

  if (lstat(j->out, &st) != 0 || !S_ISDIR(st.st_mode))
    ORACLE("extraction dir replaced", "%s is no longer a directory", j->out);

  jail_check_tree(j, j->out, 0);
}

static void jail_destroy(struct jail *j) {
  remove_recursive(j->root);
}

/* ── test case dispatch ────────────────────────────────────────────────────── */

/*
 * The T() trampoline. Every T() test case gets @data as a private copy of the
 * input, NUL terminated at data[size] and freed once the test returns, so a
 * test that writes through the buffer corrupts neither the fuzzer's input nor
 * the next test case - and an over-read of it is caught by ASAN at the exact
 * end of the input.
 *
 * T2() test cases get the fuzzer's buffer unchanged and must not write to it.
 */
static int tc(struct flags_t *flags, const uint8_t *data, size_t size, void (*f)(struct flags_t *, const char *, size_t)) {
  char *d = nullterminated((const char *)data, size);
  f(flags, d, size);
  free(d);
  return 0;
}

/*
 * Set by G() while a group runs: true when TC= named this group (or named
 * nothing), which means every member of it runs. False when TC= named
 * something else - then each member checks its own name, so TC= can still
 * select one test case inside a group.
 */
static bool tc_group_all = true;

/*
 * Per-call-site selection cache: the strcmp() against TC runs once per site,
 * afterwards the decision is a byte load.
 */
#define TC_SKIP(func) ({ \
  static signed char _tc_sel = -1; \
  bool _tc_skip = false; \
  if (__builtin_expect(tc_filter != NULL, 0)) { \
    if (__builtin_expect(_tc_sel < 0, 0)) { \
      _tc_sel = strcmp(tc_filter, #func) == 0; \
      tc_filter_matched |= (bool)_tc_sel; \
    } \
    _tc_skip = !_tc_sel && !tc_group_all; \
  } \
  _tc_skip; \
})

/* Monotonic wall clock, only ever read on the verbose path. */
static double now_ms(void)
{
  struct timespec ts;

  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1000000.0;
}

/*
 * Run one test case with allocation failure armed (fuzz_alloc_fail.h), and
 * under VERBOSE=1 time it. The banner goes out before the call, so a test
 * case that crashes or hangs is still named.
 */
#define T_RUN(func, call) do { \
  if (TC_SKIP(func)) \
    break; \
  double _t0 = 0; \
  if (__builtin_expect(verbose, 0)) { \
    fprintf(stderr, "=== Running %s ===\n", #func); \
    _t0 = now_ms(); \
  } \
  alloc_fail_arm(FLAGS_ALLOC_FAIL_NTH(flags)); \
  call; \
  alloc_fail_disarm(); \
  if (__builtin_expect(verbose, 0)) \
    fprintf(stderr, "=== %s: %.3f ms%s ===\n", #func, now_ms() - _t0, \
            alloc_fail_fired() ? " (allocation failure injected)" : ""); \
} while(0)

#define T(func)  T_RUN(func, tc(flags, (const uint8_t *)(data), size, func))
#define T2(func) T_RUN(func, func(flags, (const char *)(data), size))

/*
 * A test group: the unit TC= selects, and the unit fuzzer/seeds/<group>/ is
 * built for. The group is entered even when TC= names something else, because
 * what it names may be one of its members; tc_group_all tells the members
 * whether to run unconditionally or to check their own name.
 */
#define G(func) do { \
  static signed char _g_sel = -1; \
  if (__builtin_expect(tc_filter != NULL, 0)) { \
    if (__builtin_expect(_g_sel < 0, 0)) { \
      _g_sel = strcmp(tc_filter, #func) == 0; \
      tc_filter_matched |= (bool)_g_sel; \
    } \
    tc_group_all = (bool)_g_sel; \
  } \
  if (__builtin_expect(!verbose, 1) || !tc_group_all) { \
    func(flags, (const char *)(data), size); \
  } else { \
    fprintf(stderr, "=== Running %s ===\n", #func); \
    double _t0 = now_ms(); \
    func(flags, (const char *)(data), size); \
    fprintf(stderr, "=== %s: %.3f ms ===\n", #func, now_ms() - _t0); \
  } \
} while (0)

__attribute__((constructor)) static void init_common(void) {
  verbose = getenv("VERBOSE") != NULL;
  tc_filter = getenv("TC");
  if (tc_filter && !*tc_filter)
    tc_filter = NULL;
}


#if defined REPRODUCER

#include <dlfcn.h>

/*
 * The non-engine entry point, shared by both binaries built without a fuzzing
 * engine: fuzz2 (the RR()/RF() reproducer) and fuzz_cov (coverage).
 *
 *   ./fuzz2 <artifact>          run one input through the harness
 *   ./fuzz2 tc3 / vc3           run a harvested test case
 *   ./fuzz_cov <file> [...]     the same replay, for llvm-cov
 *
 * An argument that can be opened is an input; anything else is looked up as a
 * test case name.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerInitialize(int *argc, char ***argv);

/*
 * Run one input file through the harness, from a private heap copy, so the
 * sanitizers see the same allocation lifetime the fuzzer's buffer has.
 * Returns -1 when @path cannot be opened or is not a regular file.
 */
static int run_input_file(const char *path) {
  unsigned char *buf;
  struct stat st;
  long size;
  FILE *f;

  f = fopen(path, "rb");
  if (!f)
    return -1;

  if (fstat(fileno(f), &st) != 0 || !S_ISREG(st.st_mode)) {
    fclose(f);
    return -1;
  }

  if (fseek(f, 0, SEEK_END) != 0 || (size = ftell(f)) < 0) {
    fclose(f);
    return -1;
  }
  rewind(f);

  buf = fuzz_malloc((size_t)size + 1);

  if (size > 0 && fread(buf, 1, (size_t)size, f) != (size_t)size) {
    free(buf);
    fclose(f);
    return -1;
  }
  fclose(f);

  LLVMFuzzerTestOneInput(buf, (size_t)size);
  free(buf);
  return 0;
}

/* Call a vc<n>/tc<n> test case by name, through dlsym (-rdynamic). */
static int run_test_case(const char *name) {
  void *handle, *sym;

  handle = dlopen(NULL, RTLD_NOW);
  if (!handle) {
    printf("dlopen failed: %s\n", dlerror());
    return 1;
  }

  sym = dlsym(handle, name);
  if (!sym) {
    printf("dlsym failed: %s\n", dlerror());
    dlclose(handle);
    return 1;
  }
  dlclose(handle);

  return ((int (*)(void))sym)();
}

static int fuzz_replay_main(int argc, char **argv) {
  int i, n = 0;

  if (argc < 2) {
    printf("Usage: %s <input-file>... | <testcase>\n", argv[0]);
    return 1;
  }

  /* What the driver does for the campaign binaries: one-time setup and the
   * warm-up exec come before the first input. */
  LLVMFuzzerInitialize(&argc, &argv);

  for (i = 1; i < argc; i++) {
    if (run_input_file(argv[i]) == 0) {
      n++;
      continue;
    }
    return run_test_case(argv[i]);
  }

  fprintf(stderr, "%s: ran %d input(s)\n", argv[0], n);
  return 0;
}

#endif /* REPRODUCER */

#endif /* FUZZ_UTILS_H */
