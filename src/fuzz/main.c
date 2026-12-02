/*
 * _GNU_SOURCE before any #include: glibc latches its feature-test macros at
 * the first system header, and memfd_create()/fmemopen() need it. It comes
 * from the command line (src/fuzz/CMakeLists.txt): the lsan variant's afl-cc
 * force-includes <sanitizer/lsan_interface.h> ahead of this file.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/resource.h>

#include <zip.h>

#include "fuzz_utils.h"

/*
 * The test cases, in two groups (fuzzer/seeds/<group>/ each):
 *
 *   archive  the input is a ZIP file, untrusted: every reader, the
 *            extractors, deletion and appending run on it. Oracles: the
 *            read APIs agree with each other, and extraction stays inside its
 *            directory (fuzz_utils.h, "the extraction oracle").
 *
 *   build    the input is a program (build_run()) that writes an archive
 *            through the write API while a model records what was written.
 *            The archive is then read back, entries are deleted, it is
 *            appended to and extracted - and every step is checked against
 *            the model: what was written is what comes back.
 *
 * Every test case starts with its resources NULL/-1 and leaves through one
 * `out:` (CHECK()); zip_close()/zip_stream_close()/zip_cstream_close() take
 * NULL. Test cases are non-static: fuzz2 calls them by name (RF(), tc<n>).
 */

/* ── shared helpers ────────────────────────────────────────────────────────── */

/* the open mode flags_t selects: c, or its "no ZIP64" twin c - 64 */
static char zf_mode(const struct flags_t *flags, char c) {
  return flags->no_zip64 ? (char)(c - 64) : c;
}

static int zf_wlevel(const struct flags_t *flags) {
  return flags->level < 0 ? flags->level : (int)((unsigned)flags->level | flags->level_flags);
}

static int zf_rlevel(const struct flags_t *flags) {
  return (int)flags->level_flags;
}

/* The password a reader gets: the writer's, or with wrong_password one byte
 * changed (an empty one becomes "x"). */
static const char *zf_read_password(const struct flags_t *flags, char *buf, size_t bufsize) {
  snprintf(buf, bufsize, "%s", flags->password);
  if (flags->wrong_password) {
    if (buf[0])
      buf[0] = (char)(buf[0] == 'x' ? 'y' : 'x');
    else
      snprintf(buf, bufsize, "x");
  }
  return buf;
}

/* Round-trip oracles are meaningful only for a plain, documented setup. */
static bool zf_oracle_ok(const struct flags_t *flags) {
  return !alloc_fail_fired() && !flags->wrong_password && flags->level_flags == 0;
}

static struct zip_t *zf_stream_open(const struct flags_t *flags, const char *buf, size_t size,
                                    int level, char mode, bool reader) {
  char pw[sizeof(flags->password) + 2];
  int err = 0;
  struct zip_t *zip;

  if (flags->use_password) {
    const char *p = reader ? zf_read_password(flags, pw, sizeof(pw)) : flags->password;
    return zip_stream_open_with_password(buf, size, level, mode, p);
  }
  zip = zip_stream_openwitherror(buf, size, level, mode, &err);
  USE(zip_strerror(err));
  return zip;
}

static struct zip_t *zf_file_open(const struct flags_t *flags, const char *path,
                                  int level, char mode, bool reader) {
  char pw[sizeof(flags->password) + 2];
  int err = 0;
  struct zip_t *zip;

  if (flags->use_password) {
    const char *p = reader ? zf_read_password(flags, pw, sizeof(pw)) : flags->password;
    /* zip_open_with_password_and_error() takes 'w' - 64 and 'd' - 64 but not
     * 'r' - 64 or 'a' - 64 (ZIP_EINVMODE), unlike zip_open(); use the plain
     * mode there, or every password + no_zip64 input would stop here */
    if (mode == 'r' - 64 || mode == 'a' - 64)
      mode = (char)(mode + 64);
    zip = zip_open_with_password_and_error(path, level, mode, p, &err);
  } else {
    zip = zip_openwitherror(path, level, mode, &err);
  }
  USE(zip_strerror(err));
  return zip;
}

static int zf_entry_open(const struct flags_t *flags, struct zip_t *zip, const char *name) {
  return flags->case_sensitive ? zip_entry_opencasesensitive(zip, name)
                               : zip_entry_open(zip, name);
}

/* a growable byte buffer, harness-owned (fuzz_malloc) */
struct bytes {
  unsigned char *p;
  size_t n, cap;
};

static void bytes_add(struct bytes *b, const void *data, size_t n) {
  if (b->n + n > b->cap) {
    b->cap = (b->n + n) * 2 + 64;
    b->p = fuzz_realloc(b->p, b->cap);
  }
  if (n)
    memcpy(b->p + b->n, data, n);
  b->n += n;
}

/* memcmp() == 0 that takes NULL for an empty buffer (memcmp's are nonnull) */
static bool same(const void *a, const void *b, size_t n) {
  return n == 0 || memcmp(a, b, n) == 0;
}

static void bytes_free(struct bytes *b) {
  free(b->p);
  memset(b, 0, sizeof(*b));
}

static size_t collect_cb(void *arg, uint64_t offset, const void *data, size_t size) {
  struct bytes *b = arg;

  if (offset != b->n)
    ORACLE("extract callback offset", "zip_entry_extract callback offset %llu, %zu bytes delivered so far",
           (unsigned long long)offset, b->n);
  bytes_add(b, data, size);
  return size;
}

/*
 * Every read accessor against the open entry, and the agreement between them:
 * zip_entry_read, zip_entry_noallocread, zip_entry_noallocreadwithoffset and
 * zip_entry_extract each decompress (and decrypt) the entry on their own, so
 * whenever two of them succeed they must hand back the same bytes. With
 * @expect, the content the model says was written, they must also match that.
 *
 * Returns the zip_entry_read() result.
 */
static ssize_t probe_entry(struct flags_t *flags, struct zip_t *zip, const struct bytes *expect) {
  void *buf = NULL;
  size_t bufsize = 0;
  struct bytes ex = {0};
  unsigned char *nb = NULL;
  size_t nbsize = zf_bufsizes[FLAGS_AUX(flags, AUX_READ_BUFSZ, 3)];
  size_t off = FLAGS_AUX(flags, AUX_READ_OFFSET, 8);
  bool check = zf_oracle_ok(flags);
  ssize_t n, m, k;
  int rc;

  USE(zip_entry_name(zip));
  USE(zip_entry_index(zip));
  USE(zip_entry_isdir(zip));
  USE(zip_entry_issymlink(zip));
  USE(zip_entry_size(zip));
  USE(zip_entry_uncomp_size(zip));
  USE(zip_entry_comp_size(zip));
  USE(zip_entry_crc32(zip));
  USE(zip_entry_dir_offset(zip));
  USE(zip_entry_header_offset(zip));

  n = zip_entry_read(zip, &buf, &bufsize);
  if (n >= 0 && (size_t)n != bufsize)
    ORACLE("read size", "zip_entry_read returned %zd but set bufsize %zu", n, bufsize);

  rc = zip_entry_extract(zip, collect_cb, &ex);

  nb = fuzz_malloc(nbsize);
  m = zip_entry_noallocread(zip, nb, nbsize);
  if (m > (ssize_t)nbsize)
    ORACLE("noallocread size", "zip_entry_noallocread returned %zd for a %zu byte buffer", m, nbsize);

  check = check && !alloc_fail_fired();
  if (check && n >= 0) {
    if (rc == 0 && (ex.n != (size_t)n || !same(ex.p, buf, (size_t)n)))
      ORACLE("read/extract mismatch", "zip_entry_read gave %zd bytes, zip_entry_extract %zu", n, ex.n);
    if (m >= 0 && ((size_t)m != (size_t)n || !same(nb, buf, (size_t)n)))
      ORACLE("read/noallocread mismatch", "zip_entry_read gave %zd bytes, zip_entry_noallocread %zd", n, m);
    if (expect && ((size_t)n != expect->n || !same(buf, expect->p, (size_t)n)))
      ORACLE("round trip", "entry %zd read back %zd bytes, %zu were written",
             zip_entry_index(zip), n, expect->n);
  }

  k = zip_entry_noallocreadwithoffset(zip, off, nbsize, nb);
  if (k > (ssize_t)nbsize)
    ORACLE("noallocreadwithoffset size", "returned %zd for a %zu byte buffer", k, nbsize);
  if (check && !alloc_fail_fired() && n >= 0 && k > 0 &&
      (off + (size_t)k > (size_t)n || !same(nb, (unsigned char *)buf + off, (size_t)k)))
    ORACLE("read/noallocreadwithoffset mismatch", "offset %zu: %zd bytes differ from zip_entry_read's %zd",
           off, k, n);

  free(nb);
  bytes_free(&ex);
  free(buf);
  return n;
}

/* Walk every entry of an open reader (up to a cap), probing each. */
#define WALK_MAX 256
static void walk_entries(struct flags_t *flags, struct zip_t *zip) {
  ssize_t total = zip_entries_total(zip);
  bool backwards = FLAGS_AUX(flags, AUX_WALK_ORDER, 1);
  bool byname = FLAGS_AUX(flags, AUX_REOPEN_BYNAME, 1);
  uint64_t offset;

  USE(zip_is64(zip));
  USE(zip_offset(zip, &offset));

  if (total <= 0)
    return;
  if (total > WALK_MAX)
    total = WALK_MAX;

  for (ssize_t j = 0; j < total; j++) {
    size_t i = (size_t)(backwards ? total - 1 - j : j);
    const char *name;
    char *copy = NULL;

    if (zip_entry_openbyindex(zip, i) != 0)
      continue;
    probe_entry(flags, zip, NULL);
    name = zip_entry_name(zip);
    if (name && byname)
      copy = nullterminated(name, strlen(name));
    zip_entry_close(zip);

    if (copy && zf_entry_open(flags, zip, copy) == 0) {
      probe_entry(flags, zip, NULL);
      zip_entry_close(zip);
    }
    free(copy);
  }
}

/*
 * The total uncompressed size an extraction would write, or -1 when it cannot
 * be read. A 16 KB input can declare gigabytes (a deflate bomb, or a lying
 * header); extraction goes to tmpfs, so those are skipped.
 */
#define EXTRACT_MAX (8u << 20)
static long long extract_size(const char *data, size_t size) {
  struct zip_t *zip = zip_stream_open(data, size, 0, 'r');
  long long sum = 0;
  ssize_t total;

  if (!zip)
    return -1;
  total = zip_entries_total(zip);
  for (ssize_t i = 0; i < total && sum >= 0; i++) {
    if (zip_entry_openbyindex(zip, (size_t)i) != 0)
      continue;
    sum += (long long)zip_entry_uncomp_size(zip);
    if (zip_entry_uncomp_size(zip) > EXTRACT_MAX)
      sum = EXTRACT_MAX + 1;
    zip_entry_close(zip);
  }
  zip_stream_close(zip);
  return sum;
}

struct extract_cb_state {
  unsigned int mode, calls;
};

/* AUX_EXTRACT_CB: 0 no callback, 1 count, 2 stop after the first, 3 stop at once */
static int on_extract(const char *filename, void *arg) {
  struct extract_cb_state *s = arg;

  USE(strlen(filename));
  s->calls++;
  if (s->mode == 3 || (s->mode == 2 && s->calls > 1))
    return -1;
  return 0;
}

/* ── archive group: the input is a ZIP file ────────────────────────────────── */

/* Every reader accessor over every entry, by index and again by name. */
void test_archive_read(struct flags_t *flags, const char *data, size_t size) {
  struct zip_t *zip = NULL;

  zip = zf_stream_open(flags, data, size, zf_rlevel(flags), zf_mode(flags, 'r'), true);
  CHECK(zip);
  walk_entries(flags, zip);

out:
  zip_stream_close(zip);
}

/* zip_stream_extract and zip_extract into a jail, which must stay intact. */
void test_archive_extract(struct flags_t *flags, const char *data, size_t size) {
  struct jail j;
  bool have_jail = false;
  struct extract_cb_state cb = { .mode = FLAGS_AUX(flags, AUX_EXTRACT_CB, 2) };
  char path[64];
  int fd = -1;
  long long total = extract_size(data, size);

  CHECK(total >= 0 && total <= EXTRACT_MAX);
  CHECK(have_jail = jail_create(&j, "extract"));

  USE(zip_stream_extract(data, size, j.out, cb.mode ? on_extract : NULL, &cb));
  jail_check(&j);

  /* the same archive again through the file reader, on top of what the first
   * extraction left: an entry now meets an existing file, directory or link */
  fd = make_memfd("extract", data, size, path, sizeof(path));
  CHECK(fd >= 0);
  USE(zip_extract(path, j.out, cb.mode ? on_extract : NULL, &cb));
  jail_check(&j);

out:
  if (fd >= 0)
    close(fd);
  if (have_jail)
    jail_destroy(&j);
}

/* Delete entries from the archive in memory ('d'), then read what is left. */
void test_archive_delete(struct flags_t *flags, const char *data, size_t size) {
  struct zip_t *zip = NULL;
  struct zip_t *rd = NULL;
  void *out_buf = NULL;
  size_t out_size = 0;
  char **names = NULL;
  size_t nnames = 0;
  size_t idx[16];
  size_t nidx = 0;
  unsigned int mask = FLAGS_AUX(flags, AUX_DELETE_MASK, 16);
  unsigned int mode = FLAGS_AUX(flags, AUX_DELETE_MODE, 2);
  ssize_t total;

  /* T() hands every test case its own copy of the input, which 'd' mode reads */
  zip = zip_stream_open(data, size, zf_rlevel(flags), zf_mode(flags, 'd'));
  CHECK(zip);
  total = zip_entries_total(zip);
  CHECK(total > 0);

  names = fuzz_malloc(16 * sizeof(*names));
  for (size_t i = 0; i < 16 && i < (size_t)total; i++) {
    if (!(mask & (1u << i)))
      continue;
    /* mode 3: odd bits name index 0 again - duplicates in one call */
    idx[nidx++] = (mode == 3 && (i & 1)) ? 0 : i;
    if ((mode == 1 || mode == 2) && zip_entry_openbyindex(zip, i) == 0) {
      const char *name = zip_entry_name(zip);
      if (name)
        names[nnames++] = nullterminated(name, strlen(name));
      zip_entry_close(zip);
    }
  }
  /* mode 3 also adds an index past the end, which must be refused */
  if (nidx < 16 && mode == 3)
    idx[nidx++] = (size_t)total + (mask >> 8);

  if (mode != 1)
    USE(zip_entries_deletebyindex(zip, idx, nidx));
  if (mode == 1 || mode == 2)
    USE(zip_entries_delete(zip, names, nnames));

  zip_stream_copy(zip, &out_buf, &out_size);
  zip_stream_close(zip);
  zip = NULL;
  CHECK(out_buf && out_size);

  rd = zf_stream_open(flags, out_buf, out_size, zf_rlevel(flags), zf_mode(flags, 'r'), true);
  CHECK(rd);
  walk_entries(flags, rd);

out:
  zip_stream_close(rd);
  zip_stream_close(zip);
  free(out_buf);
  for (size_t i = 0; i < nnames; i++)
    free(names[i]);
  free(names);
}

/*
 * The archive as a file: opened for appending ('a'), one entry added, then
 * read back - the new entry must come back intact, at the index after the
 * last old one - and finally deleted from with zip_open(..., 'd').
 */
void test_archive_append(struct flags_t *flags, const char *data, size_t size) {
  static const char extra[] = "appended by zip-fuzz\n";
  char path[64];
  int fd = -1;
  struct zip_t *zip = NULL;
  ssize_t before = -1;
  bool written = false;
  struct bytes expect = {0};

  fd = make_memfd("append", data, size, path, sizeof(path));
  CHECK(fd >= 0);

  zip = zf_file_open(flags, path, zf_wlevel(flags), zf_mode(flags, 'a'), false);
  CHECK(zip);
  before = zip_entries_total(zip);
  if (zf_entry_open(flags, zip, "zip-fuzz-appended") == 0) {
    written = zip_entry_write(zip, extra, sizeof(extra) - 1) == 0;
    written = zip_entry_close(zip) == 0 && written;
  }
  zip_close(zip);
  zip = NULL;

  zip = zf_file_open(flags, path, zf_rlevel(flags), zf_mode(flags, 'r'), true);
  CHECK(zip);
  bytes_add(&expect, extra, sizeof(extra) - 1);
  if (written && before >= 0 && zip_entry_openbyindex(zip, (size_t)before) == 0) {
    probe_entry(flags, zip, &expect);
    zip_entry_close(zip);
  }
  walk_entries(flags, zip);
  zip_close(zip);
  zip = NULL;

  zip = zip_open(path, zf_rlevel(flags), zf_mode(flags, 'd'));
  if (zip) {
    size_t idx[2] = { 0, (size_t)FLAGS_AUX(flags, AUX_DELETE_MASK, 4) };
    USE(zip_entries_deletebyindex(zip, idx, 1 + (FLAGS_AUX(flags, AUX_DELETE_MODE, 2) & 1)));
  }

out:
  zip_close(zip);
  bytes_free(&expect);
  if (fd >= 0)
    close(fd);
}

/*
 * The FILE*-backed reader (zip_cstream_open) on the archive behind 0-15 bytes
 * of junk (miniz locates the archive from the end), and zip_entry_fread of
 * each entry into a file, which must hold what zip_entry_read returns.
 */
void test_archive_cstream(struct flags_t *flags, const char *data, size_t size) {
  struct zip_t *zip = NULL;
  FILE *fp = NULL;
  char *buf = NULL;
  size_t skew = FLAGS_AUX(flags, AUX_CSTREAM_SEEK, 4);
  char path[64];
  int fd = -1;
  ssize_t total;
  int err = 0;

  buf = fuzz_malloc(size + skew);
  memset(buf, 'J', skew);
  memcpy(buf + skew, data, size);
  fp = fmemopen(buf, size + skew, "rb");
  CHECK(fp);

  zip = zip_cstream_openwitherror(fp, zf_rlevel(flags), zf_mode(flags, 'r'), &err);
  USE(zip_strerror(err));
  CHECK(zip);

  fd = make_memfd("fread", NULL, 0, path, sizeof(path));
  CHECK(fd >= 0);

  total = zip_entries_total(zip);
  for (ssize_t i = 0; i < total && i < 32; i++) {
    void *rbuf = NULL;
    size_t rsize = 0, fsize = 0;
    ssize_t n;
    int frc;
    void *fbuf;

    if (zip_entry_openbyindex(zip, (size_t)i) != 0)
      continue;
    n = zip_entry_read(zip, &rbuf, &rsize);
    if (ftruncate(fd, 0) != 0)
      abort();
    frc = zip_entry_fread(zip, path);
    fbuf = read_all_fd(fd, &fsize);
    if (zf_oracle_ok(flags) && n >= 0 && frc == 0 &&
        (fsize != (size_t)n || !same(fbuf, rbuf, (size_t)n)))
      ORACLE("read/fread mismatch", "entry %zd: zip_entry_read %zd bytes, zip_entry_fread wrote %zu",
             i, n, fsize);
    /* zip_entry_fread restores the entry's mode bits on the file */
    fchmod(fd, 0600);
    free(fbuf);
    free(rbuf);
    zip_entry_close(zip);
  }

out:
  zip_cstream_close(zip);
  if (fp)
    fclose(fp);
  if (fd >= 0)
    close(fd);
  free(buf);
}

/* ── build group: the input is a program that writes an archive ────────────── */

/*
 * build_run() reads the input as a sequence of ops, one byte each (taken
 * modulo BOP_COUNT, so every byte is an op), followed by their operands:
 *
 *   BOP_OPEN      k       open a model-checked entry: names[k % 64]
 *   BOP_OPEN_RAW  n bytes open an entry named by n raw bytes (up to the
 *                         first NUL) - written, but not checked by name
 *   BOP_WRITE     n bytes zip_entry_write those bytes (n < 128: one length
 *                         byte; else two, 15 bits)
 *   BOP_FILL      c n n   zip_entry_write n (16 bits) copies of c
 *   BOP_FWRITE    n bytes zip_entry_fwrite a file holding those bytes
 *   BOP_CLOSE             zip_entry_close, if an entry is open
 *   BOP_DIR       k       a directory entry, "d<k % 8>/", opened and closed
 *
 * Running out of input ends the program; an open entry is closed. The model
 * records, per entry in write order, its name and the bytes written. An
 * archive becomes "tainted" - no round-trip oracle - when a call the model
 * depends on fails: anything may be on disk after a failed write or close.
 */
enum {
  BOP_OPEN,
  BOP_OPEN_RAW,
  BOP_WRITE,
  BOP_FILL,
  BOP_FWRITE,
  BOP_CLOSE,
  BOP_DIR,
  BOP_COUNT
};

#define MODEL_MAX 48
/* content bytes per program: two deflate windows (32 KB each), and still
 * fast enough that three test cases reading it back four ways each stay
 * in the low milliseconds */
#define MODEL_BYTES_MAX (1u << 16)

struct model_entry {
  char name[32];        /* empty for a raw name */
  bool is_dir;
  struct bytes content;
};

struct model {
  struct model_entry e[MODEL_MAX];
  size_t n;
  bool open;            /* an entry is open in the writer */
  bool tainted;
  size_t bytes;         /* content bytes in the model, capped */
};

struct program {
  const unsigned char *p;
  size_t size, pos;
};

static bool prog_byte(struct program *pg, unsigned int *out) {
  if (pg->pos >= pg->size)
    return false;
  *out = pg->p[pg->pos++];
  return true;
}

/* n bytes of operand; a short read takes what is left */
static const unsigned char *prog_bytes(struct program *pg, size_t n, size_t *got) {
  const unsigned char *p = pg->p + pg->pos;

  if (n > pg->size - pg->pos)
    n = pg->size - pg->pos;
  pg->pos += n;
  *got = n;
  return p;
}

static void model_free(struct model *m) {
  for (size_t i = 0; i < m->n; i++)
    bytes_free(&m->e[i].content);
  memset(m, 0, sizeof(*m));
}

static void build_close(struct zip_t *zip, struct model *m) {
  if (!m->open)
    return;
  m->open = false;
  if (zip_entry_close(zip) != 0)
    m->tainted = true;
}

/* run ops until the input ends or @max_ops ran; returns the ops run */
static size_t build_run(struct flags_t *flags, struct zip_t *zip, struct model *m,
                        struct program *pg, size_t max_ops) {
  size_t ops = 0;
  unsigned int op, k, n;

  while (ops < max_ops && prog_byte(pg, &op)) {
    const unsigned char *bytes;
    size_t got;
    char name[64];
    bool is_dir = false;

    ops++;
    switch (op % BOP_COUNT) {
    case BOP_OPEN:
    case BOP_OPEN_RAW:
    case BOP_DIR:
      if (!prog_byte(pg, &k))
        k = 0;
      name[0] = '\0';
      if (op % BOP_COUNT == BOP_OPEN) {
        /* f0..f15, sub/f0.., F0.. - the uppercase twins collide with the
         * lowercase names in a case-insensitive lookup */
        static const char *const fmt[4] = { "f%u", "sub/f%u", "F%u", "a/b/c%u.txt" };
        snprintf(name, sizeof(name), fmt[(k >> 4) & 3], k & 15);
      } else if (op % BOP_COUNT == BOP_DIR) {
        snprintf(name, sizeof(name), "d%u/", k & 7);
        is_dir = true;
      }
      if (m->open)
        build_close(zip, m);
      if (m->n >= MODEL_MAX)
        return ops;
      if (name[0]) {
        if (zf_entry_open(flags, zip, name) != 0)
          break;
      } else {
        char *raw;
        int rc;

        bytes = prog_bytes(pg, k % 64, &got);
        raw = nullterminated((const char *)bytes, got);
        rc = zf_entry_open(flags, zip, raw);
        free(raw);
        if (rc != 0)
          break;
      }
      m->open = true;
      snprintf(m->e[m->n].name, sizeof(m->e[m->n].name), "%s", name);
      m->e[m->n].is_dir = is_dir;
      m->n++;
      if (is_dir)
        build_close(zip, m);
      break;

    case BOP_WRITE:
      if (!prog_byte(pg, &n))
        break;
      if (n & 0x80) {
        if (!prog_byte(pg, &k))
          break;
        n = ((n & 0x7f) << 8) | k;
      }
      bytes = prog_bytes(pg, n, &got);
      if (zip_entry_write(zip, bytes, got) != 0) {
        if (m->open)
          m->tainted = true;
        break;
      }
      if (m->open)
        bytes_add(&m->e[m->n - 1].content, bytes, got);
      else
        m->tainted = true; /* a write with no entry open succeeded */
      break;

    case BOP_FILL: {
      unsigned char *fill;
      unsigned int c;

      if (!prog_byte(pg, &c) || !prog_byte(pg, &n) || !prog_byte(pg, &k))
        break;
      n = (n << 8) | k;
      if (m->bytes + n > MODEL_BYTES_MAX)
        break;
      m->bytes += n;
      fill = fuzz_malloc(n);
      memset(fill, (int)c, n);
      if (zip_entry_write(zip, fill, n) != 0) {
        if (m->open)
          m->tainted = true;
      } else if (m->open) {
        bytes_add(&m->e[m->n - 1].content, fill, n);
      } else {
        m->tainted = true;
      }
      free(fill);
      break;
    }

    case BOP_FWRITE: {
      char path[64];
      int fd;

      if (!prog_byte(pg, &n))
        break;
      bytes = prog_bytes(pg, n, &got);
      fd = make_memfd("fwrite", bytes, got, path, sizeof(path));
      if (fd < 0)
        break;
      if (zip_entry_fwrite(zip, path) != 0) {
        if (m->open)
          m->tainted = true;
      } else if (m->open) {
        bytes_add(&m->e[m->n - 1].content, bytes, got);
      } else {
        m->tainted = true;
      }
      close(fd);
      break;
    }

    case BOP_CLOSE:
      /* zip_entry_close() without an open entry is API misuse (#459): skip */
      build_close(zip, m);
      break;
    }
  }
  return ops;
}

/* index of the first entry named @name, case-insensitively unless @cs; -1 none */
static ssize_t model_find(const struct model *m, const char *name, bool cs) {
  for (size_t i = 0; i < m->n; i++)
    if (m->e[i].name[0] && (cs ? strcmp(m->e[i].name, name) : strcasecmp(m->e[i].name, name)) == 0)
      return (ssize_t)i;
  return -1;
}

/*
 * Check an archive opened for reading against the model, skipping the entries
 * whose bit is set in @gone (deleted). Every remaining entry must be at its
 * place in write order, with its name and its bytes. Model-checked file names
 * are then opened by name, which must find an entry stored under that name -
 * not necessarily the first: a reader with a sorted central directory
 * (zip_stream_open) binary-searches, and a duplicate name may land on any copy.
 */
static void model_verify(struct flags_t *flags, struct zip_t *zip, const struct model *m, uint64_t gone) {
  bool check = zf_oracle_ok(flags) && !m->tainted;
  ssize_t total = zip_entries_total(zip);
  size_t want = 0;
  size_t map[MODEL_MAX];  /* archive index -> model index */
  char *stored[MODEL_MAX] = {0};

  for (size_t i = 0; i < m->n; i++)
    if (!(gone >> i & 1))
      map[want++] = i;

  if (check && total != (ssize_t)want)
    ORACLE("entry count", "%zd entries read back, %zu written (%zu deleted)", total, want, m->n - want);
  if (total < 0 || (size_t)total > want)
    total = (ssize_t)want;

  for (size_t i = 0; i < (size_t)total; i++) {
    const struct model_entry *e = &m->e[map[i]];
    const char *name;

    if (zip_entry_openbyindex(zip, i) != 0) {
      if (check && !alloc_fail_fired())
        ORACLE("entry missing", "zip_entry_openbyindex(%zu) failed for a written entry", i);
      continue;
    }
    name = zip_entry_name(zip);
    if (name)
      stored[i] = nullterminated(name, strlen(name));
    if (check && e->name[0] && (!name || strcmp(name, e->name) != 0))
      ORACLE("entry name", "entry %zu is named \"%s\", \"%s\" was written", i, name ? name : "(null)", e->name);
    if (check && e->is_dir != (zip_entry_isdir(zip) == 1) && e->name[0])
      ORACLE("entry type", "entry %zu (%s) isdir=%d", i, e->name, zip_entry_isdir(zip));
    probe_entry(flags, zip, check && !e->is_dir ? &e->content : NULL);
    zip_entry_close(zip);
  }

  for (size_t i = 0; i < (size_t)total; i++) {
    const struct model_entry *e = &m->e[map[i]];
    ssize_t at;

    if (!e->name[0] || e->is_dir || !stored[i])
      continue;
    if (zf_entry_open(flags, zip, e->name) != 0) {
      if (check && !alloc_fail_fired())
        ORACLE("lookup by name", "\"%s\" (entry %zu) not found by name", e->name, i);
      continue;
    }
    at = zip_entry_index(zip);
    if (check && !alloc_fail_fired() &&
        (at < 0 || at >= total || !stored[at] ||
         (flags->case_sensitive ? strcmp(stored[at], e->name) : strcasecmp(stored[at], e->name)) != 0))
      ORACLE("lookup by name", "\"%s\" opened entry %zd, stored as \"%s\"", e->name, at,
             at >= 0 && at < total && stored[at] ? stored[at] : "(none)");
    zip_entry_close(zip);
  }

  for (size_t i = 0; i < MODEL_MAX; i++)
    free(stored[i]);
}

/* the deletion set flags_t selects, over the model's entries; 0 when none */
static uint64_t delete_set(struct flags_t *flags, const struct model *m) {
  uint64_t mask = FLAGS_AUX(flags, AUX_DELETE_MASK, 16);

  if (m->n < 64)
    mask &= (1ull << m->n) - 1;
  return mask;
}

/*
 * Delete the entries in @gone from an archive opened for deletion, by index
 * or (model-checked, unambiguous names only) by name. Returns false when the
 * deletion cannot be checked against the model.
 */
static bool model_delete(struct flags_t *flags, struct zip_t *zip, const struct model *m, uint64_t gone) {
  unsigned int mode = FLAGS_AUX(flags, AUX_DELETE_MODE, 2);
  size_t idx[MODEL_MAX];
  char *names[MODEL_MAX];
  size_t ni = 0, nn = 0;
  ssize_t rc, deleted = 0;
  bool ok = true;

  for (size_t i = 0; i < m->n; i++) {
    const struct model_entry *e = &m->e[i];

    if (!(gone >> i & 1))
      continue;
    /* by name only where the name picks out exactly this entry (lookup is
     * case-insensitive) and no raw entry could share it */
    if ((mode == 1 || (mode == 2 && (i & 1))) && e->name[0] &&
        model_find(m, e->name, false) == (ssize_t)i) {
      bool unique = true;
      for (size_t j = 0; j < m->n; j++)
        if (j != i && (!m->e[j].name[0] || strcasecmp(m->e[j].name, e->name) == 0))
          unique = false;
      if (unique) {
        names[nn++] = (char *)m->e[i].name; /* zip_entries_delete takes char *const[] */
        continue;
      }
    }
    idx[ni++] = i;
  }
  if (mode == 3 && ni > 0) {
    idx[ni] = idx[0];  /* the same index twice: deleted once */
    ni++;
    ok = false;        /* the count it reports is not specified */
  }

  if (ni) {
    rc = zip_entries_deletebyindex(zip, idx, ni);
    if (rc < 0)
      return false;
    deleted += rc;
  }
  if (nn) {
    rc = zip_entries_delete(zip, names, nn);
    if (rc < 0)
      return false;
    deleted += rc;
  }

  if (ok && zf_oracle_ok(flags) && !m->tainted && (size_t)deleted != (size_t)__builtin_popcountll(gone))
    ORACLE("delete count", "%zd entries reported deleted, %d asked for", deleted, __builtin_popcountll(gone));
  return ok;
}

/*
 * Write the program's archive into memory, read it back against the model,
 * delete entries from it ('d' mode) and read the rest back again.
 */
void test_build_stream(struct flags_t *flags, const char *data, size_t size) {
  struct model *m = NULL;
  struct program pg = { (const unsigned char *)data, size, 0 };
  struct zip_t *zip = NULL;
  char *buf = NULL;
  size_t bufsize = 0;
  void *dbuf = NULL;
  size_t dbufsize = 0;
  uint64_t gone;

  m = fuzz_malloc(sizeof(*m));
  memset(m, 0, sizeof(*m));

  zip = zf_stream_open(flags, NULL, 0, zf_wlevel(flags), zf_mode(flags, 'w'), false);
  CHECK(zip);
  build_run(flags, zip, m, &pg, SIZE_MAX);
  build_close(zip, m);
  if (zip_stream_copy(zip, (void **)&buf, &bufsize) < 0)
    m->tainted = true;
  zip_stream_close(zip);
  zip = NULL;
  CHECK(buf && bufsize);

  zip = zf_stream_open(flags, buf, bufsize, zf_rlevel(flags), zf_mode(flags, 'r'), true);
  if (!zip && zf_oracle_ok(flags) && !m->tainted && m->n)
    ORACLE("reopen", "an archive of %zu entries written with zip_stream_open cannot be read", m->n);
  CHECK(zip);
  model_verify(flags, zip, m, 0);
  zip_stream_close(zip);
  zip = NULL;

  gone = delete_set(flags, m);
  CHECK(gone);
  zip = zip_stream_open(buf, bufsize, zf_rlevel(flags), zf_mode(flags, 'd'));
  CHECK(zip);
  if (!model_delete(flags, zip, m, gone))
    m->tainted = true;
  if (zip_stream_copy(zip, &dbuf, &dbufsize) < 0)
    m->tainted = true;
  zip_stream_close(zip);
  zip = NULL;
  CHECK(dbuf && dbufsize);

  zip = zf_stream_open(flags, dbuf, dbufsize, zf_rlevel(flags), zf_mode(flags, 'r'), true);
  CHECK(zip);
  model_verify(flags, zip, m, gone);

out:
  zip_stream_close(zip);
  free(buf);
  free(dbuf);
  if (m)
    model_free(m);
  free(m);
}

/*
 * The same program through a file: the first AUX_APPEND_SPLIT ops written
 * with zip_open(..., 'w'), the rest appended with zip_open(..., 'a'); read
 * back with zip_open(..., 'r') against the model, then entries deleted with
 * zip_open(..., 'd') and the rest read back again.
 */
void test_build_file(struct flags_t *flags, const char *data, size_t size) {
  struct model *m = NULL;
  struct program pg = { (const unsigned char *)data, size, 0 };
  struct zip_t *zip = NULL;
  char path[64];
  int fd = -1;
  uint64_t gone;

  m = fuzz_malloc(sizeof(*m));
  memset(m, 0, sizeof(*m));
  fd = make_memfd("build", NULL, 0, path, sizeof(path));
  CHECK(fd >= 0);

  zip = zf_file_open(flags, path, zf_wlevel(flags), zf_mode(flags, 'w'), false);
  CHECK(zip);
  build_run(flags, zip, m, &pg, FLAGS_AUX(flags, AUX_APPEND_SPLIT, 6));
  build_close(zip, m);
  zip_close(zip);
  zip = NULL;

  if (pg.pos < pg.size) {
    zip = zf_file_open(flags, path, zf_wlevel(flags), zf_mode(flags, 'a'), false);
    if (!zip && zf_oracle_ok(flags) && !m->tainted)
      ORACLE("reopen", "zip_open(..., 'a') failed on an archive of %zu entries it wrote", m->n);
    CHECK(zip);
    build_run(flags, zip, m, &pg, SIZE_MAX);
    build_close(zip, m);
    zip_close(zip);
    zip = NULL;
  }

  zip = zf_file_open(flags, path, zf_rlevel(flags), zf_mode(flags, 'r'), true);
  CHECK(zip);
  model_verify(flags, zip, m, 0);
  zip_close(zip);
  zip = NULL;

  gone = delete_set(flags, m);
  CHECK(gone);
  zip = zip_open(path, zf_rlevel(flags), zf_mode(flags, 'd'));
  CHECK(zip);
  if (!model_delete(flags, zip, m, gone))
    m->tainted = true;
  zip_close(zip);
  zip = NULL;

  zip = zf_file_open(flags, path, zf_rlevel(flags), zf_mode(flags, 'r'), true);
  CHECK(zip);
  model_verify(flags, zip, m, gone);

out:
  zip_close(zip);
  if (fd >= 0)
    close(fd);
  if (m)
    model_free(m);
  free(m);
}

/*
 * The program's archive written into memory and extracted, by
 * zip_stream_extract: the jail must hold, and every model-checked file must
 * be on disk at its name with its bytes. Then zip_create() packs those files
 * again, by path, and zip_extract() unpacks that archive into a second jail.
 */
void test_build_extract(struct flags_t *flags, const char *data, size_t size) {
  struct model *m = NULL;
  struct program pg = { (const unsigned char *)data, size, 0 };
  struct zip_t *zip = NULL;
  char *buf = NULL;
  size_t bufsize = 0;
  struct jail j, j2;
  bool have_jail = false, have_jail2 = false;
  const char *files[MODEL_MAX];
  size_t nfiles = 0;
  char zpath[64];
  int zfd = -1;
  int rc;

  m = fuzz_malloc(sizeof(*m));
  memset(m, 0, sizeof(*m));

  /* extraction reads without a password */
  zip = zip_stream_open(NULL, 0, zf_wlevel(flags), zf_mode(flags, 'w'));
  CHECK(zip);
  build_run(flags, zip, m, &pg, SIZE_MAX);
  build_close(zip, m);
  if (zip_stream_copy(zip, (void **)&buf, &bufsize) < 0)
    m->tainted = true;
  zip_stream_close(zip);
  zip = NULL;
  CHECK(buf && bufsize && m->bytes + bufsize < EXTRACT_MAX);

  CHECK(have_jail = jail_create(&j, "bextract"));
  rc = zip_stream_extract(buf, bufsize, j.out, NULL, NULL);
  jail_check(&j);

  for (size_t i = 0; i < m->n; i++) {
    const struct model_entry *e = &m->e[i];
    char p[PATH_MAX];
    int fd;
    void *got;
    size_t gotsize = 0;

    /* the last entry of a name is what is on disk; a later raw-named entry
     * may replace it, or a path through it, too */
    if (!e->name[0] || e->is_dir)
      continue;
    {
      bool last = true;
      for (size_t k = i + 1; k < m->n; k++)
        if (!m->e[k].name[0] || strcmp(m->e[k].name, e->name) == 0)
          last = false;
      if (!last)
        continue;
    }
    snprintf(p, sizeof(p), "%s/%s", j.out, e->name);
    fd = open(p, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
      if (rc == 0 && zf_oracle_ok(flags) && !m->tainted)
        ORACLE("extracted file missing", "%s not on disk after a successful extraction", p);
      continue;
    }
    got = read_all_fd(fd, &gotsize);
    close(fd);
    if (rc == 0 && zf_oracle_ok(flags) && !m->tainted &&
        (gotsize != e->content.n || !same(got, e->content.p, gotsize)))
      ORACLE("extracted content", "%s holds %zu bytes, %zu were written", p, gotsize, e->content.n);
    free(got);
    if (nfiles < MODEL_MAX)
      files[nfiles++] = e->name;
  }

  /* zip_create() by path, from the files the first extraction left */
  {
    static char paths[MODEL_MAX][PATH_MAX];
    for (size_t i = 0; i < nfiles; i++) {
      snprintf(paths[i], sizeof(paths[i]), "%s/%s", j.out, files[i]);
      files[i] = paths[i];
    }
  }
  zfd = make_memfd("create", NULL, 0, zpath, sizeof(zpath));
  CHECK(zfd >= 0);
  CHECK(zip_create(zpath, files, nfiles) == 0);
  CHECK(have_jail2 = jail_create(&j2, "create"));
  USE(zip_extract(zpath, j2.out, NULL, NULL));
  jail_check(&j2);

out:
  zip_stream_close(zip);
  if (zfd >= 0)
    close(zfd);
  if (have_jail2)
    jail_destroy(&j2);
  if (have_jail)
    jail_destroy(&j);
  free(buf);
  if (m)
    model_free(m);
  free(m);
}

/* ── groups ────────────────────────────────────────────────────────────────── */

/* the input is a ZIP file */
void test_archive(struct flags_t *flags, const char *data, size_t size) {
  T(test_archive_read);
  T(test_archive_extract);
  T(test_archive_delete);
  T(test_archive_append);
  T(test_archive_cstream);
}

/* the input is a program for build_run() */
void test_build(struct flags_t *flags, const char *data, size_t size) {
  T(test_build_stream);
  T(test_build_file);
  T(test_build_extract);
}

/*
 * One throwaway exec per group before the fork server starts. Every
 * first-time path then belongs to no exec at all: the TC_SKIP()/G() name
 * caches, libc's lazily allocated stdio buffers, the first memfd and the
 * first directory under /dev/shm. Without it the first input of every child
 * took edges no later one did.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static void warmup_exec(void)
{
  /* an empty archive: just the end of central directory record */
  static const uint8_t archive[4 + 22] = { 0, 0, 0, 0, 'P', 'K', 5, 6 };
  /* open f1, write "hi", close, dir d0/ */
  static const uint8_t build[] = { 0, 0, 0, 0, BOP_OPEN, 1, BOP_WRITE, 2, 'h', 'i', BOP_CLOSE, BOP_DIR, 0 };

  LLVMFuzzerTestOneInput(archive, sizeof(archive));
  LLVMFuzzerTestOneInput(build, sizeof(build));
}

/*
 * Memory cap for the uninstrumented builds (fast, laf, cmplog, cov):
 * RLIMIT_AS, set here so the fork server and every child inherit it. A
 * sanitizer runtime is detected by its allocator interface; those builds are
 * capped by max_allocation_size_mb in ASAN/MSAN/LSAN_OPTIONS instead
 * (fuzzer/lib/common.sh). FUZZ_MEM_MB overrides the default; 0 disables it.
 */
#define FUZZ_MEM_MB_DEFAULT 2048
extern size_t __sanitizer_get_current_allocated_bytes(void) __attribute__((weak));

static void set_mem_limit(void) {
  if (__sanitizer_get_current_allocated_bytes)
    return;
  const char *env = getenv("FUZZ_MEM_MB");
  unsigned long mb = env ? strtoul(env, NULL, 10) : FUZZ_MEM_MB_DEFAULT;
  if (!mb)
    return;
  struct rlimit rl = { .rlim_cur = (rlim_t)mb << 20, .rlim_max = (rlim_t)mb << 20 };
  if (setrlimit(RLIMIT_AS, &rl))
    perror("setrlimit(RLIMIT_AS)");
}

/*
 * Called by libAFLDriver once, before __afl_manual_init() starts the deferred
 * fork server.
 */
int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;
  (void)argv;

  set_mem_limit();
  warmup_exec();
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size <= sizeof(uint32_t)) return 0;

  struct flags_t _flags = {0};
  struct flags_t *flags = &_flags;
  uint32_t seed;
  memcpy(&seed, data, sizeof(seed));
  setup_flags(seed, flags);
  if (verbose)
    print_flags(flags);
  data += sizeof(uint32_t);
  size -= sizeof(uint32_t);

  G(test_archive);
  G(test_build);

  if (__builtin_expect(tc_filter != NULL, 0) && !tc_filter_matched) {
    fprintf(stderr, "TC=%s does not name any test case\n", tc_filter);
    exit(1);
  }

  /*
   * Per-input leak check, in the AFL_USE_LSAN build only: afl-cc defines
   * __AFL_LEAK_CHECK() there (a recoverable LSAN pass, _exit(23) on a leak,
   * which AFL saves as a crash) and nowhere else.
   */
#ifdef __AFL_LEAK_CHECK
  __AFL_LEAK_CHECK();
#endif

  return 0;
}

#if defined REPRODUCER


#define CONCAT2(a, b) a##b
#define CONCAT(a, b) CONCAT2(a, b)


#define RR(nr,artifact_path) R(nr,artifact_path,read_artifact_raw)
#define RA(nr,artifact_path) R(nr,artifact_path,read_artifact_raw)

#define R(nr,artifact_path,read_artifact_func) \
int CONCAT(vc, nr)(void) { \
  char *data = NULL; \
  size_t n = read_artifact_func(artifact_path, &data); \
  if (n > sizeof(uint32_t) && data) { \
    struct flags_t _flags = {0}; \
    struct flags_t *flags = &_flags; \
    uint32_t seed; \
    memcpy(&seed, data, sizeof(seed)); \
    setup_flags(seed, flags); \
    char* flags_t_str = flags_to_struct_string(flags); \
    printf("RF(%d,\ntest_func,\n(&(struct flags_t)%s),\n\"", nr, flags_t_str); \
    size_t data_size = n - sizeof(uint32_t); \
    char *abuf = fuzz_malloc(data_size * 4 + 1); \
    sprintf_artifact_as_hexstr(abuf, data_size * 4 + 1, data + sizeof(uint32_t), data_size); \
    printf("%s\",\n%zu\n)\n", abuf, data_size); \
    printf("\n\n"); \
    fflush(stdout); \
    free(abuf); \
    LLVMFuzzerTestOneInput((const uint8_t *)data, n); \
    munmap(data, n); \
  } \
  return n > 0; \
}

/* runs one test case through T_RUN(): allocation failure armed as the fuzzer had it */
#define RF(nr,func,flags_,data,n) \
int CONCAT(tc, nr)(void) { \
  struct flags_t *flags = (flags_); \
  T_RUN(func, tc(flags, (const uint8_t *)(data), n, func)); \
  return 0; \
}

/* ── RA()/RF() pairs, one per reports/reportN.md (see .claude/CLAUDE.md) ───── */


int main(int argc, char **argv) {
  return fuzz_replay_main(argc, argv);
}

#endif /* REPRODUCER */
