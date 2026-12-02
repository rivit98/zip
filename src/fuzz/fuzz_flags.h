/*
 * struct flags_t and everything needed to derive one from a fuzzer-supplied
 * seed (setup_flags()), and to print one back out as a C initializer for
 * crash reproducers (flags_to_struct_string()).
 *
 * The first 4 bytes of every input are the seed; the rest is the test cases'
 * input. A seed is expanded through srand()/rand(), so one flipped bit gives
 * an entirely different configuration - the flags are a search dimension of
 * their own, not something the mutator edits field by field.
 *
 * fuzzer/docs/flags/README.md describes every field and aux range.
 */

#ifndef FUZZ_FLAGS_H
#define FUZZ_FLAGS_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdarg.h>
#include <inttypes.h>

// https://stackoverflow.com/questions/33010010/how-to-generate-random-64-bit-unsigned-integer-in-c
#define IMAX_BITS(m) ((m)/((m)%255+1) / 255%255*8 + 7-86/((m)%255+12))
#define RAND_MAX_WIDTH IMAX_BITS(RAND_MAX)
_Static_assert((RAND_MAX & (RAND_MAX + 1u)) == 0, "RAND_MAX not a Mersenne number");

static uint64_t rand64(void) {
  uint64_t r = 0;
  for (int i = 0; i < 64; i += RAND_MAX_WIDTH) {
    r <<= RAND_MAX_WIDTH;
    r ^= (unsigned) rand();
  }
  return r;
}

static bool verbose = false;

static const char *tc_filter = NULL;
static bool tc_filter_matched = false;

#define array_elements(x) (sizeof(x) / sizeof(x[0]))

/*
 * Compression levels handed to every *_open(..., level, ...) that writes.
 * 0-10 are what miniz accepts (MZ_UBER_COMPRESSION is 10); -1 is "default"
 * in zlib terms; the rest are out of range and must be refused with
 * ZIP_EINVLVL, never crash.
 */
static const int zf_levels[] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, -1, 11, 0xff, -100, 0x7fffffff };
#define ZF_LEVELS_VALID 11 /* the first 11 entries */

/*
 * zip.c keeps `level` whole and passes everything above its low nibble to
 * miniz as MZ_ZIP_FLAG_* bits (zip.c: `zip->level | MZ_ZIP_FLAG_...` for the
 * readers, `zip->level & MZ_ZIP_FLAG_COMPRESSED_DATA` in zip_entry_close).
 * zip.h documents only 0-9, so a finding that needs one of these is lower
 * priority - and the round-trip oracles are off when any is set.
 */
static const unsigned int zf_level_flags[] = {
  0x0100, /* MZ_ZIP_FLAG_CASE_SENSITIVE */
  0x0200, /* MZ_ZIP_FLAG_IGNORE_PATH */
  0x0400, /* MZ_ZIP_FLAG_COMPRESSED_DATA */
  0x0800, /* MZ_ZIP_FLAG_DO_NOT_SORT_CENTRAL_DIRECTORY */
  0x1000, /* MZ_ZIP_FLAG_VALIDATE_LOCATE_FILE_FLAG */
  0x2000, /* MZ_ZIP_FLAG_VALIDATE_HEADERS_ONLY */
  0x10000, /* MZ_ZIP_FLAG_ASCII_FILENAME */
};

struct flags_t {
  int level;                /* compression level for every writer */
  bool use_password;        /* the *_with_password() family, ZipCrypto */
  bool wrong_password;      /* a reader gets the password with one byte changed */
  bool case_sensitive;      /* zip_entry_opencasesensitive instead of zip_entry_open */
  bool no_zip64;            /* open modes as mode - 64 ('w' - 64, ...): the "no ZIP64" variants */
  unsigned int level_flags; /* MZ_ZIP_FLAG_* bits or'ed into every level, readers' too */
  unsigned int alloc_fail_nth; /* 0 = off, else the nth counted allocation fails (fuzz_alloc_fail.h) */
  char password[24];        /* NUL terminated; may be empty */
  /* Raw bits for the choices that have no field of their own; each consumer takes its own range (FLAGS_AUX()). */
  uint64_t aux;
};

/* the consumers' bit ranges in flags_t.aux - append, never move one */
#define AUX_READ_OFFSET      0  /* 8: zip_entry_noallocreadwithoffset offset */
#define AUX_READ_BUFSZ       8  /* 3: index into zf_bufsizes, noallocread buffer */
#define AUX_DELETE_MASK     11  /* 16: bit i: delete entry i */
#define AUX_DELETE_MODE     27  /* 2: 0 by index, 1 by name, 2 both, 3 by index with duplicates */
#define AUX_APPEND_SPLIT    29  /* 6: test_build_file: ops before the archive is reopened in 'a' */
#define AUX_EXTRACT_CB      35  /* 2: 0 no callback, 1 count, 2 stop after the first entry, 3 stop at once */
#define AUX_WALK_ORDER      37  /* 1: walk entries back to front */
#define AUX_REOPEN_BYNAME   38  /* 1: re-open every walked entry by its own name */
#define AUX_CSTREAM_SEEK    39  /* 4: bytes of junk before the archive in the cstream test */

/* bits [shift, shift + width) of flags_t.aux */
#define FLAGS_AUX(flags, shift, width) \
  ((unsigned int)(((flags)->aux >> (shift)) & ((1ull << (width)) - 1)))

#define FLAGS_ALLOC_FAIL_NTH(flags) ((flags)->alloc_fail_nth)

/* noallocread buffer sizes; 0 is a valid (and interesting) request */
static const size_t zf_bufsizes[] = { 0, 1, 7, 64, 511, 4096, 65536, 1 << 20 };

static void setup_flags(uint32_t seed, struct flags_t *flags) {
  uint64_t r;

  srand(seed);
  r = rand64();

  /* 7 in 8 a valid level, else any (mostly invalid) one */
  if ((r & 7) != 0)
    flags->level = zf_levels[(r >> 3) % ZF_LEVELS_VALID];
  else
    flags->level = zf_levels[(r >> 3) % array_elements(zf_levels)];
  r >>= 16;

  /* 1 in 4 encrypts; 1 in 4 of those then reads with a wrong password */
  flags->use_password = (r & 3) == 0;
  r >>= 2;
  flags->wrong_password = flags->use_password && (r & 3) == 0;
  r >>= 2;
  flags->case_sensitive = (r & 1) != 0;
  r >>= 1;
  flags->no_zip64 = (r & 3) == 0;
  r >>= 2;
  /* 1 in 16 sets one or two miniz flags */
  if ((r & 15) == 0) {
    flags->level_flags = zf_level_flags[(r >> 4) % array_elements(zf_level_flags)];
    if ((r >> 8) & 1)
      flags->level_flags |= zf_level_flags[(r >> 9) % array_elements(zf_level_flags)];
  }
  r >>= 12;

  /* passwords: mostly printable, sometimes any non-NUL byte */
  {
    uint64_t p = rand64();
    size_t len = (size_t)(p % sizeof(flags->password));
    bool binary = ((p >> 8) & 7) == 0;
    for (size_t i = 0; i < len; i++) {
      uint64_t c = rand64();
      flags->password[i] = binary ? (char)(1 + c % 255) : (char)(' ' + c % 95);
    }
    flags->password[len] = '\0';
  }

  /* 1 in 8 inputs runs with one allocation failing */
  r = rand64();
  flags->alloc_fail_nth = (r & 7) == 0 ? 1 + (unsigned int)((r >> 3) % 128) : 0;

  /*
   * Drawn last on purpose. Every rand64() here consumes from one srand(seed)
   * stream, so inserting a draw anywhere above would shift every field after
   * it and silently re-derive a different flag set for every artifact already
   * on disk - the RR() reproducers included. Append new draws after this one.
   */
  flags->aux = rand64();
}

/* ── printing ──────────────────────────────────────────────────────────────── */

static void append_fmt(char **p, size_t *left, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static void append_fmt(char **p, size_t *left, const char *fmt, ...) {
  va_list ap;
  int n;

  if (*left == 0)
    return;
  va_start(ap, fmt);
  n = vsnprintf(*p, *left, fmt, ap);
  va_end(ap);
  if (n < 0)
    return;
  if ((size_t)n >= *left)
    n = (int)*left - 1;
  *p += n;
  *left -= (size_t)n;
}

static void append_cstr(char **p, size_t *left, const char *s) {
  append_fmt(p, left, "\"");
  for (; *s; s++) {
    unsigned char c = (unsigned char)*s;
    if (c == '"' || c == '\\')
      append_fmt(p, left, "\\%c", c);
    else if (c >= 0x20 && c < 0x7f)
      append_fmt(p, left, "%c", c);
    else
      append_fmt(p, left, "\\x%02x\"\"", c); /* "" ends the hex escape */
  }
  append_fmt(p, left, "\"");
}

static void print_flags(const struct flags_t *flags) {
  char pw[256], *p = pw;
  size_t left = sizeof(pw);

  append_cstr(&p, &left, flags->password);
  fprintf(stderr, "level: %d  use_password: %d  wrong_password: %d  case_sensitive: %d"
          "  no_zip64: %d  level_flags: 0x%x\n",
          flags->level, flags->use_password, flags->wrong_password, flags->case_sensitive,
          flags->no_zip64, flags->level_flags);
  fprintf(stderr, "password: %s  alloc_fail_nth: %u\n", pw, flags->alloc_fail_nth);
  fprintf(stderr, "aux: 0x%" PRIx64 "\n", flags->aux);
}

/* A C initializer for the RF() reproducer; static buffer, valid until the next call. */
static char *flags_to_struct_string(const struct flags_t *flags) {
  static char buf[1024];
  char *p = buf;
  size_t left = sizeof(buf);

  append_fmt(&p, &left, "{ .level = %d, .use_password = %d, .wrong_password = %d,"
             " .case_sensitive = %d, .no_zip64 = %d, .level_flags = 0x%x,"
             " .alloc_fail_nth = %u, .password = ",
             flags->level, flags->use_password, flags->wrong_password,
             flags->case_sensitive, flags->no_zip64, flags->level_flags,
             flags->alloc_fail_nth);
  append_cstr(&p, &left, flags->password);
  append_fmt(&p, &left, ", .aux = 0x%" PRIx64 "ull }", flags->aux);
  return buf;
}

#endif /* FUZZ_FLAGS_H */
