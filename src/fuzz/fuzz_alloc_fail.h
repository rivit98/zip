/*
 * Allocation failure injection.
 *
 * Every harness is linked with -Wl,--wrap=malloc,--wrap=calloc,--wrap=realloc
 * (src/fuzz/CMakeLists.txt), so every reference to them in a statically
 * linked object - zip.c (miniz's MZ_MALLOC/MZ_REALLOC are malloc/realloc), the
 * harness, libAFLDriver - goes through __wrap_*. While a test case runs with
 * flags_t.alloc_fail_nth = n, the n-th counted allocation returns NULL; the
 * counter is armed by T_RUN() / RF() and disarmed after the call, so the
 * driver's own allocations between execs are never counted.
 *
 * libc's internal allocations (fopen's FILE, opendir's DIR) are in a shared
 * object and not wrapped - zip.c's own error paths are what this reaches.
 *
 * The harness's own helpers allocate with fuzz_malloc()/fuzz_realloc(), which
 * go straight to __real_*: a NULL there would only abort the harness.
 *
 * A test case whose round-trip oracle sees an allocation failure must not
 * assert on the result - alloc_fail_fired() says whether one happened.
 */

#ifndef FUZZ_ALLOC_FAIL_H
#define FUZZ_ALLOC_FAIL_H

#include <stddef.h>
#include <stdbool.h>
#include <stdlib.h>

void *__real_malloc(size_t size);
void *__real_calloc(size_t nmemb, size_t size);
void *__real_realloc(void *ptr, size_t size);

/* 0 = disarmed; otherwise counts down, and the call that reaches 0 fails */
static unsigned long alloc_fail_countdown;
static bool alloc_fail_hit;

static inline bool alloc_fail_now(void) {
  if (__builtin_expect(alloc_fail_countdown == 0, 1))
    return false;
  if (--alloc_fail_countdown != 0)
    return false;
  alloc_fail_hit = true;
  return true;
}

/* the wrappers have external linkage: the linker resolves --wrap to them */
void *__wrap_malloc(size_t size) {
  if (alloc_fail_now())
    return NULL;
  return __real_malloc(size);
}

void *__wrap_calloc(size_t nmemb, size_t size) {
  if (alloc_fail_now())
    return NULL;
  return __real_calloc(nmemb, size);
}

void *__wrap_realloc(void *ptr, size_t size) {
  if (alloc_fail_now())
    return NULL;
  return __real_realloc(ptr, size);
}

static void alloc_fail_arm(unsigned int nth) {
  alloc_fail_countdown = nth;
  alloc_fail_hit = false;
}

static void alloc_fail_disarm(void) {
  alloc_fail_countdown = 0;
}

static bool alloc_fail_fired(void) {
  return alloc_fail_hit;
}

static void *fuzz_malloc(size_t size) {
  void *p = __real_malloc(size ? size : 1);
  if (!p)
    abort();
  return p;
}

static void *fuzz_realloc(void *ptr, size_t size) {
  void *p = __real_realloc(ptr, size ? size : 1);
  if (!p)
    abort();
  return p;
}

#endif /* FUZZ_ALLOC_FAIL_H */
