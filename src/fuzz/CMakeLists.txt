# kuba--/zip fuzzing harness.
#
# Configured by fuzzer/lib/build.sh, one build tree per variant under
# fuzzer/build/<variant>/, with this directory as the source dir:
#
#   cmake <repo>/src/fuzz && cmake --build . --target fuzz
#
# It does not go through the repository's CMakeLists.txt (upstream's, left
# as it is): src/zip.c - miniz included, it is a single translation unit - is
# compiled straight into each harness, with the harness's own flags, so the
# library is instrumented and sanitized exactly like the harness.
#
# ── what gets built ───────────────────────────────────────────────────────────
#   fuzz      the campaign binary. MUST be built with an afl-* compiler, which
#             is what -fsanitize=fuzzer on the link line means here: afl-cc
#             swaps it for its own libAFLDriver.a. EXCLUDE_FROM_ALL, so only an
#             explicit `--target fuzz` builds it - a plain-clang build of
#             everything would link the real libFuzzer runtime behind that same
#             flag.
#   fuzz2     the RR/RF reproducer, plain compiler, asan+ubsan - or msan with
#             -DFUZZ_REPRO_SANITIZER=memory
#   fuzz_cov  coverage, plain compiler, no sanitizers
#
# fuzz2 and fuzz_cov are built -DREPRODUCER: neither has a fuzzing engine to
# supply main(), and they share the one in fuzz_utils.h - argv takes input
# files or a vc<n>/tc<n> test case name.
#
# On the AFL path this file adds no instrumentation flags of its own - not the
# engine's, not the sanitizers'. Both come from the environment
# (AFL_USE_ASAN=1, AFL_LLVM_CMPLOG=1, ...), which fuzzer/lib/build.sh sets.

cmake_minimum_required(VERSION 3.15)
project(zip_fuzz C)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()

get_filename_component(REPO_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
set(ZIP_SRC ${REPO_DIR}/src/zip.c)

# zip.c includes <unistd.h> under `#if ZIP_HAVE_SYMLINK` before zip.h has
# defined ZIP_HAVE_SYMLINK, so on Linux symlink/unlink/ftruncate are called
# undeclared - upstream builds with -Wno-implicit-function-declaration, and an
# implicit int ftruncate(int, int) truncates an off_t. Force-include the header
# instead: real prototypes, no upstream change.
set_source_files_properties(${ZIP_SRC} PROPERTIES COMPILE_OPTIONS "-include;unistd.h")

# _GNU_SOURCE (memfd_create, fmemopen) for the harness on the command line, not
# in main.c: the lsan variant's afl-cc force-includes a header ahead of the
# source file. Not for zip.c - it turns on miniz's stat64 path, which zip.c's
# own `struct stat` calls do not match.
set_source_files_properties(${CMAKE_CURRENT_SOURCE_DIR}/main.c PROPERTIES COMPILE_DEFINITIONS _GNU_SOURCE)

# fuzz2's sanitizer. ASAN and MSAN cannot share a binary, so the MSAN
# reproducer is its own build tree (fuzzer/lib/build.sh's repro-msan).
set(FUZZ_REPRO_SANITIZER "address" CACHE STRING
    "fuzz2 sanitizer: address (asan+ubsan) or memory (msan)")
set_property(CACHE FUZZ_REPRO_SANITIZER PROPERTY STRINGS address memory)
if(FUZZ_REPRO_SANITIZER STREQUAL "address")
    set(FUZZ_SANITIZER_OPTIONS -fsanitize=address,undefined -fno-sanitize-recover=all)
elseif(FUZZ_REPRO_SANITIZER STREQUAL "memory")
    set(FUZZ_SANITIZER_OPTIONS -fsanitize=memory -fsanitize-memory-track-origins=2)
else()
    message(FATAL_ERROR "FUZZ_REPRO_SANITIZER must be address or memory, not '${FUZZ_REPRO_SANITIZER}'")
endif()

set(FUZZ_BASE_OPTIONS -g -O2 -fno-omit-frame-pointer)

# Allocation failure injection (fuzz_alloc_fail.h): every malloc/calloc/realloc
# reference in a statically linked object - zip.c and the harness - goes
# through __wrap_*, which fails the one flags_t.alloc_fail_nth names.
set(FUZZ_ALLOC_WRAP_LINK_OPTIONS
    -Wl,--wrap=malloc
    -Wl,--wrap=calloc
    -Wl,--wrap=realloc
)

# fuzz_add_harness(<name> [OPTIONS ...] [LINK_OPTIONS ...] [DEFINITIONS ...])
function(fuzz_add_harness name)
    cmake_parse_arguments(A "" "" "OPTIONS;LINK_OPTIONS;DEFINITIONS" ${ARGN})

    add_executable(${name} ${CMAKE_CURRENT_SOURCE_DIR}/main.c ${ZIP_SRC})
    set_target_properties(${name} PROPERTIES
        C_STANDARD 11
        C_EXTENSIONS ON
    )
    target_include_directories(${name} PRIVATE
        ${REPO_DIR}/src
        ${CMAKE_CURRENT_SOURCE_DIR}
    )
    target_compile_options(${name} PRIVATE ${A_OPTIONS})
    target_compile_definitions(${name} PRIVATE ${A_DEFINITIONS})
    target_link_options(${name} PRIVATE ${A_LINK_OPTIONS} ${FUZZ_ALLOC_WRAP_LINK_OPTIONS} -rdynamic)
    target_link_libraries(${name} PRIVATE ${CMAKE_DL_LIBS})
endfunction()

# ── fuzz ──────────────────────────────────────────────────────────────────────
fuzz_add_harness(fuzz
    OPTIONS      ${FUZZ_BASE_OPTIONS}
    LINK_OPTIONS -fsanitize=fuzzer
)
set_target_properties(fuzz PROPERTIES EXCLUDE_FROM_ALL TRUE)

# ── fuzz2 ─────────────────────────────────────────────────────────────────────
fuzz_add_harness(fuzz2
    OPTIONS      ${FUZZ_BASE_OPTIONS} ${FUZZ_SANITIZER_OPTIONS} -O0
    LINK_OPTIONS ${FUZZ_SANITIZER_OPTIONS}
    DEFINITIONS  REPRODUCER
)

# ── fuzz_cov ──────────────────────────────────────────────────────────────────
# No fuzzing engine and no sanitizers: -DREPRODUCER brings in the shared entry
# point, so this runs the corpus files given on the command line and coverage
# works whether or not an AFL toolchain is installed.
set(COV_C_FLAGS -fprofile-instr-generate -fcoverage-mapping)
fuzz_add_harness(fuzz_cov
    OPTIONS      ${FUZZ_BASE_OPTIONS} ${COV_C_FLAGS}
    LINK_OPTIONS ${COV_C_FLAGS}
    DEFINITIONS  REPRODUCER
)
