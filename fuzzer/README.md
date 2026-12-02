# AFL++ campaign for kuba--/zip

One entry point, `./fuzz` at the repository root, drives everything: builds,
seeds, the campaign, triage and coverage. The toolkit is the libfyaml and
Cpanel-JSON-XS campaigns', carried over command for command; what is
zip-specific is the harness, described under [The harness](#the-harness).

```bash
./fuzz build                                     # every variant; ./fuzz build fast for one
FUZZ_GROUP=archive TC=test_archive ./fuzz run    # start the campaign and attach
```

## Requirements

`./fuzz deps` checks the tools - on the host and inside the backend - and
names what is missing and which commands it breaks.

**On the host, whatever the backend**:

| binary | needed by |
|---|---|
| `bash` 4.3+ | every command (`mapfile`) |
| `tmux` | `run`, `stop` |
| `lscpu` | every command: one instance per physical core |
| `awk`, `df` | `status` |
| `nice`, `ps`, GNU `xargs` | `triage-all` |
| `docker` | `FUZZ_BACKEND=docker`, `clean containers` |
| `taskset`, `pgrep`, `pkill` | `FUZZ_BACKEND=host`: core pinning, `status`, `stop` |
| `ssh`, `rsync` | `grab`; `ssh` also `status IP...` |
| `python3` (`uv run`) | `src/fuzz/gen_seeds.py` only |

**In the backend** — on `PATH` for `host`, inside
`aflplusplus/aflplusplus:stable` for `docker`:

| binary | needed by | notes |
|---|---|---|
| `afl-fuzz`, `afl-cc`, `afl-clang-fast`, `afl-clang-lto` | `run`, `build` | LTO when `afl-cc -h` reports it available |
| `afl-showmap`, `afl-cmin`, `afl-tmin`, `afl-whatsup` | `seeds`, `cmin`, `coverage --edges`, `status` | |
| `cmake` 3.15+, `make`, `clang` | `build` | `cov`, `repro` and `repro-msan` are plain clang |
| `timeout`, `llvm-symbolizer` | `triage` | |
| `cov-analysis`, `llvm-profdata`, `llvm-cov` | `coverage` | |

The harness needs Linux: `memfd_create()`, `/proc/self/fd`, `/dev/shm`.

## Commands

`./fuzz help` lists them; `./fuzz <command> -h` prints that command's
options. They are libfyaml's, unchanged in behaviour:

| | |
|---|---|
| `deps` | check the tools are installed |
| `build` | build the harness variants — see [The builds](#the-builds) |
| `seeds` | the seed corpora — see [Seed groups](#seed-groups) |
| `run` | start the campaign in tmux — see [The instance mix](#the-instance-mix) |
| `status` | dashboard and health checks: `[--loop] [--all] [IP...]` - this campaign, every campaign here (`--all`), or here plus each remote host |
| `stop` | end the campaign |
| `triage` | replay one artifact through the sanitizer builds, one log per build in `logs/` (`logs_<TC>/` with `TC` set) |
| `triage-all` | replay every crash and hang of a campaign through `triage` |
| `grab` | move the crashes and hangs of remote campaigns here: `-o DIR IP...` |
| `cmin` | minimize the campaign queue for the next run |
| `coverage` | coverage report, or `--edges` for the AFL-only metric |
| `clean` | remove builds, logs, state, crashes or containers |

## Environment

| | |
|---|---|
| `FUZZ_BACKEND` | `auto` (default), `docker`, `host` |
| `FUZZ_GROUP` | seeds to start from, `fuzzer/seeds/<group>` (`archive`, `build`), and the campaign's name. Unset: one empty seed, campaign `all` |
| `TC` | restrict every instance to one group function (`test_archive`, `test_build`) or one test case (`test_archive_extract`, ...). Unset: every test case |
| `JOBS` | instances (default: one per physical core) |
| `FUZZ_PLAN` | `auto` (default: the smallest of `8`/`16`/`32` with at least `JOBS` lanes), a plan name, or a path |
| `FUZZ_CORE_OFFSET` | `run`: skip the first n physical cores, so lane i is pinned to physical core n+i (default 0) |
| `FUZZ_DIR` | campaign state root (default `../fuzz/zip`) |
| `FUZZ_CC_MODE` | `lto` or `fast`, forcing afl-cc's instrumentation mode |
| `FUZZ_MAX_LEN` | `-G`, max input length (default 16384) |
| `FUZZ_MEM_MB` | per-allocation cap for sanitizer lanes, address-space cap for the others (default 2048) |
| `FUZZ_CMIN_THREADS` | `afl-cmin -T` for `seeds` and `cmin` (default `all`) |
| `FUZZ_BUILD_JOBS` | parallel compile jobs of `build` (default `nproc`) |
| `VERBOSE` | harness: print the decoded flags, each test case, its timing and whether an allocation failure fired |

## Layout

```
fuzz            the entry point: ./fuzz <command> [options]
fuzzer/
├── seeds/         the seed corpora, one directory per group (checked in)
├── plans/         instance plans: 8/16/32.plan
├── docs/flags/    every flags_t field and aux range
├── build/         every build variant (generated)
└── lib/           one file per command, common.sh sourced first
src/fuzz/
├── main.c             test cases, groups, the build-program interpreter and its model, RA()/RF() section
├── fuzz_flags.h       struct flags_t and the 4-byte seed -> flags expansion
├── fuzz_utils.h       T()/T2()/G(), TC selection, memfd and jail helpers, ORACLE(), fuzz2's main()
├── fuzz_alloc_fail.h  allocation failure injection (--wrap=malloc,calloc,realloc)
├── zip.dict           afl-fuzz -x dictionary
├── gen_seeds.py       generates fuzzer/seeds/{archive,build}
└── CMakeLists.txt     the fuzz / fuzz2 / fuzz_cov targets, src/zip.c compiled into each
```

Campaign state lives outside the repo: `../fuzz/zip/{state/<group or all>,logs,logs_<TC>,cov}`.

Upstream's `fuzz/` (its OSS-Fuzz harnesses, `fuzz_entry.c`/`fuzz_stream.c`)
is deleted in this checkout - the entry point took its name - so the
repository's `ZIP_BUILD_FUZZ` option must stay OFF. The repository's
`CMakeLists.txt` is not used by this campaign.

## The harness

* **The library is compiled in, unpatched.** `src/fuzz/CMakeLists.txt` is
  configured on its own and compiles `src/zip.c` (miniz is a header in it)
  into every harness with the harness's flags: the library is instrumented and
  sanitized like the harness, and the upstream build is untouched. One
  compile option is added for `zip.c`, `-include unistd.h`: it calls
  `symlink`/`unlink`/`ftruncate` undeclared on Linux (upstream builds with
  `-Wno-implicit-function-declaration`).
* **No disk.** File-shaped APIs (`zip_open`, `zip_entry_fwrite`/`fread`,
  `zip_create`, `zip_extract`) get `memfd_create()` files addressed as
  `/proc/self/fd/<n>`. Extraction needs a directory tree; it goes into a
  per-call directory under `/dev/shm`, removed afterwards.
* **Persistent mode is libAFLDriver's.** `LLVMFuzzerInitialize()` caps memory
  and runs one warm-up exec per group before the fork server starts.
* **Oracles.** Besides the sanitizers, the harness aborts with
  `==ERROR: zip-fuzz oracle: ...` / `SUMMARY: oracle: <kind> in <function>`
  when a property the library promises does not hold:
  * the read APIs agree: `zip_entry_read`, `zip_entry_noallocread`,
    `zip_entry_noallocreadwithoffset`, `zip_entry_extract` and
    `zip_entry_fread` must hand back the same bytes whenever two succeed;
  * **extraction stays in its directory** (`jail_check()`, `fuzz_utils.h`):
    after `zip_extract`/`zip_stream_extract` into `<jail>/out`, the jail holds
    only `out/` and an untouched sentinel file, nothing under `out/` has a
    setuid/setgid/sticky bit, and every symlink resolves inside `out/` - both
    lexically and, when its target exists, by `realpath()`;
  * the build group's **round trip**: what was written is what comes back -
    entry count, order, names, directory flags and bytes - after writing,
    after reopening for append, after deleting entries (by index and by name),
    and on disk after extraction.

  Round-trip oracles are off when the flags make the result unspecified: an
  allocation failure fired, the reader got the wrong password, or `level`
  carries miniz flag bits.

### The flag seed

Bytes 0..3 of every input are the seed; `setup_flags()` expands it through
`srand()`/`rand()` into `struct flags_t`:

| field | what it sets |
|---|---|
| `level` | the writers' compression level: 0-10 and -1, 1 in 8 any (mostly invalid: 11, 255, -100, INT_MAX) |
| `level_flags` | 1 in 16: miniz `MZ_ZIP_FLAG_*` bits or'ed into every level (zip.c passes them through; undocumented) |
| `no_zip64` | 1 in 4: every mode is the "no ZIP64" variant, `mode - 64` |
| `use_password`, `password` | 1 in 4: the `*_with_password()` family (ZipCrypto), 0-23 byte password, sometimes binary |
| `wrong_password` | 1 in 4 of those: readers get the password with a byte changed |
| `case_sensitive` | `zip_entry_opencasesensitive` instead of `zip_entry_open` |
| `alloc_fail_nth` | 1 in 8: the nth (1-128) malloc/calloc/realloc of each test case returns NULL |
| `aux` | the rest, by bit range: read offset and buffer size, deletion set and mode, append split, extract callback, walk order, junk before a cstream archive |

Every field, its distribution and why it is there: [docs/flags/](docs/flags/README.md).

### Seed groups

| group | group function (`TC=`) | test cases | input |
|---|---|---|---|
| `archive` | `test_archive` | `test_archive_read` (every entry by index and by name, every accessor), `test_archive_extract` (`zip_stream_extract`, then `zip_extract` over it, jail-checked), `test_archive_delete` (`'d'` stream mode), `test_archive_append` (file `'a'`, then `'r'`, then `'d'`), `test_archive_cstream` (`zip_cstream_open` behind junk, `zip_entry_fread`) | a ZIP file |
| `build` | `test_build` | `test_build_stream` (memory: write, read back, delete, read back), `test_build_file` (file: `'w'`, `'a'`, `'r'`, `'d'`, `'r'`), `test_build_extract` (`zip_stream_extract`, then `zip_create` + `zip_extract`) | a build program |

The **build program** (`build_run()` in `main.c`): one op per byte
(`byte % BOP_COUNT`), then its operands - open an entry with a model-checked
name (`f<n>`, `sub/f<n>`, `F<n>`, `a/b/c<n>.txt`) or a raw one, write bytes,
write a run of one byte, `zip_entry_fwrite` a file, close, add a directory.
The model records every entry in write order; an archive is *tainted* (no
round-trip oracle) once a call the model depends on fails.

Seeds, checked in under `fuzzer/seeds/<group>/`, generated by
`src/fuzz/gen_seeds.py`:

| group | material |
|---|---|
| `archive` | stored/deflated/empty entries, directories (also DOS-attribute ones without a slash), unicode, comments, ZIP64, data descriptors, duplicate names, setuid/sticky/zero modes, traversal names (`../`, absolute, backslash, `.`-only), symlinks inside / escaping / chained / overwritten by a file / used as a directory, a central directory that lies about its count and offset, extra fields, long names, 64 entries, compressible data, a self-extractor prefix, ZipCrypto (`zip -P`, when installed) |
| `build` | one program per op and per interesting sequence: case twins, duplicates, raw traversal names, an entry left open, a write with no entry, two opens, 32 entries, 64 KB of fill (`MODEL_BYTES_MAX`) |

```bash
uv run --no-project python -I src/fuzz/gen_seeds.py   # regenerate (all-zero flag prefix)
./fuzz build fast && ./fuzz seeds --cmin          # then minimize
./fuzz seeds --import ~/more-zips --group archive    # adds three flag prefixes per file
```

Feeding one input to both groups costs stability, so run a group with its own
`TC`:

```bash
FUZZ_GROUP=archive TC=test_archive ./fuzz run
FUZZ_GROUP=build   TC=test_build   ./fuzz run
```

### What is not carried over, and why

* **libfyaml's deterministic heap** (`fuzz_heap.h`): libfyaml hashes raw
  pointers; zip does not.
* **The SV leak check and embedded perl** of Cpanel-JSON-XS.
* **Allocation failure injection is the lean version**: malloc, calloc and
  realloc only - what zip.c and miniz call. libc's internal allocations
  (`fopen`, `opendir`) are not reached.

## The builds

| build | flags | used for |
|---|---|---|
| `fast` | plain afl-cc | every throughput lane; catches SEGV/abort and oracles |
| `asan` | `AFL_USE_ASAN=1 AFL_USE_UBSAN=1` | the full-check lanes |
| `cmplog` | `AFL_LLVM_CMPLOG=1` | `afl-fuzz -c` |
| `msan` | `AFL_USE_MSAN=1` | triage; the plans get MSAN from `sand-msan` |
| `lsan` | `AFL_USE_LSAN=1` | per-input leaks via `__AFL_LEAK_CHECK()` |
| `laf` | `AFL_LLVM_LAF_ALL=1` | laf-intel lanes |
| `sand-asan` | `AFL_USE_ASAN=1 AFL_USE_UBSAN=1 AFL_LLVM_ONLY_FSRV=1` | SAND oracle for `afl-fuzz -w` |
| `sand-msan` | `AFL_USE_MSAN=1 AFL_LLVM_ONLY_FSRV=1` | SAND MSAN oracle |
| `cov` | `-fprofile-instr-generate`, plain clang | `fuzz_cov` for `./fuzz coverage` |
| `repro` | `-O0`, asan+ubsan, plain clang | `fuzz2`: the `RA()`/`RF()` reproducer |
| `repro-msan` | `-O0`, msan, plain clang | `fuzz2` for MSAN-only findings |

zip has no dependencies, so every variant - MSAN ones included - instruments
everything it runs except libc.

## The instance mix

The plans (`plans/8.plan`, `16.plan`, `32.plan`) are libfyaml's, unchanged:
`main` + full ASAN lanes + CMPLOG + laf + diverse native lanes with SAND
oracles, `lsan` from 16 lanes up. `FUZZ_PLAN=auto` takes the smallest plan
with at least `JOBS` lanes and runs its first `JOBS` lanes, so `JOBS=2` is
`main` + `asan`. `-a FMT` is `binary` for both groups.

Two campaigns on one host: give each a disjoint block of physical cores with
`JOBS` and `FUZZ_CORE_OFFSET`:

```sh
FUZZ_GROUP=archive TC=test_archive JOBS=8                     ./fuzz run
FUZZ_GROUP=build   TC=test_build   JOBS=8 FUZZ_CORE_OFFSET=8  ./fuzz run
```

## Notes / gotchas

* **Seed shape.** Bytes 0..3 are the flag seed; a seed must be ≥ 5 bytes.
* **`afl-cmin` needs `@@`**: under showmap the AFLDriver target ignores the
  shared-memory input.
* **The build group is slow by design**: every input writes an archive and
  reads it back several ways, three times over (stream, file, extraction) -
  a few hundred execs/s per core against the archive group's ~2k. Fill data
  is capped at 64 KB per program (`MODEL_BYTES_MAX`); compression of more
  dominated the exec time.
* **Extraction is capped** at 8 MB of declared uncompressed size
  (`EXTRACT_MAX`): it goes to tmpfs, and a 16 KB deflate bomb would fill it.
  Readers are not capped.
* **`/dev/shm` must be writable**; otherwise `$TMPDIR` or `/tmp` is used. A
  killed lane can leave a `zipfuzz-<pid>-*` directory behind; it is removed
  when the same pid reuses the name, or by hand.
* **Duplicate names and lookup.** `zip_stream_open` readers sort the central
  directory and binary-search names, so a name stored twice may resolve to
  either copy; the oracle accepts any entry stored under the looked-up name.
* **Suspect the harness first.** An oracle finding counts only if a sane
  program using the public API reaches it; `level_flags` findings use
  undocumented behaviour and rank below the rest.
* **Crash inputs are never minimized**, as with libfyaml.
