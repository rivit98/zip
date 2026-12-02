# Standalone program and report

## 7. The standalone program

Start from the failing test case, not from scratch. Work in the scratchpad.
The reproducer is a **modification of the original `test_*` function**: copy it
and cut it down until only the calls the crash needs remain. Do not read the
library to decide what to keep; remove a call, rebuild, and keep the removal if
the `SUMMARY` line (or, for an oracle, the wrong result) is unchanged.

1. **Copy** the test case function from `src/fuzz/main.c`, plus the static
   helpers it calls, into `main()` of `repro.c`.
2. **Inline the harness away.** Every `flags->x` becomes the literal value
   from the `RF()`: `zf_mode()` becomes the mode character (`'a'`, or
   `'a' - 64` with `.no_zip64`), `zf_wlevel()`/`zf_rlevel()` the level,
   `zf_stream_open()`/`zf_file_open()` the one `zip_*open*` call they make,
   `zf_entry_open()` `zip_entry_open` or `zip_entry_opencasesensitive`.
   `CHECK(c)` becomes `if (!(c)) return 1;`. `USE(x)` becomes a plain call.
   The data becomes declarations from the helper:
   ```
   uv run --no-project python -I .claude/skills/triage-crash/scripts/rf_data.py src/fuzz/main.c <n>
   ```
   - **archive group**: the data is a ZIP file. `--write repro.zip` saves it;
     the standalone may read it with `zip_open("repro.zip", ...)`, but a C
     array plus `zip_stream_open()` keeps the report to one file - prefer
     that when the test case used a stream.
   - **build group**: `--build` prints the program as ops. Replace the
     `build_run()` interpreter by the zip calls those ops made, in order -
     usually a handful of `zip_entry_open`/`write`/`close` lines.
   - memfd paths (`make_memfd()`) become a plain file name such as
     `"repro.zip"`; `/dev/shm` jails become `mkdir("out", 0700)`.
3. **Make an oracle finding visible.** The harness's `ORACLE()` is gone, so
   the standalone prints what is wrong: the two lengths/bytes that differ, or
   `ls -la` / `readlink` of the file that escaped. Exit 1 when the bad
   condition holds.
4. **Minimize a little, the code only.** Drop one call or set one flag to 0,
   rebuild, rerun; keep the change only if the result is unchanged. Never
   change the input bytes: minimizers drift to other bugs.
5. **Allocation failure** (`alloc_fail_nth` mattered, SKILL.md §6): link with
   `-Wl,--wrap=malloc` (and `calloc`/`realloc` as needed) and fail one counted
   call around the API call that crashes. Scan the count (a loop over a
   `fail_at` from `argv[1]`) for one that reproduces, then hard-code it:
   ```c
   void *__real_malloc(size_t size);
   static long fail_at = -1;   /* armed: the fail_at-th malloc() fails */

   void *__wrap_malloc(size_t size)
   {
   	if (fail_at > 0 && --fail_at == 0)
   		return NULL;
   	return __real_malloc(size);
   }
   ```

Public API only in the result: `#include "zip.h"`, no harness headers, no
`flags_t`.

Build it the way the report says (below), from this checkout's `src/`:

```
L=<repo root>
clang -g -O0 -fsanitize=address,undefined -fno-omit-frame-pointer \
      -include unistd.h -I $L/src -o repro repro.c $L/src/zip.c
clang -g -O0 -fsanitize=memory -fsanitize-memory-track-origins=2 -fno-omit-frame-pointer \
      -include unistd.h -I $L/src -o repro repro.c $L/src/zip.c
```

zip is one translation unit, so compiling `zip.c` next to the reproducer is
the library build - no cmake needed, and the library is sanitized too.
`-include unistd.h`: zip.c calls `symlink`/`unlink`/`ftruncate` undeclared
on Linux (upstream builds with `-Wno-implicit-function-declaration`). Run
UBSAN findings with `UBSAN_OPTIONS=print_stacktrace=1` and put that in the
report's run line too.

## 8. The report

`reports/reportN.md`, next free N: check existing `reports/report*.md` files
and the `reportN.md` comments in `src/fuzz/main.c`. One issue per file.

It contains exactly these parts and nothing else. No description, no analysis,
no suggested fix:

````markdown


## Code version
`<full upstream commit hash>`

## How to reproduce
```c
<standalone program>
```

Compile with <AddressSanitizer | MemorySanitizer | UndefinedBehaviorSanitizer> and run:
```
<compile command>
./repro
```

## Output
```
<sanitizer output, or the program's output for a logic bug>
```
````

The code version is `git merge-base HEAD origin/master` - the upstream commit
this checkout is built from (SKILL.md §3).

Compile commands as the reader runs them, from the root of an upstream tree:

- **ASAN**, also for UBSAN findings, leaks and logic bugs:
  ```
  clang -g -O0 -fsanitize=address,undefined -fno-omit-frame-pointer \
        -include unistd.h -I src -o repro repro.c src/zip.c
  ```
- **MSAN**:
  ```
  clang -g -O0 -fsanitize=memory -fsanitize-memory-track-origins=2 -fno-omit-frame-pointer \
        -include unistd.h -I src -o repro repro.c src/zip.c
  ```
- **Allocation failure**: add `-Wl,--wrap=malloc` (`calloc`, `realloc`) to
  the ASAN line.

Trimming the output:

- Drop `BuildId`, the `0x...` addresses in frames, the shadow-byte block, and
  the `__libc_start_*` / `_start` frames.
- Make paths relative to the zip source root.
- Keep the frames that name library source.

## Title and the gh command

The issue title does not go in the file. Suggest one in your reply, in the form
`<area>: <what breaks> <when>`, and put the command that files the issue above
the `RF()` in `main.c`, as a comment - always, for every report:

```c
// gh issue create --repo kuba--/zip --body-file reports/reportN.md --title "<area>: <what breaks> <when>"
```

Do not run it. Once the user files the issue, the comment is replaced by the
issue URL.
