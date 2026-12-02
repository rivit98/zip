# kuba--/zip fuzzing checkout

This is kuba--/zip with an AFL++ campaign on top: `./fuzz` drives builds,
the campaign and triage (see `fuzzer/README.md`), and the harness is
`src/fuzz/` - `main.c` (test cases, groups, the build-program interpreter and
its model), `fuzz_utils.h` (dispatch, memfd/jail helpers, oracles),
`fuzz_flags.h`, `fuzz_alloc_fail.h`. The toolkit was ported from the libfyaml
and Cpanel-JSON-XS campaigns.

Upstream's `fuzz/` directory (its OSS-Fuzz harnesses, `fuzz_entry.c` /
`fuzz_stream.c`) is deleted in this checkout to make room for `./fuzz`; the
repository's `ZIP_BUILD_FUZZ` option points at it and must stay OFF.

The library sources are upstream's, unpatched: keep
`git diff $(git merge-base HEAD origin/master) -- src ':!src/fuzz'` empty.
`src/fuzz/CMakeLists.txt` compiles `src/zip.c` into each harness directly;
the repository's `CMakeLists.txt` is not part of the campaign. Bugs are
confirmed on the `repro` / `repro-msan` builds and reported against the merge
base - no clean upstream tree. Build one only when upstream changed the code
since the merge base; it goes under `./scratch`, not the scratchpad.

## Crash triage

Turning an artifact, a sanitizer log or a whole `logs_test_*` directory into
`RA()`/`RF()` pairs and `reportN.md` files: use the `triage-crash` skill
(`/triage-crash <artifact | logs dir> [log]`).

- Define every `RA()`/`RR()` for a triage batch in one edit and rebuild once;
  the same for the `RF()` entries. Never edit and rebuild `main.c` per root.
- Digging into `zip.c`/`miniz.h` is not required to file a report. The
  sanitizer stack (or the oracle's message) and the failing `test_*` function
  are enough.
- The standalone reproducer in `reportN.md` is a modification of the original
  `test_*` function from `main.c` (harness removed, code trimmed), not a
  program written from library knowledge.
- Suspect the harness first, oracles above all: a finding counts only if a
  sane program using the public API (`src/zip.h`) reaches it.

## Builds

- Every build directory lives in `fuzzer/build/<variant>/` - the reproducers
  are `fuzzer/build/repro` (ASAN+UBSAN) and `fuzzer/build/repro-msan` (MSAN).
  Never create `build-repro*` or other build directories at the repository
  root (`build/` there is the upstream build's).
- Reuse existing builds and rebuild incrementally
  (`cmake --build fuzzer/build/repro --target fuzz2`). Configure only when the
  directory is missing, through `./fuzz build <variant>`.
- Never build in `fuzzer/build/` while `./fuzz build` runs
  (`pgrep -af 'fuzz build'`); it rebuilds every variant, repro ones last.

## Reports and issues

- Each report has a standalone `reports/reportN.c`: the report's code block
  verbatim (archive embedded), build line in a trailing comment so the
  report's line numbers still match. `make -C reports run[-N]
  [ZIP_SRC=<src dir>]` builds and runs them.
- Reports live in `reports/reportN.md` (one issue per file). The
  `/* reportN.md */` tags in `main.c` refer to them.
- Every reported bug keeps its `RA()` + `RF()` pair at the bottom of
  `src/fuzz/main.c`, tagged `/* reportN.md */`, with either the
  `gh issue create` comment or the issue URL above the `RF()`.
- Never run `gh issue create` on your own: filing is the user's call. When
  the user asks you to file, run the prepared command, then replace the
  comment above the `RF()` with the issue URL. Always spell out
  `--repo kuba--/zip`.
- Once upstream fixes a bug, confirm that `tc<n>` passes, then delete its pair.
  A passing `tc<n>` is noise, not a test.
- Known library bugs are not stepped around in the harness: the campaign keeps
  finding them until upstream fixes them.
