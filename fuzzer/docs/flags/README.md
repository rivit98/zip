# The flag seed

Bytes 0..3 of every input are a `uint32_t` seed. `setup_flags()`
(`src/fuzz/fuzz_flags.h`) feeds it to `srand()` and draws every field below
from `rand()`, in this order. One flipped bit gives an unrelated
configuration: the flags are a search dimension of their own, not something
the mutator edits field by field.

**Never reorder or insert draws.** Every artifact on disk - and every `RR()`
in `main.c` - re-derives its flags from its seed; a new draw anywhere but at
the end silently changes all of them. Append new fields after `aux`, or take
a new `aux` range.

`VERBOSE=1` prints the decoded flags of every input; `RA()` prints them as the
C initializer an `RF()` takes.

## Fields

| field | distribution | consumers | why |
|---|---|---|---|
| `level` | 7/8 one of 0-10 or -1; 1/8 any of those or 11, 255, -100, `INT_MAX` | every writer: `zf_wlevel()` | 0 stores, 1-10 deflate at every effort (10 = `MZ_UBER_COMPRESSION`), -1 is "default"; the rest must be refused with `ZIP_EINVLVL` |
| `use_password` | 1/4 | `zf_stream_open()`, `zf_file_open()` | the `*_with_password()` family: ZipCrypto on write, decryption on every read path (`zip_entry_decrypt_and_read`) |
| `wrong_password` | 1/4 of `use_password` | readers only (`zf_read_password()`) | the decrypt failure paths; turns the round-trip oracles off |
| `case_sensitive` | 1/2 | `zf_entry_open()` | `zip_entry_opencasesensitive` vs `zip_entry_open`; the build group writes case twins (`f1`, `F1`) |
| `no_zip64` | 1/4 | `zf_mode()`: every open | the `mode - 64` variants zip.c accepts (`'w' - 64`, ...): writers without `MZ_ZIP_FLAG_WRITE_ZIP64`. The password file opener lacks `'r' - 64` / `'a' - 64`; `zf_file_open()` uses the plain mode there |
| `level_flags` | 1/16: one or two of `CASE_SENSITIVE`, `IGNORE_PATH`, `COMPRESSED_DATA`, `DO_NOT_SORT_CENTRAL_DIRECTORY`, `VALIDATE_LOCATE_FILE_FLAG`, `VALIDATE_HEADERS_ONLY`, `ASCII_FILENAME` | or'ed into every level, readers' too | zip.c passes `level`'s high bits to miniz unchanged (`zip->level | MZ_ZIP_FLAG_...`, `zip->level & MZ_ZIP_FLAG_COMPRESSED_DATA`). Undocumented in zip.h: findings that need it rank low; round-trip oracles are off |
| `password` | length 0-23; 7/8 printable, 1/8 any non-NUL byte | as above | an empty password and high bytes are the edge cases of the key schedule |
| `alloc_fail_nth` | 1/8: 1-128, else 0 | `T_RUN()` / `RF()` arm `fuzz_alloc_fail.h` | the nth malloc/calloc/realloc of a test case returns NULL: zip.c's and miniz's error paths. Round-trip oracles are off once one fired |
| `aux` | 64 random bits | see below | every choice without a field of its own |

## `aux` ranges

`FLAGS_AUX(flags, shift, width)`. Append new ranges; never move one.

| range | bits | consumer | meaning |
|---|---|---|---|
| `AUX_READ_OFFSET` | 0-7 | `probe_entry()` | `zip_entry_noallocreadwithoffset` offset, 0-255 |
| `AUX_READ_BUFSZ` | 8-10 | `probe_entry()` | `zip_entry_noallocread*` buffer: 0, 1, 7, 64, 511, 4096, 64 K, 1 M |
| `AUX_DELETE_MASK` | 11-26 | `test_archive_delete`, `test_archive_append`, `delete_set()` | bit i: delete entry i |
| `AUX_DELETE_MODE` | 27-28 | the same | 0 by index; 1 by name; 2 both (alternating); 3 by index with a duplicate (and, in the archive group, an index past the end) - no count oracle |
| `AUX_APPEND_SPLIT` | 29-34 | `test_build_file` | ops run before the file is closed and reopened with `'a'`, 0-63 |
| `AUX_EXTRACT_CB` | 35-36 | `test_archive_extract` | `on_extract` callback: none, count, stop after the first entry, stop at once |
| `AUX_WALK_ORDER` | 37 | `walk_entries()` | walk entries back to front |
| `AUX_REOPEN_BYNAME` | 38 | `walk_entries()` | re-open every walked entry by its own name |
| `AUX_CSTREAM_SEEK` | 39-42 | `test_archive_cstream` | 0-15 junk bytes before the archive in the `FILE *` |
