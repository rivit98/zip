r"""Print the data of an RF() entry in src/fuzz/main.c as C declarations.

Usage (from the repository root):

    uv run --no-project python -I \
        .claude/skills/triage-crash/scripts/rf_data.py src/fuzz/main.c <n> [--build] [--write FILE]

Default: one `static const unsigned char data[N]` array.
--build: also list the input as a build program (build_run() in main.c), one
op per line, so the standalone can spell out the zip calls it made.
--write FILE: also write the raw bytes to FILE (an archive-group input is a
ZIP file: `zipinfo -v FILE`).
"""

import re
import sys
from pathlib import Path

BYTES_PER_LINE = 12
OPS = ("OPEN", "OPEN_RAW", "WRITE", "FILL", "FWRITE", "CLOSE", "DIR")
OPEN_FMT = ("f{}", "sub/f{}", "F{}", "a/b/c{}.txt")
LONG_LEN = 0x80
RAW_NAME_MAX = 64


def rf_bytes(src: str, n: str) -> bytes:
    """Return the input bytes of RF(n), checked against its size argument."""
    pattern = r"RF\(" + re.escape(n) + r',\n.*?\n("(?:\\x[0-9a-f]{2})*"),\n(\d+)\n\)'
    m = re.search(pattern, src, re.DOTALL)
    if not m:
        sys.exit(f"RF({n}) not found")
    data = bytes(int(h, 16) for h in re.findall(r"\\x([0-9a-f]{2})", m.group(1)))
    if len(data) != int(m.group(2)):
        sys.exit(f"RF({n}): size {m.group(2)} does not match {len(data)} bytes")
    return data


def c_array(name: str, b: bytes) -> str:
    """Format bytes as a sized C array."""
    out = [f"static const unsigned char {name}[{len(b)}] = {{"]
    for i in range(0, len(b), BYTES_PER_LINE):
        out.append("\t" + " ".join(f"0x{c:02x}," for c in b[i : i + BYTES_PER_LINE]))
    out.append("};")
    return "\n".join(out)


class Program:
    """A cursor over a build program, with build_run()'s short-read rules."""

    def __init__(self, data: bytes) -> None:
        """Start at the first byte of @data."""
        self.data = data
        self.pos = 0

    def byte(self) -> int | None:
        """One operand byte, or None at the end."""
        if self.pos >= len(self.data):
            return None
        self.pos += 1
        return self.data[self.pos - 1]

    def take(self, n: int) -> bytes:
        """Up to n operand bytes."""
        b = self.data[self.pos : self.pos + n]
        self.pos += len(b)
        return b


def decode_op(op: str, pg: Program) -> str | None:
    """Describe one op and consume its operands; None ends the program."""
    if op in ("OPEN", "OPEN_RAW", "DIR"):
        k = pg.byte() or 0
        if op == "OPEN":
            return f'zip_entry_open("{OPEN_FMT[(k >> 4) & 3].format(k & 15)}")'
        if op == "DIR":
            return f'zip_entry_open("d{k & 7}/") + zip_entry_close'
        return f"zip_entry_open({pg.take(k % RAW_NAME_MAX).split(b'\\0')[0]!r})"
    if op == "WRITE":
        n = pg.byte()
        if n is None:
            return None
        if n & LONG_LEN:
            lo = pg.byte()
            if lo is None:
                return None
            n = ((n & 0x7F) << 8) | lo
        return f"zip_entry_write({pg.take(n)!r})"
    if op == "FILL":
        c, hi, lo = pg.byte(), pg.byte(), pg.byte()
        if lo is None:
            return None
        return f"zip_entry_write(0x{c:02x} x {(hi << 8) | lo})"
    if op == "FWRITE":
        n = pg.byte()
        if n is None:
            return None
        return f"zip_entry_fwrite(file holding {pg.take(n)!r})"
    return "zip_entry_close"


def decode_build(data: bytes) -> list[str]:
    """List a build program's ops the way build_run() reads them."""
    pg = Program(data)
    out = []
    while (b := pg.byte()) is not None:
        line = decode_op(OPS[b % len(OPS)], pg)
        if line is None:
            break
        out.append(line)
    return out


def main() -> None:
    """Print the declarations for RF(argv[2]) of the file argv[1]."""
    args = sys.argv[1:]
    if len(args) < 2:  # noqa: PLR2004
        sys.exit(__doc__)
    data = rf_bytes(Path(args[0]).read_text(), args[1])
    print(c_array("data", data))
    if "--build" in args:
        print()
        for i, line in enumerate(decode_build(data)):
            print(f"/* {i:3} */ {line}")
    if "--write" in args:
        Path(args[args.index("--write") + 1]).write_bytes(data)


if __name__ == "__main__":
    main()
