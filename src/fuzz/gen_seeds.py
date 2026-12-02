#!/usr/bin/env python3
"""Generate the checked-in seed corpora: fuzzer/seeds/{archive,build}/.

    uv run --no-project python -I src/fuzz/gen_seeds.py [--out fuzzer/seeds]

Every seed carries the harness's 4-byte flag prefix (all zero: level 0... see
setup_flags(); AFL mutates the prefix like any other byte). Afterwards,
`./fuzz seeds --cmin` minimizes them against the harness.

archive  ZIP files, built with zipfile and by hand (struct) where zipfile will
         not write the corner: symlinks, traversal names, setid modes, ZIP64,
         data descriptors, duplicate names, a lying central directory, ...
         Encrypted ones come from `zip -P` when it is installed; ZipCrypto's
         header is random, so those two differ on every run - the rest are
         byte for byte reproducible.
build    programs for build_run() in src/fuzz/main.c.
"""

import argparse
import hashlib
import io
import os
import shutil
import struct
import subprocess
import tempfile
import zipfile
import zlib

PREFIX = b"\x00\x00\x00\x00"


# ── archives ────────────────────────────────────────────────────────────────


def zf(entries, compression=zipfile.ZIP_DEFLATED, comment=b"", force_zip64=False):
    """entries: (name or ZipInfo, bytes)"""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression) as z:
        z.comment = comment
        for name, data in entries:
            # a fixed timestamp: writestr(str) stamps the current time, and the
            # seeds must regenerate byte for byte
            if isinstance(name, zipfile.ZipInfo):
                zi = name
            else:
                zi = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
                zi.compress_type = compression
                zi.external_attr = (0o40755 << 16) | 0x10 if name.endswith("/") else 0o644 << 16
            if force_zip64:
                with z.open(zi, "w", force_zip64=True) as f:
                    f.write(data)
            else:
                z.writestr(zi, data)
    return buf.getvalue()


def info(name, mode=None, create_system=3, external=None, compress=zipfile.ZIP_DEFLATED):
    i = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
    i.create_system = create_system
    i.compress_type = compress
    if external is not None:
        i.external_attr = external
    elif mode is not None:
        i.external_attr = mode << 16
    return i


def symlink(name, target):
    # S_IFLNK | 0777, made on unix: what zip_entry_issymlink() and the
    # extractor look for
    return (info(name, mode=0o120777, compress=zipfile.ZIP_STORED), target.encode())


def streamed(entries):
    """Written to an unseekable stream: local headers with data descriptors."""

    class Unseekable(io.RawIOBase):
        def __init__(self):
            self.b = bytearray()

        def writable(self):
            return True

        def write(self, data):
            self.b += data
            return len(data)

    out = Unseekable()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            zi = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            with z.open(zi, "w") as f:
                f.write(data)
    return bytes(out.b)


def raw_zip(files, comment=b"", cd_count=None, cd_offset_delta=0):
    """A hand-assembled archive. files: dicts with name, data, method (0/8),
    optional extra, external, flags, version_made_by. Lets the central
    directory lie (cd_count, cd_offset_delta)."""
    local = bytearray()
    central = bytearray()
    for f in files:
        name = f["name"] if isinstance(f["name"], bytes) else f["name"].encode()
        data = f.get("data", b"")
        method = f.get("method", 0)
        comp = zlib.compress(data)[2:-4] if method == 8 else data
        crc = zlib.crc32(data) & 0xFFFFFFFF
        extra = f.get("extra", b"")
        flags = f.get("flags", 0)
        off = len(local)
        local += struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50,
            20,
            flags,
            method,
            0,
            0x5021,
            crc,
            len(comp),
            len(data),
            len(name),
            len(extra),
        )
        local += name + extra + comp
        central += struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50,
            f.get("version_made_by", 0x031E),
            20,
            flags,
            method,
            0,
            0x5021,
            crc,
            len(comp),
            len(data),
            len(name),
            len(extra),
            0,
            0,
            0,
            f.get("external", 0o100644 << 16),
            off,
        )
        central += name + extra
    n = len(files) if cd_count is None else cd_count
    eocd = struct.pack(
        "<IHHHHIIH",
        0x06054B50,
        0,
        0,
        n,
        n,
        len(central),
        len(local) + cd_offset_delta,
        len(comment),
    )
    return bytes(local + central + eocd + comment)


def zip_cli(entries, password):
    """`zip -P` (ZipCrypto) - the format the library's password API writes."""
    if not shutil.which("zip"):
        return None
    with tempfile.TemporaryDirectory() as d:
        for name, data in entries:
            p = os.path.join(d, "in", name)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as fh:
                fh.write(data)
        out = os.path.join(d, "out.zip")
        subprocess.run(
            ["zip", "-q", "-r", "-P", password, out] + [n for n, _ in entries],
            cwd=os.path.join(d, "in"),
            check=True,
        )
        with open(out, "rb") as fh:
            return fh.read()


def archives():
    text = b"The quick brown fox jumps over the lazy dog.\n" * 8
    binary = bytes(range(256))
    a = {}

    a["empty"] = zf([])
    a["stored_one"] = zf([("hello.txt", b"hello, world\n")], zipfile.ZIP_STORED)
    a["deflate_one"] = zf([("text.txt", text)])
    a["empty_entry"] = zf([("empty", b"")])
    a["multi"] = zf(
        [
            ("a.txt", text),
            ("b.bin", binary),
            ("c/d.txt", b"nested\n"),
            ("c/", b""),
            ("e/f/g/h.txt", b"deep\n"),
        ]
    )
    a["mixed_methods"] = raw_zip(
        [{"name": "s", "data": b"stored" * 10}, {"name": "d", "data": text, "method": 8}]
    )
    a["dirs"] = zf(
        [
            (info("dir/", mode=0o040755), b""),
            (info("dir/sub/", mode=0o040700), b""),
            ("dir/sub/file", b"x"),
        ]
    )
    a["dos_dir_no_slash"] = raw_zip(
        [{"name": "dosdir", "external": 0x10, "version_made_by": 0x0014}]
    )
    a["unicode"] = zf([("zażółć/gęślą.txt", "jaźń".encode()), ("日本語.txt", b"nihongo")])
    a["comment"] = zf([("c.txt", b"comment test")], comment=b"archive comment " * 4)
    a["zip64"] = zf([("big.txt", text)], force_zip64=True)
    a["data_descriptor"] = streamed([("dd1.txt", text), ("dd2.bin", binary)])
    a["duplicates"] = raw_zip(
        [
            {"name": "dup", "data": b"first"},
            {"name": "dup", "data": b"second"},
            {"name": "DUP", "data": b"third"},
        ]
    )
    a["modes"] = zf(
        [
            (info("exec.sh", mode=0o100755), b"#!/bin/sh\n"),
            (info("setuid", mode=0o104755), b"suid"),
            (info("sticky/", mode=0o041777), b""),
            (info("noperm", mode=0o100000), b"no permissions"),
        ]
    )
    a["traversal"] = raw_zip(
        [
            {"name": "../escape.txt", "data": b"up"},
            {"name": "a/../../escape2.txt", "data": b"up2"},
            {"name": "/abs/path.txt", "data": b"abs"},
            {"name": "a\\..\\..\\win.txt", "data": b"win"},
            {"name": "./dot/./x", "data": b"dot"},
        ]
    )
    a["only_dots"] = raw_zip(
        [{"name": "..", "data": b""}, {"name": "./", "data": b""}, {"name": "/", "data": b""}]
    )
    a["symlink_inside"] = zf(
        [
            ("target.txt", b"target\n"),
            symlink("link", "target.txt"),
            symlink("dir/link2", "../target.txt"),
        ]
    )
    a["symlink_escape"] = zf([symlink("evil", "../../etc/passwd"), symlink("abs", "/etc/passwd")])
    a["symlink_chain"] = zf([symlink("a", "."), symlink("b", "a/../x"), ("c", b"c")])
    a["symlink_then_file"] = zf([symlink("s", "victim"), ("s", b"overwrite through link?")])
    a["symlink_dir_then_file"] = zf([symlink("d", "."), ("d/f", b"through a symlinked dir")])
    a["symlink_backslash"] = zf([symlink("x", "a\\b/../../y")])
    a["cd_count_lies"] = raw_zip([{"name": "one", "data": b"1"}], cd_count=5)
    a["cd_offset_lies"] = raw_zip(
        [{"name": "one", "data": b"1"}, {"name": "two", "data": b"2"}], cd_offset_delta=-3
    )
    a["extra_fields"] = raw_zip(
        [
            {"name": "ut", "data": b"x", "extra": struct.pack("<HHBI", 0x5455, 5, 1, 0x5F000000)},
            {
                "name": "ux",
                "data": b"y",
                "extra": struct.pack("<HHBBIBI", 0x7875, 11, 1, 4, 1000, 4, 1000),
            },
            {"name": "z64", "data": b"z", "extra": struct.pack("<HHQ", 0x0001, 8, 1)},
        ]
    )
    a["long_name"] = zf([("n" * 300, b"long"), ("d/" * 100 + "f", b"deep")])
    a["many"] = zf([(f"f{i:03d}", str(i).encode()) for i in range(64)], zipfile.ZIP_STORED)
    a["compressible"] = zf([("zeros", b"\0" * 65536), ("rep", b"abc" * 4000)])
    a["prepended_junk"] = b"#!/bin/sh\nexit 0\n" + zf([("sfx.txt", b"self extracting")])

    for name, entries in (
        ("encrypted", [("secret.txt", text), ("dir/s2", b"two")]),
        ("encrypted_stored", [("s", b"")]),
    ):
        z = zip_cli(entries, "password")
        if z:
            a[name] = z
    return a


# ── build programs ──────────────────────────────────────────────────────────
# Mirrors the BOP_* enum in src/fuzz/main.c.
BOP_OPEN, BOP_OPEN_RAW, BOP_WRITE, BOP_FILL, BOP_FWRITE, BOP_CLOSE, BOP_DIR = range(7)


def op_open(k):
    return bytes([BOP_OPEN, k])


def op_raw(name):
    return bytes([BOP_OPEN_RAW, len(name)]) + name


def op_write(data):
    if len(data) < 128:
        return bytes([BOP_WRITE, len(data)]) + data
    return bytes([BOP_WRITE, 0x80 | (len(data) >> 8), len(data) & 0xFF]) + data


def op_fill(c, n):
    return bytes([BOP_FILL, c, n >> 8, n & 0xFF])


def op_fwrite(data):
    return bytes([BOP_FWRITE, len(data)]) + data


CLOSE = bytes([BOP_CLOSE])


def op_dir(k):
    return bytes([BOP_DIR, k])


def programs():
    p = {}
    p["one"] = op_open(1) + op_write(b"hello") + CLOSE
    p["two"] = op_open(1) + op_write(b"first") + CLOSE + op_open(2) + op_write(b"second") + CLOSE
    p["chunks"] = (
        op_open(3) + op_write(b"a" * 10) + op_write(b"b" * 200) + op_fill(ord("c"), 5000) + CLOSE
    )
    p["fwrite"] = op_open(4) + op_fwrite(b"from a file") + op_write(b" and a buffer") + CLOSE
    p["dirs"] = op_dir(0) + op_open(0x10 | 1) + op_write(b"sub/f1") + CLOSE + op_dir(1)
    p["case"] = (
        op_open(5) + op_write(b"lower") + CLOSE + op_open(0x20 | 5) + op_write(b"upper") + CLOSE
    )
    p["dup"] = op_open(6) + op_write(b"one") + CLOSE + op_open(6) + op_write(b"two") + CLOSE
    p["raw_names"] = (
        op_raw(b"../up")
        + op_write(b"x")
        + CLOSE
        + op_raw(b"a\\b")
        + op_write(b"y")
        + CLOSE
        + op_raw(b"/abs")
        + CLOSE
        + op_raw(b"trailing/")
        + CLOSE
    )
    p["empty"] = op_open(7) + CLOSE
    p["no_close"] = op_open(8) + op_write(b"left open")
    p["write_no_entry"] = op_write(b"orphan") + op_open(9) + CLOSE + CLOSE
    p["open_twice"] = op_open(1) + op_open(2) + op_write(b"x") + CLOSE
    p["many"] = b"".join(op_open(i) + op_write(b"%d" % i) + CLOSE for i in range(32))
    p["deep"] = op_open(0x30 | 2) + op_write(b"a/b/c2.txt") + CLOSE
    p["big"] = (
        op_open(10)
        + op_fill(0, 0x8000)
        + op_fill(1, 0x7FFF)
        + CLOSE
        + op_open(11)
        + op_write(bytes(range(256)))
        + CLOSE
    )
    return p


def write(outdir, group, items):
    d = os.path.join(outdir, group)
    os.makedirs(d, exist_ok=True)
    for name, data in sorted(items.items()):
        h = hashlib.sha1(data).hexdigest()[:8]
        with open(os.path.join(d, f"{name}_{h}"), "wb") as fh:
            fh.write(PREFIX + data)
    print(f"{group}: {len(items)} seeds -> {d}")


def main():
    ap = argparse.ArgumentParser()
    root = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
    ap.add_argument("--out", default=os.path.join(root, "fuzzer", "seeds"))
    args = ap.parse_args()
    write(args.out, "archive", archives())
    write(args.out, "build", programs())


if __name__ == "__main__":
    main()
