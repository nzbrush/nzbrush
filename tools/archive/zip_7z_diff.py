"""Manual, local ZIP and 7z round trips using the official 7zz as an independent oracle.

The full matrix requires Python 3.14+ (ZIP_ZSTANDARD) and 7-Zip 26.06.

cargo build -p nzbrush-testkit --example rar_probe
python3 -B tools/archive/zip_7z_diff.py --seven /path/to/7zz
"""

import argparse
import lzma
import os
import random
import re
import struct
import subprocess
import tempfile
import zipfile
import zlib
from pathlib import Path

from rar_diff import compare, manifest, run

CASES = {
    "zip-store": "-mm=Copy",
    "zip-deflate": "-mm=Deflate",
    "zip-deflate64": "-mm=Deflate64",
    "zip-lzma": "-mm=LZMA",
    "zip-bzip2": "-mm=BZip2",
    "zip-ppmd": "-mm=PPMd",
    "zip-aes-ppmd": "-mm=PPMd -mem=AES256 -pfixture",
    "zip-aes-split": "-mm=LZMA -mem=AES256 -pfixture -v32k",
    "zip-zstd": None,
    "zip-xz": None,
    "zip-crypto-deflate64": "-mm=Deflate64 -pfixture -mem=ZipCrypto",
    "zip-aes-lzma": "-mm=LZMA -mem=AES256 -pfixture",
    "7z-copy": "-m0=Copy",
    "7z-lzma": "-m0=LZMA",
    "7z-solid-split": "-m0=LZMA2 -ms=on -v32k",
    "7z-ppmd": "-m0=PPMd",
    "7z-aes-ppmd": "-m0=PPMd -mhe=on -pfixture -v32k",
    "7z-bzip2": "-m0=BZip2",
    "7z-deflate": "-m0=Deflate",
    "7z-deflate64": "-m0=Deflate64",
    "7z-deflate64-split": "-m0=Deflate64 -ms=off -v32k",
    "7z-solid-deflate64": "-m0=Deflate64 -ms=on",
    "7z-aes-bzip": "-m0=BZip2 -pfixture",
    "7z-aes-deflate": "-m0=Deflate -mhe=on -pfixture",
    "7z-aes-deflate64": "-m0=Deflate64 -pfixture -ms=on",
    "7z-aes-split-deflate64": "-m0=Deflate64 -pfixture -mhe=on -ms=off -v32k",
    **{
        f"7z-{f.lower()}": f"-m0={f} -m1=LZMA2"
        for f in ("BCJ", "BCJ2", "ARM64", "RISCV", "Delta")
    },
}


def write_xz_zip(archive, src):
    # Python and 7zz do not write ZIP method 95. Wrap standard XZ streams
    # in plain ZIP records with UTF-8 names and explicit sizes.
    directory = bytearray()
    with archive.open("wb") as out:
        for path in sorted(src.iterdir()):
            name = path.name.encode()
            data = path.read_bytes()
            packed = lzma.compress(data)
            offset = out.tell()
            common = struct.pack(
                "<5H3I2H",
                63,
                0x800,
                95,
                0,
                33,
                zlib.crc32(data),
                len(packed),
                len(data),
                len(name),
                0,
            )
            out.write(b"PK\x03\x04" + common + name + packed)
            directory.extend(
                b"PK\x01\x02"
                + struct.pack("<H", 63)
                + common
                + struct.pack("<HHHII", 0, 0, 0, 0, offset)
                + name
            )
        offset = out.tell()
        out.write(directory)
        count = len(list(src.iterdir()))
        out.write(
            struct.pack(
                "<I4H2IH", 0x06054B50, 0, 0, count, count, len(directory), offset, 0
            )
        )


def check(root, case, seven, probe):
    src = root / "src"
    src.mkdir()
    data = random.Random(42).randbytes(65536)
    for i in range(2):
        (src / f"字幕 {i}.bin").write_bytes(
            data + (b"sample\xe8\x01\x00\x00\x00" * 24000)
        )
    expected = manifest(src)
    kind = case.split("-")[0]
    archive = root / ("archive." + kind)
    flags = CASES[case]
    if case == "zip-xz":
        write_xz_zip(archive, src)
    elif flags is None:
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_ZSTANDARD) as writer:
            for name in expected:
                writer.write(src / name, name)
    else:
        run([seven, "a", "-t" + kind, "-mmt=1", *flags.split(), str(archive), "."], src)
    first = archive if archive.exists() else Path(str(archive) + ".001")
    pw = "fixture" if flags and "-pfixture" in flags else ""
    # Do not count silent method fallback (e.g. Store) as coverage.
    method = flags.split()[0].split("=")[1] if flags else case.split("-")[1]
    if method == "Copy" and kind == "zip":
        method = "Store"
    listing = run([seven, "l", "-slt", "-p" + pw, str(first)], root)
    methods = " ".join(re.findall(r"^Method = (.+)$", listing, re.MULTILINE))
    if not re.search(rf"\b{re.escape(method)}\b", methods, re.IGNORECASE):
        raise ValueError(f"expected {method}, found {methods}")
    ref = root / "ref"
    run([seven, "x", "-y", "-p" + pw, "-o" + str(ref), str(first)], root)
    compare(expected, manifest(ref), "7zz")
    run([probe, first, root / "actual"], root, pw, probe=True)
    compare(expected, manifest(root / "actual"), "NZBrush")
    if pw:
        try:
            run([probe, first, root / "wrong"], root, "bad-test", probe=True)
        except ValueError as e:
            if "wrong password" not in str(e):
                raise
        else:
            raise ValueError("accepted an incorrect password")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seven", default="7zz")
    parser.add_argument(
        "--probe",
        type=Path,
        default=Path(os.getenv("CARGO_TARGET_DIR", "target"))
        / "debug/examples/rar_probe",
    )
    parser.add_argument("--case", choices=CASES, action="append")
    opts = parser.parse_args()
    if not opts.probe.is_file():
        parser.error("build rar_probe first (see --help)")
    if (not opts.case or "zip-zstd" in opts.case) and not hasattr(
        zipfile, "ZIP_ZSTANDARD"
    ):
        parser.error("ZIP Zstandard requires Python 3.14+")
    if Path(opts.seven).is_file():
        opts.seven = str(Path(opts.seven).resolve())
    failed = 0
    for case in opts.case or CASES:
        try:
            with tempfile.TemporaryDirectory(prefix="zip-7z-diff-") as tmp:
                check(Path(tmp), case, opts.seven, opts.probe.resolve())
            print("PASS", case)
        except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
            print("FAIL", case, exc)
            failed += 1
    return int(failed != 0)


if __name__ == "__main__":
    raise SystemExit(main())
