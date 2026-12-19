"""Black-box RAR extraction parity with local rar/unrar (tested with 7.23).

    cargo build --locked -p nzbrush-testkit --example rar_probe
    python3 tools/archive/rar_diff.py
    python3 tools/archive/rar_diff.py --case solid-password
    python3 tools/archive/rar_diff.py --trusted-archive /samples/test.part01.rar

External archives must be trusted and stored with their siblings. Only regular
files matching that volume family are copied. Use NZBRUSH_TEST_PASSWORD for
encrypted external sets. No production data or network access required.
Temporary directories isolate outputs but are not a sandbox for untrusted data.
"""

import argparse
import hashlib
import os
import random
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

CASES = {
    "stored": "-m0",
    "compressed": "-m3",
    "best-blake": "-m5 -htb",
    "solid": "-m5 -s -ds",
    "split": "-m3 -v96k",
    "solid-split": "-m5 -s -v64k",
    "data-password": "-m3 -pCASE",
    "solid-password": "-s -m3 -hpCASE -v96k",
    "data-blake": "-htb -pCASE -v128k",
    "x86": "-m5 -mcx+",
    "solid-reset": "-m5 -s=2 -v19k",
    "stored-password-blake": "-m0 -pCASE -htb -v33k",
    "small-solid-password": "-m3 -s -ds -htb -md128k -v17k -hpCASE",
    "solid-filter": "-m5 -s -md128k -mcx+ -ds -v128k",
    "recovery-record": "-m5 -s -htb -rr5p -v64k",
    "encrypted-recovery": "-m5 -s -rr3p -hpCASE -v64k",
    "independent-volumes": "-m4 -s -v8k -sv",
    "small-dictionary": "-m5 -md128k -s",
    # RAR automatically reduces the effective window for these tiny files.
    # Exercise the RAR 7 command option without allocating a multi-GiB window.
    "large-option": "-m3 -md2g",
}


def run(args, cwd, password="", probe=False):
    env = os.environ.copy()
    env.pop("NZBRUSH_TEST_PASSWORD", None)
    if probe and password:
        env["NZBRUSH_TEST_PASSWORD"] = password
    result = subprocess.run(
        args,
        cwd=cwd,
        capture_output=True,
        check=False,
        env=env,
        input=((password + "\n") * 4).encode() if password else b"",
        timeout=120,
    )
    if result.returncode:
        reason = (result.stderr or result.stdout).decode(errors="replace").strip()
        if password:
            reason = reason.replace(password, "***")
        raise ValueError(
            f"{Path(args[0]).name} exited {result.returncode}: {reason[-350:]}"
        )
    return result.stdout.decode(errors="replace")


def manifest(root):
    result = {}
    for file in root.rglob("*"):
        if file.is_symlink():
            raise ValueError("unexpected symbolic link")
        if file.is_file():
            h = hashlib.sha256()
            with file.open("rb") as reader:
                for block in iter(lambda: reader.read(1 << 20), b""):
                    h.update(block)
            result[file.relative_to(root).as_posix()] = (
                file.stat().st_size,
                h.hexdigest(),
            )
    if not result:
        raise ValueError("empty extraction")
    return result


def compare(expected, actual, label):
    for key in sorted(expected.keys() | actual.keys()):
        if expected.get(key) != actual.get(key):
            raise ValueError(
                f"{label} mismatch {key!r}: {expected.get(key)} vs {actual.get(key)}"
            )


def generate(root, flags, seed):
    source = root / "source"
    source.mkdir()
    rng = random.Random(seed)
    (source / "random.dat").write_bytes(rng.randbytes(300_000))
    (source / "empty.txt").touch()
    sub = source / "电影 日本語"
    sub.mkdir()
    text = ("0123456789 abcde 电影 — test\n" * 16_384).encode()
    (sub / "episode 01.txt").write_bytes(text)
    (sub / "episode 02.txt").write_bytes(text + b"end")
    # Synthetic x86 CALL/JMP patterns as data only. Never executed.
    data = bytearray()
    for i in range(90_000):
        data.extend(struct.pack("<Bi", 0xE8 + i % 2, (i % 32) * 256 - i * 5 - 5))
    (source / "branches.exe").write_bytes(data)
    # Repeat an incompressible 100 KiB prefix across dictionary wraparound
    # and volume boundaries with a few small, deterministic differences.
    chunk = rng.randbytes(100_000)
    (source / "window.bin").write_bytes(
        b"".join(chunk + rng.randbytes(128) for _ in range(12))
    )
    password = "Test-Only-98" if "CASE" in flags else ""
    opts = flags.replace("CASE", password).split()
    run(["rar", "a", "-cfg-", "-mt1", "-r", *opts, "../vol/sample.rar", "."], source)
    first = min((root / "vol").glob("*.rar"))
    if "-md2g" in opts:
        listing = run(["unrar", "lt", "-cfg-", str(first)], root)
        print("effective settings:", sorted(set(re.findall(r"-md=\S+", listing))))
    return first, password, manifest(source)


def import_set(first, root):
    if first.is_symlink() or not first.is_file():
        raise ValueError("expected a regular first volume")
    base = re.sub(r"(?i)(?:\.part\d+)?\.rar$", "", first.name)
    family = re.compile(
        re.escape(base) + r"(?:\.part\d+\.rar|\.rar|\.[r-z]\d{2})", re.IGNORECASE
    )
    for file in first.parent.iterdir():
        if (
            (file == first or family.fullmatch(file.name))
            and file.is_file()
            and not file.is_symlink()
        ):
            shutil.copyfile(file, root / "vol" / file.name)
    return root / "vol" / first.name, os.getenv("NZBRUSH_TEST_PASSWORD", ""), None


def verify(root, probe, flags, external, seed):
    (root / "vol").mkdir()
    first, password, source = (
        import_set(external, root) if external else generate(root, flags, seed)
    )
    ref = root / "reference"
    ref.mkdir()
    run(
        ["unrar", "x", "-cfg-", "-ol-", "-y", str(first), str(ref) + os.sep],
        root,
        password,
    )
    expected = manifest(ref)
    if source is not None:
        compare(source, expected, "unrar")
    run([probe, first, root / "actual"], root, password, probe=True)
    compare(expected, manifest(root / "actual"), "NZBrush")
    return len(expected)


def main():
    cli = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    cli.add_argument(
        "--seed",
        type=int,
        default=20261218,
        help="seed for reproducible binary fixtures",
    )
    cli.add_argument(
        "--probe",
        type=Path,
        default=Path(os.getenv("CARGO_TARGET_DIR", "target"))
        / "debug/examples/rar_probe",
    )
    group = cli.add_mutually_exclusive_group()
    group.add_argument("--case", choices=CASES, action="append")
    group.add_argument("--trusted-archive", type=Path, action="append")
    args = cli.parse_args()
    if not args.probe.is_file():
        cli.error("build rar_probe first (see --help)")
    failed = 0
    for case in args.trusted_archive or args.case or CASES:
        label = case.name if isinstance(case, Path) else case
        try:
            with tempfile.TemporaryDirectory(prefix="rar-diff-") as tmp:
                count = verify(
                    Path(tmp),
                    args.probe.resolve(),
                    CASES.get(case),
                    case if isinstance(case, Path) else None,
                    args.seed,
                )
            print(f"PASS {label}: {count} files", flush=True)
        except subprocess.TimeoutExpired:
            failed += 1
            print(f"FAIL {label}: command timed out", flush=True)
        except (ValueError, OSError) as e:
            failed += 1
            print(f"FAIL {label}: {e}", flush=True)
    return int(failed > 0)


if __name__ == "__main__":
    raise SystemExit(main())
