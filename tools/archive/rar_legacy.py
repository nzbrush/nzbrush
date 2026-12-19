"""Opt-in external RAR corpus. No CI or Rust build step downloads samples.

    cargo build --locked -p nzbrush-testkit --example rar_probe
    python3 tools/archive/rar_legacy.py
    python3 tools/archive/rar_legacy.py --offline

Only pinned public test data is used. The cache is outside the checkout.
"""

import argparse
import hashlib
import os
import subprocess
import tempfile
from pathlib import Path

from rar_diff import compare, manifest, run

RESEARCH = "https://raw.githubusercontent.com/bitplane/rar-research/527fc544fef39ca4f8ef4d50f704c9a09e490572/fixtures"
RARFILE = "https://raw.githubusercontent.com/markokr/rarfile/d2f7df6fc843dae356fd6b0a85971dc36fd6e757/test/files"
ENCRYPTED = {
    "README_password=password.rar",
    "STOREPWD.RAR",
    "readme_154_password.rar",
    "rar202-comment-psw.rar",
}


def sample(path, digest, offline):
    if path.is_file():
        data = path.read_bytes()
    elif offline:
        raise ValueError(f"cache miss: {path.name}")
    else:
        url = (
            f"{RARFILE}/{path.name}"
            if path.parent.name == "rarfile"
            else f"{RESEARCH}/{path.parent.name}/{path.name}"
        )
        result = subprocess.run(
            [
                "curl",
                "-q",
                "--proto",
                "=https",
                "--fail",
                "--silent",
                "--show-error",
                "--retry",
                "2",
                "--max-filesize",
                "1048576",
                "--max-time",
                "30",
                url,
            ],
            capture_output=True,
            check=False,
            timeout=100,
        )
        if result.returncode:
            raise ValueError(f"download failed: {path.name} (curl {result.returncode})")
        data = result.stdout
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"checksum mismatch: {path.name}")
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as dest:
            dest.write(data)
    return data


def check(root, first, probe):
    password = "password" if first.name in ENCRYPTED else ""
    ref = root / "expected"
    ref.mkdir()
    if first.name.startswith(("rar15-comment", "rar202-comment")):
        # UnRAR 7 reports a comment CRC error on these four archives. Pin
        # the payloads independently, never ignore a nonzero extraction exit.
        files = (
            (b"foooo", b"baaaar")
            if first.name.startswith("rar15")
            else (b"file1", b"file2")
        )
        for i, content in enumerate(files, 1):
            (ref / f"FILE{i}.TXT").write_bytes(content + b"\r\n")
        oracle = "known payload"
    else:
        run(
            ["unrar", "x", "-cfg-", "-ol-", "-y", str(first), str(ref) + os.sep],
            root,
            password,
        )
        oracle = "unrar"
    expected = manifest(ref)
    run([probe, first, root / "actual"], root, password, probe=True)
    compare(expected, manifest(root / "actual"), "NZBrush")
    if password:
        for label, pw in [("missing", ""), ("wrong", "bad-test-value")]:
            try:
                run([probe, first, root / label], root, pw, probe=True)
            except ValueError as exc:
                if "wrong password" not in str(exc):
                    raise
            else:
                raise ValueError(f"{label} password accepted")
    return f"{len(expected)} files ({oracle})"


def main():
    cli = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    cli.add_argument(
        "--cache", type=Path, default=Path.home() / ".cache/nzbrush/legacy-rar"
    )
    cli.add_argument("--offline", action="store_true")
    cli.add_argument(
        "--probe",
        type=Path,
        default=Path(os.getenv("CARGO_TARGET_DIR", "target"))
        / "debug/examples/rar_probe",
    )
    args = cli.parse_args()
    if not args.probe.is_file():
        cli.error("build rar_probe first")
    rows = Path(__file__).with_suffix(".sha256").read_text().splitlines()
    entries = {Path(name): sha for sha, name in (line.split() for line in rows)}
    failures = 0
    for key in entries:
        if key.suffix.lower() != ".rar":
            continue
        try:
            with tempfile.TemporaryDirectory(prefix="legacy-rar-") as tmp:
                root = Path(tmp)
                vol = root / "vol"
                vol.mkdir()
                for path, digest in entries.items():
                    if path.with_suffix("") == key.with_suffix(""):
                        (vol / path.name).write_bytes(
                            sample(args.cache / path, digest, args.offline)
                        )
                result = check(root, vol / key.name, args.probe.resolve())
                print(f"PASS {key}: {result}", flush=True)
        except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
            print(f"FAIL {key}: {exc}", flush=True)
            failures += 1
    return int(failures != 0)


if __name__ == "__main__":
    raise SystemExit(main())
