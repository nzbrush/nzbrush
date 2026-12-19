"""Compare two trusted NZBrush commits on macOS/Linux using Python 3.12+.

    python3 tools/bench/compare_bench.py HEAD~2 HEAD --rounds 5 --json /tmp/pair.json
    python3 tools/bench/compare_bench.py HEAD~1 HEAD --cases pipeline --rounds 1

Both revisions must contain a compatible nzbrush-testkit. The same committed
network_bench.rs (default HEAD) replaces the harness in two temporary exports.
Uncommitted files are excluded. Cargo builds release binaries separately with
--locked --offline, so prefetch dependencies for both revisions first.
Choose TMPDIR on the disk under test, leave space for two release builds and
avoid competing loads. Only compare trusted revisions as Cargo runs build scripts.

Each sample runs a fresh test process against loopback. CPU time and peak RSS
include fixture generation, mock servers and checks, excluding Cargo builds.
elapsed_ms and mib_s use the harness's timed interval. Results are independent
medians per metric. When available, max_tail_ms is the longest reported
last-article-to-completion interval across jobs in one sample. Positive deltas mean an increase, beneficial for speed only.
"""

import argparse
import io
import json
import math
import os
import platform
import statistics
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

HARNESS = Path("crates/nzbrush-testkit/tests/network_bench.rs")
DEFAULT_CASES = "high-bdp,disk-pressure,missing-articles"
METRICS = (
    "mib_s",
    "elapsed_ms",
    "cpu_ms",
    "rss_mib",
    "peak_cache_bytes",
    "disk_bytes_read",
    "disk_bytes_written",
    "disk_write_ops",
)


def git(repo, *args):
    return subprocess.check_output(["git", *args], cwd=repo)


def resolve(repo, ref):
    return (
        git(repo, "rev-parse", "--verify", "--end-of-options", ref + "^{commit}")
        .decode()
        .strip()
    )


def build(repo, commit, harness, root):
    root.mkdir()
    with tarfile.open(fileobj=io.BytesIO(git(repo, "archive", commit))) as archive:
        archive.extractall(root, filter="data")
    (root / HARNESS).parent.mkdir(exist_ok=True, parents=True)
    (root / HARNESS).write_bytes(harness)
    output = subprocess.check_output(
        [
            "cargo",
            "test",
            "--release",
            "--no-run",
            "--locked",
            "--offline",
            "--target-dir",
            str(root / "target"),
            "--message-format=json-render-diagnostics",
            "-p",
            "nzbrush-testkit",
            "--test",
            "network_bench",
        ],
        cwd=root,
    )
    for line in output.splitlines():
        event = json.loads(line)
        if (
            event["reason"] == "compiler-artifact"
            and event["target"]["name"] == "network_bench"
            and event.get("executable")
        ):
            return Path(event["executable"])
    raise RuntimeError("Cargo did not produce network_bench")


def measure(binary, root, case):
    with tempfile.TemporaryDirectory(dir=root) as temp:
        out = Path(temp) / "run.json"
        env = {k: v for k, v in os.environ.items() if not k.startswith("NZB_BENCH_")}
        env.update(
            NZB_BENCH_OUT=str(out),
            NZB_BENCH_CASES=case,
            NZB_BENCH_FULL="0",
            NZB_BENCH_ROUNDS="1",
            TMPDIR=temp,
        )
        cmd = [str(binary), "--ignored", "--exact", "network_matrix", "--nocapture"]
        with subprocess.Popen(cmd, cwd=temp, env=env, stdout=sys.stderr) as proc:
            _, status, usage = os.wait4(proc.pid, 0)
            proc.returncode = os.waitstatus_to_exitcode(status)
            if proc.returncode:
                raise subprocess.CalledProcessError(proc.returncode, cmd)
        raw = json.loads(out.read_bytes())
        (sample,) = raw["cases"][case]["runs"]
        sample["cpu_ms"] = 1000 * (usage.ru_utime + usage.ru_stime)
        sample["rss_mib"] = usage.ru_maxrss / (
            1048576 if sys.platform == "darwin" else 1024
        )
        tails = [
            job.get("time_to_complete_wall_ms")
            for job in sample.get("jobs", [])
            if isinstance(job, dict)
        ]
        if tails and all(t is not None for t in tails):
            sample["max_tail_ms"] = max(tails)
        return sample


def summarize(runs):
    signatures = {
        (r["payload_bytes"], r["rtt_ms"], r["connections"])
        for side in runs.values()
        for r in side
    }
    if len(signatures) != 1:
        raise ValueError("incompatible workload (payload, RTT or connection count)")
    summary = {}
    metrics = METRICS
    if all("max_tail_ms" in r for side in runs.values() for r in side):
        metrics += ("max_tail_ms",)
    for key in metrics:
        if any(
            not math.isfinite(r[key]) or r[key] < 0
            for side in runs.values()
            for r in side
        ):
            raise ValueError(f"invalid metric {key}")
        a, b = (
            statistics.median(r[key] for r in runs[side])
            for side in ("base", "candidate")
        )
        summary[key] = {
            "base": a,
            "candidate": b,
            "delta_pct": (b / a - 1) * 100 if a else None,
        }
    return summary


def compare(repo, base, candidate, harness_ref, cases, rounds):
    refs = {
        k: resolve(repo, v)
        for k, v in {
            "base": base,
            "candidate": candidate,
            "harness": harness_ref,
        }.items()
    }
    harness = git(repo, "show", f"{refs['harness']}:{HARNESS.as_posix()}")
    report = {
        "refs": refs,
        "platform": platform.platform(),
        "rounds": rounds,
        "cases": {},
    }
    print(" ".join(f"{k}={v[:10]}" for k, v in refs.items()), flush=True)
    with tempfile.TemporaryDirectory(prefix="nzbrush-ab-") as temp:
        root = Path(temp).resolve()
        sides = ("base", "candidate")
        binaries = {s: build(repo, refs[s], harness, root / s) for s in sides}
        for case in cases:
            runs = {s: [] for s in sides}
            for i in range(rounds):
                for side in sides[::-1] if i % 2 else sides:
                    print(f"{case} {i + 1}/{rounds} {side}", file=sys.stderr)
                    runs[side].append(measure(binaries[side], root, case))
            summary = summarize(runs)
            report["cases"][case] = {"runs": runs, "median": summary}
            print(f"\n{case:<20} {'base':>14} {'candidate':>14} {'delta':>10}")
            for key, row in summary.items():
                pct = row["delta_pct"]
                delta = "n/a" if pct is None else f"{pct:+.2f}%"
                print(
                    f"{key:<20} {row['base']:14,.2f} {row['candidate']:14,.2f} {delta:>10}"
                )
    return report


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("base")
    parser.add_argument("candidate")
    parser.add_argument(
        "--harness", default="HEAD", help="revision supplying network_bench.rs"
    )
    parser.add_argument("--rounds", default=3, type=int)
    parser.add_argument(
        "--cases", default=DEFAULT_CASES, help="comma-separated network matrix cases"
    )
    parser.add_argument(
        "--json", type=Path, help="new file for raw samples and medians"
    )
    args = parser.parse_args()
    if sys.platform != "darwin" and not sys.platform.startswith("linux"):
        parser.error("requires macOS or Linux for wait4 peak RSS units")
    cases = [c.strip() for c in args.cases.split(",")]
    if not all(cases) or len(set(cases)) != len(cases) or not 1 <= args.rounds <= 31:
        parser.error("provide distinct nonempty cases and 1 to 31 rounds")
    try:
        output = args.json.open("x", encoding="utf-8") if args.json else None
    except OSError as exc:
        parser.error(f"cannot create report: {exc}")
    try:
        report = compare(
            Path(__file__).resolve().parents[2],
            args.base,
            args.candidate,
            args.harness,
            cases,
            args.rounds,
        )
        if output:
            output.write(json.dumps(report, indent=2, allow_nan=False))
    finally:
        if output:
            with output:
                output.flush()
                reserved = os.fstat(output.fileno())
                if not reserved.st_size:
                    try:
                        if os.path.samestat(reserved, args.json.stat()):
                            args.json.unlink()
                    except FileNotFoundError:
                        pass


if __name__ == "__main__":
    main()
