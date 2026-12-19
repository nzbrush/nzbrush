"""Run locally with python3 -B tools/bench/test_compare_bench.py."""

import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import compare_bench as bench


def sample(value):
    return dict(
        dict.fromkeys(bench.METRICS, value), payload_bytes=1, rtt_ms=25, connections=2
    )


class PairTests(unittest.TestCase):
    def test_report_reserved_before_build_and_cleaned_on_failure(self):
        with tempfile.TemporaryDirectory() as root, patch.object(bench, "compare") as run:
            path = Path(root) / "new" / "pair.json"
            argv = ["compare_bench", "a", "b", "--json", str(path)]
            with patch.object(bench.sys, "argv", argv), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    bench.main()
                run.assert_not_called()
                path.parent.mkdir()
                run.side_effect = KeyboardInterrupt
                with self.assertRaises(KeyboardInterrupt):
                    bench.main()
                self.assertFalse(path.exists())
                run.side_effect = None
                run.return_value = {"ok": True}
                bench.main()
                with self.assertRaises(SystemExit):
                    bench.main()
                self.assertEqual(run.call_count, 2)
                self.assertEqual(json.loads(path.read_text()), {"ok": True})

    def test_independent_medians_and_zero_baseline(self):
        runs = {"base": [sample(0), sample(1), sample(100)], "candidate": [sample(2)]}
        runs["base"][1]["cpu_ms"] = 700
        runs["base"][1]["disk_write_ops"] = 0
        result = bench.summarize(runs)
        self.assertEqual(result["cpu_ms"]["base"], 100)
        self.assertEqual(result["mib_s"]["delta_pct"], 100)
        self.assertIsNone(result["disk_write_ops"]["delta_pct"])
        runs["candidate"][0]["connections"] = 3
        with self.assertRaises(ValueError):
            bench.summarize(runs)

    def test_export_build_overlay_and_cleanup(self):
        # A real two-commit, dependency-free Rust fixture. The old revision
        # lacks the harness. A dirty edit in the checkout must be ignored.
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve() / "repo"
            test = repo / bench.HARNESS
            test.parent.mkdir(parents=True)
            crate = test.parents[1]
            (repo / "Cargo.toml").write_text(
                '[workspace]\nmembers=["crates/nzbrush-testkit"]\nresolver="2"'
            )
            (crate / "Cargo.toml").write_text(
                '[package]\nname="nzbrush-testkit"\nversion="0.0.1"\nedition="2021"'
            )
            (crate / "src").mkdir()
            lib = crate / "src/lib.rs"
            lib.write_text("pub const SPEED: u64 = 4;")
            subprocess.run(
                ["cargo", "generate-lockfile", "--offline"], cwd=repo, check=True
            )
            bench.git(repo, "init", "-q")
            for speed in [4, 5]:
                lib.write_text(f"pub const SPEED: u64 = {speed};")
                if speed == 5:
                    report = json.dumps({"cases": {"test": {"runs": [sample(42)]}}})
                    test.write_text(
                        """
#[test]
#[ignore]
fn network_matrix() {
    let report = r#"REPORT"#.replace("42", &nzbrush_testkit::SPEED.to_string());
    std::fs::write(std::env::var("NZB_BENCH_OUT").unwrap(), report).unwrap();
}
""".replace("REPORT", report)
                    )
                bench.git(repo, "add", ".")
                bench.git(
                    repo,
                    "-c",
                    "user.name=test",
                    "-c",
                    "user.email=t@example.org",
                    "-c",
                    "commit.gpgSign=false",
                    "commit",
                    "-qm",
                    str(speed),
                )
            lib.write_text("dirty")
            with (
                patch.object(tempfile, "tempdir", tmp),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                report = bench.compare(repo, "HEAD^", "HEAD", "HEAD", ["test"], 2)
                self.assertEqual(
                    report["cases"]["test"]["median"]["mib_s"]["delta_pct"], 25
                )
                with self.assertRaises(KeyError):
                    bench.compare(repo, "HEAD^", "HEAD", "HEAD", ["missing"], 1)
            self.assertEqual(lib.read_text(), "dirty")
            self.assertEqual(list(Path(tmp).glob("nzbrush-ab-*")), [])


if __name__ == "__main__":
    unittest.main()
