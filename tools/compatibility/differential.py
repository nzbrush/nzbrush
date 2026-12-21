"""Local only. Build nzbrush-testkit --examples, then run with Python 3.14+.
Use --archives --seven /path/to/7zz to include RAR, ZIP and 7z round trips.
Only synthetic data goes to the two offline containers. Additional one-line
NZBGet rules can be supplied in a local text file with --filters.
"""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from xml.sax.saxutils import escape

from media_samples import documented_difference, expanded_titles

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
GET = "lscr.io/linuxserver/nzbget@sha256:e9e77ee1f651ed67d1b05dac6dbbac0e07ef59d0fde0a18b82f11ca5475bcd47"
NAMES = [
    "Orbit.S01E02.1080p.WEB-DL.mkv", "Orbit.S02E01.720p.mkv",
    "Orbit.S01.Complete.1080p", "Orbit.2x03.Finale.mkv",
    "Orbit.S1E2.mkv", "Orbit.Season.2.Episode.3.Title.mkv",
    "Orbit.2024.05.06.Special.mkv", "Northern.Lights.2020.1080p.BluRay.mkv",
    "北极光.2023.2160p.WEB-DL.mkv", "ドラマ.S02E04.字幕.mkv",
    "Orbit.S03E04.sample.1080p.mkv", "Orbit.S02E02.2160p.HEVC.mkv",
]
# Cross scripts, separator styles, episode numbering and release tags.
# Synthetic titles keep both offline oracles independent of user metadata.
NAMES.extend([
    "Atlas.S00E01.Special.mkv", "Atlas.S10E120.Extended.mkv",
    "Atlas - S02E03 - The Return.mkv", "Atlas.s03e05.1080p.AMZN.WEB-DL.DDP5.1.H.264-GRP.mkv",
    "Atlas.12x09.720p.HDTV.x264.mkv", "Atlas.Season.5.Complete.mkv",
    "Atlas.2023.12.31.720p.mkv", "Atlas.2024.02.29.HDTV.mkv",
    "Studio.54.1998.1080p.mkv", "Signal.2020.REMASTERED.BluRay.mkv",
    "South Station (1997) [1080p].mp4", "Météore.2010.MULTi.1080p.mkv",
])
for title in ("Copper.River", "La.Lumière", "白夜", "Новая.Земля", "별빛", "青い空",
              "Der.Winter", "El.Camino", "แสงดาว", "Horizonte"):
    NAMES.extend(f"{title}.{suffix}" for suffix in (
        "S01E03.720p.HDTV.mkv", "S09E18.1080p.WEB-DL.H264-GRP.mkv",
        "2x04.Finale.avi", "S03.Complete.1080p", "2025.10.12.Special.mkv",
        "1986.720p.BluRay.x264.mkv", "2021.2160p.WEB-DL.HDR.HEVC.mkv",
        "2015.1080p.REPACK.BluRay.mkv",
    ))
NAMES.extend(expanded_titles())
assert len(NAMES) == len(set(NAMES))
RULES = ["orbit 1080p -sample", "orbit ( 720p | 2160p )",
         "Reject: sample % Accept(category:TV): orbit S##E##",
         "A(c:Films): 2020 1080p % A(c:HD): orbit 720p",
         "Require: orbit % Reject: sample % Accept: 1080p",
         "A(c:UHD): 2160p size:>1GB", r"A(c:Series): $S[0-9]+E[0-9]+",
         "O(c:TV): orbit % A: 720p"]
GUESS = """
import json,sys
from guessit import guessit
def read(s):
    x=guessit(s)
    if x["type"]=="movie":
        return ["movie",x.get("title"),str(x.get("year"))]
    if "date" in x:
        return ["episode",x.get("title"),str(x["date"])]
    return ["episode",x.get("title"),x.get("season"),x.get("episode")]
print(json.dumps(list(map(read,json.load(sys.stdin)))))
"""


def oracle(image, code, data):
    cmd = ["docker", "run", "--rm", "-i", "--network", "none",
           "--entrypoint", "/lsiopy/bin/python3", image, "-c", code]
    return json.loads(subprocess.check_output(cmd, input=json.dumps(data), text=True, timeout=120))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--filters", type=Path)
    parser.add_argument("--strict", action="store_true", help="Fail even on documented title differences")
    parser.add_argument("--archives", action="store_true")
    parser.add_argument("--seven", default="7zz")
    parser.add_argument("--bin", type=Path, default=ROOT / "target/debug/examples")
    args = parser.parse_args()
    rules = RULES.copy()
    if args.filters:
        rules.extend(s.strip() for s in args.filters.read_text().splitlines() if s.strip())
    items = "".join(f"<item><title>{escape(s)}</title><guid>{i}</guid><link>https://example.test/{i}.nzb</link>"
                    f'<enclosure url="https://example.test/{i}.nzb" length="2147483648" '
                    'type="application/x-nzb"/></item>' for i, s in enumerate(NAMES))
    cases = [dict(filter=r, xml=f'<rss version="2.0"><channel><title>Sample</title>{items}</channel></rss>') for r in rules]
    ref = oracle(GET, (HERE / "rss_oracle.py").read_text(), cases)
    assert all(ref[:len(RULES)]), "A positive control failed"
    media = oracle("lscr.io/linuxserver/sabnzbd:5.2.0", GUESS, NAMES)
    data = "".join(json.dumps(x) + "\n" for x in NAMES + cases)
    rows = subprocess.check_output([args.bin / "parity_probe"], input=data, text=True)
    failed = known = 0
    for i, (name, expect, row) in enumerate(zip(NAMES + rules, media + ref, rows.splitlines(), strict=True)):
        actual = json.loads(row)
        if (actual != expect if i < len(NAMES) else sorted(actual) != sorted(expect)):
            if i < len(NAMES) and documented_difference(name, expect, actual):
                known += 1
                if not args.strict:
                    continue
            failed += 1
            print(f"DIFF {i} {name}: reference={expect}, NZBrush={actual}")
    print(f"Compared {len(NAMES)} titles and {len(rules)*len(NAMES)} RSS decisions, {known} documented differences, {failed} failures")
    if args.archives:
        for file, extra in [("rar_diff.py", []), ("zip_7z_diff.py", ["--seven", args.seven])]:
            subprocess.run([sys.executable, "-B", HERE.parent / "archive" / file, "--probe",
                            args.bin / "rar_probe", *extra], check=True)
    return int(bool(failed))


if __name__ == "__main__":
    sys.exit(main())
