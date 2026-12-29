#!/usr/bin/env python3
"""Lab-only regression check: v1 plugin outputs against v2 outputs after the explicit name mapping.

v2 renamed the study-specific names (docs/v2/generalisation.md, "Name mapping").  This script maps
every v1 output line with that table and compares it with the v2 output, line by line:

* ``--pair LABEL V1 V2``     any text/CSV output (vol text or csv renderer, ``pageowner.pfn.csv``);
                             equal if every line is equal after mapping (same order)
* ``--report-pair V1 V2``    validation harness reports (``validate_pageowner.py``): equal if the
                             mapped v1 JSON equals the v2 JSON
* ``--json-pair LABEL V1 V2`` any other JSON report (e.g. ``validate_hostalloc_dump.py``): equal as JSON
* ``--dump-dirs V1 V2``      every ``*.dmp`` file of V1 has a same-named file in V2 with the same SHA-256

Output: counts only (lines compared, lines different, first differing line numbers), never file
content.  Exit 0 if every comparison is equal, 1 otherwise.
"""

import argparse
import hashlib
import json
import os
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import validate_pageowner as harness  # noqa: E402

#: plugin-output mapping = the harness table + the names that changed only in plugin output
PLUGIN_V1_TO_V2 = dict(harness.V1_TO_V2, NOT_IN_ANY_PAGEMAP="UNMAPPED")
#: column names (text and CSV renderers, pageowner.pfn.csv header)
V1_COLUMNS = {"E04 class": "Owner class", "e04_class": "owner_class"}
_TOKEN = re.compile(r"\b(" + "|".join(sorted(PLUGIN_V1_TO_V2, key=len, reverse=True)) + r")\b")
_COLUMN = re.compile("|".join(re.escape(c) for c in V1_COLUMNS))
EXAMPLES = 10


def map_v1_line(line: str) -> str:
    return _COLUMN.sub(lambda m: V1_COLUMNS[m.group(0)], _TOKEN.sub(lambda m: PLUGIN_V1_TO_V2[m.group(1)], line))


def compare_lines(v1: pathlib.Path, v2: pathlib.Path) -> dict:
    lines = different = 0
    examples = []
    mapped_lines = 0
    with v1.open(encoding="utf-8", newline="") as a, v2.open(encoding="utf-8", newline="") as b:
        while True:
            x, y = a.readline(), b.readline()
            if not x and not y:
                break
            lines += 1
            mx = map_v1_line(x)
            mapped_lines += mx != x
            if mx != y:
                different += 1
                if len(examples) < EXAMPLES:
                    examples.append(lines)
    return {"lines": lines, "v1_lines_renamed": mapped_lines, "different": different,
            "first_different_lines": examples, "equal": different == 0}


def compare_reports(v1: pathlib.Path, v2: pathlib.Path) -> dict:
    a = harness.map_v1_report(json.loads(v1.read_text()))
    b = json.loads(v2.read_text())
    diff = sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))
    return {"keys": len(set(a) | set(b)), "different_keys": diff, "equal": not diff}


def compare_json(v1: pathlib.Path, v2: pathlib.Path) -> dict:
    a, b = json.loads(v1.read_text()), json.loads(v2.read_text())
    return {"equal": a == b, "different_keys": sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))
            if isinstance(a, dict) and isinstance(b, dict) else []}


def sha256(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(8 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def compare_dumps(v1: pathlib.Path, v2: pathlib.Path) -> dict:
    out = {"files": 0, "equal_files": 0, "missing_in_v2": 0, "extra_in_v2": 0, "bytes": 0}
    names1 = {p.name for p in v1.glob("*.dmp")}
    names2 = {p.name for p in v2.glob("*.dmp")}
    out["missing_in_v2"] = len(names1 - names2)
    out["extra_in_v2"] = len(names2 - names1)
    for name in sorted(names1 & names2):
        out["files"] += 1
        out["bytes"] += (v1 / name).stat().st_size
        out["equal_files"] += sha256(v1 / name) == sha256(v2 / name)
    out["equal"] = out["files"] > 0 and out["equal_files"] == out["files"] and not out["missing_in_v2"] \
        and not out["extra_in_v2"]
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--pair", nargs=3, action="append", default=[], metavar=("LABEL", "V1", "V2"))
    ap.add_argument("--report-pair", nargs=2, metavar=("V1", "V2"))
    ap.add_argument("--json-pair", nargs=3, action="append", default=[], metavar=("LABEL", "V1", "V2"))
    ap.add_argument("--dump-dirs", nargs=2, metavar=("V1", "V2"))
    ap.add_argument("--out", required=True, help="JSON summary path; must be under work/ (git-ignored)")
    args = ap.parse_args(argv)
    out = pathlib.Path(args.out)
    if "work" not in out.resolve().parts:
        ap.error("--out must be under a work/ directory (git-ignored)")
    result = {}
    for label, a, b in args.pair:
        result[label] = compare_lines(pathlib.Path(a), pathlib.Path(b))
    for label, a, b in args.json_pair:
        result[label] = compare_json(pathlib.Path(a), pathlib.Path(b))
    if args.report_pair:
        result["harness_report"] = compare_reports(*map(pathlib.Path, args.report_pair))
    if args.dump_dirs:
        result["dumps"] = compare_dumps(*map(pathlib.Path, args.dump_dirs))
    result["all_equal"] = all(v["equal"] for v in result.values())
    out.parent.mkdir(parents=True, exist_ok=True)
    old = os.umask(0o077)
    try:
        out.write_text(json.dumps(result, indent=1, sort_keys=True) + "\n")
    finally:
        os.umask(old)
    print(json.dumps({k: (v["equal"] if isinstance(v, dict) else v) for k, v in result.items()}))
    return 0 if result["all_equal"] else 1


if __name__ == "__main__":
    sys.exit(main())
