#!/usr/bin/env python3
"""Compare page-cache pages recovered by ``jetson.files --dump`` with reference files (docs/v2/file-recovery.md FR-2, FR-3).

Inputs:

* ``--dump-dir``: the ``-o`` directory of ``jetson.files --dump`` (``files.manifest.csv``,
  ``files.pages.csv`` and the ``file.*.dat`` outputs);
* ``--ref-root`` (repeatable): directories holding extracted package trees (``dpkg-deb -x``);
  an image path and a reference path match when equal after dropping a leading ``/usr``;
* ``--l7``: optional E04 ``logical/L7-T0.sha256`` (whole-file hashes, FR-3).

Writes a JSON report with counts.  Mismatching or excluded files are named only by their path
inside the reference packages (public system files).  Stdlib only.
"""

import argparse
import collections
import csv
import hashlib
import json
import os
import sys

PAGE = 4096


def norm(path: str) -> str:
    path = path.strip()
    if path.endswith(" (deleted)"):
        path = path[: -len(" (deleted)")]
    if path.startswith("/usr/"):
        path = path[4:]
    return path


def reference_index(roots):
    index = {}
    duplicates = 0
    for root in roots:
        package = os.path.basename(os.path.normpath(root))
        for directory, _, names in os.walk(root):
            for name in names:
                full = os.path.join(directory, name)
                if os.path.islink(full) or not os.path.isfile(full):
                    continue
                key = norm("/" + os.path.relpath(full, root))
                if key in index:
                    duplicates += 1
                    continue
                index[key] = (full, os.path.getsize(full), package)
    return index, duplicates


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def analyse(args):
    with open(os.path.join(args.dump_dir, "files.manifest.csv"), newline="") as handle:
        manifest = list(csv.DictReader(handle))
    pages = collections.defaultdict(list)
    with open(os.path.join(args.dump_dir, "files.pages.csv"), newline="") as handle:
        for row in csv.DictReader(handle):
            pages[row["output"]].append(row)
    index, duplicates = reference_index(args.ref_root or [])

    fr2 = collections.Counter()
    per_package = collections.defaultdict(collections.Counter)
    excluded, mismatches, coverage = [], [], []
    seen_refs = set()
    for row in manifest:
        key = norm(row["path"])
        if key not in index:
            continue
        ref_path, ref_size, package = index[key]
        size = int(row["size"])
        seen_refs.add(key)
        if size != ref_size:
            fr2["excluded_version_differs"] += 1
            excluded.append({"path": key, "image_size": size, "reference_size": ref_size, "package": package})
            continue
        fr2["files_in_scope"] += 1
        per_package[package]["files"] += 1
        file_pages = (size + PAGE - 1) // PAGE
        compared = identical = 0
        with open(ref_path, "rb") as ref, open(os.path.join(args.dump_dir, row["output"]), "rb") as got:
            for page in pages[row["output"]]:
                i = int(page["index"])
                if i >= file_pages:
                    continue
                if page["in_image"] != "1":
                    fr2["pages_not_in_image"] += 1
                    continue
                if page["uptodate"] != "1":
                    fr2["pages_not_uptodate"] += 1
                    continue
                length = min(PAGE, size - i * PAGE)
                ref.seek(i * PAGE)
                got.seek(i * PAGE)
                a, b = ref.read(length), got.read(length)
                compared += 1
                if a == b:
                    identical += 1
                else:
                    differing = sum(1 for x, y in zip(a, b) if x != y)
                    mismatches.append({"path": key, "page": i, "bytes_differing": differing, "package": package})
        fr2["files_with_cached_pages"] += compared > 0
        fr2["pages_compared"] += compared
        fr2["pages_identical"] += identical
        fr2["file_pages_total"] += file_pages
        per_package[package]["pages_compared"] += compared
        per_package[package]["pages_identical"] += identical
        per_package[package]["file_pages"] += file_pages
        coverage.append(compared / file_pages if file_pages else 0.0)
    fr2["pages_mismatched"] = fr2["pages_compared"] - fr2["pages_identical"]
    fr2["reference_files"] = len(index)
    fr2["reference_duplicates_ignored"] = duplicates
    buckets = collections.Counter()
    for c in coverage:
        buckets["1.0" if c >= 1.0 else ">=0.5" if c >= 0.5 else ">0" if c > 0 else "0"] += 1
    report = {
        "FR-2": dict(fr2),
        "FR-2_pass": fr2["pages_mismatched"] == 0 and fr2["pages_compared"] > 0,
        "FR-2_coverage_total": fr2["pages_compared"] / fr2["file_pages_total"] if fr2["file_pages_total"] else None,
        "FR-2_coverage_buckets": dict(buckets),
        "FR-2_per_package": {k: dict(v) for k, v in per_package.items()},
        "FR-2_excluded": excluded,
        "FR-2_mismatches": mismatches[:200],
    }

    if args.l7:
        by_path = {row["path"].strip(): row for row in manifest}
        results = []
        groups = collections.OrderedDict()  # digest -> paths (symlink aliases share a digest)
        with open(args.l7) as handle:
            for line in handle:
                digest, _, path = line.strip().partition("  ")
                if len(digest) == 64 and all(c in "0123456789abcdef" for c in digest) and path:
                    groups.setdefault(digest, []).append(path)
        for digest, paths in groups.items():
            path = next((p for p in paths if p in by_path), paths[-1])
            row = by_path.get(path)
            entry = {"name": "model.gguf" if path.endswith(".gguf") else os.path.basename(path), "aliases": len(paths)}
            if row is None:
                entry["status"] = "not in page cache listing"
            else:
                size = int(row["size"])
                file_pages = (size + PAGE - 1) // PAGE
                good = {int(p["index"]) for p in pages[row["output"]]
                        if p["in_image"] == "1" and p["uptodate"] == "1" and int(p["index"]) < file_pages}
                entry["coverage"] = round(len(good) / file_pages, 6) if file_pages else 0.0
                if len(good) == file_pages:
                    entry["status"] = "match" if sha256_file(os.path.join(args.dump_dir, row["output"])) == digest else "MISMATCH"
                else:
                    entry["status"] = "partial"
            results.append(entry)
        counts = collections.Counter(e["status"] for e in results)
        report["FR-3"] = {"files": results, "counts": dict(counts), "pass": counts.get("MISMATCH", 0) == 0}
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dump-dir", required=True)
    parser.add_argument("--ref-root", action="append")
    parser.add_argument("--l7")
    parser.add_argument("--out")
    args = parser.parse_args(argv)
    report = analyse(args)
    text = json.dumps(report, indent=1, sort_keys=True)
    if args.out:
        with open(args.out, "w") as handle:
            handle.write(text + "\n")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
