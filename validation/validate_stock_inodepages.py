#!/usr/bin/env python3
"""FR-2s: stock ``linux.pagecache.InodePages --dump`` output against the reference file.

Usage: validate_stock_inodepages.py <InodePages csv stdout> <dump dir> <reference file> [jetson.files pages.csv dump dir]
Every page listed by InodePages (index < file pages) is compared with the reference bytes; when
the jetson.files dump directory is given, the set of page indices is compared with jetson.files'
list for the same path.  Prints counts as JSON.  Stdlib only.
"""
import csv
import json
import os
import sys

PAGE = 4096


def main(stdout_csv, dump_dir, ref_path, files_dir=None):
    lines = [l for l in open(stdout_csv) if l.strip()]
    rows = list(csv.DictReader(lines[next(i for i, l in enumerate(lines) if l.startswith("TreeDepth,")):]))
    dumps = [f for f in os.listdir(dump_dir) if f.endswith(".dmp")]
    ref = open(ref_path, "rb").read()
    size = len(ref)
    got = open(os.path.join(dump_dir, dumps[0]), "rb").read() if dumps else b""
    indices = sorted({int(r["Index"]) for r in rows})
    compared = identical = 0
    for i in indices:
        if i * PAGE >= size:
            continue
        a, b = ref[i * PAGE:(i + 1) * PAGE], got[i * PAGE:(i + 1) * PAGE]
        compared += 1
        identical += a == b
    out = {"stock_rows": len(rows), "dump_size": len(got), "reference_size": size, "pages_compared": compared,
           "pages_identical": identical, "file_pages": (size + PAGE - 1) // PAGE,
           "pass": compared > 0 and compared == identical and len(got) == size}
    if files_dir:
        name = os.path.basename(ref_path)
        target = [r for r in csv.DictReader(open(os.path.join(files_dir, "files.manifest.csv"))) if r["path"].endswith("/" + name)]
        if target:
            mine = {int(r["index"]) for r in csv.DictReader(open(os.path.join(files_dir, "files.pages.csv"))) if r["output"] == target[0]["output"]}
            out["same_page_set_as_jetson_files"] = mine == set(i for i in indices if i * PAGE < size)
    print(json.dumps(out, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
