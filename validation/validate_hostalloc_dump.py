#!/usr/bin/env python3
"""Byte-exact check of a jetson.gpubuffers --dump of E04 arm D's pinned buffer.

E04 arm D runs ``e04-hostalloc`` (prepared/e04-hostalloc.cu): one cudaMallocHost of 485,449,728 B
(118,518 pages) where page i = 8-byte tag "E04GTPG\\0", u64 i, u64 seed, then xorshift64* output.
Every page therefore names its own index and seed, and its full 4 KiB content is predictable
(e04lib.expected_page, mirrored below; G3(c) verified it on the device).

Given the dump of the CUDA_HOST VMA of the e04-hostalloc process (D-1 or D-2 T2 image), this
script counts pages that are byte-exact, tagged-but-different, zero, or other, and the distinct
page indices covered (118,518 expected).  It prints and writes counts only; the dump itself stays
under work/ (git-ignored).

    vol -f <E04>/evidence/formal/D-1/T2/D-1-T2.lime --plugin-dirs plugins -s symbols -o work/D-1 \\
        jetson.gpubuffers --pid <target> --dump
    python3 validation/validate_hostalloc_dump.py work/D-1/pid.<pid>.<start>-<end>.CUDA_HOST.dmp --out work/D-1/hostalloc.json
"""

import argparse
import json
import pathlib
import struct
import sys

PAGE = 4096
MASK64 = (1 << 64) - 1
TAG_PINNED = b"E04GTPG\0"
EXPECTED_PAGES = 485449728 // PAGE  # 118,518


def expected_page(seed: int, index: int, region_tag: bytes = b"E04GTPG") -> bytes:
    """Byte-exact mirror of fill_page() in prepared/e04-hostalloc.cu (= e04lib.expected_page)."""
    st = (seed ^ ((index * 0x9E3779B97F4A7C15) & MASK64)) & MASK64 or 1
    out = bytearray(region_tag.ljust(8, b"\0")[:8] + struct.pack("<QQ", index, seed))
    while len(out) < PAGE:
        x = st
        x ^= x >> 12
        x ^= (x << 25) & MASK64
        x ^= x >> 27
        st = x
        out += struct.pack("<Q", (x * 2685821657736338717) & MASK64)
    return bytes(out)


def check(paths, tag: bytes = TAG_PINNED) -> dict:
    counts = {"pages": 0, "exact": 0, "tagged_mismatch": 0, "zero": 0, "other": 0}
    indices = set()
    seeds = set()
    zero = bytes(PAGE)
    for path in paths:
        with open(path, "rb") as f:
            while True:
                page = f.read(PAGE)
                if len(page) < PAGE:
                    break
                counts["pages"] += 1
                if page == zero:
                    counts["zero"] += 1
                elif page[:8] == tag:
                    index, seed = struct.unpack_from("<QQ", page, 8)
                    seeds.add(seed)
                    if page == expected_page(seed, index, tag.rstrip(b"\0")):
                        counts["exact"] += 1
                        indices.add(index)
                    else:
                        counts["tagged_mismatch"] += 1
                else:
                    counts["other"] += 1
    counts["distinct_indices"] = len(indices)
    counts["expected_indices"] = EXPECTED_PAGES
    counts["all_indices_present"] = indices == set(range(EXPECTED_PAGES))
    counts["distinct_seeds"] = len(seeds)
    return counts


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("dumps", nargs="+", help="gpubuffers dump file(s) of the CUDA_HOST VMA(s)")
    ap.add_argument("--out", help="JSON report path (under work/)")
    args = ap.parse_args(argv)
    report = check(args.dumps)
    text = json.dumps(report, indent=1, sort_keys=True)
    print(text)
    if args.out:
        pathlib.Path(args.out).write_text(text + "\n")
    return 0 if report["all_indices_present"] and report["tagged_mismatch"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
