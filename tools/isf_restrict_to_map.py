#!/usr/bin/env python3
"""Restrict a dwarf2json Linux ISF to the symbols of a reference System.map.

Used for the DWARF route (docs/symbols-from-debuginfo.md): types come from a
locally rebuilt vmlinux with full DWARF, but symbol addresses must be those of
the kernel that actually ran on the device. dwarf2json already lets a
--system-map override the addresses of symbols present in both inputs; this
tool removes every symbol that exists only in the local build (file-name
symbols, $x/$d mapping symbols, and the few symbols whose names differ between
the public source and NVIDIA's build), then checks that every remaining address
equals the reference map. It also gives linux_banner a concrete array length.

Usage:
  isf_restrict_to_map.py --isf isf-raw.json --system-map System.map \
      --expect-banner-file banner.txt --out out.json.xz
"""
import argparse
import base64
import collections
import json
import lzma
import sys


def load_map(path):
    addrs = collections.defaultdict(set)
    with open(path) as fh:
        for line in fh:
            parts = line.split()
            if len(parts) < 3:
                continue
            addrs[parts[2]].add(int(parts[0], 16))
    return addrs


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--isf", required=True)
    ap.add_argument("--system-map", required=True)
    ap.add_argument("--expect-banner-file",
                    help="file holding the expected linux_banner text (one line, no trailing newline needed)")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    with open(args.isf) as fh:
        isf = json.load(fh)
    ref = load_map(args.system_map)

    syms = isf["symbols"]
    before = len(syms)
    dropped = [n for n in syms if n not in ref]
    for n in dropped:
        del syms[n]

    mismatched = [n for n, s in syms.items() if s.get("address") not in ref[n]]
    if mismatched:
        sys.exit("address mismatch for %d symbols, e.g. %s" % (len(mismatched), mismatched[:10]))

    banner = syms.get("linux_banner", {}).get("constant_data")
    if not banner:
        sys.exit("linux_banner constant_data missing")
    banner_raw = base64.b64decode(banner)
    banner_text = banner_raw.rstrip(b"\0").decode("ascii", "replace")
    # The DWARF declaration is `const char linux_banner[]`, so dwarf2json emits an array of
    # count 0, which Volatility cannot read. Size it from the constant data (as built).
    btype = syms["linux_banner"].get("type", {})
    if btype.get("kind") == "array" and not btype.get("count"):
        btype["count"] = len(banner_raw)
    if args.expect_banner_file:
        with open(args.expect_banner_file) as fh:
            want = fh.read().strip()
        if banner_text.strip() != want:
            sys.exit("banner differs:\n  isf:  %r\n  want: %r" % (banner_text, want))

    with lzma.open(args.out, "wt") as fh:
        json.dump(isf, fh, separators=(",", ":"), sort_keys=True)

    print("symbols: %d -> %d (dropped %d not in reference map)" % (before, len(syms), len(dropped)))
    print("user_types: %d, enums: %d, base_types: %d" % (
        len(isf["user_types"]), len(isf["enums"]), len(isf["base_types"])))
    print("banner: %s" % banner_text.strip())


if __name__ == "__main__":
    main()
