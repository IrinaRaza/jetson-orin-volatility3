#!/usr/bin/env python3
"""Repair symbol types that dwarf2json took from a same-named static variable.

dwarf2json types a symbol from the first DWARF variable with that name.  In a full vmlinux, a
global such as ``prb`` (``struct printk_ringbuffer *``, kernel/printk) can share its name with a
file-static variable in a driver (``drivers/ata/sata_sil24.c``: ``struct sil24_prb *prb``), and the
ISF then gives the global the driver's type.  The address is right (it comes from System.map),
the type is not, so e.g. ``linux.kmsg`` fails with "no attribute ... sil24_prb.desc_ring".

The reference ISF (the header route, symbols-headers/) types symbols only from the extern
declarations in kernel headers, which always describe the global.  For every symbol typed in both
ISFs with different, non-void types, this tool copies the reference type into the target ISF,
provided every struct/union/enum/base type it names exists in the target.  Symbols the reference
leaves untyped are not touched.

Usage:
  fix_symbol_types.py --isf symbols/linux/<dwarf>.json.xz --reference symbols-headers/linux/<hdr>.json.xz \
      --out symbols/linux/<dwarf>.json.xz [--dry-run]
"""
import argparse
import json
import lzma
import sys


def type_key(t):
    path = []
    while t.get("kind") in ("pointer", "array"):
        path.append(t["kind"])
        t = t.get("subtype", {})
    return "/".join(path) + ":" + str(t.get("name"))


def named_types(t):
    while t.get("kind") in ("pointer", "array"):
        t = t.get("subtype", {})
    if t.get("kind") in ("struct", "union", "class"):
        return [("user_types", t["name"])]
    if t.get("kind") == "enum":
        return [("enums", t["name"])]
    if t.get("kind") == "base":
        return [("base_types", t["name"])]
    return []


def load(path):
    opener = lzma.open if path.endswith(".xz") else open
    with opener(path, "rt") as fh:
        return json.load(fh)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--isf", required=True)
    ap.add_argument("--reference", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)
    isf, ref = load(args.isf), load(args.reference)
    fixed, skipped = [], []
    for name, rsym in sorted(ref["symbols"].items()):
        tsym = isf["symbols"].get(name)
        rtype, ttype = rsym.get("type"), (tsym or {}).get("type")
        if not (tsym and rtype and ttype) or ":void" in (type_key(rtype), type_key(ttype)):
            continue
        if tsym.get("address") != rsym.get("address") or type_key(rtype) == type_key(ttype):
            continue
        missing = [n for kind, n in named_types(rtype) if n not in isf[kind]]
        if missing:
            skipped.append((name, type_key(ttype), type_key(rtype), missing))
            continue
        fixed.append((name, type_key(ttype), type_key(rtype)))
        tsym["type"] = rtype
    for name, old, new in fixed:
        print(f"fixed   {name}: {old} -> {new}")
    for name, old, new, missing in skipped:
        print(f"skipped {name}: {old} (reference {new}; target lacks {missing})")
    if not args.dry_run:
        with lzma.open(args.out, "wt", preset=9) as fh:
            json.dump(isf, fh, separators=(",", ":"), sort_keys=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
