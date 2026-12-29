#!/usr/bin/env python3
"""Build a kernel-banner index of the ISF files under a symbols/ tree (symbols/banners.json).

The index has two parts:

* ``"version": 1`` and ``"linux": {<base64 banner>: [<location>, ...]}`` -- the identifier-list
  format that Volatility 3 reads with ``--remote-isf-url`` (``RemoteIdentifierFormat`` v1), the
  same idea as the banner lists of the community x86 symbol collections;
* ``"isf": [...]`` -- one entry per ISF file: banner text, path relative to the symbols/ tree,
  SHA-256 and size of the compressed file, producer, and the module name for type-only ISFs
  (no banner; loaded by name, e.g. the nvmap and nvgpu type tables).  Volatility ignores this key.

Locations are relative to the symbols/ tree unless ``--base-url`` is given.  Volatility cannot
resolve relative locations, so for remote use generate the index with the URL the tree is served
from, e.g. ``--base-url https://example.org/jetson-symbols/`` or, for a local test,
``--base-url file://$PWD/symbols/ --out work/banners.json``.

Usage: tools/isf/banner_index.py [--symbols symbols] [--out symbols/banners.json] [--base-url URL]
       tools/isf/banner_index.py --check     # exit 1 if symbols/banners.json is not up to date

Standard library only.  ISF files may be .json, .json.xz, .json.gz or .json.bz2.
"""

import argparse
import base64
import bz2
import gzip
import hashlib
import json
import lzma
import os
import sys

OPENERS = {".xz": lzma.open, ".gz": gzip.open, ".bz2": bz2.open, ".json": open}
SCHEMA = "jetson-volatility-banner-index-1"


def _opener(path):
    for suffix, opener in OPENERS.items():
        if path.endswith(suffix):
            return opener
    return None


def isf_files(root):
    """ISF files under ``root`` (sorted relative paths), skipping the index itself."""
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            rel = os.path.relpath(os.path.join(dirpath, name), root).replace(os.sep, "/")
            if rel == "banners.json" or ".json" not in name or _opener(name) is None:
                continue
            out.append(rel)
    return out


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def describe(root, rel):
    """Index entry of one ISF file (banner bytes kept for the Volatility section)."""
    path = os.path.join(root, rel)
    opener = _opener(rel)
    with opener(path, "rt", encoding="utf-8") as handle:
        doc = json.load(handle)
    meta = doc.get("metadata", {})
    entry = {"path": rel, "sha256": sha256_file(path), "size": os.path.getsize(path),
             "format": meta.get("format"), "producer": meta.get("producer", {})}
    banner = None
    symbols = doc.get("symbols", {})
    if "linux_banner" in symbols and symbols["linux_banner"].get("constant_data"):
        banner = base64.b64decode(symbols["linux_banner"]["constant_data"])
        entry["os"] = "linux"
        entry["banner"] = banner.rstrip(b"\0").decode("latin-1").rstrip("\n")
    else:
        linux = meta.get("linux", {})
        sources = [t.get("name") for t in linux.get("types", []) if t.get("name")]
        entry["os"] = "linux" if linux else None
        entry["types_only"] = sources
    return entry, banner


def build(root, base_url=None):
    index = {"version": 1, "linux": {}, "schema": SCHEMA, "isf": []}
    for rel in isf_files(root):
        entry, banner = describe(root, rel)
        index["isf"].append(entry)
        if banner is not None:
            location = (base_url.rstrip("/") + "/" + rel) if base_url else rel
            index["linux"].setdefault(base64.b64encode(banner).decode("ascii"), []).append(location)
    return index


def render(index):
    return json.dumps(index, indent=2, sort_keys=False) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--symbols", default="symbols", help="symbols tree to scan (default: symbols)")
    parser.add_argument("--out", help="output file (default: <symbols>/banners.json)")
    parser.add_argument("--base-url", help="prefix for the Volatility locations (URL the tree is served from)")
    parser.add_argument("--check", action="store_true", help="only compare with the existing file; exit 1 if it differs")
    args = parser.parse_args(argv)
    out = args.out or os.path.join(args.symbols, "banners.json")
    text = render(build(args.symbols, args.base_url))
    if args.check:
        try:
            with open(out, encoding="utf-8") as handle:
                same = handle.read() == text
        except FileNotFoundError:
            same = False
        print(f"{out}: {'up to date' if same else 'OUT OF DATE (re-run tools/isf/banner_index.py)'}")
        return 0 if same else 1
    with open(out, "w", encoding="utf-8") as handle:
        handle.write(text)
    index = json.loads(text)
    print(f"{out}: {len(index['linux'])} banner(s), {len(index['isf'])} ISF file(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
