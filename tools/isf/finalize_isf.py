#!/usr/bin/env python3
"""Finalize the dwarf2json output into the committed Volatility 3 ISF.

dwarf2json was run with --elf-types <types.o> --system-map <System.map>; that gives all types
and every kallsyms address, but every symbol is typed "void".  This step:
  1. types the symbols from the DWARF variable declarations of the same object
     (dwarf2json --elf <types.o>, run here), e.g. init_task -> struct task_struct;
  2. sets linux_banner to char[len] with constant_data = the banner bytes read from memory
     (Volatility's symbol cache identifies Linux ISFs by symbols.linux_banner.constant_data);
  3. checks that every referenced type exists, validates against Volatility's ISF schema;
  4. writes the .json.xz.
"""
import base64
import json
import lzma
import subprocess
import sys
from pathlib import Path


def type_refs(t):
    """Yield (kind, name) of every named type referenced by a type descriptor."""
    if not isinstance(t, dict):
        return
    if t.get("kind") in ("struct", "union", "class", "base", "enum") and "name" in t:
        yield t["kind"], t["name"]
    for k in ("subtype", "type"):
        if k in t:
            yield from type_refs(t[k])


def exists(isf, kind, name):
    if kind == "base":
        return name in isf["base_types"] or name == "void"
    if kind == "enum":
        return name in isf["enums"]
    return name in isf["user_types"]


def main(raw_path, banner_path, out_path, types_obj):
    root = Path(__file__).resolve().parents[2]
    isf = json.load(open(raw_path))
    d2j = root / "work/toolchain/dwarf2json-linux-amd64"
    elf = json.loads(subprocess.run([str(d2j), "linux", "--elf", types_obj], check=True,
                                    capture_output=True).stdout)
    typed = 0
    for name, sym in isf["symbols"].items():
        e = elf["symbols"].get(name)
        if not e or e["type"] == {"kind": "base", "name": "void"}:
            continue
        if all(exists(isf, k, n) for k, n in type_refs(e["type"])):
            sym["type"] = e["type"]
            typed += 1

    banner = Path(banner_path).read_bytes()
    assert banner.startswith(b"Linux version ") and banner.endswith(b"\n\0"), "unexpected banner bytes"
    lb = isf["symbols"]["linux_banner"]
    lb["type"] = {"kind": "array", "count": len(banner), "subtype": {"kind": "base", "name": "char"}}
    lb["constant_data"] = base64.b64encode(banner).decode()

    # every user type member must reference an existing type
    missing = set()
    for tname, t in isf["user_types"].items():
        for f in t.get("fields", {}).values():
            for k, n in type_refs(f["type"]):
                if not exists(isf, k, n):
                    missing.add((k, n))
    if missing:
        print(f"WARNING: {len(missing)} referenced types missing, e.g. {sorted(missing)[:5]}", file=sys.stderr)

    # Volatility's own schemas.validate() silently returns True when jsonschema is missing,
    # so validate explicitly and say when it could not be done.
    try:
        import jsonschema
        schema_file = Path(__import__("volatility3").__file__).parent / "schemas" / f"schema-{isf['metadata']['format']}.json"
        jsonschema.validate(isf, json.load(open(schema_file)))
        print(f"schema validation ({schema_file.name}): valid", file=sys.stderr)
    except ImportError:
        print("schema validation skipped: jsonschema/volatility3 not importable in this Python", file=sys.stderr)

    with lzma.open(out_path, "wt", preset=9) as f:
        json.dump(isf, f, separators=(",", ":"), sort_keys=True)
    print(f"user_types={len(isf['user_types'])} enums={len(isf['enums'])} base_types={len(isf['base_types'])} "
          f"symbols={len(isf['symbols'])} typed_symbols={typed + 1} -> {out_path}", file=sys.stderr)


if __name__ == "__main__":
    main(*sys.argv[1:5])
