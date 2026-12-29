#!/usr/bin/env python3
"""Compare modules extracted from memory (stock ModuleExtract + jetson.linux_compat) with packaged .ko files.

docs/v2/file-recovery.md MX-1..MX-4.  ``--extracted`` holds ``<module name>.ko`` files (from
``validation/volshell_extract_modules.py``); ``--ref-root`` (repeatable) holds extracted packages.  A
module matches a packaged file when the names are equal after mapping ``-`` to ``_``.  Stdlib only;
writes counts and section names, no module bytes.
"""

import argparse
import collections
import json
import os
import struct
import sys

EM_AARCH64 = 0xB7


def parse_elf(data: bytes):
    if data[:4] != b"\x7fELF":
        raise ValueError("not ELF")
    elf_class, endian = data[4], data[5]
    if elf_class != 2 or endian != 1:
        raise ValueError("not ELF64 LSB")
    e_machine = struct.unpack_from("<H", data, 18)[0]
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    headers = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        name, stype, flags, addr, offset, size = struct.unpack_from("<IIQQQQ", data, off)
        headers.append((name, stype, offset, size))
    strtab = headers[e_shstrndx]
    names = data[strtab[2]: strtab[2] + strtab[3]]
    sections = {}
    for name, stype, offset, size in headers:
        sname = names[name: names.index(b"\x00", name)].decode("ascii", "replace")
        body = data[offset: offset + size] if stype != 8 else b""  # SHT_NOBITS
        sections.setdefault(sname, (stype, size, body))
    return {"machine": e_machine, "class": elf_class, "endian": endian, "sections": sections}


def build_id(sections):
    note = sections.get(".note.gnu.build-id")
    if not note or len(note[2]) < 16:
        return None
    namesz, descsz, ntype = struct.unpack_from("<III", note[2], 0)
    start = 12 + ((namesz + 3) & ~3)
    return note[2][start: start + descsz].hex()


def ref_index(roots):
    index = {}
    for root in roots:
        for directory, _, names in os.walk(root):
            for name in names:
                if name.endswith(".ko"):
                    index.setdefault(name[:-3].replace("-", "_"), []).append(os.path.join(directory, name))
    # depmod gives /updates/ precedence over the in-tree module of the same name
    for paths in index.values():
        paths.sort(key=lambda p: "/updates/" not in p)
    return index


def compare(extracted_path, ref_path):
    got = parse_elf(open(extracted_path, "rb").read())
    ref = parse_elf(open(ref_path, "rb").read())
    common = sorted(set(got["sections"]) & set(ref["sections"]) - {""})
    size_diff = [s for s in common if got["sections"][s][1] != ref["sections"][s][1]]
    text_g, text_r = got["sections"].get(".text", (0, 0, b""))[2], ref["sections"].get(".text", (0, 0, b""))[2]
    same = sum(1 for a, b in zip(text_g, text_r) if a == b)
    # Post-hoc (dated deviation 2026-10-13, see file-recovery.md): the kernel keeps no section sizes;
    # ModuleExtract sizes a section as "next section address - address", so loaded PROGBITS/NOBITS
    # sections can only be equal or larger (alignment padding, region ends, loader-sized .plt).
    smaller_alloc = [s for s in common if got["sections"][s][0] in (1, 8) and got["sections"][s][1] < ref["sections"][s][1]]
    equal = [s for s in common if got["sections"][s][1] == ref["sections"][s][1]]
    return {
        "sections_equal_size": len(equal),
        "mx3_posthoc_alloc_not_smaller": not smaller_alloc,
        "alloc_sections_smaller": smaller_alloc,
        "e_machine": hex(got["machine"]),
        "mx1": got["machine"] == EM_AARCH64 and got["class"] == 2 and got["endian"] == 1,
        "build_id_extracted": build_id(got["sections"]),
        "build_id_package": build_id(ref["sections"]),
        "mx2": build_id(got["sections"]) is not None and build_id(got["sections"]) == build_id(ref["sections"]),
        "sections_common": len(common),
        "sections_size_differs": size_diff,
        "mx3": not size_diff,
        "only_in_extracted": sorted(set(got["sections"]) - set(ref["sections"]) - {""}),
        "text_size": len(text_g),
        "text_size_package": len(text_r),
        "text_identical_fraction": round(same / len(text_r), 4) if text_r and len(text_g) >= len(text_r) else None,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--extracted", required=True)
    parser.add_argument("--ref-root", action="append", required=True)
    parser.add_argument("--focus", nargs="*", default=["nvmap", "nvgpu"])
    parser.add_argument("--out")
    args = parser.parse_args(argv)
    index = ref_index(args.ref_root)
    report = {"focus": {}, "all": collections.Counter(), "all_size_differs": collections.Counter()}
    for name in sorted(os.listdir(args.extracted)):
        if not name.endswith(".ko"):
            continue
        module = name[:-3]
        report["all"]["extracted"] += 1
        candidates = index.get(module.replace("-", "_"))
        ref = candidates[0] if candidates else None
        if candidates and len(candidates) > 1:
            report["all"]["name_in_several_packages"] += 1
        if ref is None:
            report["all"]["no_package_file"] += 1
            continue
        try:
            result = compare(os.path.join(args.extracted, name), ref)
        except (ValueError, struct.error) as excp:
            report["all"]["parse_error"] += 1
            continue
        report["all"]["with_package_file"] += 1
        report["all"]["mx1_aarch64"] += result["mx1"]
        report["all"]["build_id_equal"] += result["mx2"]
        report["all"]["build_id_missing"] += result["build_id_extracted"] is None
        report["all"]["sections_all_equal"] += result["mx3"]
        report["all"]["mx3_posthoc_alloc_not_smaller"] += result["mx3_posthoc_alloc_not_smaller"]
        for section in result["sections_size_differs"]:
            report["all_size_differs"][section] += 1
        if module in args.focus:
            report["focus"][module] = result
    report["pass_mx1_mx2_mx3"] = bool(report["focus"]) and all(
        r["mx1"] and r["mx2"] and r["mx3"] for r in report["focus"].values()
    ) and len(report["focus"]) == len(args.focus)
    text = json.dumps(report, indent=1, sort_keys=True, default=dict)
    if args.out:
        with open(args.out, "w") as handle:
            handle.write(text + "\n")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
