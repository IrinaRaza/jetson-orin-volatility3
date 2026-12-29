#!/usr/bin/env python3
"""Validate jetson.pageowner against E04's pagemap ground truth for one run.

Ground truth (read-only, never copied): an E04 run directory
``<study-dir>/evidence/formal/<RUN>/`` with

* ``pm/<RUN>-P2A.pm`` - target-process pagemap taken just BEFORE the T2 image,
* ``pm/<RUN>-P2B.pm`` - target + all-PID pagemap and kpage* taken just AFTER the T2 image,

both E04PMAP1 streams (``b"E04PMAP1"`` + zlib of tagged records; see e04lib.read_snapshot), and
``evidence/analysis-v2/<RUN>/analysis.json`` whose ``P2_target_owner_table`` holds E04's own
per-class page counts.

Names: the plugins (v2) use neutral owner-class names; E04 and the v1 plugins used the ``LLAMA_*``
names.  The harness reports in the v2 names and maps every v1/E04 name on input with the explicit
table :data:`V1_TO_V2` (analysis.json keys, a v1 ``pageowner.pfn.csv`` with an ``e04_class``
column).  The ground-truth class of a VMA is computed with the ``ai-inference`` preset, which is
E04's frozen G3(d) rule (tested for parity with ``e04lib.g3d_class``).  The ground-truth term
``NOT_IN_ANY_PAGEMAP`` is kept for the "no owner" row and column.

The harness re-derives E04's per-PFN P2 owner class (run_analysis_v2
.owner_codes, with the NOT_IN_ANY_PAGEMAP/<state> sub-classes collapsed, since they come from
kpageflags and not from ownership) and first checks that its counts equal analysis.json (V0).
It then compares the plugin's ``pageowner.pfn.csv`` with that ground truth:

* V1  per-PFN owner-class confusion matrix (target classes, OTHER_PROCESS, NOT_IN_ANY_PAGEMAP;
      E04's UNSTABLE kept as its own row; plugin-only PAGEMAP_INVISIBLE / OUTSIDE_IMAGE columns),
* V2  target virtual-page agreement: for every target virtual page present with the same PFN at
      P2a and P2b, does the plugin's page-table walk give the same PFN?
* V3  optional VMA agreement: target VMAs from ``logical/T2.maps`` against a ``vol -r csv`` export
      of ``jetson.gpubuffers --all-vmas --pid <target>``.

Output: a JSON report of counts only (plus at most 20 example PFNs per disagreement cell).  No
memory bytes, markers or paths from the evidence are written.  Run it with any Python >= 3.11;
it needs neither numpy nor Volatility (tomllib reads the preset).

Example::

    E04=<study-dir>
    vol -f $E04/evidence/formal/B-1/T2/B-1-T2.lime --plugin-dirs plugins -s symbols \\
        -o work/B-1 jetson.pageowner --output-csv --target-pid <pid from P2B header>
    python3 validation/validate_pageowner.py --run-dir $E04/evidence/formal/B-1 \\
        --analysis-json $E04/evidence/analysis-v2/B-1/analysis.json \\
        --pageowner-csv work/B-1/pageowner.pfn.csv --out work/B-1/validation.json
"""

import argparse
import collections
import csv
import importlib.util
import json
import os
import pathlib
import re
import struct
import sys
import zlib
from typing import Dict, Iterable, List, Optional, Set, Tuple

HERE = pathlib.Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("jetson_rules", HERE.parent / "plugins" / "jetson" / "rules.py")
rules = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("jetson_rules", rules)
_spec.loader.exec_module(rules)

PMAP_MAGIC = b"E04PMAP1"
PRESENT = 1 << 63
SWAPPED = 1 << 62
PFN_MASK = (1 << 55) - 1
PAGE = 4096
UNSTABLE = "UNSTABLE"
NIAP = "NOT_IN_ANY_PAGEMAP"  # ground-truth term for a page no pagemap reports
OTHER = rules.OTHER_PROCESS
GT_CLASSES = list(rules.TARGET_CLASSES) + [OTHER, NIAP, UNSTABLE]
PLUGIN_CLASSES = list(rules.TARGET_CLASSES) + [OTHER, NIAP, rules.PAGEMAP_INVISIBLE, rules.OUTSIDE_IMAGE]
EXAMPLES = 20
SCHEMA = "jetson-volatility-validate-pageowner-v2"
#: the frozen E04 G3(d) rule = the ai-inference preset
REFERENCE_RULES = rules.load_preset("ai-inference")

#: explicit E04 / v1 -> v2 name mapping (owner classes and the VMA kind)
V1_TO_V2 = {
    "LLAMA_CUDA_HOST": rules.TARGET_CUDA_HOST,
    "LLAMA_CUDA0_CPU_VISIBLE": rules.TARGET_GPU_CPU_VISIBLE,
    "LLAMA_DRIVER_UNASSIGNED": rules.TARGET_DRIVER,
    "LLAMA_ANON_HEAP": rules.TARGET_ANON,
    "LLAMA_FILE_GGUF": rules.TARGET_FILE_MATCH,
    "LLAMA_OTHER_MAPPING": rules.TARGET_OTHER_MAPPING,
    "FILE_GGUF": rules.KIND_FILE_MATCH,
}
#: v1 harness report keys renamed in v2
V1_REPORT_KEYS = {"same_range_and_e04_class": "same_range_and_owner_class"}
_V1_TOKEN = re.compile(r"\b(" + "|".join(sorted(V1_TO_V2, key=len, reverse=True)) + r")\b")


def map_v1_name(text: str) -> str:
    """Replace every v1/E04 name inside ``text`` (also in "A->B" and "KIND (VM_PFNMAP)" labels)."""
    return _V1_TOKEN.sub(lambda m: V1_TO_V2[m.group(1)], text)


def map_v1_report(obj):
    """A v1 report (or any JSON value) with every key and string mapped to the v2 names."""
    if isinstance(obj, dict):
        return {map_v1_name(V1_REPORT_KEYS.get(k, k)): map_v1_report(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [map_v1_report(v) for v in obj]
    if isinstance(obj, str):
        return SCHEMA if obj == "jetson-volatility-validate-pageowner-v1" else map_v1_name(obj)
    return obj


# ====================================================================== E04PMAP1 snapshot
class Snapshot:
    """One E04PMAP1 stream, reduced to what ownership needs.

    target:        PFN -> owner class from the target-process section (last occurrence wins)
    target_allpid: PFN -> owner class from the all-PID section rows of the target PID
    other:         PFNs mapped by any other PID in the all-PID section
    target_va:     virtual page address -> PFN for the target section
    vma_flags:     target VMA index -> smaps VmFlags list (to explain pagemap-invisible VMAs)
    """

    def __init__(self, data: bytes):
        if data[:8] != PMAP_MAGIC:
            raise ValueError("not an E04PMAP1 stream")
        raw = zlib.decompress(data[8:])
        self.header: dict = {}
        self.target: Dict[int, str] = {}
        self.target_allpid: Dict[int, str] = {}
        self.other: Set[int] = set()
        self.target_va: Dict[int, int] = {}
        self.target_vmas: Dict[int, dict] = {}
        self.swapped = 0
        section_pid: Optional[int] = None  # None = target section
        vmas: Dict[int, dict] = {}
        pos = 0
        while pos < len(raw):
            tag, length = struct.unpack_from("<IQ", raw, pos)
            pos += 12
            payload = raw[pos:pos + length]
            pos += length
            if tag == 1:
                self.header = json.loads(payload)
            elif tag == 7:
                section_pid = int(json.loads(payload)["pid"])
                vmas = {}
            elif tag == 2:
                d = json.loads(payload)
                vmas[d["index"]] = d
                if section_pid is None:
                    self.target_vmas[d["index"]] = d
            elif tag == 3:
                index = struct.unpack_from("<Q", payload, 0)[0]
                vma = vmas.get(index)
                cls = (rules.owner_class(vma["path"], vma["end"] - vma["start"], REFERENCE_RULES)
                       if vma else rules.TARGET_OTHER_MAPPING)
                for vpage, entry in struct.iter_unpack("<QQ", payload[16:]):
                    pfn = entry & PFN_MASK
                    if not (entry & PRESENT and pfn):
                        if section_pid is None and entry & SWAPPED:
                            self.swapped += 1
                        continue
                    if section_pid is None:
                        self.target[pfn] = cls
                        if vma is not None:
                            self.target_va[vma["start"] + vpage * PAGE] = pfn
                    elif section_pid == self.header.get("pid"):
                        self.target_allpid[pfn] = cls
                    else:
                        self.other.add(pfn)
            elif tag in (4, 5, 6, 9):
                continue  # kpageflags, kpagecount, counters, trailer: not needed for ownership
            else:
                raise ValueError(f"unknown record tag {tag}")

    @property
    def pid(self) -> Optional[int]:
        return self.header.get("pid")

    @classmethod
    def load(cls, path: pathlib.Path) -> "Snapshot":
        return cls(path.read_bytes())


class GroundTruth:
    """E04 P2 owner class per PFN (run_analysis_v2.owner_codes without the kpageflags sub-classes)."""

    def __init__(self, p2a: Optional[Snapshot], p2b: Snapshot):
        self.p2a, self.p2b = p2a, p2b
        self.target_pid = p2b.pid

    def owner(self, pfn: int) -> str:
        b = self.p2b.target.get(pfn)
        if b is None:
            b = self.p2b.target_allpid.get(pfn)
        if self.p2a is not None:
            a = self.p2a.target.get(pfn)
            if a is None and b is None:
                return OTHER if pfn in self.p2b.other else NIAP
            return a if a == b else UNSTABLE
        if b is None:
            return OTHER if pfn in self.p2b.other else NIAP
        return b

    def target_pfns(self) -> Set[int]:
        out = set(self.p2b.target) | set(self.p2b.target_allpid)
        if self.p2a is not None:
            out |= set(self.p2a.target)
        return out

    def known_pfns(self) -> Set[int]:
        return self.target_pfns() | self.p2b.other

    def target_table(self) -> Dict[str, int]:
        """Counts over every target PFN, as analysis.json P2_target_owner_table[*].pages."""
        return dict(collections.Counter(self.owner(p) for p in self.target_pfns()))

    def stable_target_va(self) -> Dict[int, int]:
        """Target virtual pages present with the same PFN at P2a and P2b."""
        if self.p2a is None:
            return dict(self.p2b.target_va)
        a = self.p2a.target_va
        return {va: pfn for va, pfn in self.p2b.target_va.items() if a.get(va) == pfn}


# ====================================================================== plugin CSV
class PluginOwners:
    """jetson.pageowner --output-csv: PFN -> [(pid, owner_class, vaddr, pagemap_visible)], plus in-image flags.

    Reads the v2 CSV (``owner_class``) and the v1 CSV (``e04_class``, names mapped with V1_TO_V2).
    """

    def __init__(self, rows: Iterable[dict]):
        self.owners: Dict[int, List[Tuple[int, str, int, bool]]] = collections.defaultdict(list)
        self.in_image: Dict[int, bool] = {}
        self.va: Dict[Tuple[int, int], Tuple[int, str, bool]] = {}
        for r in rows:
            pfn = int(r["pfn"])
            pid = int(r["pid"])
            vaddr = int(r["vaddr"], 16)
            visible = r["pagemap_visible"] == "1"
            if "owner_class" in r:
                cls, kind = r["owner_class"], r["kind"]
            else:
                cls, kind = V1_TO_V2.get(r["e04_class"], r["e04_class"]), V1_TO_V2.get(r["kind"], r["kind"])
            self.owners[pfn].append((pid, cls, vaddr, visible))
            self.in_image[pfn] = r["in_image"] == "1"
            self.va[(pid, vaddr)] = (pfn, kind, visible)

    @classmethod
    def load(cls, path: pathlib.Path) -> "PluginOwners":
        with path.open(newline="", encoding="utf-8") as handle:
            return cls(csv.DictReader(handle))

    def owner(self, pfn: int, target_pid: Optional[int]) -> str:
        owners = self.owners.get(pfn)
        if not owners:
            return NIAP
        if not self.in_image.get(pfn, True):
            return rules.OUTSIDE_IMAGE
        return rules.target_centric_class(owners, target_pid)


# ====================================================================== comparison
def confusion(gt: GroundTruth, plugin: PluginOwners, universe: Iterable[int]):
    matrix: Dict[str, Dict[str, int]] = {g: collections.Counter() for g in GT_CLASSES}
    examples: Dict[str, List[int]] = collections.defaultdict(list)
    for pfn in universe:
        g = gt.owner(pfn)
        p = plugin.owner(pfn, gt.target_pid)
        matrix.setdefault(g, collections.Counter())[p] += 1
        if g != p and g != UNSTABLE and len(examples[f"{g}->{p}"]) < EXAMPLES:
            examples[f"{g}->{p}"].append(pfn)
    return {g: dict(c) for g, c in matrix.items()}, dict(examples)


def class_metrics(matrix: Dict[str, Dict[str, int]]) -> Dict[str, dict]:
    out = {}
    stable_rows = {g: row for g, row in matrix.items() if g != UNSTABLE}
    for cls in set(GT_CLASSES + PLUGIN_CLASSES) - {UNSTABLE}:
        gt_n = sum(stable_rows.get(cls, {}).values())
        plugin_n = sum(row.get(cls, 0) for row in stable_rows.values())
        agree = stable_rows.get(cls, {}).get(cls, 0)
        if gt_n or plugin_n:
            out[cls] = {
                "gt_stable": gt_n,
                "plugin": plugin_n,
                "agree": agree,
                "recall": round(agree / gt_n, 6) if gt_n else None,
                "precision": round(agree / plugin_n, 6) if plugin_n else None,
            }
    return out


def va_agreement(gt: GroundTruth, plugin: PluginOwners) -> dict:
    stable = gt.stable_target_va()
    by_class = collections.defaultdict(collections.Counter)
    for va, pfn in stable.items():
        cls = gt.p2b.target.get(pfn, "?")
        got = plugin.va.get((gt.target_pid, va))
        if got is None:
            by_class[cls]["missing_in_plugin"] += 1
        elif got[0] == pfn:
            by_class[cls]["same_pfn"] += 1
        else:
            by_class[cls]["different_pfn"] += 1
    gt_any_va = set(gt.p2b.target_va) | (set(gt.p2a.target_va) if gt.p2a else set())
    plugin_only = collections.Counter()
    for (pid, va), (_, kind, visible) in plugin.va.items():
        if pid == gt.target_pid and va not in gt_any_va:
            plugin_only[f"{kind}{'' if visible else ' (VM_PFNMAP)'}"] += 1
    total = {k: sum(c[k] for c in by_class.values()) for k in ("same_pfn", "different_pfn", "missing_in_plugin")}
    n = sum(total.values())
    return {
        "stable_target_pages": n,
        **total,
        "agreement": round(total["same_pfn"] / n, 6) if n else None,
        "by_gt_class": {k: dict(v) for k, v in by_class.items()},
        "plugin_only_target_pages_by_kind": dict(plugin_only),
    }


def lime_page_count(path: pathlib.Path) -> Tuple[int, List[Tuple[int, int]]]:
    """In-image PFN ranges from LiME headers only (no payload is read)."""
    header = struct.Struct("<IIQQQ")
    ranges, off, size = [], 0, path.stat().st_size
    with path.open("rb") as f:
        while off < size:
            f.seek(off)
            magic, version, start, end, _ = header.unpack(f.read(header.size))
            if magic != 0x4C694D45 or end < start:
                raise ValueError(f"bad LiME header at {off}")
            ranges.append((start >> 12, (end + 1) >> 12))
            off += header.size + (end - start + 1)
    return sum(e - s for s, e in ranges), ranges


# ====================================================================== optional VMA check
def parse_maps(text: str) -> List[Tuple[int, int, str]]:
    out = []
    for line in text.splitlines():
        parts = line.split(None, 5)
        if len(parts) < 5:
            continue
        start, end = (int(x, 16) for x in parts[0].split("-"))
        out.append((start, end, parts[5].strip() if len(parts) > 5 else ""))
    return out


def vma_agreement(maps_path: pathlib.Path, vmas_csv: pathlib.Path, target_pid: int) -> dict:
    truth = parse_maps(maps_path.read_text(errors="replace"))
    with vmas_csv.open(newline="", encoding="utf-8") as handle:
        rows = [r for r in csv.DictReader(handle) if r.get("PID") and int(r["PID"]) == target_pid]
    # vol's CSV renderer prints NotAvailableValue (an anonymous VMA's empty path) as "-"
    plugin = {(int(r["Start"], 16), int(r["End"], 16)): ("" if r.get("Path") in (None, "", "-", "N/A") else r["Path"])
              for r in rows}
    same_range = same_class = 0
    class_mismatch = collections.Counter()
    for start, end, path in truth:
        got = plugin.get((start, end))
        if got is None:
            continue
        same_range += 1
        a = rules.owner_class(path, end - start, REFERENCE_RULES)
        b = rules.owner_class(got, end - start, REFERENCE_RULES)
        if a == b:
            same_class += 1
        else:
            class_mismatch[f"{a}->{b}"] += 1
    return {
        "maps_vmas": len(truth),
        "plugin_vmas": len(plugin),
        "same_range": same_range,
        "same_range_and_owner_class": same_class,
        "class_mismatch": dict(class_mismatch),
        "dmabuf_vmas_maps": sum(1 for _, _, p in truth if p.startswith("/dmabuf")),
        "dmabuf_vmas_plugin": sum(1 for p in plugin.values() if p.startswith("/dmabuf")),
    }


# ====================================================================== main
def run(args) -> dict:
    run_dir = pathlib.Path(args.run_dir)
    run_id = args.run_id or run_dir.name
    p2b = Snapshot.load(run_dir / "pm" / f"{run_id}-P2B.pm")
    p2a_path = run_dir / "pm" / f"{run_id}-P2A.pm"
    p2a = Snapshot.load(p2a_path) if p2a_path.exists() else None
    if p2a is not None and p2a.pid is None:
        p2a = None
    gt = GroundTruth(p2a, p2b)
    report = {"schema": SCHEMA, "run_id": run_id,
              "target_pid": gt.target_pid, "p2a_used": p2a is not None}

    # V0: the harness must reproduce E04's own table before anything is compared
    table = gt.target_table()
    report["V0_target_table_harness"] = table
    if args.analysis_json:
        e04 = json.loads(pathlib.Path(args.analysis_json).read_text())
        expected = {V1_TO_V2.get(k, k): v["pages"] for k, v in e04["P2_target_owner_table"].items()
                    if isinstance(v, dict) and "pages" in v and k not in ("OUTSIDE_IMAGE",) and v["pages"]}
        report["V0_target_table_e04"] = expected
        report["V0_status"] = "MATCH" if expected == {k: v for k, v in table.items() if v} else "MISMATCH"
        if e04.get("target_pid") not in (None, gt.target_pid):
            report["V0_status"] = "MISMATCH (target pid)"
    else:
        report["V0_status"] = "NOT RUN (no --analysis-json)"

    if not args.pageowner_csv:
        return report
    plugin = PluginOwners.load(pathlib.Path(args.pageowner_csv))
    plugin_in_image = {p for p, inside in plugin.in_image.items() if inside}
    universe = gt.known_pfns() | set(plugin.owners)
    matrix, examples = confusion(gt, plugin, sorted(universe))
    if args.image:
        in_image_pages, _ = lime_page_count(pathlib.Path(args.image))
        known_in_image = len(gt.known_pfns() | plugin_in_image)
        matrix.setdefault(NIAP, {})
        matrix[NIAP][NIAP] = matrix[NIAP].get(NIAP, 0) + max(0, in_image_pages - known_in_image)
        report["image_pages"] = in_image_pages
    report["V1_confusion_gt_rows_plugin_columns"] = matrix
    report["V1_class_metrics"] = class_metrics(matrix)
    stable_n = sum(sum(r.values()) for g, r in matrix.items() if g != UNSTABLE)
    stable_agree = sum(r.get(g, 0) for g, r in matrix.items() if g != UNSTABLE)
    report["V1_stable_agreement"] = round(stable_agree / stable_n, 6) if stable_n else None
    report["V1_disagreement_examples_pfn"] = examples
    report["V2_target_va"] = va_agreement(gt, plugin)
    if args.maps and args.vmas_csv:
        report["V3_vmas"] = vma_agreement(pathlib.Path(args.maps), pathlib.Path(args.vmas_csv), gt.target_pid)
    return report


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--run-dir", required=True, help="E04 evidence/formal/<RUN> directory (read-only)")
    ap.add_argument("--run-id", help="defaults to the run directory name")
    ap.add_argument("--analysis-json", help="E04 evidence/analysis-v2/<RUN>/analysis.json (V0 self-check)")
    ap.add_argument("--pageowner-csv", help="pageowner.pfn.csv from jetson.pageowner --output-csv")
    ap.add_argument("--image", help="the T2 LiME image (headers only are read) to count UNMAPPED agreement")
    ap.add_argument("--maps", help="E04 logical/T2.maps (V3)")
    ap.add_argument("--vmas-csv", help="vol -r csv output of jetson.gpubuffers --all-vmas --pid <target> (V3)")
    ap.add_argument("--out", required=True, help="report path; must be under work/ (git-ignored)")
    args = ap.parse_args(argv)
    out = pathlib.Path(args.out)
    if "work" not in out.resolve().parts:
        ap.error("--out must be under a work/ directory (git-ignored)")
    report = run(args)
    out.parent.mkdir(parents=True, exist_ok=True)
    old = os.umask(0o077)
    try:
        out.write_text(json.dumps(report, indent=1, sort_keys=True) + "\n")
    finally:
        os.umask(old)
    print(json.dumps({k: report.get(k) for k in ("run_id", "target_pid", "V0_status", "V1_stable_agreement")}))
    return 0 if report["V0_status"] in ("MATCH", "NOT RUN (no --analysis-json)") else 2


if __name__ == "__main__":
    sys.exit(main())
