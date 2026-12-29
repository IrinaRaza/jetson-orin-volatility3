#!/usr/bin/env python3
"""Check jetson.dmabufs against jetson.gpubuffers and E04 T2.maps (docs/v2/device-artefacts.md DB-1..DB-4).

Inputs (all produced with ``-r csv``):

* ``--inventory``: ``jetson.dmabufs --owners --pfn-list`` stdout (one row per buffer and reference),
  ``--inventory-dir``: its output directory (``dmabuf.<addr>.pfns.csv``);
* ``--gpubuffers``: ``jetson.gpubuffers --pfn-list`` stdout over all processes,
  ``--gpubuffers-dir``: its output directory (``pid.<pid>.<start>-<end>.<kind>.pfns.csv``);
* ``--maps``: E04 ``logical/T2.maps`` of the target, ``--target-pid``;
* ``--walk-log``: optional stderr of the inventory run with ``-vv`` (not required).

Writes a counts-only JSON report (no paths, names or bytes).  Stdlib only.
"""

import argparse
import collections
import csv
import json
import os
import sys

DMABUF_KINDS = ("CUDA_HOST", "DMABUF_SMALL")


def kind_of(row):
    """jetson.gpubuffers kind; tolerant of the v2 renames (e.g. TARGET_CUDA_HOST)."""
    kind = row.get("Kind", "")
    if "CUDA_HOST" in kind:
        return "CUDA_HOST"
    if "DMABUF" in kind:
        return "DMABUF_SMALL"
    return kind


def read_rows(path):
    with open(path, newline="") as handle:
        lines = [line for line in handle if line.strip()]
    start = next(i for i, line in enumerate(lines) if line.startswith("TreeDepth,"))
    return list(csv.DictReader(lines[start:]))


def read_pfns(path):
    with open(path, newline="") as handle:
        return {int(row["pfn"], 16) for row in csv.DictReader(handle)}


def analyse(args):
    inv = read_rows(args.inventory)
    gpu = read_rows(args.gpubuffers)

    buffers = {}
    refs = collections.defaultdict(list)  # (pid, start, end) -> [buffer address]
    for row in inv:
        addr = row["Address"]
        buffers.setdefault(addr, row)
        reference = row.get("Reference", "")
        if reference.startswith("vma "):
            start, end = (int(x, 16) for x in reference[4:].split("-"))
            refs[(int(row["PID"]), start, end)].append(addr)

    report = {}
    # DB-1
    checks = collections.Counter(row["Check"] == "ok" for row in buffers.values())
    sizes_ok = sum(1 for row in buffers.values() if int(row["Size"]) > 0 and int(row["Size"]) % 4096 == 0)
    report["DB-1"] = {
        "buffers": len(buffers),
        "check_ok": checks[True],
        "size_ok": sizes_ok,
        "fraction_ok": checks[True] / len(buffers) if buffers else None,
        "pass": bool(buffers) and checks[True] / len(buffers) >= 0.99,
    }

    # DB-2
    dma_vmas = [r for r in gpu if kind_of(r) in DMABUF_KINDS]
    resolved = unique = 0
    cuda = []
    for r in dma_vmas:
        key = (int(r["PID"]), int(r["Start"], 16), int(r["End"], 16))
        hits = refs.get(key, [])
        resolved += bool(hits)
        unique += len(set(hits)) == 1
        if kind_of(r) == "CUDA_HOST":
            cuda.append((r, sorted(set(hits))))
    size_ok = subset_ok = subset_checked = 0
    cuda_buffers = set()
    detail = []
    for r, hits in cuda:
        if len(hits) != 1:
            continue
        buf = buffers[hits[0]]
        cuda_buffers.add(hits[0])
        vma_size = int(r["End"], 16) - int(r["Start"], 16)
        size_ok += int(buf["Size"]) >= vma_size
        entry = {"vma_pages": vma_size // 4096, "buffer_pages": int(buf["Size"]) // 4096,
                 "vma_present": int(r["Present pages"]), "page_source": buf["Page source"]}
        if buf["Page source"].startswith("nvmap"):
            vma_file = os.path.join(args.gpubuffers_dir, f"pid.{r['PID']}.{int(r['Start'], 16):#x}-{int(r['End'], 16):#x}.{r['Kind']}.pfns.csv")
            buf_file = os.path.join(args.inventory_dir, f"dmabuf.{int(hits[0], 16):#x}.pfns.csv")
            if os.path.exists(vma_file) and os.path.exists(buf_file):
                vma_pfns, buf_pfns = read_pfns(vma_file), read_pfns(buf_file)
                subset_checked += 1
                subset_ok += vma_pfns <= buf_pfns
                entry.update({"vma_pfns": len(vma_pfns), "buffer_pfns": len(buf_pfns),
                              "vma_pfns_in_buffer": len(vma_pfns & buf_pfns)})
        detail.append(entry)
    report["DB-2"] = {
        "dmabuf_vmas_gpubuffers": len(dma_vmas),
        "a_resolved": resolved,
        "a_unique": unique,
        "a_pass": unique == len(dma_vmas),
        "cuda_host_vmas": len(cuda),
        "b_size_ok": size_ok,
        "b_pass": size_ok == len(cuda),
        "c_checked": subset_checked,
        "c_subset": subset_ok,
        "c_pass": subset_ok == subset_checked,
        "cuda_host_buffers": len(cuda_buffers),
        "cuda_host_buffer_bytes": sum(int(buffers[a]["Size"]) for a in cuda_buffers),
        "cuda_host_detail": detail,
    }
    if args.expect_size:
        target_sizes = {int(buffers[a]["Size"]) for (pid, _, _), addrs in refs.items() if pid == args.target_pid for a in addrs}
        report["DB-2"]["d_expect_size"] = args.expect_size
        report["DB-2"]["d_pass"] = args.expect_size in target_sizes
        report["DB-2"]["d_target_sizes_ge_16MiB"] = sorted(s for s in target_sizes if s >= 16 << 20)

    # DB-3
    if args.maps and os.path.exists(args.maps):
        with open(args.maps) as handle:
            maps_dmabuf = sum(1 for line in handle if "/dmabuf" in line)
        target_vmas = sum(len(set(addrs)) > 0 for (pid, _, _), addrs in refs.items() if pid == args.target_pid)
        report["DB-3"] = {"t2_maps_dmabuf": maps_dmabuf, "inventory_target_vmas": target_vmas, "pass": maps_dmabuf == target_vmas}
    else:
        report["DB-3"] = {"pass": None, "note": "T2.maps not available for this run"}

    # DB-4
    per = collections.defaultdict(lambda: {"buffers": 0, "bytes": 0, "pages_known": 0, "in_image": 0, "with_owner": 0})
    devices = collections.Counter()
    owners = collections.defaultdict(set)
    for row in inv:
        if row["PID"] not in ("-1", ""):
            owners[row["Address"]].add(row["PID"])
    for addr, row in buffers.items():
        p = per[row["Exporter"]]
        p["buffers"] += 1
        p["bytes"] += int(row["Size"])
        p["pages_known"] += int(row["Pages"])
        p["in_image"] += int(row["In image"])
        p["with_owner"] += bool(owners.get(addr))
        devices[row["Devices"] or "(none)"] += 1
    report["DB-4"] = {
        "per_exporter": per,
        "attachment_device_sets": dict(devices),
        "page_sources": dict(collections.Counter(row["Page source"] for row in buffers.values())),
        "owning_processes": len({pid for s in owners.values() for pid in s}),
    }
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--inventory", required=True)
    parser.add_argument("--inventory-dir", required=True)
    parser.add_argument("--gpubuffers", required=True)
    parser.add_argument("--gpubuffers-dir", required=True)
    parser.add_argument("--maps")
    parser.add_argument("--target-pid", type=int, required=True)
    parser.add_argument("--expect-size", type=int, default=0)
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
