#!/usr/bin/env python3
"""Run every check of docs/SAMPLE-VALIDATION.md on the contest sample and print one PASS/FAIL table.

    python3 validation/check_sample.py --image sample.lime --records <RUN_DIR> [--vol .venv/bin/vol]

<RUN_DIR> is the folder of device records shipped with the sample (it holds pm/, logical/ and T2/;
its last component is the run name). The script runs one Volatility process at a time, writes all
outputs under --out (default work/sample-check/, which can hold names, paths and recovered bytes),
and calls the four validation scripts of this folder. Thresholds are the pre-specified criteria of
docs/validation.md. Each run writes to a fresh folder run-<time>/ under --out. A check without a
fresh result counts as FAIL. Exit status 0 only when every check passes.

Second sample (a system with a loaded test module): `--image sample2.lime --expect-alerts modules,netfilter,keyboard_notifiers`
runs only the banner check and jetson.integrity and passes when exactly these checks raise an ALERT.
"""
import argparse
import glob
import json
import pathlib
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent
PINNED_BYTES = 485_449_728  # default size of the test program's pinned buffer (--pinned-bytes)
STANDARD = [("pslist", "linux.pslist.PsList"), ("pstree", "linux.pstree.PsTree"), ("psaux", "linux.psaux.PsAux"),
            ("maps", "linux.proc.Maps"), ("boottime", "linux.boottime.Boottime"), ("lsof", "linux.lsof.Lsof")]


EXITS = {}


RESUME = False


def run(cmd, out_file, log):
    """Run one command, write stdout to out_file, record and return the exit status.
    With --resume, a command whose output file already exists and is not empty is not run again (its
    exit status is taken as 0: use this only to finish an interrupted check of the same image)."""
    if RESUME and pathlib.Path(out_file).exists() and pathlib.Path(out_file).stat().st_size > 0:
        print("  reusing:", out_file, file=sys.stderr)
        EXITS[pathlib.Path(out_file).name] = 0
        return 0
    print("  running:", " ".join(str(c) for c in cmd[:1] + cmd[-3:]), file=sys.stderr)
    with open(out_file, "wb") as out, open(log, "ab") as err:
        rc = subprocess.run([str(c) for c in cmd], stdout=out, stderr=err, cwd=REPO).returncode
    EXITS[pathlib.Path(out_file).name] = rc
    return rc


def load(path):
    try:
        return json.loads(pathlib.Path(path).read_text())
    except (OSError, ValueError):
        return None


def verdict(ok):
    """PASS, FAIL, or FAIL (no result) when the check produced nothing to judge."""
    return "FAIL (no result)" if ok is None else ("PASS" if ok else "FAIL")


def target_pid(records):
    meta = records / "logical" / "T2.meta"
    lines = meta.read_text().splitlines()
    return int(lines[1].split()[0])


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--image", required=True, type=pathlib.Path)
    ap.add_argument("--records", type=pathlib.Path, help="device-record folder <RUN_DIR> (not needed with --expect-alerts)")
    ap.add_argument("--expect-alerts", metavar="CHECKS",
                    help="second-sample mode: run only the banner check and jetson.integrity, and expect an ALERT in exactly "
                    "these checks (comma-separated, for example modules,netfilter,keyboard_notifiers) and none in the others")
    ap.add_argument("--vol", default=str(REPO / ".venv" / "bin" / "vol"))
    ap.add_argument("--out", type=pathlib.Path, default=REPO / "work" / "sample-check",
                    help="output folder; the validation scripts accept only a path with a work/ folder in it (default %(default)s)")
    ap.add_argument("--pid", type=int, help="target PID (default: from logical/T2.meta)")
    ap.add_argument("--resume", type=pathlib.Path, help="finish an interrupted check in this run-<time> folder of --out "
                    "(finished Volatility runs are not repeated; the final report of the release uses a full fresh run)")
    ap.add_argument("--pinned-bytes", type=int, default=PINNED_BYTES,
                    help="size of the test program's pinned buffer (default %(default)s)")
    a = ap.parse_args(argv)
    image = a.image.resolve()
    if not a.expect_alerts and not a.records:
        ap.error("--records is required unless --expect-alerts is given")
    records = a.records.resolve() if a.records else None
    run_id = records.name if records else image.stem
    pid = (a.pid or target_pid(records)) if records else 0
    global RESUME
    RESUME = a.resume is not None
    w = a.resume.resolve() if RESUME else a.out.resolve() / time.strftime("run-%Y%m%d-%H%M%S")
    w.mkdir(parents=True, exist_ok=RESUME)
    log = w / "stderr.log"
    vol = [a.vol, "-q", "-s", REPO / "symbols", "-p", REPO / "plugins", "-f", image]
    py = sys.executable
    rows = []

    # 1. Kernel banner and the standard process list through the layer
    run(vol + ["banners.Banners"], w / "banners.txt", log)
    banner_ok = EXITS["banners.txt"] == 0 and "6.8.12-1021-tegra" in (w / "banners.txt").read_text(errors="replace")
    rows.append(("Kernel banner matches the shipped symbols", "6.8.12-1021-tegra found", verdict(banner_ok)))

    if a.expect_alerts:
        expected = {c.strip() for c in a.expect_alerts.split(",") if c.strip()}
        run([a.vol, "-q", "-r", "csv"] + vol[2:] + ["jetson.integrity"], w / "integrity.csv", log)
        rows.append(("Kernel integrity: ALERT in the expected checks only", "ALERT in " + ", ".join(sorted(expected)),
                     verdict(_alerts_equal(w / "integrity.csv", expected))))
        return _report(rows, image, run_id, pid, w, a)

    # 2. Standard plugins for the device-record comparison (N2a-N2e)
    n1 = w / "n1n2" / run_id
    for name, plugin in STANDARD:
        (n1 / name).mkdir(parents=True, exist_ok=True)
        run([a.vol, "-q", "-r", "csv"] + vol[2:] + [plugin], n1 / name / "stdout.csv", log)
    subprocess.run([py, HERE / "compare_device_records.py", "--run-dir", records, "--n1-dir", n1,
                    "--out", w / "n2.json"], stdout=subprocess.DEVNULL, stderr=open(log, "ab"), cwd=REPO)
    n2 = load(w / "n2.json") or {}
    for key, label in (("N2a", "Process list against the device"), ("N2b", "Target process fields"),
                       ("N2c", "Memory areas of every process"), ("N2d", "Boot time"),
                       ("N2e", "Open files of the target")):
        part = n2.get(key, {})
        ok = part.get("pass")
        if isinstance(ok, dict):
            ok = all(v for v in ok.values() if v is not None) if ok else None
        rows.append((f"{key}: {label}", "pre-specified (docs/research/n1n2-plan.md)", verdict(ok)))

    # 3. Page ownership and memory areas against the pagemap records (V1a, V2, V3)
    (w / "pageowner").mkdir(exist_ok=True)
    run([a.vol, "-q", "-s", REPO / "symbols", "-p", REPO / "plugins", "-o", w / "pageowner", "-f", image,
         "jetson.pageowner", "--target-pid", pid, "--preset", "ai-inference", "--output-csv"], w / "pageowner.txt", log)
    run([a.vol, "-q", "-r", "csv"] + vol[2:] + ["jetson.gpubuffers", "--all-vmas", "--pid", pid],
        w / "gpubuffers-allvmas.csv", log)
    subprocess.run([py, HERE / "validate_pageowner.py", "--run-dir", records,
                    "--pageowner-csv", w / "pageowner" / "pageowner.pfn.csv", "--maps", records / "logical" / "T2.maps",
                    "--vmas-csv", w / "gpubuffers-allvmas.csv", "--out", w / "pageowner-validation.json"],
                   stdout=subprocess.DEVNULL, stderr=open(log, "ab"), cwd=REPO)
    po = load(w / "pageowner-validation.json") or {}
    cuda = (po.get("V1_class_metrics") or {}).get("TARGET_CUDA_HOST") or {}
    v1a = None if not cuda else (cuda.get("recall") or 0) >= 0.99 and (cuda.get("precision") or 0) >= 0.99
    rows.append(("V1a: pinned-buffer pages owned by the target", "recall and precision >= 0.99",
                 verdict(v1a) + (f" ({cuda.get('recall')} / {cuda.get('precision')})" if cuda else "")))
    v2 = po.get("V2_target_va") or {}
    v2_cuda = (v2.get("by_gt_class") or {}).get("TARGET_CUDA_HOST") or {}
    cuda_n = sum(v2_cuda.values())
    cuda_frac = v2_cuda.get("same_pfn", 0) / cuda_n if cuda_n else None
    v2_ok = None if v2.get("agreement") is None else (v2["agreement"] >= 0.98
                                                       and (cuda_frac is None or cuda_frac >= 0.99))
    rows.append(("V2: same physical page as the device for stable pages", ">= 0.98; pinned pages >= 0.99",
                 verdict(v2_ok) + (f" ({v2.get('agreement')} of {v2.get('stable_target_pages')};"
                                   f" pinned {cuda_frac if cuda_frac is None else round(cuda_frac, 6)})" if v2 else "")))
    v3 = po.get("V3_vmas") or {}
    v3_ok = None
    if v3.get("maps_vmas"):
        v3_ok = (v3["same_range"] / v3["maps_vmas"] >= 0.99 and v3["same_range_and_owner_class"] / max(1, v3["same_range"]) >= 0.99
                 and v3["dmabuf_vmas_maps"] == v3["dmabuf_vmas_plugin"])
    rows.append(("V3: memory areas and classes of the target", ">= 0.99; same dma-buf count",
                 verdict(v3_ok) + (f" ({v3.get('same_range')}/{v3.get('maps_vmas')})" if v3 else "")))

    # 4. Pinned-buffer bytes against the known pattern
    dump_dir = w / "gpubuf-dump"
    dump_dir.mkdir(exist_ok=True)
    run([a.vol, "-q", "-s", REPO / "symbols", "-p", REPO / "plugins", "-o", dump_dir, "-f", image,
         "jetson.gpubuffers", "--pid", pid, "--min-size", 16 << 20, "--dump"], w / "gpubuffers-dump.txt", log)
    dumps = sorted(glob.glob(str(dump_dir / "*CUDA_HOST*.dmp")))
    hb = None
    if dumps:
        subprocess.run([py, HERE / "validate_hostalloc_dump.py", *dumps, "--out", w / "hostalloc.json"],
                       stdout=subprocess.DEVNULL, stderr=open(log, "ab"), cwd=REPO)
        hb = load(w / "hostalloc.json")
    hb_ok = None if hb is None else bool(hb.get("all_indices_present")) and hb.get("tagged_mismatch") == 0
    rows.append(("Pinned-buffer bytes equal the known pattern", "every page present, 0 mismatches", verdict(hb_ok)))

    # 5. dma-buf list (DB-1 to DB-3)
    inv_dir, gb_dir = w / "dmabuf-pfn", w / "gpubuf-pfn"
    inv_dir.mkdir(exist_ok=True)
    gb_dir.mkdir(exist_ok=True)
    run([a.vol, "-q", "-r", "csv", "-s", REPO / "symbols", "-p", REPO / "plugins", "-o", inv_dir, "-f", image,
         "jetson.dmabufs", "--owners", "--pfn-list"], w / "dmabufs-inventory.csv", log)
    run([a.vol, "-q", "-r", "csv", "-s", REPO / "symbols", "-p", REPO / "plugins", "-o", gb_dir, "-f", image,
         "jetson.gpubuffers", "--pfn-list"], w / "gpubuffers-pfn.csv", log)
    subprocess.run([str(x) for x in (py, HERE / "validate_dmabufs.py", "--inventory", w / "dmabufs-inventory.csv",
                    "--inventory-dir", inv_dir, "--gpubuffers", w / "gpubuffers-pfn.csv", "--gpubuffers-dir", gb_dir,
                    "--maps", records / "logical" / "T2.maps", "--target-pid", pid, "--expect-size", a.pinned_bytes,
                    "--out", w / "dmabufs-validation.json")], stdout=subprocess.DEVNULL, stderr=open(log, "ab"), cwd=REPO)
    db = load(w / "dmabufs-validation.json") or {}
    db1 = (db.get("DB-1") or {}).get("pass")
    db2 = db.get("DB-2") or {}
    db2_ok = None if not db2 else all(db2.get(k, True) for k in ("a_pass", "b_pass", "c_pass", "d_pass"))
    db3 = (db.get("DB-3") or {}).get("pass")
    rows.append(("DB-1: every dma-buf decoded", ">= 0.99 of buffers", verdict(db1)))
    rows.append(("DB-2: dma-buf areas of processes consistent", "all sub-checks", verdict(db2_ok)))
    rows.append(("DB-3: target dma-buf areas equal the device maps", "equal count", verdict(db3)))

    # 6. Kernel integrity: no ALERT on an untampered system (summary table as CSV)
    run([a.vol, "-q", "-r", "csv"] + vol[2:] + ["jetson.integrity"], w / "integrity.csv", log)
    rows.append(("Kernel integrity: no ALERT", "0 ALERT in every check", verdict(_no_alert(w / "integrity.csv"))))

    return _report(rows, image, run_id, pid, w, a)


def _report(rows, image, run_id, pid, w, a):
    width = max(len(r[0]) for r in rows)
    print(f"\nSample check: {image.name}, records {run_id}, target PID {pid}\n")
    print(f"{'Check'.ljust(width)}  {'Criterion'.ljust(34)}  Result")
    for name, crit, res in rows:
        print(f"{name.ljust(width)}  {crit.ljust(34)}  {res}")
    bad_exits = {k: v for k, v in EXITS.items() if v != 0}
    if bad_exits:
        print("\nVolatility runs with a non-zero exit (see stderr.log):", bad_exits)
    print(f"\nOutputs and JSON reports: {w}")
    failed = [r for r in rows if not r[2].startswith("PASS")]
    return 1 if failed or bad_exits else 0


def _alerts_equal(csv_path, expected):
    """True when exactly the checks in `expected` have ALERT above 0 in the summary rows of jetson.integrity."""
    import csv
    try:
        rows = list(csv.DictReader(open(csv_path, newline="")))
    except OSError:
        return None
    if not rows or "ALERT" not in rows[0] or not all(str(r["ALERT"]).strip().isdigit() for r in rows):
        return None
    got = {r["Check"] for r in rows if int(str(r["ALERT"]).strip()) > 0}
    return got == expected


def _no_alert(csv_path):
    """True when the ALERT column of every summary row of jetson.integrity is 0; None without output."""
    import csv
    try:
        rows = list(csv.DictReader(open(csv_path, newline="")))
    except OSError:
        return None
    if not rows or "ALERT" not in rows[0]:
        return None
    values = [str(r["ALERT"]).strip() for r in rows]
    if not all(v.isdigit() for v in values):
        return None
    return all(int(v) == 0 for v in values)


if __name__ == "__main__":
    sys.exit(main())
