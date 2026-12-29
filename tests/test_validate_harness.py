"""validate_pageowner.py on synthetic E04PMAP1 streams and a synthetic pageowner CSV."""

import argparse
import csv
import json
import pathlib
import struct
import tempfile
import unittest
import zlib

from _paths import load_harness

import validate_hostalloc_dump

harness = load_harness()

PRESENT = 1 << 63
SWAPPED = 1 << 62


def rec(tag, payload):
    if isinstance(payload, (dict, list)):
        payload = json.dumps(payload).encode()
    return struct.pack("<IQ", tag, len(payload)) + payload


def vma(index, start, end, path):
    return rec(2, {"index": index, "start": start, "end": end, "perms": "rw-p", "path": path, "rss_kb": 0, "vmflags": []})


def pages(index, pairs, nonpresent=0, swapped=0):
    body = struct.pack("<QQ", index, nonpresent)
    body += b"".join(struct.pack("<QQ", vp, PRESENT | pfn) for vp, pfn in pairs)
    body += b"".join(struct.pack("<QQ", 1000 + i, SWAPPED | 7) for i in range(swapped))
    return rec(3, body)


def stream(records):
    return b"E04PMAP1" + zlib.compress(b"".join(records))


CUDA = (0x10000000, 0x10000000 + (32 << 20))
HEAP = (0x5000, 0x8000)


def write_run(root: pathlib.Path, v1_csv: bool = False):
    run = root / "R-1"
    (run / "pm").mkdir(parents=True)
    p2a = [rec(1, {"pid": 100, "comm": "llama-server", "mode": "p"}),
           vma(0, *CUDA, "/dmabuf:"), pages(0, [(0, 1000), (1, 1001)]),
           vma(1, *HEAP, "[heap]"), pages(1, [(0, 2000), (1, 2001)], swapped=1),
           rec(9, {})]
    p2b = [rec(1, {"pid": 100, "comm": "llama-server", "mode": "pakc"}),
           vma(0, *CUDA, "/dmabuf:"), pages(0, [(0, 1000), (1, 1001)]),
           vma(1, *HEAP, "[heap]"), pages(1, [(0, 2000), (1, 2002)]),
           rec(7, {"pid": 100, "comm": "llama-server"}), vma(0, *CUDA, "/dmabuf:"), pages(0, [(0, 1000)]),
           rec(7, {"pid": 200, "comm": "firefox"}), vma(0, 0x9000, 0xA000, ""), pages(0, [(0, 3000)]),
           rec(4, b"\0" * 16), rec(5, b"\0" * 16), rec(6, {}), rec(9, {})]
    (run / "pm" / "R-1-P2A.pm").write_bytes(stream(p2a))
    (run / "pm" / "R-1-P2B.pm").write_bytes(stream(p2b))
    analysis = root / "analysis.json"
    analysis.write_text(json.dumps({"target_pid": 100, "P2_target_owner_table": {
        "LLAMA_CUDA_HOST": {"pages": 2}, "LLAMA_ANON_HEAP": {"pages": 1}, "UNSTABLE": {"pages": 2},
        "OUTSIDE_IMAGE": {"pages": 0}, "SWAPPED": {"P2A_entries": 1, "P2B_entries": 0}}}))
    rows = [
        (1000, 100, 0x10000000, CUDA, 0, 1, "CUDA_HOST", "TARGET_CUDA_HOST"),
        (1001, 100, 0x10001000, CUDA, 0, 1, "CUDA_HOST", "TARGET_CUDA_HOST"),
        (2000, 100, 0x5000, HEAP, 0, 1, "ANON", "TARGET_ANON"),
        (2002, 100, 0x6000, HEAP, 0, 1, "ANON", "TARGET_ANON"),
        (4000, 100, 0x30000, (0x30000, 0x31000), 0x4400, 0, "DRIVER_DEVICE", "TARGET_DRIVER"),
        (3000, 200, 0x9000, (0x9000, 0xA000), 0, 1, "ANON", "TARGET_ANON"),
        (5000, 200, 0xB000, (0xB000, 0xC000), 0, 1, "ANON", "TARGET_ANON"),
    ]
    old = {v: k for k, v in harness.V1_TO_V2.items()}
    csv_path = root / ("pageowner.v1.csv" if v1_csv else "pageowner.pfn.csv")
    with csv_path.open("w", newline="") as handle:
        w = csv.writer(handle)
        w.writerow(("pfn", "phys", "in_image", "pid", "comm", "vaddr", "vma_start", "vma_end",
                    "vm_flags", "pagemap_visible", "kind", "e04_class" if v1_csv else "owner_class", "n_owners"))
        for pfn, pid, va, (s, e), flags, visible, kind, cls in rows:
            if v1_csv:
                kind, cls = old.get(kind, kind), old[cls]
            w.writerow((pfn, hex(pfn << 12), 1, pid, "x", hex(va), hex(s), hex(e), hex(flags), visible, kind, cls, 1))
    return run, analysis, csv_path


class HarnessTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        self.run_dir, self.analysis, self.csv = write_run(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def args(self, **kw):
        base = dict(run_dir=str(self.run_dir), run_id=None, analysis_json=str(self.analysis),
                    pageowner_csv=str(self.csv), image=None, maps=None, vmas_csv=None, out="unused")
        base.update(kw)
        return argparse.Namespace(**base)

    def test_snapshot_parse(self):
        snap = harness.Snapshot.load(self.run_dir / "pm" / "R-1-P2B.pm")
        self.assertEqual(snap.pid, 100)
        self.assertEqual(snap.target[1000], "TARGET_CUDA_HOST")
        self.assertEqual(snap.target_allpid, {1000: "TARGET_CUDA_HOST"})
        self.assertEqual(snap.other, {3000})
        self.assertEqual(snap.target_va[0x6000], 2002)
        self.assertEqual(harness.Snapshot.load(self.run_dir / "pm" / "R-1-P2A.pm").swapped, 1)

    def test_report(self):
        report = harness.run(self.args())
        self.assertEqual(report["V0_status"], "MATCH")  # analysis.json keeps the study's LLAMA_* keys
        self.assertEqual(report["schema"], harness.SCHEMA)
        self.assertEqual(report["V0_target_table_e04"], {"TARGET_CUDA_HOST": 2, "TARGET_ANON": 1, "UNSTABLE": 2})
        m = report["V1_confusion_gt_rows_plugin_columns"]
        self.assertEqual(m["TARGET_CUDA_HOST"], {"TARGET_CUDA_HOST": 2})
        self.assertEqual(m["TARGET_ANON"], {"TARGET_ANON": 1})
        self.assertEqual(m["TARGET_GPU_CPU_VISIBLE"], {})
        self.assertEqual(m["UNSTABLE"], {"NOT_IN_ANY_PAGEMAP": 1, "TARGET_ANON": 1})
        self.assertEqual(m["OTHER_PROCESS"], {"OTHER_PROCESS": 1})
        self.assertEqual(m["NOT_IN_ANY_PAGEMAP"], {"PAGEMAP_INVISIBLE": 1, "OTHER_PROCESS": 1})
        self.assertAlmostEqual(report["V1_stable_agreement"], 4 / 6, places=5)
        self.assertEqual(report["V1_class_metrics"]["TARGET_CUDA_HOST"]["recall"], 1.0)
        va = report["V2_target_va"]
        self.assertEqual((va["stable_target_pages"], va["same_pfn"]), (3, 3))
        self.assertEqual(va["plugin_only_target_pages_by_kind"], {"DRIVER_DEVICE (VM_PFNMAP)": 1})
        self.assertEqual(report["V1_disagreement_examples_pfn"]["NOT_IN_ANY_PAGEMAP->OTHER_PROCESS"], [5000])

    def test_v1_csv_gives_the_same_report(self):
        _, _, v1_csv = write_run(self.root / "v1", v1_csv=True)
        self.assertEqual(harness.run(self.args(pageowner_csv=str(v1_csv))), harness.run(self.args()))

    def test_map_v1_report(self):
        v1 = {"schema": "jetson-volatility-validate-pageowner-v1",
              "V1_confusion_gt_rows_plugin_columns": {"LLAMA_FILE_GGUF": {"LLAMA_FILE_GGUF": 3}},
              "V1_disagreement_examples_pfn": {"LLAMA_ANON_HEAP->OTHER_PROCESS": [1]},
              "V2_target_va": {"plugin_only_target_pages_by_kind": {"FILE_GGUF (VM_PFNMAP)": 1}},
              "V3_vmas": {"same_range_and_e04_class": 5, "class_mismatch": {}}, "n": 1.5}
        self.assertEqual(harness.map_v1_report(v1), {
            "schema": harness.SCHEMA,
            "V1_confusion_gt_rows_plugin_columns": {"TARGET_FILE_MATCH": {"TARGET_FILE_MATCH": 3}},
            "V1_disagreement_examples_pfn": {"TARGET_ANON->OTHER_PROCESS": [1]},
            "V2_target_va": {"plugin_only_target_pages_by_kind": {"FILE_MATCH (VM_PFNMAP)": 1}},
            "V3_vmas": {"same_range_and_owner_class": 5, "class_mismatch": {}}, "n": 1.5})
        self.assertEqual(harness.map_v1_name("NOT_IN_ANY_PAGEMAP"), "NOT_IN_ANY_PAGEMAP")  # ground-truth term kept

    def test_parity_with_e04_owner_codes_when_available(self):
        """The harness ground truth must equal run_analysis_v2.owner_codes (sub-classes collapsed)."""
        import sys

        import os
        scripts = pathlib.Path(os.environ.get("E04_SCRIPTS", "/nonexistent"))
        saved = sys.dont_write_bytecode
        sys.dont_write_bytecode = True  # never write into the E04 tree
        sys.path.insert(0, str(scripts))
        try:
            import numpy as np
            import run_analysis_v2 as e04
        except Exception:
            self.skipTest("E04 pipeline (and numpy) not importable here")
        finally:
            sys.path.remove(str(scripts))
            sys.dont_write_bytecode = saved
        pm = self.run_dir / "pm"
        p2a, p2b = e04.PM(pm / "R-1-P2A.pm"), e04.PM(pm / "R-1-P2B.pm")
        pfns = np.array([1000, 1001, 2000, 2001, 2002, 3000, 4000, 5000], dtype=np.int64)
        theirs = [e04.OWNER_NAMES[int(c)].split("/")[0] for c in e04.owner_codes(pfns, p2a, p2b)]
        theirs = [harness.V1_TO_V2.get(t, t) for t in theirs]
        gt = harness.GroundTruth(harness.Snapshot.load(pm / "R-1-P2A.pm"), harness.Snapshot.load(pm / "R-1-P2B.pm"))
        self.assertEqual([gt.owner(int(p)) for p in pfns], theirs)

    def test_v0_mismatch_detected(self):
        data = json.loads(self.analysis.read_text())
        data["P2_target_owner_table"]["LLAMA_ANON_HEAP"]["pages"] = 9  # the study's own key
        self.analysis.write_text(json.dumps(data))
        self.assertEqual(harness.run(self.args())["V0_status"], "MISMATCH")

    def test_out_must_be_under_work(self):
        with self.assertRaises(SystemExit):
            harness.main(["--run-dir", str(self.run_dir), "--out", str(self.root / "report.json")])
        out = self.root / "work" / "report.json"
        self.assertEqual(harness.main(["--run-dir", str(self.run_dir), "--analysis-json", str(self.analysis),
                                       "--pageowner-csv", str(self.csv), "--out", str(out)]), 0)
        self.assertEqual(json.loads(out.read_text())["V0_status"], "MATCH")

    def test_maps_agreement(self):
        maps = self.root / "T2.maps"
        maps.write_text(f"{CUDA[0]:x}-{CUDA[1]:x} rw-s 00000000 00:0b 12 /dmabuf:\n"
                        f"{HEAP[0]:x}-{HEAP[1]:x} rw-p 00000000 00:00 0 [heap]\n"
                        "7f00000000-7f00010000 ---p 00000000 00:00 0 \n")
        vmas = self.root / "vmas.csv"
        # vol -r csv prints an anonymous VMA's NotAvailableValue path as "-"
        vmas.write_text("TreeDepth,PID,COMM,Start,End,Path\n"
                        f"0,100,llama-server,{CUDA[0]:#x},{CUDA[1]:#x},/dmabuf:\n"
                        f"0,100,llama-server,{HEAP[0]:#x},{HEAP[1]:#x},[heap]\n"
                        "0,100,llama-server,0x7f00000000,0x7f00010000,-\n")
        v3 = harness.vma_agreement(maps, vmas, 100)
        self.assertEqual((v3["same_range"], v3["same_range_and_owner_class"], v3["dmabuf_vmas_plugin"]), (3, 3, 1))


class RegressionScriptTest(unittest.TestCase):
    def test_line_mapping_and_compare(self):
        import validate_regression as vr

        self.assertEqual(vr.map_v1_line("Scope\tOwner\tOutcome\tE04 class\tPages\n"),
                         "Scope\tOwner\tOutcome\tOwner class\tPages\n")
        self.assertEqual(vr.map_v1_line("1,0x1000,1,7,x,0x1,0x0,0x2,0x1,1,FILE_GGUF,LLAMA_FILE_GGUF,1\n"),
                         "1,0x1000,1,7,x,0x1,0x0,0x2,0x1,1,FILE_MATCH,TARGET_FILE_MATCH,1\n")
        self.assertEqual(vr.map_v1_line("PID\tFILE_GGUF pages\tNOT_IN_ANY_PAGEMAP"), "PID\tFILE_MATCH pages\tUNMAPPED")
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "a").write_text("x,e04_class\n1,LLAMA_ANON_HEAP\n2,LLAMA_CUDA_HOST\n")
            (root / "b").write_text("x,owner_class\n1,TARGET_ANON\n2,TARGET_CUDA_HOST\n")
            (root / "c").write_text("x,owner_class\n1,TARGET_ANON\n2,TARGET_DRIVER\n3,TARGET_ANON\n")
            ok = vr.compare_lines(root / "a", root / "b")
            self.assertEqual((ok["lines"], ok["different"], ok["equal"]), (3, 0, True))
            bad = vr.compare_lines(root / "a", root / "c")
            self.assertEqual((bad["different"], bad["first_different_lines"], bad["equal"]), (2, [3, 4], False))
            for d in ("d1", "d2"):
                (root / d).mkdir()
                (root / d / "pid.1.0x0-0x1000.CUDA_HOST.dmp").write_bytes(b"\1" * 4096)
            self.assertTrue(vr.compare_dumps(root / "d1", root / "d2")["equal"])
            (root / "d2" / "pid.1.0x0-0x1000.CUDA_HOST.dmp").write_bytes(b"\2" * 4096)
            self.assertFalse(vr.compare_dumps(root / "d1", root / "d2")["equal"])


class HostallocTest(unittest.TestCase):
    def test_exact_pages(self):
        seed = 0x1234
        with tempfile.TemporaryDirectory() as tmp:
            dump = pathlib.Path(tmp) / "d.dmp"
            dump.write_bytes(validate_hostalloc_dump.expected_page(seed, 0) + validate_hostalloc_dump.expected_page(seed, 1)
                             + bytes(4096) + b"E04GTPG\0" + bytes(4088))
            report = validate_hostalloc_dump.check([dump])
        self.assertEqual((report["exact"], report["zero"], report["tagged_mismatch"]), (2, 1, 1))
        self.assertFalse(report["all_indices_present"])


if __name__ == "__main__":
    unittest.main()
