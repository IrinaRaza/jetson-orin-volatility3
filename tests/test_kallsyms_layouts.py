"""tools/kallsyms_extract.py: layout detection (6.8 and 5.15), the self-check, and real kernel Images.

The real-Image tests read paths from environment variables and skip when a file is absent:
  KALLSYMS_R36_IMAGE / KALLSYMS_R36_MAP  Linux 5.15 Image and its reference System.map (plain or .gz)
  KALLSYMS_R39_IMAGE / KALLSYMS_R39_MAP  Linux 6.8 Image and its reference System.map
                                         (defaults: work/pkgs/boot/Image and work/System.map)
"""

import gzip
import importlib.util
import os
import pathlib
import struct
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[1]
TOOL = REPO / "tools/kallsyms_extract.py"
SPEC = importlib.util.spec_from_file_location("kallsyms_extract", TOOL)
ke = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ke)

BASE = 0xFFFF800008000000
R39_BASE = 0xFFFF800080000000


def make_symbols(n):
    return [(BASE + 0x40 * i, "tT"[i % 2], f"sym_{i:05d}") for i in range(n)]


def build(syms, layout):
    al = lambda b: b + b"\0" * (-len(b) % 8)
    toks = [bytes([i]) if i else b"\xff" for i in range(256)]
    names, markers = b"", []
    for i, (_, t, nm) in enumerate(syms):
        if i % 256 == 0:
            markers.append(len(names))
        s = (t + nm).encode()
        names += bytes([len(s)]) + s
    offs = b"".join(struct.pack("<I", a - BASE) for a, _, _ in syms)
    relb, ns = struct.pack("<Q", 0), struct.pack("<I", len(syms))
    mk = b"".join(struct.pack("<I", m) for m in markers)
    tt = b"".join(t + b"\0" for t in toks)
    idx, o = b"", 0
    for t in toks:
        idx += struct.pack("<H", o)
        o += len(t) + 1
    pre = b"\x55" * 4096
    if layout == "6.8":
        blob = al(al(al(pre + ns) + names) + mk) + tt
        blob = al(blob) + idx
        blob = al(blob) + offs
        blob = al(blob) + relb + b"\x77" * (3 * len(syms))
    else:
        blob = al(al(pre + offs) + relb + ns)
        blob = al(al(blob) + names) + mk
        blob = al(blob) + tt
        blob = al(blob) + idx
    return blob + b"\x66" * 64


class SyntheticLayoutTest(unittest.TestCase):
    def check(self, layout, n, requested):
        syms = make_symbols(n)
        k = ke.Kallsyms(build(syms, layout), requested)
        self.assertEqual(k.layout, layout)
        self.assertEqual(k.n, n)
        self.assertEqual(k.symbols(BASE), syms)

    def test_auto_detects_each_layout(self):
        for layout in ("6.8", "5.15"):
            for n in (600, 601):  # even and odd counts exercise the offsets padding
                with self.subTest(layout=layout, n=n):
                    self.check(layout, n, "auto")

    def test_explicit_layout(self):
        for layout in ("6.8", "5.15"):
            with self.subTest(layout=layout):
                self.check(layout, 601, layout)


class SelfCheckTest(unittest.TestCase):
    def good(self):
        return [
            (BASE, "T", "_text"),
            (BASE + 0x10000, "T", "_stext"),
            (BASE + 0x20000, "D", "init_task"),
            (BASE + 0x30000, "R", "linux_banner"),
            (BASE + 0x40000, "B", "_end"),
        ]

    def test_consistent_table_passes(self):
        self.assertEqual(ke.self_check(self.good(), BASE, "6.8"), [])

    def test_missing_symbol_fails(self):
        syms = [s for s in self.good() if s[2] != "init_task"]
        self.assertTrue(any("init_task" in p for p in ke.self_check(syms, BASE, "6.8")))

    def test_symbol_outside_range_fails(self):
        syms = self.good()
        syms[3] = (BASE + 0x90000, "R", "linux_banner")
        self.assertTrue(any("linux_banner" in p for p in ke.self_check(syms, BASE, "6.8")))

    def test_wrong_relative_base_fails(self):
        self.assertTrue(ke.self_check(self.good(), BASE + 8, "6.8"))

    def test_out_of_order_fails(self):
        syms = self.good() + [(BASE + 0x2000, "t", "late"), (BASE + 0x1000, "t", "later")]
        self.assertTrue(any("order" in p for p in ke.self_check(syms, BASE, "6.8")))


def env_path(name, default=None):
    v = os.environ.get(name)
    p = pathlib.Path(v) if v else default
    return p if p and p.exists() else None


def run_tool(image, base, out, *extra):
    return subprocess.run(
        [sys.executable, str(TOOL), "image", str(image), "--relative-base", hex(base), "-o", str(out), *extra],
        capture_output=True, text=True,
    )


def read_ref(path):
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rb") as f:
        return f.read()


class RealImageTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.out = pathlib.Path(self.tmp.name) / "System.map"
        self.addCleanup(self.tmp.cleanup)

    def run_case(self, img_var, map_var, base, layout, defaults=(None, None)):
        img = env_path(img_var, defaults[0])
        ref = env_path(map_var, defaults[1])
        if not img or not ref:
            self.skipTest(f"{img_var} / {map_var} not available")
        r = run_tool(img, base, self.out)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"layout={layout} ", r.stderr)
        self.assertEqual(self.out.read_bytes(), read_ref(ref))
        return img

    def test_r36_linux_5_15_matches_reference(self):
        self.run_case("KALLSYMS_R36_IMAGE", "KALLSYMS_R36_MAP", BASE, "5.15")

    def test_r39_linux_6_8_matches_reference(self):
        self.run_case("KALLSYMS_R39_IMAGE", "KALLSYMS_R39_MAP", R39_BASE, "6.8",
                      (REPO / "work/pkgs/boot/Image", REPO / "work/System.map"))

    def test_forced_wrong_layout_fails_without_map(self):
        img = env_path("KALLSYMS_R36_IMAGE")
        if not img:
            self.skipTest("KALLSYMS_R36_IMAGE not available")
        r = run_tool(img, BASE, self.out, "--layout", "6.8")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("self-check", r.stderr)
        self.assertFalse(self.out.exists())


if __name__ == "__main__":
    unittest.main()
