"""Byte-overlay layer of the positive-control harness, and plugin requirements (no image needed)."""

import struct
import sys
import unittest

from _paths import TOOLS_DIR, enable_plugins

enable_plugins()

from volatility3.framework import contexts, interfaces  # noqa: E402
from volatility3.framework.configuration import requirements  # noqa: E402
from volatility3.framework.layers import physical  # noqa: E402
from volatility3.plugins.jetson import bpf, integrity, modules, syscalls  # noqa: E402

sys.path.insert(0, str(TOOLS_DIR))
import integrity_controls as ic  # noqa: E402


class SubstitutionTest(unittest.TestCase):
    def test_apply(self):
        data = bytes(range(16))
        self.assertEqual(ic.apply_substitutions(data, 0x100, []), data)
        out = ic.apply_substitutions(data, 0x100, [(0x104, b"\xaa\xbb")])
        self.assertEqual(out[4:6], b"\xaa\xbb")
        self.assertEqual(out[:4] + out[6:], data[:4] + data[6:])
        # partial overlaps at both ends
        out = ic.apply_substitutions(data, 0x100, [(0xFE, b"\x11\x22\x33"), (0x10F, b"\x44\x55")])
        self.assertEqual(out[0], 0x33)
        self.assertEqual(out[15], 0x44)
        self.assertEqual(ic.apply_substitutions(data, 0x100, [(0x200, b"\x01")]), data)

    def test_encode_roundtrip(self):
        subs = [(0x80001000, b"\x01\x02"), (0x80002008, bytes(8))]
        self.assertEqual(ic.decode(ic.encode(subs)), subs)
        self.assertEqual(ic.decode(""), [])


class OverlayLayerTest(unittest.TestCase):
    def build(self, subs):
        ctx = contexts.Context()
        base = physical.BufferDataLayer(ctx, "buf", "buf", bytes(range(256)) * 16)
        ctx.add_layer(base)
        join = interfaces.configuration.path_join
        ctx.config[join("ov", "base_layer")] = "buf"
        ctx.config[join("ov", "substitutions")] = ic.encode(subs)
        layer = ic.ByteOverlayLayer(ctx, "ov", "ov")
        ctx.add_layer(layer)
        return ctx, base, layer

    def test_transparent_without_substitutions(self):
        _, base, layer = self.build([])
        self.assertEqual(layer.read(0, 4096), base.read(0, 4096))
        self.assertEqual(layer.maximum_address, base.maximum_address)

    def test_substitution_visible_only_in_range(self):
        new = struct.pack("<Q", 0xFFFF800082D54380)
        _, base, layer = self.build([(0x208, new)])
        self.assertEqual(layer.read(0x208, 8), new)
        self.assertEqual(layer.read(0x200, 0x20)[8:16], new)
        whole = layer.read(0, 4096)
        original = base.read(0, 4096)
        changed = [i for i in range(4096) if whole[i] != original[i]]
        self.assertTrue(changed and min(changed) >= 0x208 and max(changed) < 0x210)

    def test_segment_table(self):
        """With ``segments`` the overlay maps physical addresses onto base offsets (LiME-style)."""
        ctx = contexts.Context()
        base = physical.BufferDataLayer(ctx, "file", "file", bytes(range(256)) * 16)
        ctx.add_layer(base)
        join = interfaces.configuration.path_join
        ctx.config[join("ov2", "base_layer")] = "file"
        ctx.config[join("ov2", "segments")] = "[[2147483648, 32, 1024, 1024]]"
        ctx.config[join("ov2", "substitutions")] = ic.encode([(0x80000010, b"\xee")])
        layer = ic.ByteOverlayLayer(ctx, "ov2", "ov2")
        self.assertEqual(layer.read(0x80000000, 16), base.read(32, 16))
        self.assertEqual(layer.read(0x80000010, 2), b"\xee" + base.read(49, 1))
        self.assertFalse(layer.is_valid(0x80000000 + 1024))

    def test_stacker_inactive_by_default(self):
        ctx, _, _ = self.build([])
        self.assertIsNone(ic.OverlayStacker.SUBSTITUTIONS)
        self.assertIsNone(ic.OverlayStacker.stack(ctx, "buf"))


class RequirementTest(unittest.TestCase):
    def test_aarch64_kernel_and_options(self):
        expected = {
            syscalls.Syscalls: {"table", "flagged"},
            modules.Modules: {"no_scan", "loose_scan", "build_id", "dump", "name"},
            bpf.Bpf: {"kind"},
            integrity.Integrity: {"details", "all_items", "no_stacks"},
        }
        for plugin, options in expected.items():
            with self.subTest(plugin=plugin.__name__):
                reqs = {r.name: r for r in plugin.get_requirements()}
                self.assertIsInstance(reqs["kernel"], requirements.ModuleRequirement)
                self.assertEqual(reqs["kernel"].requirements["layer_name"].architectures, ["AArch64"])
                self.assertTrue(options <= set(reqs), options - set(reqs))


if __name__ == "__main__":
    unittest.main()
