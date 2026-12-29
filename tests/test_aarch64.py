"""Synthetic AArch64 page tables: translation, Linux soft-present bits, kernel/user halves, walker."""

import struct
import unittest

from _paths import enable_plugins

enable_plugins()

from volatility3.framework import contexts, exceptions  # noqa: E402
from volatility3.framework.layers import physical  # noqa: E402
from volatility3.plugins.jetson import aarch64  # noqa: E402

PAGE = 0x1000
TABLE = 0b11  # valid table (L0-L2) / page (L3)
BLOCK = 0b01
AF = 1 << 10
PROT_NONE = 1 << 58
KBASE48 = (1 << 64) - (1 << 48)


class PhysBuilder:
    def __init__(self, size):
        self.mem = bytearray(size)

    def set(self, table, index, value):
        struct.pack_into("<Q", self.mem, table + 8 * index, value)

    def fill(self, pa, data):
        self.mem[pa:pa + len(data)] = data


def idx(va, shift):
    return (va >> shift) & 511


def build_48():
    """4-level tables.  Physical memory 8 MiB; tables at 0x1000-0x9000."""
    p = PhysBuilder(0x800000)
    u0, u1, u2, u3 = 0x1000, 0x2000, 0x3000, 0x4000
    k0, k1, k2, k3 = 0x5000, 0x6000, 0x7000, 0x8000
    # user: L0[0] -> L1 ; L1[0] -> L2 ; L2[2] -> L3 (VA 0x400000) ; L2[0] -> L3b (VA 0x0-0x1fffff)
    u3b = 0x9000
    p.set(u0, 0, u1 | TABLE)
    p.set(u1, 0, u2 | TABLE)
    p.set(u2, idx(0x400000, 21), u3 | TABLE)
    p.set(u2, idx(0x000000, 21), u3b | TABLE)
    p.set(u3, idx(0x400000, 12), 0x10000 | TABLE | AF)  # 4K page
    p.set(u3, idx(0x401000, 12), 0x20000 | TABLE | AF)  # 4K page, not physically adjacent
    p.set(u2, idx(0x600000, 21), 0x400000 | BLOCK | AF)  # 2 MiB block
    p.set(u3b, idx(0x7000, 12), 0x30000 | PROT_NONE | 0b10)  # Linux PROT_NONE (not hw-valid)
    p.set(u3b, idx(0x8000, 12), (5 << 9) | (1 << 3))  # swap-like entry: not present
    p.set(u1, idx(0x40000000, 30), 0x80000000 | BLOCK | AF)  # 1 GiB block outside the image
    # kernel: VA KBASE48 + 0x1000 -> 0x40000
    p.set(k0, 0, k1 | TABLE)
    p.set(k1, 0, k2 | TABLE)
    p.set(k2, 0, k3 | TABLE)
    p.set(k3, 1, 0x40000 | TABLE | AF)
    p.fill(0x10000 + PAGE - 4, b"ABCD")
    p.fill(0x20000, b"EFGH")
    p.fill(0x400000 + 0x1234, b"BLOCKDATA")
    p.fill(0x40000, b"KERNEL")
    return p, u0, k0


def make_layer(ctx, phys_name, ttbr0, ttbr1, va_bits=48, name="arm"):
    path = "config." + name
    ctx.config[path + ".memory_layer"] = phys_name
    ctx.config[path + ".page_map_offset"] = ttbr0
    if ttbr1 is not None:
        ctx.config[path + ".page_map_offset_kernel"] = ttbr1
    ctx.config[path + ".va_bits"] = va_bits
    layer = aarch64.LinuxAArch64(ctx, path, name)
    ctx.add_layer(layer)
    return layer


class AArch64LayerTest(unittest.TestCase):
    def setUp(self):
        self.p, self.u0, self.k0 = build_48()
        self.ctx = contexts.Context()
        self.ctx.add_layer(physical.BufferDataLayer(self.ctx, "config.phys", "phys", buffer=bytes(self.p.mem)))
        self.proc = make_layer(self.ctx, "phys", self.u0, self.k0, name="proc")
        self.kern = make_layer(self.ctx, "phys", self.k0, self.k0, name="kern")

    def test_metadata(self):
        self.assertEqual(self.proc.metadata["architecture"], "AArch64")
        self.assertEqual(self.proc.address_mask, (1 << 64) - 1)
        self.assertEqual(self.proc.page_size, 4096)

    def test_4k_pages_and_cross_page_read(self):
        self.assertEqual(self.proc.translate(0x400123), (0x10123, "phys"))
        self.assertEqual(self.proc.read(0x401000 - 4, 8), b"ABCDEFGH")

    def test_2m_block(self):
        self.assertEqual(self.proc.translate(0x600000 + 0x1234)[0], 0x401234)
        self.assertEqual(self.proc.read(0x601234, 9), b"BLOCKDATA")
        entry, size = self.proc.translate_entry(0x6ff000)
        self.assertEqual(size, 2 << 20)

    def test_1g_block_outside_image(self):
        physical_address, size, _ = self.proc._translate(0x40000000 + 0x5000)
        self.assertEqual((physical_address, size), (0x80005000, 1 << 30))
        self.assertFalse(self.proc.is_valid(0x40000000, 16))

    def test_prot_none_present_and_swap_not(self):
        self.assertEqual(self.proc.translate(0x7010)[0], 0x30010)
        with self.assertRaises(exceptions.InvalidAddressException):
            self.proc.translate(0x8000)

    def test_kernel_half_and_hole(self):
        self.assertEqual(self.proc.read(KBASE48 + 0x1000, 6), b"KERNEL")
        self.assertEqual(self.kern.read(KBASE48 + 0x1000, 6), b"KERNEL")
        with self.assertRaises(exceptions.InvalidAddressException):
            self.kern.translate(0x400000)  # kernel layer has no user half
        with self.assertRaises(exceptions.InvalidAddressException):
            self.proc.translate(1 << 50)  # non-canonical hole

    def test_padded_read_over_gaps(self):
        data = self.proc.read(0x3ff000, 0x3000, pad=True)
        self.assertEqual(data[:PAGE], b"\x00" * PAGE)
        self.assertEqual(data[2 * PAGE:2 * PAGE + 4], b"EFGH")

    def test_mapping_skips_unmapped_regions_quickly(self):
        runs = list(self.proc.mapping(0, 1 << 48, ignore_errors=True))
        starts = [r[0] for r in runs]
        self.assertIn(0x7000, starts)
        self.assertIn(0x400000, starts)
        self.assertIn(0x600000, starts)

    def test_leaf_mappings(self):
        leaves = {(v, p, s) for v, p, s, _ in self.proc.leaf_mappings(0, 1 << 48)}
        self.assertEqual(
            leaves,
            {
                (0x7000, 0x30000, PAGE),
                (0x400000, 0x10000, PAGE),
                (0x401000, 0x20000, PAGE),
                (0x600000, 0x400000, 2 << 20),
                (0x40000000, 0x80000000, 1 << 30),
            },
        )
        clipped = {v for v, _, _, _ in self.proc.leaf_mappings(0x400000, 0x401000)}
        self.assertEqual(clipped, {0x400000})
        kernel = list(self.kern.leaf_mappings(0, (1 << 64)))
        self.assertEqual([(v, p) for v, p, _, _ in kernel], [(KBASE48 + 0x1000, 0x40000)])

    def test_process_layer_clone_keeps_kernel_table(self):
        # task_struct.add_process_layer copies the parent configuration and swaps page_map_offset
        config = self.kern.build_configuration()
        config["memory_layer"] = "phys"
        config["page_map_offset"] = self.u0
        self.ctx.config.splice("config.clone", config)
        clone = aarch64.LinuxAArch64(self.ctx, "config.clone", "clone")
        self.assertEqual(clone.user_table, self.u0)
        self.assertEqual(clone.kernel_table, self.k0)
        self.assertEqual(clone._translate(0x400010)[0], 0x10010)


class AArch64VA39Test(unittest.TestCase):
    def test_three_levels(self):
        p = PhysBuilder(0x100000)
        l1, l2, l3 = 0x1000, 0x2000, 0x3000
        p.set(l1, 0, l2 | TABLE)
        p.set(l2, idx(0x400000, 21), l3 | TABLE)
        p.set(l3, 0, 0x8000 | TABLE | AF)
        ctx = contexts.Context()
        ctx.add_layer(physical.BufferDataLayer(ctx, "config.phys", "phys", buffer=bytes(p.mem)))
        layer = make_layer(ctx, "phys", l1, 0x9000, va_bits=39, name="va39")
        self.assertEqual(layer.translate(0x400010)[0], 0x8010)
        with self.assertRaises(exceptions.InvalidAddressException):
            layer.translate(1 << 40)  # beyond 39-bit user half


class VmcoreinfoParamsTest(unittest.TestCase):
    def test_params(self):
        info = {
            "NUMBER(kimage_voffset)": 0xFFFF7FFF7F000000,
            "SYMBOL(swapper_pg_dir)": 0xFFFF800082A00000,
            "KERNELOFFSET": 0x1200000,
            "NUMBER(VA_BITS)": 48,
            "NUMBER(TCR_EL1_T1SZ)": 16,
        }
        dtb, aslr, va_bits = aarch64.LinuxAArch64Stacker.params_from_vmcoreinfo(info)
        self.assertEqual(dtb, 0x103A00000)
        self.assertEqual((aslr, va_bits), (0x1200000, 48))
        self.assertIsNone(aarch64.LinuxAArch64Stacker.params_from_vmcoreinfo({"SYMBOL(swapper_pg_dir)": 1}))

    def test_intel_stackers_excluded_only_for_jetson(self):
        from volatility3.framework.automagic import linux as linux_magic

        self.assertIn("jetson", linux_magic.LinuxIntelStacker.exclusion_list)
        self.assertNotIn("linux", linux_magic.LinuxIntelStacker.exclusion_list)
        # the AArch64 stacker now also serves the stock linux.* plugins
        self.assertNotIn("linux", aarch64.LinuxAArch64Stacker.exclusion_list)
        self.assertIn("windows", aarch64.LinuxAArch64Stacker.exclusion_list)

    def test_intel_stackers_never_stack_on_aarch64(self):
        from volatility3.framework.automagic import linux as linux_magic
        from volatility3.framework.automagic import mac as mac_magic
        from volatility3.framework.automagic import windows as windows_magic

        case = AArch64LayerTest("test_metadata")
        case.setUp()
        ctx, layer = case.ctx, case.kern
        for stacker in (linux_magic.LinuxIntelStacker, linux_magic.LinuxIntelVMCOREINFOStacker,
                        mac_magic.MacIntelStacker, windows_magic.WindowsIntelStacker):
            self.assertIsNone(stacker.stack(ctx, layer.name), stacker.__name__)
        # re-running the guard does not wrap twice
        aarch64._exclude_intel_stackers_for_jetson_plugins()
        stack = linux_magic.LinuxIntelStacker.__dict__["stack"].__func__
        self.assertFalse(getattr(stack.__wrapped__, "_jetson_aarch64_guard", False))


if __name__ == "__main__":
    unittest.main()
