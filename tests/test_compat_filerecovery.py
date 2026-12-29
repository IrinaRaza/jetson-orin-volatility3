"""jetson.linux_compat arm64 helper fixes (page -> paddr, EM_AARCH64, bounded qstr) and jetson.files internals."""

import csv
import io
import struct
import types
import unittest

from _paths import enable_plugins

enable_plugins()

from volatility3.framework.symbols.linux import extensions  # noqa: E402
from volatility3.framework.symbols.linux.utilities import modules as linux_modules  # noqa: E402
from volatility3.plugins.jetson import dmabufs, files, linux_compat  # noqa: E402


class VmemmapTest(unittest.TestCase):
    def test_6_8_formula_matches_image_value(self):
        # validation images: memstart_addr 0x80000000, VA_BITS 48, sizeof(struct page) 64 -> VMCOREINFO value
        self.assertEqual(linux_compat.vmemmap_from_memstart(0x80000000, 48, 64), 0xFFFFFBFFFE000000)
        # VMEMMAP_START itself (memstart 0) is -(1 << (48 - 6))
        self.assertEqual(linux_compat.vmemmap_from_memstart(0, 48, 64), (1 << 64) - (1 << 42))
        self.assertEqual(linux_compat.vmemmap_from_memstart(0, 39, 64), (1 << 64) - (1 << 33))

    def test_parse_vmcoreinfo(self):
        text = (
            "OSRELEASE=6.8.12-1021-tegra\nPAGESIZE=4096\nSYMBOL(swapper_pg_dir)=ffff800081d63000\n"
            "NUMBER(VA_BITS)=48\nNUMBER(VMEMMAP_START)=0xfffffc0000000000\nNUMBER(PHYS_OFFSET)=0x80000000\n"
            "KERNELOFFSET=5f5f7e980000\nSIZE(page)=64\n"
        )
        info = linux_compat.parse_vmcoreinfo(text)
        self.assertEqual(info["NUMBER(VA_BITS)"], 48)
        self.assertEqual(info["NUMBER(VMEMMAP_START)"], 0xFFFFFC0000000000)
        self.assertEqual(info["SYMBOL(swapper_pg_dir)"], 0xFFFF800081D63000)
        self.assertEqual(info["KERNELOFFSET"], 0x5F5F7E980000)
        self.assertNotIn("OSRELEASE", info)
        vm = (info["NUMBER(VMEMMAP_START)"] - (info["NUMBER(PHYS_OFFSET)"] >> 12) * 64) % (1 << 64)
        self.assertEqual(vm, linux_compat.vmemmap_from_memstart(0x80000000, 48, 64))

    def test_vmemmap_info_conversions(self):
        info = linux_compat.VmemmapInfo(0xFFFFFBFFFE000000, 64, "vmcoreinfo", 0xFFFFFBFFFE000000, 0xFFFFFBFFFE000000)
        self.assertTrue(info.consistent)
        self.assertEqual(info.page_to_pfn(info.pfn_to_page(0x25ABCB)), 0x25ABCB)
        # GPU-workload image, /etc/hostname page: struct page 0xfffffc00076af2c0 -> paddr 0x25abcb000 (stock InodePages run)
        self.assertEqual(info.page_to_pfn(0xFFFFFC00076AF2C0) << 12, 0x25ABCB000)
        bad = linux_compat.VmemmapInfo(1, 64, "vmcoreinfo", 1, 2)
        self.assertFalse(bad.consistent)

    def test_patches_installed_once(self):
        self.assertTrue(getattr(extensions.page.__dict__["to_paddr"], linux_compat._MARK, False))
        self.assertFalse(linux_compat._enable_aarch64_page_to_paddr())
        current = linux_modules.ModuleExtract.__dict__["extract_module"]
        self.assertTrue(getattr(current.__func__, linux_compat._MARK, False))
        self.assertFalse(linux_compat._enable_aarch64_module_extract())
        self.assertTrue(getattr(extensions.qstr.__dict__["name_as_str"], linux_compat._MARK, False))
        self.assertFalse(linux_compat._bound_qstr_name())

    def test_set_elf_machine(self):
        header = bytearray(b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + struct.pack("<HH", 1, 0x3E) + b"\x00" * 44)
        out = linux_compat.set_elf_machine(bytes(header), linux_compat.EM_AARCH64)
        self.assertEqual(struct.unpack_from("<H", out, 18)[0], 0xB7)
        self.assertEqual(len(out), len(header))
        self.assertEqual(linux_compat.set_elf_machine(out, 0xB7), out)  # already AArch64: unchanged
        self.assertEqual(linux_compat.set_elf_machine(b"notelf" * 10, 0xB7), b"notelf" * 10)


def node(shift, slots):
    full = [0] * 64
    for i, v in slots.items():
        full[i] = v
    return shift, full


class XArrayTest(unittest.TestCase):
    def test_single_entry_and_value(self):
        self.assertEqual(list(files.walk_xarray(lambda a: None, 0xFFFF000012340000)), [(0, 0xFFFF000012340000, 0)])
        stats = files.XaStats()
        self.assertEqual(list(files.walk_xarray(lambda a: None, 0x1235, stats)), [])
        self.assertEqual(stats.shadows, 1)

    def test_two_levels_siblings_values(self):
        root, leaf = 0xFFFF000010000000, 0xFFFF000010001000
        page = 0xFFFFFC0000400000
        nodes = {
            root: node(6, {0: page, 1: leaf + 2, 2: 0x7}),  # entry covering 64 indices, child, shadow
            leaf: node(0, {0: page + 64, 1: (0 << 2) | 2, 3: files.XA_RETRY_ENTRY, 5: page + 128}),
        }
        stats = files.XaStats()
        got = list(files.walk_xarray(nodes.get, root + 2, stats))
        self.assertEqual(got, [(0, page, 6), (64, page + 64, 0), (69, page + 128, 0)])
        self.assertEqual(stats.shadows, 1)
        self.assertEqual(stats.nodes, 2)
        self.assertEqual(stats.errors, 0)

    def test_cycle_and_bad_shift_are_errors(self):
        root = 0xFFFF000010000000
        stats = files.XaStats()
        self.assertEqual(list(files.walk_xarray({root: node(6, {0: root + 2})}.get, root + 2, stats)), [])
        self.assertEqual(stats.errors, 1)  # child shift 6 != 0 expected
        stats = files.XaStats()
        list(files.walk_xarray({root: node(5, {})}.get, root + 2, stats))
        self.assertEqual(stats.errors, 1)
        stats = files.XaStats()
        list(files.walk_xarray(lambda a: None, root + 2, stats))
        self.assertEqual(stats.errors, 1)

    def test_entry_kinds(self):
        self.assertTrue(files.xa_is_sibling(2))
        self.assertTrue(files.xa_is_sibling((62 << 2) | 2))
        self.assertFalse(files.xa_is_sibling(files.XA_RETRY_ENTRY))
        self.assertTrue(files.xa_is_node(0xFFFF000010000002))
        self.assertFalse(files.xa_is_node(0xFFFF000010000000))
        self.assertTrue(files.xa_is_value(0x41))


class FdTableTest(unittest.TestCase):
    """iter_fd_files reads the array at files->fdt->fd, whatever slot 0 holds."""

    ARRAY = 0xFFFF000010000000

    def run_table(self, slots):
        raw = struct.pack(f"<{len(slots)}Q", *slots)

        def read(address, length, pad=False):
            return raw[:length] if address == self.ARRAY else b"\x00" * length

        context = types.SimpleNamespace(
            modules={"kernel": types.SimpleNamespace(layer_name="layer")},
            layers={"layer": types.SimpleNamespace(read=read)},
        )
        fdt = types.SimpleNamespace(fd=self.ARRAY, max_fds=len(slots))
        # get_fds() as volatility3 defines it returns the content of slot 0
        task_files = types.SimpleNamespace(fdt=fdt, get_fds=lambda: slots[0], get_max_fds=lambda: fdt.max_fds)
        return list(files.iter_fd_files(context, "kernel", types.SimpleNamespace(files=task_files)))

    def test_lists_every_open_descriptor(self):
        a, b = 0xFFFF000020000100, 0xFFFF000020000200
        self.assertEqual(self.run_table([a, 0, b, 0]), [(0, a), (2, b)])

    def test_closed_descriptor_zero(self):
        b = 0xFFFF000020000200
        self.assertEqual(self.run_table([0, 0, 0, b]), [(3, b)])


class FilesHelpersTest(unittest.TestCase):
    def test_csv_stream_and_sanitize(self):
        out = io.BytesIO()
        stream = files.CsvStream(out)
        stream.writerow(["a,b", 1])
        stream.writerow(["x", 2])
        self.assertEqual(list(csv.reader(io.StringIO(out.getvalue().decode()))), [["a,b", "1"], ["x", "2"]])
        self.assertEqual(files.sanitize("lib a/b.so"), "lib_a_b.so")
        self.assertEqual(files.sanitize(""), "file")

    def test_plugin_requirements(self):
        names = {r.name for r in files.Files.get_requirements()}
        self.assertTrue({"source", "tmpfs_only", "deleted_only", "cached_only", "path_prefix", "dump"} <= names)
        names = {r.name for r in dmabufs.DmaBufs.get_requirements()}
        self.assertTrue({"pid", "exporter", "owners", "pfn_list", "dump", "maxsize"} <= names)
        for plugin in (files.Files, files.VmemmapCheck, dmabufs.DmaBufs):
            kernel = {r.name: r for r in plugin.get_requirements()}["kernel"]
            self.assertEqual(kernel.requirements["layer_name"].architectures, ["AArch64"])


if __name__ == "__main__":
    unittest.main()
