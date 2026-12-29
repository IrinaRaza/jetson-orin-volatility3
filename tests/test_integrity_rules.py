"""Integrity status rules on synthetic data (jetson.kcheck.status; no image needed)."""

import struct
import unittest

from _paths import enable_plugins

enable_plugins()

from volatility3.plugins.jetson.kcheck import status as st  # noqa: E402

KTEXT = (0xFFFF800080010000, 0xFFFF8000814D0000)
MOD = (0xFFFF7FFF00001000, 0xFFFF7FFF00009000, "nvgpu")
BPF = (0xFFFF800000100000, 0xFFFF800000101000, "bpf_prog_x")
WINDOWS = [(0xFFFF7FFF00000000, 0xFFFF7FFF80000000)]


def known():
    return st.KnownCode(KTEXT, [MOD], [BPF])


class KnownCodeTest(unittest.TestCase):
    def test_classify(self):
        k = known()
        self.assertEqual(k.classify(KTEXT[0]).kind, "kernel")
        self.assertIsNone(k.classify(KTEXT[1]))  # end is exclusive
        self.assertEqual(k.classify(MOD[0] + 4).name, "nvgpu")
        self.assertEqual(k.classify(BPF[0]).kind, "bpf")
        self.assertIsNone(k.classify(MOD[1]))
        self.assertFalse(k.is_known(0xFFFF800082D54380))

    def test_strip_pac(self):
        self.assertEqual(st.strip_pac(0x4035DF5FFED79220 | (1 << 55)), 0xFFFFDF5FFED79220)
        self.assertEqual(st.strip_pac(0xFFFFDF5FFED79220), 0xFFFFDF5FFED79220)
        self.assertEqual(st.strip_pac(0x0012AAAA00401000), 0x0000AAAA00401000)
        self.assertEqual(st.strip_pac(0x007F000080000000 | (1 << 55), va_bits=39), 0xFFFFFF8080000000)

    def test_kernel_constants(self):
        self.assertEqual(st.kernel_constants("6.8.12-1021-tegra")["nr_syscalls"], 462)
        self.assertEqual(st.kernel_constants("6.8.12-1021-tegra")["nr_compat_syscalls"], 462)
        self.assertEqual(st.kernel_constants("5.15.199-tegra")["nr_syscalls"], 449)
        self.assertIsNone(st.kernel_constants("5.10.0"))
        self.assertIsNone(st.kernel_constants("garbage"))


class SyscallRuleTest(unittest.TestCase):
    def setUp(self):
        self.k = known()
        self.names = {KTEXT[0] + 0x100: ["__arm64_sys_read"], KTEXT[0] + 0x200: [st.NI_SYSCALL],
                      KTEXT[0] + 0x300: ["__arm64_compat_sys_open"], KTEXT[0] + 0x400: ["do_evil"]}
        self.at = lambda a: self.names.get(a, [])

    def verdict(self, address, prefixes=st.NATIVE_PREFIXES):
        return st.classify_syscall(address, self.k, self.at, prefixes)

    def test_ok_and_ni(self):
        self.assertEqual(self.verdict(KTEXT[0] + 0x100).status, st.OK)
        v = self.verdict(KTEXT[0] + 0x200)
        self.assertEqual((v.status, v.symbol), (st.INFO, st.NI_SYSCALL))

    def test_alerts(self):
        self.assertEqual(self.verdict(MOD[0]).reason, "in module text (nvgpu)")
        self.assertEqual(self.verdict(BPF[0]).reason, "in BPF image (bpf_prog_x)")
        self.assertEqual(self.verdict(0xFFFF800082D54380).reason, "outside kernel text")
        self.assertEqual(self.verdict(KTEXT[0] + 0x104).reason, "not the start of a symbol")
        self.assertEqual(self.verdict(KTEXT[0] + 0x400).status, st.ALERT)
        # a compat-only name is not allowed in the native table, but is in the compat table
        self.assertEqual(self.verdict(KTEXT[0] + 0x300).status, st.ALERT)
        self.assertEqual(self.verdict(KTEXT[0] + 0x300, st.COMPAT_PREFIXES).status, st.OK)
        self.assertEqual(self.verdict(KTEXT[0] + 0x100, st.COMPAT_PREFIXES).status, st.OK)

    def test_table_size_check(self):
        self.assertTrue(st.table_size_check(0x1000, 462, 0x1000 + 465 * 8))
        self.assertTrue(st.table_size_check(0x1000, 462, 0x1000 + 462 * 8))
        self.assertFalse(st.table_size_check(0x1000, 462, 0x1000 + 461 * 8))
        self.assertFalse(st.table_size_check(0x1000, 462, None))


def record(name=b"nvgpu", state=0, views=("list", "sysfs", "mod_tree", "scan"), mem=None, address=0xFFFF7FFF00100000,
           self_ref=None):
    mem = mem if mem is not None else [(MOD[0], 0x8000), (MOD[0] + 0x10000, 0x2000), (MOD[0] + 0x20000, 0x1000),
                                       (0, 0), (0, 0), (0, 0), (0, 0)]
    return st.ModuleRecord(address, name.ljust(56, b"\0"), state, mem, address if self_ref is None else self_ref,
                           set(views))


class ModuleRuleTest(unittest.TestCase):
    def status(self, rec):
        return st.module_status(rec, st.module_sanity_failures(rec, WINDOWS))

    def test_listed_live(self):
        self.assertEqual(self.status(record()), (st.OK, ""))
        s, r = self.status(record(views=("list", "sysfs", "scan")))
        self.assertEqual(s, st.ALERT)
        self.assertIn("mod_tree", r)
        self.assertEqual(self.status(record(state=1))[0], st.INFO)

    def test_hidden(self):
        s, r = self.status(record(views=("sysfs", "mod_tree", "scan")))
        self.assertEqual(s, st.ALERT)
        self.assertEqual(r, "possibly hidden: in sysfs, mod_tree, scan; not in list")
        self.assertEqual(self.status(record(views=("scan",)))[0], st.ALERT)  # plausible scan-only record

    def test_stale(self):
        bad = record(name=b"\xff\x13", state=8, views=("scan",), mem=[(0, 0x81), (0, 0xc6)] + [(0, 0)] * 5)
        s, r = self.status(bad)
        self.assertEqual(s, st.INFO)
        self.assertTrue(r.startswith("stale/freed record: unprintable name; invalid state 8"))
        s, _ = self.status(record(name=b"", views=("sysfs", "scan"), mem=[(0, 0)] * 7))
        self.assertEqual(s, st.ALERT)  # fails triage but seen in another view

    def test_sanity(self):
        self.assertEqual(st.module_sanity_failures(record(), WINDOWS), [])
        outside = record(mem=[(0xFFFF800080000000, 0x1000), (MOD[0], 0x2000)] + [(0, 0)] * 5)
        self.assertIn("MOD_TEXT outside the module window", st.module_sanity_failures(outside, WINDOWS))
        self.assertIn("mkobj.mod does not point back", st.module_sanity_failures(record(self_ref=1), WINDOWS))
        self.assertIn("name not terminated", st.module_sanity_failures(
            st.ModuleRecord(1, b"a" * 56, 0, [(MOD[0], 0x2000)] + [(0, 0)] * 6, 1), WINDOWS))


class BpfRuleTest(unittest.TestCase):
    def test_allow_list(self):
        self.assertEqual(st.bpf_program_status("sd_devices", "BPF_PROG_TYPE_CGROUP_DEVICE")[:2], (st.INFO, st.BENIGN))
        self.assertEqual(st.bpf_program_status("sd_fw_ingress", "BPF_PROG_TYPE_CGROUP_SKB")[:2], (st.INFO, st.BENIGN))
        self.assertEqual(st.bpf_program_status("read_kernel_mem", "BPF_PROG_TYPE_XDP")[:2],
                         (st.INFO, st.ACQUISITION_ARTEFACT))
        # right name, wrong type; unknown name
        self.assertEqual(st.bpf_program_status("sd_devices", "BPF_PROG_TYPE_KPROBE")[0], st.ALERT)
        self.assertEqual(st.bpf_program_status("synthetic_prog", "BPF_PROG_TYPE_KPROBE")[0], st.ALERT)
        self.assertEqual(st.bpf_program_status(None, None)[0], st.ALERT)


class UnwindTest(unittest.TestCase):
    STACK = 0xFFFF800083A00000
    SIZE = 0x4000

    def chain(self, records, fp, pc=KTEXT[0] + 0x10):
        final = self.STACK + self.SIZE - 336 + 304
        mem = dict(records)
        return st.unwind(lambda a: mem.get(a), fp, pc, (self.STACK, self.STACK + self.SIZE), final)

    def test_consistent_with_pac(self):
        final = self.STACK + self.SIZE - 336 + 304
        a, b = self.STACK + 0x3E00, self.STACK + 0x3E40
        signed = (KTEXT[0] + 0x500) & ((1 << 48) - 1) | (0x35 << 48) | (1 << 55)
        u = self.chain({a: (b, signed), b: (final, KTEXT[0] + 0x600)}, a)
        self.assertTrue(u.consistent)
        self.assertEqual(u.frames, [KTEXT[0] + 0x10, KTEXT[0] + 0x500, KTEXT[0] + 0x600])
        self.assertEqual(st.stack_status(u, False, known()), (st.OK, ""))
        u2 = self.chain({a: (b, signed), b: (final, 0xFFFF800082D54380)}, a)
        self.assertEqual(st.stack_status(u2, False, known())[0], st.ALERT)
        self.assertEqual(st.stack_status(u2, True, known()), (st.INFO, "on a CPU at capture"))

    def test_inconsistent(self):
        a, b = self.STACK + 0x3E00, self.STACK + 0x3D00
        self.assertEqual(self.chain({a: (b, KTEXT[0])}, a).reason, "frame pointers not increasing")
        self.assertEqual(self.chain({}, self.STACK - 0x100).reason, "frame pointer outside the task stack")
        self.assertEqual(self.chain({a: (0, KTEXT[0])}, a).reason, "chain ends before the final frame record")
        self.assertEqual(self.chain({}, a + 4).reason, "misaligned frame pointer")
        self.assertEqual(self.chain({}, a).reason, "frame record unreadable")
        u = self.chain({a: (0, 0xFFFF800082D54380)}, a)
        self.assertEqual(st.stack_status(u, False, known())[0], st.INFO)  # inconsistent never alerts
        self.assertEqual(st.stack_status(None, False, known()), (st.INFO, "stack not readable"))


class FindingTest(unittest.TestCase):
    def test_count_and_worst(self):
        fs = [st.Finding("a", "1", None, "-", st.OK, ""), st.Finding("a", "2", None, "-", st.INFO, ""),
              st.Finding("b", "3", None, "-", st.ALERT, "")]
        counts = st.count(fs)
        self.assertEqual(list(counts), ["a", "b"])
        self.assertEqual(counts["a"][st.INFO], 1)
        self.assertEqual(st.worst(f.status for f in fs), st.ALERT)
        self.assertEqual(st.worst([]), st.OK)


class ElfHelpersTest(unittest.TestCase):
    def test_machine_and_build_id(self):
        from volatility3.plugins.jetson import modules

        elf = b"\x7fELF" + b"\x02\x01\x01" + b"\0" * 11 + struct.pack("<HH", 1, 0x3E) + b"\0" * 40
        fixed = modules.set_elf_machine(elf)
        self.assertEqual(struct.unpack_from("<H", fixed, 18)[0], 0xB7)
        self.assertEqual(len(fixed), len(elf))
        with self.assertRaises(ValueError):
            modules.set_elf_machine(b"MZ" + b"\0" * 30)
        desc = bytes(range(20))
        note = struct.pack("<III", 4, 20, 3) + b"GNU\0" + desc
        self.assertEqual(modules.parse_build_id(note), desc.hex())
        self.assertIsNone(modules.parse_build_id(struct.pack("<III", 4, 20, 1) + b"GNU\0" + desc))


if __name__ == "__main__":
    unittest.main()
