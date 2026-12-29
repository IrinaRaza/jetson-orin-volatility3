"""Owner-class rule (study rule mirror), rule sets and presets, vm_flags, PFN runs, patterns."""

import unittest

from _paths import load_rules

rules = load_rules()

MIB = 1 << 20


AI = rules.load_preset("ai-inference")
GENERIC = rules.load_preset("generic")


class OwnerClassRuleTest(unittest.TestCase):
    """Cases follow the study's frozen class rule line by line (= ai-inference preset)."""

    CASES = [
        ("/dmabuf:", 400 * MIB, "TARGET_CUDA_HOST"),
        ("/dmabuf:", 16 * MIB, "TARGET_CUDA_HOST"),  # >= cuda_host_min_bytes
        ("/dmabuf:", 16 * MIB - 4096, "TARGET_DRIVER"),
        ("/dmabuf:named", 4096, "TARGET_DRIVER"),
        ("/dev/nvgpu/igpu0/ctrl", 9 * MIB, "TARGET_DRIVER"),
        ("/dev/nvhost-ctrl-gpu", 4096, "TARGET_DRIVER"),
        ("/dev/nvmap", 4096, "TARGET_DRIVER"),
        ("/usr/lib/libnvgpu-stub.so", 4096, "TARGET_DRIVER"),  # substring rule, as the study
        ("/models/qwen2.5-0.5b-instruct-q4_k_m.gguf", 469 * MIB, "TARGET_FILE_MATCH"),
        ("", 4096, "TARGET_ANON"),
        ("[heap]", 4096, "TARGET_ANON"),
        ("[stack]", 4096, "TARGET_ANON"),
        ("[anon:ggml]", 4096, "TARGET_ANON"),
        ("[vdso]", 4096, "TARGET_OTHER_MAPPING"),
        ("[vvar]", 4096, "TARGET_OTHER_MAPPING"),
        ("/usr/lib/aarch64-linux-gnu/libc.so.6", 4096, "TARGET_OTHER_MAPPING"),
        ("/dev/zero (deleted)", 4096, "TARGET_OTHER_MAPPING"),
        ("anon_inode:dmabuf", 400 * MIB, "TARGET_OTHER_MAPPING"),  # only the /dmabuf prefix counts
    ]
    #: explicit v1 -> v2 mapping of the study's class names (same table as the validation harness)
    V1 = {
        "LLAMA_CUDA_HOST": "TARGET_CUDA_HOST",
        "LLAMA_DRIVER_UNASSIGNED": "TARGET_DRIVER",
        "LLAMA_ANON_HEAP": "TARGET_ANON",
        "LLAMA_FILE_GGUF": "TARGET_FILE_MATCH",
        "LLAMA_OTHER_MAPPING": "TARGET_OTHER_MAPPING",
    }

    def test_cases(self):
        for path, size, expected in self.CASES:
            with self.subTest(path=path, size=size):
                self.assertEqual(rules.owner_class(path, size, AI), expected)

    def test_generic_has_no_file_match(self):
        for path, size, expected in self.CASES:
            want = "TARGET_OTHER_MAPPING" if expected == "TARGET_FILE_MATCH" else expected
            with self.subTest(path=path):
                self.assertEqual(rules.owner_class(path, size, GENERIC), want)
                self.assertEqual(rules.owner_class(path, size), want)  # generic is the default

    def test_no_study_names_left(self):
        names = set(rules.TARGET_CLASSES) | set(rules.KINDS) | {
            rules.OTHER_PROCESS, rules.UNMAPPED, rules.PAGEMAP_INVISIBLE, rules.OUTSIDE_IMAGE}
        self.assertFalse([n for n in names if "LLAMA" in n or "E04" in n or "GGUF" in n])
        self.assertEqual(len(rules.TARGET_CLASSES), 6)
        self.assertNotIn(rules.TARGET_GPU_CPU_VISIBLE, {c for _, _, c in self.CASES})  # reserved


class KindTest(unittest.TestCase):
    def test_kinds(self):
        self.assertEqual(rules.vma_kind("/dmabuf:", 463 * MIB, 0), rules.KIND_CUDA_HOST)
        self.assertEqual(rules.vma_kind("anon_inode:dmabuf", 463 * MIB, 0), rules.KIND_CUDA_HOST)
        self.assertEqual(rules.vma_kind("/dmabuf:", 64 * 1024, 0), rules.KIND_DMABUF_SMALL)
        self.assertEqual(rules.vma_kind("/dev/nvgpu/igpu0/ctrl", 9 * MIB, rules.VM_PFNMAP | rules.VM_IO), rules.KIND_DRIVER)
        self.assertEqual(rules.vma_kind("/dev/mem", 4096, rules.VM_PFNMAP | rules.VM_IO), rules.KIND_PFNMAP)
        self.assertEqual(rules.vma_kind("", 4096, rules.VM_READ | rules.VM_WRITE), rules.KIND_ANON)
        self.assertEqual(rules.vma_kind("/m.gguf", 4096, rules.VM_READ, AI), rules.KIND_FILE_MATCH)
        self.assertEqual(rules.vma_kind("/m.gguf", 4096, rules.VM_READ), rules.KIND_FILE)  # generic: no pattern
        self.assertEqual(rules.vma_kind("/dmabuf:", 8 * MIB, 0, rules.build_ruleset(
            "generic", "[thresholds]\ncuda_host_min_bytes = 4194304\n")), rules.KIND_CUDA_HOST)
        self.assertEqual(rules.vma_kind("/usr/bin/llama-server", 4096, rules.VM_READ), rules.KIND_FILE)
        self.assertEqual(rules.vma_kind("[vdso]", 4096, rules.VM_READ), rules.KIND_SPECIAL)

    def test_gpu_vma_selection(self):
        self.assertTrue(rules.is_gpu_vma("/dmabuf:", 0))
        self.assertTrue(rules.is_gpu_vma("/dev/nvmap", 0))
        self.assertTrue(rules.is_gpu_vma("[vvar]", rules.VM_PFNMAP))
        self.assertFalse(rules.is_gpu_vma("[heap]", rules.VM_READ | rules.VM_WRITE))

    def test_flags(self):
        flags = rules.VM_READ | rules.VM_WRITE | rules.VM_MAYSHARE | rules.VM_SHARED | rules.VM_PFNMAP | rules.VM_IO
        self.assertEqual(rules.maps_perms(flags), "rw-s")
        self.assertEqual(rules.maps_perms(rules.VM_READ | rules.VM_EXEC), "r-xp")
        self.assertEqual(rules.vm_flags_mnemonics(flags), "rd wr sh ms pf io")
        self.assertFalse(rules.pagemap_visible(flags))
        self.assertTrue(rules.pagemap_visible(rules.VM_IO))  # pagemap skips only VM_PFNMAP


class TargetCentricTest(unittest.TestCase):
    def test_precedence(self):
        tc = rules.target_centric_class
        self.assertEqual(tc([], 7), "UNMAPPED")
        self.assertEqual(tc([(5, "TARGET_ANON", 0x1000, True)], 7), "OTHER_PROCESS")
        self.assertEqual(
            tc([(5, "TARGET_ANON", 0x1000, True), (7, "TARGET_CUDA_HOST", 0x2000, True)], 7), "TARGET_CUDA_HOST"
        )
        # target maps it twice: highest virtual address (last in the study's stream order) wins
        self.assertEqual(
            tc([(7, "TARGET_OTHER_MAPPING", 0x9000, True), (7, "TARGET_ANON", 0x1000, True)], 7),
            "TARGET_OTHER_MAPPING",
        )
        # only VM_PFNMAP owners: pagemap could not have seen it
        self.assertEqual(tc([(7, "TARGET_DRIVER", 0x1000, False)], 7), "PAGEMAP_INVISIBLE")
        self.assertEqual(
            tc([(7, "TARGET_DRIVER", 0x1000, False), (5, "TARGET_ANON", 0, True)], 7), "OTHER_PROCESS"
        )
        self.assertEqual(tc([(7, "TARGET_ANON", 0, True)], None), "OTHER_PROCESS")


class RunsAndPatternsTest(unittest.TestCase):
    def test_runs(self):
        runs = rules.pfn_runs([5, 3, 4, 10, 11, 4])
        self.assertEqual(runs, [(3, 3), (10, 2)])
        self.assertEqual(rules.format_runs(runs, limit=1), "0x3+3,(+1 runs)")

    def test_pattern_file(self):
        data = "﻿alpha-one\r\n\nbeta two\nalpha-one\n# not a comment\n".encode("utf-8")
        self.assertEqual(rules.parse_pattern_file(data), ["alpha-one", "beta two", "# not a comment"])

    def test_needles_and_tag(self):
        needles = rules.pattern_needles(["test1234", "été-x"])
        self.assertIn(b"test1234", needles)
        self.assertIn("test1234".encode("utf-16le"), needles)
        self.assertEqual(needles["été-x".encode("utf-8")], [(2, "utf-8")])
        tag = rules.pattern_tag("test1234")
        self.assertTrue(tag.startswith("sha256:") and len(tag) == 19)
        self.assertNotIn("test", tag)
        with self.assertRaises(ValueError):
            rules.pattern_needles(["abc"])


if __name__ == "__main__":
    unittest.main()
