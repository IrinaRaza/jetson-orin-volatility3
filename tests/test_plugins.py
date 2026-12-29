"""Plugin requirements, reverse map, page expansion and roles (no symbols or images needed)."""

import unittest

from _paths import enable_plugins

enable_plugins()

from volatility3.framework import contexts  # noqa: E402
from volatility3.framework.configuration import requirements  # noqa: E402
from volatility3.framework.layers import physical  # noqa: E402
from volatility3.plugins.jetson import gpubuffers, pageowner, rules, vmainfo  # noqa: E402

import test_aarch64  # noqa: E402


def req_names(plugin):
    return {r.name: r for r in plugin.get_requirements()}


class RequirementTest(unittest.TestCase):
    def test_kernel_requirement_is_aarch64(self):
        for plugin in (gpubuffers.GpuBuffers, pageowner.PageOwner):
            with self.subTest(plugin=plugin.__name__):
                reqs = req_names(plugin)
                kernel = reqs["kernel"]
                self.assertIsInstance(kernel, requirements.ModuleRequirement)
                self.assertEqual(kernel.requirements["layer_name"].architectures, ["AArch64"])
                self.assertEqual(plugin._version[0], 2)
                self.assertIsInstance(reqs["preset"], requirements.ChoiceRequirement)
                self.assertEqual(reqs["preset"].default, "generic")
                self.assertIn("ai-inference", reqs["preset"].choices)
                self.assertIsInstance(reqs["rules"], requirements.URIRequirement)
                self.assertTrue(reqs["preset"].optional and reqs["rules"].optional)
                self.assertEqual(plugin._required_framework_version[0], 2)

    def test_options(self):
        self.assertTrue({"pid", "all_vmas", "min_size", "pfn_list", "dump", "maxsize"} <= set(req_names(gpubuffers.GpuBuffers)))
        po = req_names(pageowner.PageOwner)
        self.assertTrue({"target_pid", "pfn", "phys_offset", "by_process", "output_csv"} <= set(po))
        self.assertIs(po["pfn"].element_type, int)


AI = rules.load_preset("ai-inference")


def vma(start, end, path, flags=rules.VM_READ | rules.VM_WRITE, ruleset=AI):
    return vmainfo.VmaInfo(start, end, flags, 0, path, ruleset)


class ReverseMapTest(unittest.TestCase):
    def setUp(self):
        self.rmap = pageowner.ReverseMap(max_pfn=100, max_owners=3)
        t7 = vmainfo.TaskInfo(7, 1, "llama-server", 0x1)
        t9 = vmainfo.TaskInfo(9, 1, "firefox", 0x2)
        self.cuda = self.rmap.add_vma(t7, vma(0x10000000, 0x10000000 + (32 << 20), "/dmabuf:"))
        self.heap = self.rmap.add_vma(t7, vma(0x1000, 0x9000, "[heap]"))
        self.pf = self.rmap.add_vma(t7, vma(0x20000, 0x21000, "/dev/nvgpu/igpu0/ctrl", rules.VM_PFNMAP | rules.VM_IO))
        self.other = self.rmap.add_vma(t9, vma(0x5000, 0x6000, ""))
        self.rmap.add(10, self.cuda, 0x10000000)
        self.rmap.add(11, self.heap, 0x1000)
        self.rmap.add(11, self.other, 0x5000)
        self.rmap.add(12, self.other, 0x5000)
        self.rmap.add(13, self.pf, 0x20000)
        self.rmap.add(500, self.pf, 0x20000)  # above max_pfn (MMIO-like)
        for _ in range(10):
            self.rmap.add(14, self.other, 0x5000)

    def test_owners_and_caps(self):
        self.assertEqual(list(self.rmap.pfns()), [10, 11, 12, 13, 14, 500])
        self.assertEqual(self.rmap.n_owners(14), 10)
        self.assertEqual(len(self.rmap.owners(14)), 3)
        self.assertEqual(self.rmap.owners(99), [])
        self.assertEqual(self.rmap.owned_pfns, 6)

    def test_keep_pids_beyond_cap(self):
        rmap = pageowner.ReverseMap(max_pfn=100, max_owners=3, keep_pids=(7,))
        t7 = vmainfo.TaskInfo(7, 1, "llama-server", 0x1)
        others = [rmap.add_vma(vmainfo.TaskInfo(100 + i, 1, "p", 0x10 + i), vma(0x5000, 0x6000, "/usr/lib/libc.so.6"))
                  for i in range(10)]
        target = rmap.add_vma(t7, vma(0x7000, 0x8000, "/usr/lib/libc.so.6"))
        for v in others:
            rmap.add(20, v, 0x5000)
        rmap.add(20, target, 0x7000)
        self.assertEqual(rmap.n_owners(20), 11)
        self.assertIn((target, 0x7000), rmap.owners(20))
        self.assertEqual(rmap.owner_class(20, 7), "TARGET_OTHER_MAPPING")
        # without keep_pids the target is lost behind the cap (the bug seen on the test-buffer validation image)
        self.assertEqual(self.rmap.max_owners, 3)

    def test_classes(self):
        self.assertEqual(self.rmap.primary_kind(10), rules.KIND_CUDA_HOST)
        self.assertEqual(self.rmap.primary_kind(13), rules.KIND_DRIVER)
        self.assertEqual(self.rmap.owner_class(10, 7), "TARGET_CUDA_HOST")
        self.assertEqual(self.rmap.owner_class(11, 7), "TARGET_ANON")
        self.assertEqual(self.rmap.owner_class(12, 7), "OTHER_PROCESS")
        self.assertEqual(self.rmap.owner_class(13, 7), "PAGEMAP_INVISIBLE")
        self.assertEqual(self.rmap.owner_class(42, 7), "UNMAPPED")

    def test_class_counts(self):
        extent = vmainfo.PhysicalExtent([(0, 50 * 4096)])
        counts = pageowner.PageOwner.class_counts(self.rmap, extent, target_pid=7)
        self.assertEqual(counts[("target", "TARGET_CUDA_HOST")], 1)
        self.assertEqual(counts[("target", "TARGET_ANON")], 1)
        self.assertEqual(counts[("other", "OTHER_PROCESS")], 2)
        self.assertEqual(counts[("other", "PAGEMAP_INVISIBLE")], 1)
        self.assertEqual(counts[("process", rules.OUTSIDE_IMAGE)], 1)
        self.assertEqual(counts[("none", rules.UNMAPPED)], 50 - 5)
        plain = pageowner.PageOwner.class_counts(self.rmap, extent, target_pid=None)
        self.assertEqual(plain[("process", rules.KIND_ANON)], 3)


class PageExpansionTest(unittest.TestCase):
    def setUp(self):
        p, u0, k0 = test_aarch64.build_48()
        self.ctx = contexts.Context()
        self.ctx.add_layer(physical.BufferDataLayer(self.ctx, "config.phys", "phys", buffer=bytes(p.mem)))
        self.layer = test_aarch64.make_layer(self.ctx, "phys", u0, k0, name="proc")

    def test_block_is_expanded_and_clipped(self):
        pages = list(vmainfo.present_pages(self.layer, 0x600000 + 0x3000, 0x600000 + 0x6000))
        self.assertEqual([(v, pfn) for v, pfn, _ in pages], [(0x603000, 0x403), (0x604000, 0x404), (0x605000, 0x405)])

    def test_buffer_pages(self):
        got = gpubuffers.GpuBuffers.buffer_pages(self.layer, vma(0x400000, 0x402000, "/dmabuf:"))
        self.assertEqual(got, [(0x400000, 0x10), (0x401000, 0x20)])

    def test_physical_extent(self):
        extent = vmainfo.PhysicalExtent(vmainfo.physical_regions(self.ctx.layers["phys"]))
        self.assertEqual(extent.page_count, 0x800)
        self.assertTrue(extent.contains(0x7FF))
        self.assertFalse(extent.contains(0x800))


class RolesTest(unittest.TestCase):
    """Role rules of the presets, through rules.RuleSet.role_for."""

    def test_roles_ai_inference(self):
        def role(comm, argv=b"", mount_ns="host"):
            return AI.role_for(comm, argv, mount_ns)

        self.assertEqual(role("llama-server"), "LLM_RUNTIME")
        self.assertEqual(role("ollama"), "LLM_RUNTIME")
        self.assertEqual(role("Isolated Web Co"), "BROWSER")
        self.assertEqual(role("geckodriver"), "AUTOMATION")
        self.assertEqual(role("python3", b"python3\0-m\0uvicorn\0open_webui.main:app"), "WEBUI_BACKEND")
        self.assertEqual(role("python3", b"", mount_ns="foreign"), "PYTHON_CONTAINER")
        self.assertIsNone(role("python3", b"", mount_ns=None))  # unknown namespace
        self.assertIsNone(role("python3"))
        self.assertIsNone(role("bash"))

    def test_roles_default_generic(self):
        generic = rules.resolve(None)
        self.assertEqual(generic.role_for("llama-server", b"", "host"), "INFERENCE_SERVER")
        self.assertEqual(generic.role_for("tailscaled", b"", "host"), "REMOTE_ACCESS")
        self.assertIsNone(generic.role_for("python3", b"", "foreign"))


class PlausibleVmaTest(unittest.TestCase):
    def test_geometry_only(self):
        # a file VMA mapped past end-of-file is plausible (the stock is_valid() rejects it)
        self.assertTrue(vmainfo.plausible_vma(0xFFFF9CCBC000, 0xFFFF9CCBC000 + 0x144000))
        self.assertFalse(vmainfo.plausible_vma(0x2000, 0x2000))
        self.assertFalse(vmainfo.plausible_vma(0x3000, 0x2000))
        self.assertFalse(vmainfo.plausible_vma(0x1000, 0x1800))
        self.assertFalse(vmainfo.plausible_vma(0x1000, (1 << 48) + 0x1000))


if __name__ == "__main__":
    unittest.main()
