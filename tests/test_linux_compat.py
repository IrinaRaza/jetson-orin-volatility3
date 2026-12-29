"""jetson.linux_compat: stock linux.* plugins accept the AArch64 layer; Intel images are unaffected."""

import unittest

from _paths import enable_plugins

enable_plugins()

from volatility3.framework.configuration import requirements  # noqa: E402
from volatility3.plugins.jetson import linux_compat  # noqa: E402
from volatility3.plugins.linux import lsmod, lsof, pslist, pstree  # noqa: E402
from volatility3.plugins.linux import proc as linux_proc  # noqa: E402


def layer_architectures(plugin_class):
    out = []

    def walk(req):
        if isinstance(req, requirements.TranslationLayerRequirement):
            out.append(list(req.architectures))
        for sub in req.requirements.values():
            walk(sub)

    for req in plugin_class.get_requirements():
        walk(req)
    return out


class LinuxCompatTest(unittest.TestCase):
    def test_stock_plugins_accept_aarch64_and_keep_intel(self):
        for plugin in (pslist.PsList, pstree.PsTree, lsmod.Lsmod, linux_proc.Maps, lsof.Lsof):
            archs = layer_architectures(plugin)
            self.assertTrue(archs, plugin.__name__)
            for a in archs:
                self.assertIn("AArch64", a, plugin.__name__)
                self.assertIn("Intel64", a, plugin.__name__)

    def test_idempotent(self):
        before = layer_architectures(pslist.PsList)
        self.assertEqual(linux_compat.enable_stock_linux_plugins(), [])
        self.assertEqual(layer_architectures(pslist.PsList), before)
        self.assertEqual(sum(a.count("AArch64") for a in before), len(before))

    def test_x86_only_plugins_not_widened(self):
        from volatility3.plugins.linux.malware import check_idt

        for a in layer_architectures(check_idt.Check_idt):
            self.assertNotIn("AArch64", a)

    def test_vma_is_valid_guard_installed_once(self):
        from volatility3.framework.symbols.linux import extensions

        guarded = extensions.vm_area_struct.__dict__["is_valid"]
        self.assertTrue(getattr(guarded, linux_compat._MARK, False))
        self.assertFalse(linux_compat._guard_vma_is_valid())
        self.assertIs(extensions.vm_area_struct.__dict__["is_valid"], guarded)

    def test_widen_only_intel_lists(self):
        req = requirements.TranslationLayerRequirement(name="x", architectures=["Intel32", "Intel64"])
        self.assertEqual(linux_compat.widen(req), 1)
        self.assertEqual(req.architectures, ["Intel32", "Intel64", "AArch64"])
        any_arch = requirements.TranslationLayerRequirement(name="y")
        self.assertEqual(linux_compat.widen(any_arch), 0)
        self.assertEqual(any_arch.architectures, [])


if __name__ == "__main__":
    unittest.main()
