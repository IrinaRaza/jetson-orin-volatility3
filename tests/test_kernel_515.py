"""Selection of the 5.15 kernel's nvmap types, module windows and constants by kernel release."""

import types
import unittest

from _paths import enable_plugins

enable_plugins()

from volatility3.plugins.jetson import dmabufs  # noqa: E402
from volatility3.plugins.jetson.kcheck import status  # noqa: E402


class FakeKernel:
    """Just enough of a kernel module for ``init_uts_ns.name.release``."""

    def __init__(self, release):
        self.release = release

    def object_from_symbol(self, name):
        assert name == "init_uts_ns"
        if self.release is None:
            raise KeyError(name)
        text = types.SimpleNamespace(cast=lambda *args, **kwargs: self.release)
        return types.SimpleNamespace(name=types.SimpleNamespace(release=text))


class ReleaseSelectionTest(unittest.TestCase):
    def test_nvmap_table_name_follows_release(self):
        for release in ("5.15.199-tegra", "6.8.12-1021-tegra"):
            self.assertEqual(
                dmabufs.nvmap_isf_name(FakeKernel(release + "\x00")),
                f"jetson-orin-{release}-nvmap-dwarf",
            )

    def test_nvmap_table_name_default(self):
        for release in (None, "", "../x"):
            self.assertEqual(dmabufs.nvmap_isf_name(FakeKernel(release)), dmabufs.NVMAP_ISF)

    def test_kernel_constants_by_release(self):
        self.assertEqual(status.kernel_constants("5.15.199-tegra")["nr_syscalls"], 449)
        self.assertEqual(status.kernel_constants("6.8.12-1021-tegra")["nr_syscalls"], 462)
        self.assertIsNone(status.kernel_constants("4.9.0"))


if __name__ == "__main__":
    unittest.main()
