"""jetson.dmabufs helpers."""

import unittest

from _paths import enable_plugins

enable_plugins()

from volatility3.plugins.jetson import dmabufs  # noqa: E402


class DmaBufHelpersTest(unittest.TestCase):
    def test_dmabuf_checks(self):
        buf = dmabufs.DmaBuf(0x1000, size=8192)
        self.assertTrue(buf.size_ok)
        self.assertFalse(dmabufs.DmaBuf(0x1000, size=100).size_ok)

    def test_read_cstring(self):
        class Layer:
            def read(self, address, length, pad=False):
                return b"nvmap_dmabuf\x00junk".ljust(length, b"\x00")

        self.assertEqual(dmabufs.read_cstring(Layer(), 0x10), "nvmap_dmabuf")
        self.assertEqual(dmabufs.read_cstring(Layer(), 0), "")


if __name__ == "__main__":
    unittest.main()
