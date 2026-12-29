"""tools/isf/banner_index.py: the committed symbols/banners.json is up to date and Volatility-readable."""

import base64
import importlib.util
import json
import pathlib
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("banner_index", REPO / "tools/isf/banner_index.py")
banner_index = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(banner_index)

#: base URL the committed symbols/banners.json was generated with (the tagged release tree)
BASE_URL = "https://raw.githubusercontent.com/<GH_OWNER>/jetson-orin-volatility3/v3.0.1/symbols/"


class BannerIndexTest(unittest.TestCase):
    def test_committed_index_is_current(self):
        self.assertEqual(banner_index.main(["--symbols", str(REPO / "symbols"), "--base-url", BASE_URL, "--check"]), 0)

    def test_volatility_v1_format(self):
        index = json.loads((REPO / "symbols/banners.json").read_text())
        self.assertEqual(index["version"], 1)
        releases = ("5.15.199-tegra", "6.8.12-1021-tegra")
        self.assertEqual(len(index["linux"]), len(releases))
        banners = sorted((base64.b64decode(b), locations) for b, locations in index["linux"].items())
        for (banner, locations), release in zip(banners, releases):
            self.assertTrue(banner.startswith(f"Linux version {release} (".encode()))
            self.assertEqual(locations, [f"{BASE_URL}linux/jetson-orin-{release}-dwarf.json.xz"])
        for entry in index["isf"]:
            self.assertRegex(entry["sha256"], r"^[0-9a-f]{64}$")
            self.assertTrue((REPO / "symbols" / entry["path"]).is_file())

    def test_base_url_and_type_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "linux").mkdir()
            banner = b"Linux version 9.9.9-test (x@y) #1\n\0"
            isf = {"metadata": {"format": "6.2.0", "linux": {}},
                   "symbols": {"linux_banner": {"constant_data": base64.b64encode(banner).decode()}}}
            (root / "linux/k.json").write_text(json.dumps(isf))
            (root / "linux/m.json").write_text(json.dumps({"metadata": {"linux": {"types": [{"name": "m.ko"}]}}}))
            index = banner_index.build(str(root), "https://example.org/sym/")
            self.assertEqual(index["linux"][base64.b64encode(banner).decode()], ["https://example.org/sym/linux/k.json"])
            types_only = [e for e in index["isf"] if "types_only" in e]
            self.assertEqual(types_only[0]["types_only"], ["m.ko"])
            self.assertEqual([e["banner"] for e in index["isf"] if "banner" in e], ["Linux version 9.9.9-test (x@y) #1"])


if __name__ == "__main__":
    unittest.main()
