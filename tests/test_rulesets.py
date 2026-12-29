"""TOML rule sets: loader, validation, merging, built-in presets, process roles."""

import pathlib
import re
import unittest

from _paths import PLUGIN_DIR, load_rules

rules = load_rules()

MIB = 1 << 20

#: v1 process roles (plugins/jetson/processes.py before v2), reproduced by the ai-inference preset
V1_ROLE_BY_COMM = {
    "llama-server": "LLM_RUNTIME",
    "llama-cli": "LLM_RUNTIME",
    "ollama": "LLM_RUNTIME",
    "e04-hostalloc": "TEST_ALLOCATOR",
    "uvicorn": "WEBUI_BACKEND",
    "open-webui": "WEBUI_BACKEND",
    "firefox": "BROWSER",
    "firefox-bin": "BROWSER",
    "Web Content": "BROWSER",
    "Isolated Web Co": "BROWSER",
    "WebExtensions": "BROWSER",
    "Privileged Cont": "BROWSER",
    "Isolated Servic": "BROWSER",
    "RDD Process": "BROWSER",
    "Socket Process": "BROWSER",
    "Utility Process": "BROWSER",
    "GPU Process": "BROWSER",
    "geckodriver": "AUTOMATION",
    "sshd": "REMOTE_ACCESS",
    "dockerd": "CONTAINER_RUNTIME",
    "containerd": "CONTAINER_RUNTIME",
    "containerd-shim": "CONTAINER_RUNTIME",
    "docker-proxy": "CONTAINER_RUNTIME",
}


def v1_role_for(comm, argv=b"", foreign=False):
    """Verbatim copy of the v1 processes.role_for (the reference for the ai-inference preset)."""
    if comm in V1_ROLE_BY_COMM:
        return V1_ROLE_BY_COMM[comm]
    if comm.startswith("python") or comm in ("python", "python3"):
        if any(h in argv for h in (b"open_webui", b"open-webui", b"uvicorn")):
            return "WEBUI_BACKEND"
        return "PYTHON_CONTAINER" if foreign else None
    if comm.startswith("ollama"):
        return "LLM_RUNTIME"
    return None


class PresetTest(unittest.TestCase):
    def test_presets_listed_and_load(self):
        self.assertEqual(rules.list_presets(), ["ai-inference", "camera-video", "containers", "generic"])
        for name in rules.list_presets():
            with self.subTest(preset=name):
                rs = rules.load_preset(name)
                self.assertEqual(rs.name, name)
                self.assertEqual(rs.cuda_host_min_bytes, 16 * MIB)  # default kept in every preset
                self.assertTrue(rs.roles)
                self.assertTrue(rs.description)

    def test_default_is_generic_without_file_match(self):
        self.assertEqual(rules.DEFAULT_PRESET, "generic")
        self.assertIs(rules.resolve(None), rules.load_preset("generic"))
        self.assertEqual(rules.load_preset("generic").file_match, ())

    def test_ai_inference_file_match_is_gguf_only(self):
        ai = rules.load_preset("ai-inference")
        self.assertEqual(ai.file_match, (rules.FileMatch("suffix", ".gguf"),))
        self.assertTrue(ai.is_file_match("/root/.ollama/models/blobs/sha256-x.gguf"))
        self.assertFalse(ai.is_file_match("/m.gguf (deleted)"))  # suffix on the maps text, as v1

    def test_ai_inference_roles_equal_v1(self):
        ai = rules.load_preset("ai-inference")
        comms = list(V1_ROLE_BY_COMM) + ["python3", "python3.11", "python", "ollama_llama_se", "bash",
                                         "pythonista", "tailscaled", "nvargus-daemon", "Xorg", "lemon.nocoreuni"]
        argvs = [b"", b"python3\0-m\0uvicorn\0open_webui.main:app", b"python3\0x.py", b"open-webui\0serve"]
        for comm in comms:
            for argv in argvs:
                for foreign in (False, True):
                    with self.subTest(comm=comm, argv=argv, foreign=foreign):
                        ns = "foreign" if foreign else "host"
                        self.assertEqual(ai.role_for(comm, argv, ns), v1_role_for(comm, argv, foreign))
        # argv is needed (and read) only for python processes, as in v1
        self.assertTrue(ai.needs_cmdline("python3"))
        self.assertFalse(ai.needs_cmdline("llama-server"))
        self.assertFalse(ai.needs_exe("python3") or ai.needs_ancestors)

    def test_generic_roles(self):
        g = rules.load_preset("generic")
        cases = {
            "llama-server": "INFERENCE_SERVER", "ollama": "INFERENCE_SERVER", "tritonserver": "INFERENCE_SERVER",
            "gst-launch-1.0": "CAMERA_VIDEO", "nvargus-daemon": "CAMERA_VIDEO", "deepstream-app": "CAMERA_VIDEO",
            "dockerd": "CONTAINER_RUNTIME", "containerd-shim": "CONTAINER_RUNTIME",
            "sshd": "REMOTE_ACCESS", "tailscaled": "REMOTE_ACCESS",
            "Xorg": "DESKTOP", "gnome-shell": "DESKTOP",
            "lemon.nocoreuni": "ACQUISITION",
            "systemd-journal": "SYSTEM", "nvfancontrol": "SYSTEM", "dbus-daemon": "SYSTEM",
            "bash": None, "e04-hostalloc": None,
        }
        for comm, role in cases.items():
            with self.subTest(comm=comm):
                self.assertEqual(g.role_for(comm), role)
        self.assertEqual(g.role_for("insmod", b"insmod\0/tmp/lime.ko\0path=tcp:4444"), "ACQUISITION")
        self.assertIsNone(g.role_for("insmod", b"insmod\0nvgpu.ko"))

    def test_extending_presets(self):
        cam = rules.load_preset("camera-video")
        self.assertEqual(cam.role_for("nvargus-daemon"), "CAMERA_SERVICE")  # own rule before generic
        self.assertEqual(cam.role_for("sshd"), "REMOTE_ACCESS")  # inherited from generic
        self.assertTrue(cam.is_file_match("/data/clip.mp4"))
        self.assertTrue(cam.is_file_match("/opt/models/resnet.engine"))
        self.assertEqual(cam.role_for("python3", b"python3\0deepstream_test_1.py"), "VIDEO_PIPELINE")
        ctr = rules.load_preset("containers")
        self.assertTrue(ctr.needs_ancestors)
        self.assertEqual(ctr.role_for("llama-server", ancestors=("runc", "containerd-shim", "systemd")),
                         "CONTAINER_PROCESS")
        self.assertEqual(ctr.role_for("llama-server", ancestors=("bash", "sshd")), "INFERENCE_SERVER")
        self.assertEqual(ctr.role_for("systemd-logind", mount_ns="foreign"), "SYSTEM")

    def test_preset_files_document_the_schema(self):
        text = (PLUGIN_DIR / "jetson" / "presets" / "generic.toml").read_text()
        for key in ("cuda_host_min_bytes", "suffix", "prefix", "glob", "regex", "comm", "comm_prefix", "exe",
                    "cmdline", "mount_ns", "ancestor_comm", "extends", "mode"):
            self.assertRegex(text, rf"#.*\b{key}\b", key)
        for path in (PLUGIN_DIR / "jetson" / "presets").glob("*.toml"):
            self.assertTrue(path.read_text().startswith("#"), path.name)

    def test_no_study_identifiers_in_plugin_code(self):
        for path in (PLUGIN_DIR / "jetson").glob("*.py"):
            if path.name in ("aarch64.py", "linux_compat.py"):
                continue  # not part of the classification code
            text = path.read_text()
            with self.subTest(file=path.name):
                self.assertIsNone(re.search(r"E04|e04|LLAMA|GGUF", text))


class UserRulesTest(unittest.TestCase):
    def test_extend_adds_patterns_roles_and_threshold(self):
        user = """
            name = "lab"
            [thresholds]
            cuda_host_min_bytes = 8388608
            [file_match]
            suffix = [".onnx"]
            glob = ["/srv/models/*"]
            regex = ['\\.engine$']
            [[role]]
            role = "MY_APP"
            comm = ["sshd"]
        """
        rs = rules.build_ruleset("ai-inference", user, "lab.toml")
        self.assertEqual(rs.name, "ai-inference+lab")
        self.assertEqual(rs.cuda_host_min_bytes, 8 * MIB)
        self.assertEqual([m.type for m in rs.file_match], ["suffix", "suffix", "glob", "regex"])
        self.assertTrue(rs.is_file_match("/m.gguf") and rs.is_file_match("/x/y.onnx"))
        self.assertTrue(rs.is_file_match("/srv/models/a/b.bin") and rs.is_file_match("/o/x.engine"))
        self.assertEqual(rs.role_for("sshd"), "MY_APP")  # user rules first
        self.assertEqual(rs.role_for("llama-server"), "LLM_RUNTIME")
        self.assertEqual(rules.owner_class("/dmabuf:", 8 * MIB, rs), rules.TARGET_CUDA_HOST)
        self.assertEqual(rules.owner_class("/dmabuf:", 8 * MIB, rules.load_preset("ai-inference")), rules.TARGET_DRIVER)

    def test_replace_ignores_preset(self):
        rs = rules.build_ruleset("ai-inference", b'mode = "replace"\nname = "solo"\n[[role]]\nrole = "X"\ncomm = ["a"]\n')
        self.assertEqual(rs.name, "solo")
        self.assertEqual(rs.file_match, ())
        self.assertEqual(rs.cuda_host_min_bytes, 16 * MIB)
        self.assertIsNone(rs.role_for("llama-server"))
        self.assertEqual(rs.role_for("a"), "X")

    def test_file_match_never_matches_anonymous_or_special(self):
        rs = rules.build_ruleset("generic", '[file_match]\nglob = ["*"]\n')
        self.assertTrue(rs.is_file_match("/usr/lib/libc.so.6"))
        for path in ("", "[heap]", "[stack]", "[anon:model]", "[vdso]"):
            self.assertFalse(rs.is_file_match(path), path)
        self.assertEqual(rules.owner_class("[anon:model]", 4096, rs), rules.TARGET_ANON)
        self.assertEqual(rules.owner_class("/dev/nvmap", 4096, rs), rules.TARGET_DRIVER)  # driver first
        self.assertEqual(rules.vma_kind("/dev/mem", 4096, rules.VM_PFNMAP, rs), rules.KIND_PFNMAP)

    def test_role_conditions(self):
        rs = rules.build_ruleset("generic", """
            mode = "replace"
            [[role]]
            role = "EXE"
            exe = ["/opt/app/bin/*"]
            [[role]]
            role = "HOSTPY"
            comm_prefix = ["python"]
            mount_ns = "host"
        """)
        self.assertEqual(rs.role_for("whatever", exe="/opt/app/bin/server"), "EXE")
        self.assertIsNone(rs.role_for("whatever", exe=None))
        self.assertTrue(rs.needs_exe("anything"))
        self.assertEqual(rs.role_for("python3", mount_ns="host"), "HOSTPY")
        self.assertIsNone(rs.role_for("python3", mount_ns=None))  # unknown namespace never matches

    def test_errors(self):
        bad = {
            "unknown top key": "colour = 1",
            "unknown threshold": "[thresholds]\nbig = 1",
            "negative threshold": "[thresholds]\ncuda_host_min_bytes = -1",
            "bool threshold": "[thresholds]\ncuda_host_min_bytes = true",
            "unknown match type": '[file_match]\ncontains = ["x"]',
            "empty pattern": '[file_match]\nsuffix = [""]',
            "bad regex": "[file_match]\nregex = ['(']",
            "role without condition": '[[role]]\nrole = "X"',
            "lower-case role": '[[role]]\nrole = "x"\ncomm = ["a"]',
            "unknown role key": '[[role]]\nrole = "X"\nuid = 0',
            "bad mount_ns": '[[role]]\nrole = "X"\nmount_ns = "guest"',
            "extends in user file": 'extends = "generic"',
            "bad mode": 'mode = "merge"',
            "schema": "schema = 2",
            "not toml": "[[",
        }
        for label, text in bad.items():
            with self.subTest(label):
                with self.assertRaises(rules.RulesError):
                    rules.build_ruleset("generic", text, "bad.toml")
        with self.assertRaises(rules.RulesError):
            rules.load_preset("no-such-preset")
        with self.assertRaises(rules.RulesError):
            rules.load_preset("../generic")
        self.assertTrue(issubclass(rules.RulesError, ValueError))

    def test_extends_cycle_detected(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            saved = rules.PRESET_DIR
            try:
                rules.PRESET_DIR = pathlib.Path(tmp)
                (rules.PRESET_DIR / "a.toml").write_text('extends = "b"\n')
                (rules.PRESET_DIR / "b.toml").write_text('extends = "a"\n')
                rules.load_preset.cache_clear()
                with self.assertRaises(rules.RulesError):
                    rules.load_preset("a")
            finally:
                rules.PRESET_DIR = saved
                rules.load_preset.cache_clear()


if __name__ == "__main__":
    unittest.main()
