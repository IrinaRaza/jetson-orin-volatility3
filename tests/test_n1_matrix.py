"""n1_matrix.py: status rules, stderr signatures, time.txt parsing and cross-checks on synthetic outputs."""

import csv
import pathlib
import tempfile
import unittest

import _paths  # noqa: F401  (puts validation/ on sys.path)

import n1_matrix as m


def write(path: pathlib.Path, header, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["TreeDepth"] + header)
        for r in rows:
            w.writerow([0] + list(r))
        f.write("\n")


def time_txt(path: pathlib.Path, rc=0, wall="1:02.50", rss=1024):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"\tElapsed (wall clock) time (h:mm:ss or m:ss): {wall}\n"
                    f"\tMaximum resident set size (kbytes): {rss}\n\tExit status: {rc}\n")


class TestPieces(unittest.TestCase):
    def test_time(self):
        with tempfile.TemporaryDirectory() as t:
            p = pathlib.Path(t) / "time.txt"
            time_txt(p, rc=124, wall="1:00:01.5", rss=2048)
            self.assertEqual(m.parse_time(p), {"rc": 124, "wall_s": 3601.5, "maxrss_kb": 2048})

    def test_signature(self):
        s = m.stderr_signature("Volatility 3 Framework 2.28.2\nTraceback (most recent call last):\n  x\n"
                               "volatility3.framework.exceptions.SymbolError: Unknown symbol: foo at /home/u/x\n")
        self.assertTrue(s["traceback"])
        self.assertTrue(s["exception"].startswith("volatility3.framework.exceptions.SymbolError"))
        self.assertNotIn("/home/u", s["exception"])
        s = m.stderr_signature("heavy.sh: job killed by the 6 GiB memory cap: vol\n")
        self.assertTrue(s["cap_killed"])

    def test_status_rules(self):
        sig = m.stderr_signature("")
        run = lambda rc, rows, sg=sig: {"rc": rc, "rows": rows, "wall_s": 1.0, "sig": sg}  # noqa: E731
        self.assertEqual(m.status_of("x", run(None, None), {}, {}, {})[0], None)
        self.assertEqual(m.status_of("x", run(124, 0), {}, {}, {})[0], m.S_TIMEOUT)
        cap = m.stderr_signature("heavy.sh: job killed by the 6 GiB memory cap")
        st, note = m.status_of("x", run(137, 0, cap), {}, {}, {})
        self.assertEqual((st, "cap" in note), (m.S_ERROR, True))
        self.assertEqual(m.status_of("x", run(137, 0), {}, {}, {})[0], m.S_TIMEOUT)
        self.assertEqual(m.status_of("x", run(1, 0), {}, {}, {})[0], m.S_ERROR)
        self.assertEqual(m.status_of("maps", run(0, 5), {"maps": True}, {}, {})[0], m.S_DEVICE)
        self.assertEqual(m.status_of("maps", run(0, 5), {"maps": False}, {}, {}), (m.S_ROWS, "N2 check failed (see N2)"))
        self.assertEqual(m.status_of("pslist", run(0, 5), {"pslist": False}, {"pslist": True}, {})[0], m.S_CROSS)
        self.assertEqual(m.status_of("elfs", run(0, 5), {}, {"elfs": True}, {})[0], m.S_CROSS)
        self.assertEqual(m.status_of("elfs", run(0, 5), {}, {"elfs": False}, {}), (m.S_ROWS, "cross-check failed"))
        self.assertEqual(m.status_of("ftrace", run(0, 0), {}, {}, {}), (m.S_EMPTY, "expected"))
        self.assertEqual(m.status_of("ip_addr", run(0, 0), {}, {}, {}), (m.S_EMPTY, "not expected"))
        self.assertEqual(m.status_of("malfind", run(0, 0), {}, {}, {"malfind_empty_expected": True}), (m.S_EMPTY, "expected"))
        self.assertEqual(m.status_of("kmsg", run(0, 9), {}, {}, {})[0], m.S_ROWS)
        st, note = m.status_of("hidden_modules", run(0, 1), {}, {"hidden_modules": True}, {})
        self.assertEqual((st, note.startswith("D2: plan rule gives cross-checked")), (m.S_ROWS, True))
        st, note = m.status_of("check_modules", run(0, 0), {}, {"check_modules": True}, {})
        self.assertEqual((st, note.startswith("expected; D2")), (m.S_EMPTY, True))


class TestCrossChecks(unittest.TestCase):
    def test_processes_and_modules_and_memory(self):
        out = {
            "pslist": [{"PID": "1"}, {"PID": "2"}],
            "pidhashtable": [{"PID": "1", "TID": "1"}, {"PID": "2", "TID": "2"}, {"PID": "2", "TID": "3"}],
            "psscan": [{"PID": "1", "EXIT_STATE": "TASK_RUNNING"}, {"PID": "2", "EXIT_STATE": "TASK_RUNNING"},
                       {"PID": "9", "EXIT_STATE": "EXIT_DEAD"}],
        }
        x = m.xc_processes(out)
        self.assertEqual(x["pass"], {"pslist": True, "pidhashtable": True, "psscan": True})
        self.assertEqual(m.xc_processes({"pslist": out["pslist"]})["pass"], {})
        mods = {
            "lsmod": [{"Module Name": "a"}, {"Module Name": "b"}],
            "modxview": [{"Name": "a", "Address": "0x10", "In procfs": "True", "In sysfs": "True", "In scan": "True"},
                         {"Name": "b", "Address": "0x20", "In procfs": "True", "In sysfs": "True", "In scan": "True"},
                         {"Name": "N/A", "Address": "0x30", "In procfs": "False", "In sysfs": "False", "In scan": "True"}],
            "check_modules": [],
            "hidden_modules": [{"Offset": "0x30", "Module Name": "N/A"}],
        }
        x = m.xc_modules(mods)
        self.assertEqual(x["pass"], {"lsmod": True, "modxview": True, "check_modules": True, "hidden_modules": True})
        mem = {
            "maps": [{"PID": "5", "Start": "0x1000", "End": "0x2000", "Flags": "r-x", "File Path": "/bin/a"},
                     {"PID": "5", "Start": "0x3000", "End": "0x4000", "Flags": "r-x", "File Path": "[vdso]"}],
            "elfs": [{"PID": "5", "Start": "0x1000", "File Path": "/bin/a"}],
            "library_list": [{"Pid": "5", "Path": "/bin/a"}, {"Pid": "5", "Path": ""}],
            "vmaregexscan": [{"PID": "5", "Offset": "0x1000"}],
        }
        x = m.xc_memory(mem, 5)
        self.assertEqual(x["pass"], {"elfs": True, "library_list": True, "vmaregexscan": True})
        self.assertTrue(x["malfind_empty_expected"])

    def test_build_on_work_dir(self):
        with tempfile.TemporaryDirectory() as t:
            w = pathlib.Path(t)
            write(w / "D-1" / "pslist" / "stdout.csv", ["PID", "COMM"], [(1, "init")])
            time_txt(w / "D-1" / "pslist" / "time.txt")
            (w / "D-1" / "pslist" / "stderr.txt").write_text("")
            res = m.build(w)
            self.assertEqual(list(res["images"]), ["D-1"])
            self.assertEqual(res["images"]["D-1"]["status"]["pslist"]["status"], m.S_ROWS)
            self.assertIsNone(res["images"]["D-1"]["status"]["pstree"]["status"])
            self.assertIn("`linux.pslist.PsList` | rows (1)", m.render(res))


if __name__ == "__main__":
    unittest.main()
