"""compare_device_records.py (N2) on a synthetic run directory and synthetic vol CSV outputs."""

import csv
import json
import pathlib
import struct
import tempfile
import unittest
import zlib

import _paths  # noqa: F401  (puts validation/ on sys.path)

import compare_device_records as n2

TARGET = 500
IMG_START, IMG_END = 1000.0, 1480.0
BOOT = 900.0  # device boot time (realtime - boottime)


def rec(tag, payload):
    if isinstance(payload, (dict, list)):
        payload = json.dumps(payload).encode()
    return struct.pack("<IQ", tag, len(payload)) + payload


def vma(index, start, end, perms="r-xp", path=""):
    return rec(2, {"index": index, "start": start, "end": end, "perms": perms, "path": path,
                   "rss_kb": 0, "vmflags": [], "dev": "00:00", "inode": 0, "offset": 0})


def p2b_stream():
    started = {"realtime": IMG_END + 2.0, "boottime": IMG_END + 2.0 - BOOT, "monotonic": 0}
    r = [rec(1, {"pid": TARGET, "comm": "target", "mode": "pakc", "started": started, "format": "E04PMAP1"}),
         vma(0, 0x1000, 0x2000, "r-xp", "/usr/bin/target"),
         rec(3, struct.pack("<QQ", 0, 0))]
    procs = {
        1: ("init", [(0x10000, 0x11000, "r-xp", "/sbin/init"), (0x20000, 0x21000, "rw-p", "[heap]")]),
        2: ("kthreadd", []),
        30: ("kworker/0:1-events", []),
        40: ("a-very-long-process-name", [(0x30000, 0x31000, "r--p", "/lib/x.so")]),
        TARGET: ("target", [(0x1000, 0x2000, "r-xp", "/usr/bin/target"), (0x5000, 0x6000, "rw-p", ""),
                            (0x7000, 0x8000, "rw-s", "/dev/nvmap")]),
        600: ("collector", [(0x1000, 0x2000, "r-xp", "/usr/bin/collector")]),  # started after the image
        41: ("renamed", [(0x1000, 0x2000, "r-xp", "/bin/x")]),
    }
    for pid, (comm, vmas) in procs.items():
        r.append(rec(7, {"pid": pid, "comm": comm}))
        for i, (s, e, p, path) in enumerate(vmas):
            r.append(vma(i, s, e, p, path))
    r.append(rec(9, {"all_pids_done": {"realtime": IMG_END + 4.0}}))
    return b"E04PMAP1" + zlib.compress(b"".join(r))


META = f"""{IMG_START - 3.0:.6f}
  {TARGET}     1 someone   01:00 /usr/bin/target --flag value
Name:\ttarget
Pid:\t{TARGET}
PPid:\t1
Uid:\t1000\t1000\t1000\t1000
Gid:\t1001\t1001\t1001\t1001
0::/user.slice/x.scope
/usr/bin/target
total 0
lrwx------ 1 someone someone 64 Sep 28 12:45 0 -> /dev/null
l-wx------ 1 someone someone 64 Sep 28 12:45 1 -> /tmp/out.log
lrwx------ 1 someone someone 64 Sep 28 12:45 2 -> socket:[123]
"""


def write_csv(path, header, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as f:
        w = csv.writer(f, lineterminator="\n", escapechar="\\")
        w.writerow(["TreeDepth"] + header)
        for r in rows:
            w.writerow([0] + list(r))
        f.write("\n")


class Fixture:
    def __init__(self, tmp: pathlib.Path, maps_drop_target_vma=False, args="/usr/bin/target --flag value"):
        self.run = tmp / "evidence" / "D-9"
        (self.run / "pm").mkdir(parents=True)
        (self.run / "logical").mkdir()
        (self.run / "T2").mkdir()
        (self.run / "pm" / "D-9-P2B.pm").write_bytes(p2b_stream())
        (self.run / "logical" / "T2.meta").write_text(META)
        (self.run / "T2" / "capture.json").write_text(json.dumps(
            {"root_status": {"started_epoch_utc": str(IMG_START), "ended_epoch_utc": str(IMG_END)}}))
        self.n1 = tmp / "n1" / "D-9"
        pl = [(1, 1, 0, "init", 0, 0), (2, 2, 0, "kthreadd", 0, 0), (30, 30, 2, "kworker/0:1", 0, 0),
              (40, 40, 1, "a-very-long-pro", 0, 0), (TARGET, TARGET, 1, "target", 1000, 1001),
              (41, 41, 1, "other", 0, 0), (45, 45, 1, "exited", 0, 0)]
        write_csv(self.n1 / "pslist" / "stdout.csv",
                  ["OFFSET (V)", "PID", "TID", "PPID", "COMM", "UID", "GID", "EUID", "EGID", "CREATION TIME", "File output"],
                  [("0xffff", p, t, pp, c, u, g, u, g, "N/A", "Disabled") for p, t, pp, c, u, g in pl])
        write_csv(self.n1 / "pstree" / "stdout.csv", ["OFFSET (V)", "PID", "TID", "PPID", "COMM"],
                  [("0xffff", TARGET, TARGET, 1, "target")])
        write_csv(self.n1 / "psaux" / "stdout.csv", ["PID", "PPID", "COMM", "ARGS"], [(TARGET, 1, "target", args)])
        maps = [(1, "init", 0x10000, 0x11000, "r-x", "/sbin/init"), (1, "init", 0x20000, 0x21000, "rw-", "[heap]"),
                (40, "x", 0x30000, 0x31000, "r--", "/lib/x.so"),
                (TARGET, "target", 0x1000, 0x2000, "r-x", "/usr/bin/target"),
                (TARGET, "target", 0x5000, 0x6000, "rw-", "Anonymous Mapping"),
                (TARGET, "target", 0x9000, 0xa000, "rw-", "Anonymous Mapping")]
        if not maps_drop_target_vma:
            maps.append((TARGET, "target", 0x7000, 0x8000, "rw-", "/dev/nvmap"))
        write_csv(self.n1 / "maps" / "stdout.csv",
                  ["PID", "Process", "Start", "End", "Flags", "PgOff", "Major", "Minor", "Inode", "File Path", "File output"],
                  [(p, c, hex(s), hex(e), f, "0x0", 0, 0, 0, path, "Disabled") for p, c, s, e, f, path in maps])
        write_csv(self.n1 / "boottime" / "stdout.csv", ["TIME NS", "Boot Time"],
                  [("-", "1970-01-01 00:15:00.300000 UTC")])
        write_csv(self.n1 / "lsof" / "stdout.csv", ["PID", "TID", "Process", "FD", "Path"],
                  [(TARGET, TARGET, "target", 0, "/dev/null"), (TARGET, TARGET, "target", 1, "/tmp/out.log"),
                   (TARGET, TARGET, "target", 2, "socket:[123]"), (1, 1, "init", 0, "/dev/null")])


class TestN2(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = pathlib.Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_full_report(self):
        fx = Fixture(self.tmp)
        r = n2.compare(fx.run, fx.n1)
        self.assertEqual(r["target_pid"], TARGET)
        sk = r["skew"]
        self.assertEqual(sk["image_duration_s"], 480.0)
        self.assertEqual(sk["p2b_start_minus_image_end_s"], 2.0)
        self.assertEqual(sk["p2b_start_minus_image_start_s"], 482.0)
        self.assertEqual(sk["image_start_minus_meta_s"], 3.0)
        a = r["N2a"]
        self.assertEqual((a["plugin_pids"], a["device_pids"], a["matched"]), (7, 7, 6))
        self.assertEqual((a["plugin_only"], a["device_only"]), (1, 1))
        self.assertEqual(a["device_only_pid_above_max_plugin_pid"], 1)
        self.assertEqual(a["name_rules"], {"equal": 3, "workqueue_suffix": 1, "truncated_to_15": 1, "mismatch": 1})
        self.assertEqual(a["name_agreement"], round(5 / 6, 6))
        self.assertFalse(a["pass"])  # 6/7 matched < 0.95 and 5/6 names < 0.99
        b = r["N2b"]
        self.assertEqual(b["pass"], {"pslist": True, "pstree": True, "psaux": True})
        c = r["N2c"]
        t = c["totals"]
        # compared processes: 1, 40, 41(no maps rows -> device-only), TARGET; 600 not in plugin
        self.assertEqual(c["processes_compared"], 3)
        self.assertEqual(c["device_processes_with_vmas_but_no_plugin_rows"], 2)
        self.assertEqual((t["device"], t["plugin"], t["same_range"]), (6, 7, 6))
        self.assertEqual(t["same_perms"], 6)
        self.assertEqual((t["path_comparable"], t["same_path"]), (4, 4))
        self.assertEqual(c["target"]["plugin_not_on_device"], 1)
        self.assertEqual(c["processes_identical_vma_set"], 2)
        self.assertTrue(c["pass"])
        d = r["N2d"]
        self.assertEqual(d["plugin_minus_device_s"], 0.3)
        self.assertTrue(d["pass"])
        e = r["N2e"]
        self.assertEqual((e["device_fds"], e["plugin_fds"], e["fds_both"]), (3, 3, 3))
        self.assertEqual(e["by_kind"]["file"], {"compared": 2, "same": 2})
        self.assertEqual(e["by_kind"]["socket"], {"compared": 1, "same": 1})
        self.assertTrue(e["pass"])
        self.assertEqual(r["plugin_pass"], {"pslist": False, "pstree": True, "psaux": True,
                                            "maps": True, "boottime": True, "lsof": True})

    def test_failures_are_reported(self):
        fx = Fixture(self.tmp, maps_drop_target_vma=True, args="/usr/bin/target --flag other")
        r = n2.compare(fx.run, fx.n1)
        self.assertFalse(r["N2b"]["fields"]["psaux_args"])
        self.assertFalse(r["plugin_pass"]["psaux"])
        self.assertTrue(r["plugin_pass"]["pstree"])
        c = r["N2c"]
        self.assertEqual(c["target"]["device_not_in_plugin"], 1)
        self.assertEqual(c["target_same_range_share"], round(2 / 3, 6))
        self.assertFalse(c["pass"])

    def test_missing_outputs(self):
        fx = Fixture(self.tmp)
        for name in ("maps", "lsof"):
            (fx.n1 / name / "stdout.csv").unlink()
        r = n2.compare(fx.run, fx.n1)
        self.assertNotIn("N2c", r)
        self.assertNotIn("N2e", r)
        self.assertNotIn("maps", r["plugin_pass"])

    def test_name_rules(self):
        self.assertEqual(n2.name_agreement("abc", "abc"), "equal")
        self.assertEqual(n2.name_agreement("x" * 15, "x" * 20), "truncated_to_15")
        self.assertIsNone(n2.name_agreement("x" * 14, "x" * 20))
        self.assertEqual(n2.name_agreement("kworker/u8:2", "kworker/u8:2-events_unbound"), "workqueue_suffix")
        self.assertIsNone(n2.name_agreement("bash", "zsh"))

    def test_path_category(self):
        self.assertEqual(n2.path_category("/dmabuf:"), "/dmabuf*")
        self.assertEqual(n2.path_category("<unsupported d_op symbol> dmabuf"), "<unsupported d_op symbol>")
        self.assertEqual(n2.path_category("/usr/lib/x.so"), "/<file>")
        self.assertEqual(n2.path_category("[anon:x]"), "[...]")

    def test_meta_parser(self):
        m = n2.Meta(META)
        self.assertEqual((m.ps_pid, m.ps_ppid, m.ps_args), (TARGET, 1, "/usr/bin/target --flag value"))
        self.assertEqual((m.first("PPid"), m.first("Uid"), m.first("Gid")), (1, 1000, 1001))
        self.assertEqual(m.fds, {0: "/dev/null", 1: "/tmp/out.log", 2: "socket:[123]"})


if __name__ == "__main__":
    unittest.main()
