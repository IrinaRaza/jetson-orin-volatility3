"""The sample checker's parsing helpers (no image needed)."""
import pathlib
import tempfile
import unittest

import _paths  # noqa: F401  (puts validation/ on sys.path)
import check_sample


class CheckSampleHelpers(unittest.TestCase):
    def write(self, text):
        d = tempfile.mkdtemp()
        p = pathlib.Path(d) / "f"
        p.write_text(text)
        return p

    def test_no_alert_reads_the_summary_csv(self):
        ok = self.write("TreeDepth,Check,OK,INFO,ALERT\n0,syscalls.native,449,0,0\n0,bpf,10,2,0\n")
        bad = self.write("TreeDepth,Check,OK,INFO,ALERT\n0,syscalls.native,448,0,1\n")
        self.assertTrue(check_sample._no_alert(ok))
        self.assertFalse(check_sample._no_alert(bad))
        self.assertIsNone(check_sample._no_alert(self.write("")))
        self.assertIsNone(check_sample._no_alert(pathlib.Path("/nonexistent/x.csv")))
        self.assertIsNone(check_sample._no_alert(self.write("Check,OK,INFO,ALERT\nbpf,10,2,\n")))

    def test_target_pid_from_the_pre_capture_record(self):
        d = pathlib.Path(tempfile.mkdtemp()) / "RUN"
        (d / "logical").mkdir(parents=True)
        (d / "logical" / "T2.meta").write_text("1765180000.123\n 4321  1 user 00:05 ./test-program 485449728\n")
        self.assertEqual(check_sample.target_pid(d), 4321)

    def test_verdict_words(self):
        self.assertEqual([check_sample.verdict(x) for x in (True, False, None)], ["PASS", "FAIL", "FAIL (no result)"])


if __name__ == "__main__":
    unittest.main()
