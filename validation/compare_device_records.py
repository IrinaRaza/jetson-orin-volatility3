#!/usr/bin/env python3
"""N2: compare stock Volatility 3 Linux plugin output with records saved on the device.

Plan and acceptance criteria: docs/research/n1n2-plan.md (section 5), fixed before any comparison.

Device records (read-only, never copied) in an E04 run directory
``<study-dir>/evidence/formal/<RUN>/``:

* ``pm/<RUN>-P2B.pm``  E04PMAP1 stream taken just after the T2 image: header (target pid, device
  clock at start), target section, all-PID section (tag 7 ``{pid, comm}`` then that process's tag 2
  VMAs), trailer (device clock at the end of each pass),
* ``logical/T2.meta``  taken just before the image: ``date +%s.%N``, ``ps -o pid=,ppid=,user=,etime=,args=``,
  ``/proc/<pid>/status``, cgroup, exe link, ``ls -l /proc/<pid>/fd``,
* ``T2/capture.json``  device clock at the start and end of the image.

Plugin side: ``vol -r csv`` outputs written by validation/n1_run_stock.sh under
``work/n1n2/<RUN>/<name>/stdout.csv`` (pslist, pstree, psaux, maps, boottime, lsof).

Checks: N2a process list, N2b target process fields, N2c VMAs, N2d boot time, N2e target open
files, plus the device-clock time skew. The JSON report holds counts and pass/fail; process names
appear only in the ``detail`` section (kept under work/, never in docs). Stdlib only.

    python3 validation/compare_device_records.py --run-dir $E04/evidence/formal/D-1 \\
        --n1-dir work/n1n2/D-1 --out work/n1n2/D-1/n2.json
"""

import argparse
import collections
import csv
import datetime
import json
import pathlib
import struct
import sys
import zlib
from typing import Dict, List, Optional, Tuple

PMAP_MAGIC = b"E04PMAP1"
SCHEMA = "jetson-volatility-n2-device-records-v1"
COMM_LEN = 15  # TASK_COMM_LEN - 1

# pre-specified thresholds (n1n2-plan.md section 5)
N2A_MATCHED_MIN = 0.95
N2A_NAME_MIN = 0.99
N2C_RANGE_MIN = 0.95
N2C_PERMS_MIN = 0.99
N2C_PATH_MIN = 0.99
N2C_TARGET_RANGE_MIN = 0.99
N2D_MAX_S = 1.0
N2E_PATH_MIN = 0.99

csv.field_size_limit(sys.maxsize)


# ====================================================================== device records
class P2B:
    """Header, trailer and the all-PID section (pid -> comm, pid -> VMAs) of an E04PMAP1 stream."""

    def __init__(self, data: bytes):
        if data[:8] != PMAP_MAGIC:
            raise ValueError("not an E04PMAP1 stream")
        raw = zlib.decompress(data[8:])
        self.header: dict = {}
        self.trailer: dict = {}
        self.comm: Dict[int, str] = {}
        self.vmas: Dict[int, List[dict]] = {}
        self.target_vmas: List[dict] = []
        current: Optional[int] = None
        pos = 0
        while pos < len(raw):
            tag, length = struct.unpack_from("<IQ", raw, pos)
            pos += 12
            payload = raw[pos:pos + length]
            pos += length
            if tag == 1:
                self.header = json.loads(payload)
            elif tag == 7:
                d = json.loads(payload)
                current = int(d["pid"])
                self.comm[current] = d["comm"]
                self.vmas.setdefault(current, [])
            elif tag == 2:
                d = json.loads(payload)
                v = {k: d[k] for k in ("start", "end", "perms", "path")}
                (self.target_vmas if current is None else self.vmas[current]).append(v)
            elif tag == 9:
                self.trailer = json.loads(payload)
            elif tag in (3, 4, 5, 6):
                continue
            else:
                raise ValueError(f"unknown record tag {tag}")

    @classmethod
    def load(cls, path: pathlib.Path) -> "P2B":
        return cls(path.read_bytes())


class Meta:
    """``logical/T2.meta`` of the target (format of e04ctl.proc_meta)."""

    def __init__(self, text: str):
        lines = text.splitlines()
        self.epoch = float(lines[0].strip())
        ps = lines[1].split(None, 4)
        self.ps_pid, self.ps_ppid = int(ps[0]), int(ps[1])
        self.ps_args = ps[4].rstrip() if len(ps) > 4 else ""
        self.status: Dict[str, str] = {}
        self.fds: Dict[int, str] = {}
        in_status = True
        for line in lines[2:]:
            if in_status:
                key, sep, value = line.partition(":")
                if sep and key and " " not in key and "/" not in key:
                    self.status[key] = value.strip()
                    continue
                in_status = False
            if " -> " in line and line[:1] in "lcs-":
                left, _, target = line.partition(" -> ")
                fd = left.split()[-1]
                if fd.isdigit():
                    self.fds[int(fd)] = target

    def first(self, key: str) -> Optional[int]:
        v = self.status.get(key)
        return int(v.split()[0]) if v else None

    @classmethod
    def load(cls, path: pathlib.Path) -> "Meta":
        return cls(path.read_text(errors="replace"))


# ====================================================================== plugin outputs
def read_csv(path: pathlib.Path) -> Optional[List[dict]]:
    if not path.is_file() or path.stat().st_size == 0:
        return None
    with path.open(newline="", errors="replace") as f:
        return list(csv.DictReader(f, escapechar="\\"))


def to_int(v) -> Optional[int]:
    if v is None:
        return None
    v = str(v).strip()
    if not v or v in ("-", "N/A"):
        return None
    try:
        return int(v, 16) if v.lower().startswith("0x") else int(v)
    except ValueError:
        return None


def ratio(a: int, b: int) -> Optional[float]:
    return round(a / b, 6) if b else None


# ====================================================================== checks
def name_agreement(plugin: str, device: str) -> Optional[str]:
    """Rule that makes the two names agree (n1n2-plan 5.1), or None."""
    if plugin == device:
        return "equal"
    if len(plugin) == COMM_LEN and device.startswith(plugin):
        return "truncated_to_15"
    if device.startswith(plugin + "-"):
        return "workqueue_suffix"
    return None


def check_skew(capture: dict, p2b: P2B, meta: Optional[Meta]) -> dict:
    rs = capture.get("root_status", {})
    img_start, img_end = float(rs["started_epoch_utc"]), float(rs["ended_epoch_utc"])
    p2b_start = float(p2b.header["started"]["realtime"])
    allpid_end = float(p2b.trailer.get("all_pids_done", {}).get("realtime", "nan"))
    out = {
        "image_duration_s": round(img_end - img_start, 3),
        "p2b_start_minus_image_end_s": round(p2b_start - img_end, 3),
        "p2b_start_minus_image_start_s": round(p2b_start - img_start, 3),
        "p2b_allpid_end_minus_image_end_s": round(allpid_end - img_end, 3),
    }
    if meta is not None:
        out["image_start_minus_meta_s"] = round(img_start - meta.epoch, 3)
    return out


def check_n2a(pslist: List[dict], p2b: P2B) -> Tuple[dict, dict]:
    plugin = {}
    for r in pslist:
        pid = to_int(r.get("PID"))
        if pid is not None:
            plugin[pid] = r.get("COMM", "")
    dev = p2b.comm
    matched = sorted(set(plugin) & set(dev))
    p_only = sorted(set(plugin) - set(dev))
    d_only = sorted(set(dev) - set(plugin))
    max_plugin = max(plugin) if plugin else 0
    rules = collections.Counter()
    mismatch = []
    for pid in matched:
        rule = name_agreement(plugin[pid], dev[pid])
        rules[rule or "mismatch"] += 1
        if rule is None:
            mismatch.append([pid, plugin[pid], dev[pid]])
    agree = sum(v for k, v in rules.items() if k != "mismatch")
    d_after = [p for p in d_only if p > max_plugin]
    m_ratio, n_ratio = ratio(len(matched), len(dev)), ratio(agree, len(matched))
    res = {
        "plugin_pids": len(plugin), "device_pids": len(dev),
        "device_pids_with_vmas": sum(1 for v in p2b.vmas.values() if v),
        "matched": len(matched), "plugin_only": len(p_only), "device_only": len(d_only),
        "device_only_pid_above_max_plugin_pid": len(d_after),
        "device_only_pid_not_above": len(d_only) - len(d_after),
        "matched_share_of_device": m_ratio,
        "name_rules": dict(rules), "name_agreement": n_ratio,
        "pass": bool(m_ratio is not None and m_ratio >= N2A_MATCHED_MIN
                     and n_ratio is not None and n_ratio >= N2A_NAME_MIN),
    }
    detail = {
        "plugin_only": [[p, plugin[p]] for p in p_only],
        "device_only": [[p, dev[p]] for p in d_only],
        "name_mismatch": mismatch,
    }
    return res, detail


def check_n2b(target: int, meta: Meta, pslist, pstree, psaux) -> dict:
    def row(rows, pid_key="PID"):
        for r in rows or []:
            if to_int(r.get(pid_key)) == target and (to_int(r.get("TID")) in (None, target)):
                return r
        return None

    fields = {}
    ppid_dev = meta.first("PPid")
    uid_dev, gid_dev = meta.first("Uid"), meta.first("Gid")
    name_dev = meta.status.get("Name")
    r = row(pslist)
    fields["meta_pid_is_target"] = meta.ps_pid == target and meta.first("Pid") == target
    fields["ps_ppid_equals_status_ppid"] = meta.ps_ppid == ppid_dev
    if r:
        fields["pslist_ppid"] = to_int(r.get("PPID")) == ppid_dev
        fields["pslist_uid"] = to_int(r.get("UID")) == uid_dev
        fields["pslist_gid"] = to_int(r.get("GID")) == gid_dev
        fields["pslist_name"] = r.get("COMM") == name_dev or name_agreement(r.get("COMM", ""), name_dev or "") is not None
    else:
        fields["pslist_row_found"] = False
    r = row(pstree)
    fields["pstree_ppid"] = bool(r) and to_int(r.get("PPID")) == ppid_dev
    r = row(psaux)
    if r:
        fields["psaux_ppid"] = to_int(r.get("PPID")) == ppid_dev
        fields["psaux_args"] = (r.get("ARGS") or "").rstrip() == meta.ps_args
        fields["psaux_args_length_plugin"] = len((r.get("ARGS") or "").rstrip())
        fields["psaux_args_length_device"] = len(meta.ps_args)
    else:
        fields["psaux_row_found"] = False
    per_plugin = {
        "pslist": all(fields.get(k) is True for k in ("pslist_ppid", "pslist_uid", "pslist_gid", "pslist_name")),
        "pstree": fields.get("pstree_ppid") is True,
        "psaux": fields.get("psaux_ppid") is True and fields.get("psaux_args") is True,
    }
    return {"fields": fields, "pass": per_plugin}


def norm_perms(s: str) -> Tuple[str, Optional[str]]:
    s = (s or "").strip()
    rwx = "".join(c if c in "rwx" else "-" for c in s[:3]).ljust(3, "-")
    ps = s[3] if len(s) > 3 and s[3] in "ps" else None
    return rwx, ps


def comparable_path(p: str) -> bool:
    return bool(p) and p.startswith("/") and not p.endswith(" (deleted)")


def path_category(p: str) -> str:
    """Generic class of a mapping path (no file names): used to explain path disagreements."""
    if not p:
        return "<empty>"
    if p.startswith("<unsupported d_op symbol>"):
        return "<unsupported d_op symbol>"
    for prefix in ("/dmabuf", "/memfd:", "/SYSV", "/dev/"):
        if p.startswith(prefix):
            return prefix + "*"
    if p.startswith("["):
        return p if p in ("[heap]", "[stack]", "[vdso]", "[vvar]") else "[...]"
    if p.startswith("/"):
        return "/<file>"
    return "<other>"


def check_n2c(maps: List[dict], p2b: P2B, target: int, pslist_pids: Optional[set] = None) -> Tuple[dict, dict]:
    plugin: Dict[int, Dict[Tuple[int, int], dict]] = collections.defaultdict(dict)
    for r in maps:
        pid, s, e = to_int(r.get("PID")), to_int(r.get("Start")), to_int(r.get("End"))
        if pid is None or s is None or e is None:
            continue
        plugin[pid][(s, e)] = {"perms": r.get("Flags", ""), "path": r.get("File Path", "")}
    dev_pids = {p for p, v in p2b.vmas.items() if v}
    both = sorted(dev_pids & set(plugin))
    t = collections.Counter()
    path_diff = collections.Counter()
    proc_identical = 0
    plugin_extra_by_pid = {}
    target_res = None
    for pid in both:
        dv = {(v["start"], v["end"]): v for v in p2b.vmas[pid]}
        pv = plugin[pid]
        same = set(dv) & set(pv)
        c = collections.Counter(device=len(dv), plugin=len(pv), same_range=len(same))
        for k in same:
            d_rwx, d_ps = norm_perms(dv[k]["perms"])
            p_rwx, p_ps = norm_perms(pv[k]["perms"])
            ok = d_rwx == p_rwx and (p_ps is None or d_ps == p_ps)
            c["same_perms"] += ok
            if comparable_path(dv[k]["path"]):
                c["path_comparable"] += 1
                same_path = dv[k]["path"] == pv[k]["path"]
                c["same_path"] += same_path
                if not same_path:
                    path_diff[f"{path_category(dv[k]['path'])} -> {path_category(pv[k]['path'])}"
                              + (" (target)" if pid == target else "")] += 1
        c["device_not_in_plugin"] = len(dv) - len(same)
        c["plugin_not_on_device"] = len(pv) - len(same)
        if not c["device_not_in_plugin"] and not c["plugin_not_on_device"]:
            proc_identical += 1
        if c["plugin_not_on_device"]:
            plugin_extra_by_pid[pid] = c["plugin_not_on_device"]
        t.update(c)
        if pid == target:
            target_res = dict(c)
    dev_only_procs = sorted(dev_pids - set(plugin))
    rng = ratio(t["same_range"], t["device"])
    prm = ratio(t["same_perms"], t["same_range"])
    pth = ratio(t["same_path"], t["path_comparable"])
    trg = ratio(target_res["same_range"], target_res["device"]) if target_res else None
    res = {
        "processes_compared": len(both),
        "processes_identical_vma_set": proc_identical,
        "device_processes_with_vmas_but_no_plugin_rows": len(dev_only_procs),
        "device_vmas_of_those": sum(len(p2b.vmas[p]) for p in dev_only_procs),
        "of_those_not_in_pslist": (sum(1 for p in dev_only_procs if p not in pslist_pids)
                                   if pslist_pids is not None else None),
        "path_disagreement_by_category": dict(path_diff),
        "plugin_processes_not_on_device": len(set(plugin) - set(p2b.comm)),
        "totals": dict(t),
        "same_range_share": rng, "same_perms_share_of_same_range": prm,
        "same_path_share_of_comparable": pth,
        "target": target_res, "target_same_range_share": trg,
        "pass": bool(rng is not None and rng >= N2C_RANGE_MIN and prm is not None and prm >= N2C_PERMS_MIN
                     and (pth is None or pth >= N2C_PATH_MIN) and trg is not None and trg >= N2C_TARGET_RANGE_MIN),
    }
    detail = {"device_processes_without_plugin_rows": [[p, p2b.comm.get(p)] for p in dev_only_procs],
              "plugin_vmas_not_on_device_by_pid": plugin_extra_by_pid}
    return res, detail


def parse_time(v: str) -> Optional[float]:
    v = (v or "").strip()
    if not v or v in ("N/A", "-"):
        return None
    if v.endswith(" UTC"):  # the CLI renderer: "%Y-%m-%d %H:%M:%S.%f %Z"
        v = v[:-4] + "+00:00"
    try:
        d = datetime.datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=datetime.timezone.utc)
    return d.timestamp()


def check_n2d(boottime: List[dict], p2b: P2B) -> dict:
    st = p2b.header["started"]
    device = float(st["realtime"]) - float(st["boottime"])
    vals = [parse_time(r.get("Boot Time")) for r in boottime]
    vals = [v for v in vals if v is not None]
    if not vals:
        return {"rows": len(boottime), "pass": False, "reason": "no parsable boot time"}
    diff = vals[0] - device
    return {"rows": len(boottime), "plugin_minus_device_s": round(diff, 3), "pass": abs(diff) <= N2D_MAX_S}


def check_n2e(lsof: List[dict], meta: Meta, target: int) -> Tuple[dict, dict]:
    def col(r, *names):
        for n in names:
            if n in r:
                return r[n]
        low = {k.lower(): v for k, v in r.items() if k}
        for n in names:
            if n.lower() in low:
                return low[n.lower()]
        return None

    plugin: Dict[int, str] = {}
    for r in lsof:
        if to_int(col(r, "PID", "pid")) != target:
            continue
        fd = to_int(col(r, "FD", "fd"))
        if fd is not None:
            plugin.setdefault(fd, col(r, "Path", "path") or "")
    dev = meta.fds
    both = sorted(set(dev) & set(plugin))
    kinds = collections.defaultdict(collections.Counter)
    diff = []
    for fd in both:
        d = dev[fd]
        kind = "file" if d.startswith("/") else d.split(":", 1)[0] if ":" in d else "other"
        kinds[kind]["compared"] += 1
        same = d == plugin[fd]
        kinds[kind]["same"] += same
        if not same:
            diff.append([fd, d, plugin[fd]])
    f = kinds.get("file", collections.Counter())
    share = ratio(f["same"], f["compared"])
    res = {
        "device_fds": len(dev), "plugin_fds": len(plugin),
        "fds_both": len(both), "device_only_fds": len(set(dev) - set(plugin)),
        "plugin_only_fds": len(set(plugin) - set(dev)),
        "by_kind": {k: dict(v) for k, v in kinds.items()},
        "file_same_share": share,
        "pass": set(dev) == set(plugin) and bool(dev) and (share is None or share >= N2E_PATH_MIN),
    }
    return res, {"target_mismatch": diff}


# ====================================================================== driver
def compare(run_dir: pathlib.Path, n1_dir: pathlib.Path) -> dict:
    run = run_dir.name
    p2b = P2B.load(run_dir / "pm" / f"{run}-P2B.pm")
    meta_path = run_dir / "logical" / "T2.meta"
    meta = Meta.load(meta_path) if meta_path.is_file() else None
    capture = json.loads((run_dir / "T2" / "capture.json").read_text())
    target = int(p2b.header["pid"])
    out = lambda name: read_csv(n1_dir / name / "stdout.csv")  # noqa: E731
    pslist, pstree, psaux, maps, boottime, lsof = (out(n) for n in ("pslist", "pstree", "psaux", "maps", "boottime", "lsof"))
    report = {"schema": SCHEMA, "run": run, "target_pid": target, "skew": check_skew(capture, p2b, meta),
              "inputs_present": {n: v is not None for n, v in
                                 zip(("pslist", "pstree", "psaux", "maps", "boottime", "lsof"),
                                     (pslist, pstree, psaux, maps, boottime, lsof))}}
    detail = {}
    if pslist is not None:
        report["N2a"], detail["N2a"] = check_n2a(pslist, p2b)
    if meta is not None and (pslist or pstree or psaux):
        report["N2b"] = check_n2b(target, meta, pslist, pstree, psaux)
    if maps is not None:
        pids = {to_int(r.get("PID")) for r in pslist} if pslist is not None else None
        report["N2c"], detail["N2c"] = check_n2c(maps, p2b, target, pids)
    if boottime is not None:
        report["N2d"] = check_n2d(boottime, p2b)
    if lsof is not None and meta is not None:
        report["N2e"], detail["N2e"] = check_n2e(lsof, meta, target)
    status = {}
    if "N2a" in report and "N2b" in report:
        status["pslist"] = report["N2a"]["pass"] and report["N2b"]["pass"]["pslist"]
    if "N2b" in report:
        if pstree is not None:
            status["pstree"] = report["N2b"]["pass"]["pstree"]
        if psaux is not None:
            status["psaux"] = report["N2b"]["pass"]["psaux"]
    for key, plugin in (("N2c", "maps"), ("N2d", "boottime"), ("N2e", "lsof")):
        if key in report:
            status[plugin] = report[key]["pass"]
    report["plugin_pass"] = status
    report["detail"] = detail
    return report


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--run-dir", required=True, type=pathlib.Path, help="E04 evidence/formal/<RUN>")
    ap.add_argument("--n1-dir", required=True, type=pathlib.Path, help="work/n1n2/<RUN>")
    ap.add_argument("--out", type=pathlib.Path, help="JSON report (default: <n1-dir>/n2.json)")
    a = ap.parse_args(argv)
    report = compare(a.run_dir, a.n1_dir)
    out = a.out or a.n1_dir / "n2.json"
    out.write_text(json.dumps(report, indent=1, sort_keys=True) + "\n")
    print(json.dumps({"run": report["run"], "plugin_pass": report["plugin_pass"], "skew": report["skew"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
