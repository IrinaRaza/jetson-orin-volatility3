#!/usr/bin/env python3
"""N1: rebuild the stock-plugin status matrix from work/n1n2/.

Reads, for each image, ``work/n1n2/<IMAGE>/<name>/{stdout.csv,stderr.txt,time.txt}`` written by
validation/n1_run_stock.sh, the N2 report ``work/n1n2/<IMAGE>/n2.json`` written by
validation/compare_device_records.py, and applies the status rules and cross-checks X1-X5 of
docs/research/n1n2-plan.md (sections 3-4), fixed before any output was looked at.

Writes ``work/n1n2/matrix.md`` (status matrix, cause list, per-run table) and
``work/n1n2/matrix.json``. Both hold counts, statuses and sanitised error signatures only; they
stay under work/ (git-ignored). Stdlib only.

    python3 validation/n1_matrix.py [--work work/n1n2]
"""

import argparse
import collections
import csv
import json
import pathlib
import re
import sys
from typing import Dict, List, Optional

REPO = pathlib.Path(__file__).resolve().parents[1]
IMAGES = ["D-1", "B-1", "A-1", "D-2", "B-2", "A-2"]
IMAGE_LABEL = {"D-1": "test-buffer dev", "B-1": "GPU-workload dev", "A-1": "CPU-workload dev",
               "D-2": "test-buffer hold-out", "B-2": "GPU-workload hold-out", "A-2": "CPU-workload hold-out"}
TARGET = {"D-1": 7593, "B-1": 7496, "A-1": 7477, "D-2": 7450, "B-2": 7494, "A-2": 7447}
XC_MIN = 0.99  # plan section 4

S_DEVICE = "compared with device records"
S_CROSS = "cross-checked"
S_ROWS = "runs, not validated"
S_EMPTY = "runs, no rows"
S_ERROR = "error"
S_TIMEOUT = "timeout"
S_NA = "not applicable on AArch64"
SHORT = {S_DEVICE: "device", S_CROSS: "cross", S_ROWS: "rows", S_EMPTY: "empty", S_ERROR: "ERROR",
         S_TIMEOUT: "TIMEOUT", S_NA: "n/a"}

#: deviation D2 (work/n1n2/deviations.txt, results section "Deviations"): these share their
#: cross-check partner's code (modxview's gatherers), so a passing X2 does not make them cross-checked
SAME_CODE_AS_PARTNER = {"check_modules", "hidden_modules"}

#: plugins whose empty output is expected (plan 4.3); malfind and bash are decided per image
EXPECTED_EMPTY = {"check_modules", "check_afinfo", "tracepoints", "ftrace"}

csv.field_size_limit(sys.maxsize)


def plugin_table() -> List[tuple]:
    """(name, plugin) in run order, parsed from the runner so the two cannot drift."""
    text = (REPO / "validation" / "n1_run_stock.sh").read_text()
    block = text.split("PLUGINS='", 1)[1].split("'", 1)[0]
    return [tuple(line.split("|")[:2]) for line in block.splitlines() if line.strip()]


def read_rows(path: pathlib.Path) -> Optional[List[dict]]:
    if not path.is_file():
        return None
    try:
        with path.open(newline="", errors="replace") as f:
            return [r for r in csv.DictReader(f, escapechar="\\") if any((v or "").strip() for v in r.values() if isinstance(v, str))]
    except csv.Error:
        return None


def to_int(v) -> Optional[int]:
    v = (v or "").strip() if isinstance(v, str) else v
    if v in (None, "", "-", "N/A"):
        return None
    try:
        return int(v, 16) if str(v).lower().startswith("0x") else int(v)
    except ValueError:
        return None


_SANITISE = [(re.compile(r"/home/[^/\s]+"), "~"), (re.compile(r"/mnt/[a-z]/[^\s'\"]*"), "<image>"),
             (re.compile(r"\S*evidence/formal/\S*"), "<evidence>"), (re.compile(r"0x[0-9a-f]{6,}"), "0x…")]


def sanitise(s: str, n: int = 140) -> str:
    for rx, rep in _SANITISE:
        s = rx.sub(rep, s)
    s = s.strip()
    return s if len(s) <= n else s[:n - 1] + "…"


def stderr_signature(text: str) -> dict:
    lines = [l for l in text.splitlines() if l.strip()]
    lines = [l for l in lines if not l.startswith("Volatility 3 Framework")]
    tb = any(l.startswith("Traceback") for l in lines)
    exc = None
    for l in reversed(lines):
        m = re.match(r"^([A-Za-z_][\w.]*(Error|Exception|Exit|Interrupt|Invalid\w*|Unsatisfied\w*))\b:?(.*)", l)
        if m:
            exc = sanitise(m.group(1) + ":" + m.group(3))
            break
    unsat = [sanitise(l, 160) for l in lines if "nsatisfied requirement" in l or "requirement was not fulfilled" in l]
    first = sanitise(lines[0]) if lines else ""
    logged = [sanitise(re.sub(r"\s+", " ", l), 160) for l in lines
              if l.startswith(("ERROR", "CRITICAL")) or "UserWarning" in l]
    return {"traceback": tb, "exception": exc, "unsatisfied": unsat[:3], "first_line": first,
            "warnings": sum(1 for l in lines if l.startswith("WARNING") or "Warning:" in l),
            "logged": logged[:3], "cap_killed": "memory cap" in text, "lines": len(lines)}


def scope_journal(run_dir: pathlib.Path) -> str:
    """systemd user-journal lines of the run's heavy.sh scope (cached in journal.txt).

    When the 6 GiB cap fires, systemd may stop the whole scope (result 'oom-kill'), so heavy.sh and
    time(1) die too and only the journal records why. Looked up once, by the time.txt path in the
    scope's "Started" line, and cached next to the run.
    """
    cache = run_dir / "journal.txt"
    if cache.is_file():
        return cache.read_text(errors="replace")
    try:
        import subprocess
        text = subprocess.run(["journalctl", "--user", "--no-pager", "-o", "short-iso", "--since", "-30d"],
                              capture_output=True, text=True, timeout=120).stdout
    except (OSError, subprocess.SubprocessError):
        return ""
    key = str(run_dir / "time.txt")
    scopes = [m.group(1) for m in re.finditer(r"Started (run-[\w-]+\.scope) .*" + re.escape(key), text)]
    if not scopes:
        return ""
    scope = scopes[-1]
    lines = [l for l in text.splitlines() if scope in l]
    out = "\n".join(sanitise(l, 400) for l in lines) + "\n"
    cache.write_text(out)
    return out


def parse_time(path: pathlib.Path) -> dict:
    out = {"rc": None, "wall_s": None, "maxrss_kb": None}
    if not path.is_file():
        return out
    for line in path.read_text(errors="replace").splitlines():
        k, _, v = line.strip().rpartition(": ")
        if k.startswith("Exit status"):
            out["rc"] = int(v)
        elif k.startswith("Elapsed (wall clock)"):
            parts = [float(x) for x in v.split(":")]
            s = 0.0
            for p in parts:
                s = s * 60 + p
            out["wall_s"] = round(s, 2)
        elif k.startswith("Maximum resident set size"):
            out["maxrss_kb"] = int(v)
        elif "terminated by signal" in line:
            out["signal"] = int(line.rsplit(" ", 1)[1])
    return out


def runs_log(work: pathlib.Path) -> Dict[tuple, int]:
    """Last logged return code per (image, name): covers runs that heavy.sh refused (no time.txt)."""
    rc = {}
    p = work / "runs.txt"
    if p.is_file():
        for line in p.read_text().splitlines():
            m = re.match(r"^(\S+) (\S+) rc=(\d+)", line)
            if m:
                rc[(m.group(1), m.group(2))] = int(m.group(3))
    return rc


# ====================================================================== cross-checks (plan 4)
def share(a: int, b: int) -> Optional[float]:
    return round(a / b, 6) if b else None


def xc_processes(out: Dict[str, Optional[list]]) -> dict:
    pl, ph, ps = out.get("pslist"), out.get("pidhashtable"), out.get("psscan")
    if pl is None:
        return {}
    L = {to_int(r.get("PID")) for r in pl} - {None}
    res = {"L": len(L)}
    if ph is not None:
        H = {to_int(r.get("PID")) for r in ph if to_int(r.get("PID")) == to_int(r.get("TID"))} - {None}
        res.update(H=len(H), L_in_H=share(len(L & H), len(L)), H_in_L=share(len(H & L), len(H)),
                   H_not_in_L=len(H - L))
    if ps is not None:
        def alive(r):
            v = (r.get("EXIT_STATE") or "").strip()
            return v in ("", "0", "TASK_RUNNING", "N/A", "None") or v.lower() in ("none", "running")
        S = {to_int(r.get("PID")) for r in ps if alive(r)} - {None}
        res.update(S=len(S), psscan_rows=len(ps), L_in_S=share(len(L & S), len(L)),
                   exit_states=dict(collections.Counter((r.get("EXIT_STATE") or "").strip() for r in ps)))
    ok = lambda k: res.get(k) is not None and res[k] >= XC_MIN  # noqa: E731
    p = {}
    if ph is not None and ps is not None:
        p["pslist"] = ok("L_in_H") and ok("L_in_S")
    if ph is not None:
        p["pidhashtable"] = ok("H_in_L")
    if ps is not None:
        p["psscan"] = ok("L_in_S")
    res["pass"] = p
    return res


def truthy(v) -> bool:
    return str(v).strip().lower() in ("true", "1", "yes")


def xc_modules(out) -> dict:
    lm, mx, cm, hm = (out.get(k) for k in ("lsmod", "modxview", "check_modules", "hidden_modules"))
    if lm is None or mx is None:
        return {}
    M = {r.get("Module Name") or r.get("Name") for r in lm}
    P = {r.get("Name") for r in mx if truthy(r.get("In procfs"))}
    F = {r.get("Name") for r in mx if truthy(r.get("In sysfs"))}
    C = {r.get("Name") for r in mx if truthy(r.get("In scan"))}
    scan_only = [r for r in mx if truthy(r.get("In scan")) and not truthy(r.get("In procfs"))]
    res = {"lsmod": len(M), "modxview_rows": len(mx), "in_procfs": len(P), "in_sysfs": len(F), "in_scan": len(C),
           "lsmod_eq_procfs": M == P, "M_in_F": share(len(M & F), len(M)), "M_in_C": share(len(M & C), len(M)),
           "modxview_scan_only": len(scan_only), "sysfs_not_procfs": len(F - P)}
    lm_ok = res["lsmod_eq_procfs"] and (res["M_in_F"] or 0) >= XC_MIN and (res["M_in_C"] or 0) >= XC_MIN
    p = {"lsmod": lm_ok, "modxview": lm_ok}
    if cm is not None:
        names = {r.get("Module Name") or r.get("Name") for r in cm}
        res["check_modules_rows"] = len(cm)
        p["check_modules"] = names == (F - P) if cm else not (F - P)
    if hm is not None:
        res["hidden_modules_rows"] = len(hm)
        addr_h = sorted(to_int(r.get("Address") or r.get("Offset") or r.get("Module Address")) or 0 for r in hm)
        addr_x = sorted(to_int(r.get("Address")) or 0 for r in scan_only)
        res["hidden_addresses_agree"] = addr_h == addr_x
        p["hidden_modules"] = len(hm) == len(scan_only) and addr_h == addr_x
    res["pass"] = p
    return res


def maps_index(maps) -> Dict[int, dict]:
    idx = collections.defaultdict(dict)
    for r in maps or []:
        pid, s = to_int(r.get("PID")), to_int(r.get("Start"))
        if pid is not None and s is not None:
            idx[pid][s] = r
    return idx


def xc_memory(out, target: int) -> dict:
    maps = out.get("maps")
    if maps is None:
        return {}
    idx = maps_index(maps)
    paths = collections.defaultdict(set)
    for pid, d in idx.items():
        for r in d.values():
            paths[pid].add(r.get("File Path", ""))
    res, p = {}, {}
    elfs = out.get("elfs")
    if elfs is not None:
        hit = sum(1 for r in elfs if (v := idx.get(to_int(r.get("PID")), {}).get(to_int(r.get("Start")))) is not None
                  and v.get("File Path", "") == r.get("File Path", ""))
        res["elfs_rows"], res["elfs_in_maps"] = len(elfs), share(hit, len(elfs))
        p["elfs"] = bool(elfs) and res["elfs_in_maps"] >= XC_MIN
    ll = out.get("library_list")
    if ll is not None:
        rows = [r for r in ll if (r.get("Path") or "").startswith("/")]
        hit = sum(1 for r in rows if r.get("Path") in paths.get(to_int(r.get("Pid")), ()))
        res["library_list_rows"], res["library_list_path_rows"] = len(ll), len(rows)
        res["library_list_in_maps"] = share(hit, len(rows))
        p["library_list"] = bool(rows) and res["library_list_in_maps"] >= XC_MIN
    rx = out.get("vmaregexscan")
    if rx is not None and elfs is not None:
        hits = {to_int(r.get("Offset") or r.get("Address") or r.get("Start")) for r in rx} - {None}
        starts = [to_int(r.get("Start")) for r in elfs if to_int(r.get("PID")) == target]
        found = sum(1 for s in starts if s in hits)
        res["regex_rows"], res["target_elfs"], res["target_elfs_found_by_regex"] = len(rx), len(starts), found
        p["vmaregexscan"] = bool(starts) and found / len(starts) >= XC_MIN
    # malfind expectation (plan 4.3; [vdso] excluded as malfind itself skips it, deviation D1)
    rwx = anon_x = 0
    for d in idx.values():
        for r in d.values():
            fl, path = r.get("Flags", ""), r.get("File Path", "")
            rwx += "rwx" in fl
            anon_x += "x" in fl and not path.startswith("/") and path != "[vdso]"
    res["maps_rwx_vmas"], res["maps_exec_vmas_without_file"] = rwx, anon_x
    res["malfind_empty_expected"] = rwx == 0 and anon_x == 0
    res["pass"] = p
    return res


# ====================================================================== status
def status_of(name, run, n2pass, xpass, xinfo) -> tuple:
    """(status, note) by the rules of plan section 3."""
    rc, sig, rows = run["rc"], run["sig"], run["rows"]
    if rc is None:
        return None, "not run yet"
    if rc == 124 or (rc == 137 and not sig["cap_killed"]):
        return S_TIMEOUT, f"after {run['wall_s']} s"
    if rc != 0:
        why = "killed by the 6 GiB cap" if sig["cap_killed"] else (sig["exception"] or (sig["unsatisfied"][0] if sig["unsatisfied"] else sig["first_line"]))
        return S_ERROR, f"rc={rc}; {why}" + (f"; {rows} rows before the error" if rows else "")
    if sig["traceback"]:
        return S_ERROR, f"traceback: {sig['exception']}" + (f"; {rows} rows before the error" if rows else "")
    if name in n2pass:
        if n2pass[name]:
            return S_DEVICE, ""
        if name in xpass and xpass[name]:
            return S_CROSS, "N2 check failed (see N2)"
        return (S_ROWS if rows else S_EMPTY), "N2 check failed (see N2)"
    d2 = ""
    if name in xpass and name in SAME_CODE_AS_PARTNER:
        d2 = f"D2: plan rule gives {'cross-checked' if xpass[name] else 'cross-check failed'}, partner shares code"
    elif name in xpass:
        if xpass[name]:
            return S_CROSS, ""
        if rows:
            return S_ROWS, "cross-check failed"
    if d2:
        if rows:
            return S_ROWS, d2
        return S_EMPTY, ("expected; " if name in EXPECTED_EMPTY else "not expected; ") + d2
    if rows == 0:
        if name in EXPECTED_EMPTY:
            return S_EMPTY, "expected"
        if name == "malfind":
            return S_EMPTY, "expected" if xinfo.get("malfind_empty_expected") else "not expected (rwx or file-less exec VMA present)"
        if name == "bash":
            return S_EMPTY, "expectation unknown"
        return S_EMPTY, "not expected"
    return S_ROWS, ""


def build(work: pathlib.Path) -> dict:
    table = plugin_table()
    logged = runs_log(work)
    result = {"images": {}, "plugins": [n for n, _ in table], "plugin_names": dict(table)}
    for img in IMAGES:
        d = work / img
        runs, out = {}, {}
        for name, plugin in table:
            rd = d / name
            t = parse_time(rd / "time.txt")
            if t["rc"] is None and (img, name) in logged and logged[(img, name)] != 0:
                t["rc"] = logged[(img, name)]
            if t["rc"] is None and "signal" in t:
                t["rc"] = 128 + t["signal"]
            rows = read_rows(rd / "stdout.csv") if t["rc"] is not None else None
            out[name] = rows if t["rc"] == 0 else None
            sig = stderr_signature((rd / "stderr.txt").read_text(errors="replace")) if (rd / "stderr.txt").is_file() else stderr_signature("")
            if t["rc"] not in (None, 0) and not sig["cap_killed"] and "oom-kill" in scope_journal(rd):
                sig["cap_killed"] = True  # scope stopped by systemd after the cap's OOM kill
            if t["rc"] not in (None, 0) and t["wall_s"] is None:  # time(1) died with the scope
                j = scope_journal(rd)
                m_w = re.search(r"over (?:(\d+)min )?([\d.]+)s wall clock time, ([\d.]+)([MG]) memory peak", j)
                if m_w:
                    t["wall_s"] = round(int(m_w.group(1) or 0) * 60 + float(m_w.group(2)), 2)
                    t["maxrss_kb"] = int(float(m_w.group(3)) * (1048576 if m_w.group(4) == "G" else 1024))
                    t["from_journal"] = True
            runs[name] = {"rc": t["rc"], "wall_s": t["wall_s"], "maxrss_kb": t["maxrss_kb"],
                          "scope_peak": bool(t.get("from_journal")),
                          "rows": len(rows) if rows is not None else None, "sig": sig}
        if all(r["rc"] is None for r in runs.values()):
            continue
        n2 = {}
        if (d / "n2.json").is_file():
            n2 = json.loads((d / "n2.json").read_text())
        n2pass = n2.get("plugin_pass", {})
        xp, xm, xmem = xc_processes(out), xc_modules(out), xc_memory(out, TARGET[img])
        xpass = {}
        for x in (xp, xm, xmem):
            xpass.update(x.get("pass", {}))
        status = {}
        for name, _ in table:
            st, note = status_of(name, runs[name], n2pass, xpass, xmem)
            status[name] = {"status": st, "note": note}
        result["images"][img] = {"runs": runs, "status": status, "xc_processes": xp, "xc_modules": xm,
                                 "xc_memory": xmem, "n2": {k: v for k, v in n2.items() if k != "detail"}}
    return result


def render(res: dict) -> str:
    imgs = [i for i in IMAGES if i in res["images"]]
    L = ["# N1 stock-plugin status matrix (generated by validation/n1_matrix.py)", "",
         "Statuses: " + ", ".join(f"`{v}` = {k}" for k, v in SHORT.items()) + ". `…` = not run yet.", ""]
    L.append("| Plugin | " + " | ".join(f"{i} ({IMAGE_LABEL[i]})" for i in imgs) + " |")
    L.append("| --- |" + " --- |" * len(imgs))
    notes = []
    for name in res["plugins"]:
        cells = []
        for i in imgs:
            s = res["images"][i]["status"][name]
            r = res["images"][i]["runs"][name]
            if s["status"] is None:
                cells.append("…")
                continue
            c = f"{SHORT[s['status']]} ({r['rows']})" if r["rows"] is not None and s["status"] not in (S_ERROR, S_TIMEOUT) else SHORT[s["status"]]
            if s["note"] and s["note"] != "expected":  # "expected" empties need no footnote
                notes.append(f"{i} `{name}`: {s['status']}: {s['note']}")
                c += f" [{len(notes)}]"
            cells.append(c)
        L.append(f"| `{res['plugin_names'][name]}` | " + " | ".join(cells) + " |")
    L.append("| `linux.malware.check_idt.Check_idt` | " + " | ".join("n/a (not run)" for _ in imgs) + " |")
    L += ["", "## Notes", ""] + [f"{k}. {n}" for k, n in enumerate(notes, 1)]
    L += ["", "## Per run: return code, wall time (s), peak RSS (MiB), rows, stderr signature", ""]
    L.append("| Image | Plugin | rc | wall s | peak MiB | rows | stderr |")
    L.append("| --- | --- | --- | --- | --- | --- | --- |")
    for i in imgs:
        for name in res["plugins"]:
            r = res["images"][i]["runs"][name]
            if r["rc"] is None:
                continue
            sg = r["sig"]
            s = sg["exception"] or (sg["unsatisfied"][0] if sg["unsatisfied"] else "") or "; ".join(sg.get("logged", []))
            if sg["warnings"]:
                s = (s + f"; {sg['warnings']} warnings").strip("; ")
            mib = round(r["maxrss_kb"] / 1024) if r["maxrss_kb"] else ""
            L.append(f"| {i} | {name} | {r['rc']} | {r['wall_s']} | {mib} | {r['rows']} | {s} |")
    L += ["", "## Cross-checks", ""]
    for i in imgs:
        im = res["images"][i]
        for k in ("xc_processes", "xc_modules", "xc_memory"):
            L.append(f"* {i} {k}: `{json.dumps(im[k], sort_keys=True)}`")
    return "\n".join(L) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--work", type=pathlib.Path, default=REPO / "work" / "n1n2")
    a = ap.parse_args(argv)
    res = build(a.work)
    (a.work / "matrix.json").write_text(json.dumps(res, indent=1, sort_keys=True) + "\n")
    (a.work / "matrix.md").write_text(render(res))
    print(f"wrote {a.work / 'matrix.md'} ({len(res['images'])} images with outputs)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
