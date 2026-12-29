# N1/N2 plan: stock Volatility 3 Linux plugins on the six Jetson images

Written 2026-11-03, before any N1 output has been looked at and before any N2 comparison has been
run. The status rules, cross-checks and acceptance criteria below are fixed now. If a criterion is
changed after data, it is recorded as a dated deviation and the original criterion is kept; a failed
check is never relabelled as passed.

* **N1** gives every (image, stock plugin) pair a status from a fixed vocabulary.
* **N2** compares stock plugin output with records saved on the device around each image.

Results go to [n1n2-results.md](n1n2-results.md). Counts, statuses and generic causes only: no
command lines, user names, host names, file paths from user homes, prompts or markers. Plugin
outputs stay under `work/n1n2/` (git-ignored, mode 0700).

## 1. Inputs

| Item | Value |
| --- | --- |
| Images | the six T2 images of [validation.md](../validation.md#images): D-1, B-1, A-1 (development), D-2, B-2, A-2 (hold-out), read in place (`evidence/formal/<RUN>/T2/<RUN>-T2.lime`, hold-out through its `*.RELOCATED.json` pointer). Not re-hashed; SHA-256 values are those of the acquisition record |
| Software | Volatility 3 2.28.2 (`pubvenv`), this repository at the commit named in the results (plugins only through `linux_compat`, unchanged), `symbols/linux/jetson-orin-6.8.12-1021-tegra-dwarf.json.xz` |
| Device records (read-only, never copied) | `pm/<RUN>-P2B.pm` (E04PMAP1: header, target section, all-PID section with tag 7 `(pid, comm)` and tag 2 VMAs per process, trailer with device clock times), `logical/T2.meta` (`date`, `ps -o pid,ppid,user,etime,args`, `/proc/<pid>/status`, cgroup, exe, `ls -l /proc/<pid>/fd` of the target), `logical/T2.maps`, `T2/capture.json` (device clock start/end of the image) |
| Runner | `validation/n1_run_stock.sh`: one `vol -q -r csv` per (image, plugin), through `heavy.sh` (host-wide lock, 6 GiB cap), `timeout 1800`, `/usr/bin/time -v` for wall time and peak RSS |
| Comparison | `validation/compare_device_records.py` (stdlib only), `validation/n1_matrix.py` (matrix and cross-checks from `work/n1n2/`) |

Order of the device records around one image (device clock): `T2.meta` and `T2.maps` → P2A
(target only) → **T2 image** (7–12 min) → P2B (target, then all PIDs, then kpageflags). The image
is not atomic: a kernel structure may have been read at any moment of the capture.

## 2. N1 plugins

Ranks 1–23 of the forensic-practice ranking, with upstream 2.28.2 names: `linux.pslist.PsList`,
`linux.sockstat.Sockstat`, `linux.pstree.PsTree`, `linux.psaux.PsAux`, `linux.lsmod.Lsmod`,
`linux.malware.check_modules.Check_modules`, `linux.malware.hidden_modules.Hidden_modules`,
`linux.malware.modxview.Modxview`, `linux.malware.check_syscall.Check_syscall`,
`linux.malware.malfind.Malfind`, `linux.bash.Bash`, `linux.lsof.Lsof`, `linux.proc.Maps`,
`linux.elfs.Elfs`, `linux.library_list.LibraryList`, `linux.kmsg.Kmsg`, `linux.ebpf.EBPF`,
`linux.tracing.ftrace.CheckFtrace`, `linux.tracing.tracepoints.CheckTracepoints`, `linux.ip.Addr`,
`linux.ip.Link`, `linux.envars.Envars`, `linux.psscan.PsScan`,
`linux.pidhashtable.PIDHashTable`, `linux.pagecache.Files`, `linux.mountinfo.MountInfo`,
`linux.malware.netfilter.Netfilter`, `linux.malware.check_afinfo.Check_afinfo`,
`linux.malware.process_spoofing.ProcessSpoofing`, `linux.vmaregexscan.VmaRegExScan`,
`linux.boottime.Boottime`, `timeliner.Timeliner` (32 runs per image, default options, all
processes). `VmaRegExScan` runs with `--pid <target> --pattern '\x7fELF'` only (the ELF magic: it
cannot match prompts or markers). `linux.pagecache.InodePages` is not re-run (covered in
[plugins.md](../plugins.md#stock-linux-plugins-on-jetson-images)). `linux.malware.check_idt.Check_idt`
(rank 29) is listed, not run: its requirement is `Intel32`/`Intel64` only and `linux_compat` keeps
it so by design.

Per run: return code, wall time and peak RSS (`time -v`), output rows (CSV records without the
header), and the stderr signature (exception class and the first failing symbol, type or
requirement; warnings counted).

## 3. N1 status rules (fixed vocabulary)

Applied in this order; the first that holds is the status.

| Status | Rule |
| --- | --- |
| `not applicable on AArch64` | the plugin is x86-only by requirement (only `check_idt`) |
| `timeout` | `timeout` fired (return code 124 or 137 with no cap message) |
| `error` | non-zero return code, including 137 from the 6 GiB cap (recorded as "killed by the cap"); or a Python traceback in stderr with zero rows. A traceback after some rows is `error` with the row count noted (partial output) |
| `compared with device records` | the N2 check that uses this plugin passes its criterion on this image (section 5) |
| `cross-checked` | a cross-check of section 4 passes on this image |
| `runs, no rows` | return code 0, no traceback, 0 rows. The results say whether 0 rows is expected (section 4.3) |
| `runs, not validated` | return code 0, no traceback, at least 1 row |

A plugin whose N2 check or cross-check **fails** keeps `runs, not validated` and the cell carries a
footnote with the measured value. Status applies to the (image, plugin) pair only; `cross-checked`
means "agrees with a second, independent view", not "correct".

## 4. N1 cross-checks (pre-specified)

Pass threshold for every cross-check: agreement ≥ 0.99 of the rows of the plugin under test, every
disagreement listed with a count. Same-source views (for example `pstree`/`psaux`/
`process_spoofing` against `pslist`, which walk the same task list; `ip.Addr` against `ip.Link`;
`sockstat` against `lsof`) are **not** independent and do not give `cross-checked`.

### 4.1 Processes (X1)

`L` = PIDs of `pslist` (thread-group leaders, task list). `H` = PIDs with PID = TID in
`pidhashtable` (PID hash / IDR). `S` = PIDs of `psscan` (physical scan) with no exit state.

* `pslist` cross-checked if |L ∩ H| / |L| ≥ 0.99 and |L ∩ S| / |L| ≥ 0.99.
* `pidhashtable` cross-checked if |H ∩ L| / |H| ≥ 0.99.
* `psscan` cross-checked if |L ∩ S| / |L| ≥ 0.99 (its extra rows, freed or exited tasks, are
  counted, not verified).

### 4.2 Modules (X2)

`M` = names of `lsmod`. From `modxview`: `P` = names with "In procfs" true, `F` = "In sysfs" true,
`C` = "In scan" true.

* `lsmod` and `modxview` cross-checked if `M` = `P` and |M ∩ F| / |M| ≥ 0.99 and
  |M ∩ C| / |M| ≥ 0.99.
* `check_modules` (modules in sysfs but not in the list) cross-checked if its row names equal
  `F` minus `P` (0 = 0 counts as agreement).
* `hidden_modules` (scan-only modules) cross-checked if its row count equals the number of
  `modxview` rows with "In scan" true and "In procfs" false, and their addresses agree.

### 4.3 Process memory (X3–X5)

* X3 `elfs`: every `(PID, Start)` row is the start of a `proc.Maps` VMA of the same PID with the
  same file path; cross-checked at ≥ 0.99 of `elfs` rows.
* X4 `library_list`: every `(Pid, Path)` row with a path that starts with `/` is a file path that
  `proc.Maps` shows mapped by that PID; cross-checked at ≥ 0.99 of those rows.
* X5 `vmaregexscan`: every `elfs` row of the target PID has its start address among the
  `vmaregexscan` hit addresses (a byte scan against a header read); cross-checked at ≥ 0.99 of the
  target's `elfs` rows.

Expected empty outputs, fixed now: `check_modules`, `check_afinfo`, `tracepoints` (no tampering
known on these images); `ftrace` (this kernel has no function tracer); `malfind` when `proc.Maps`
shows no `rwx` VMA and no executable VMA without a file; `bash` when no `bash` process exists or
no history is in memory (not decidable, reported as "no rows, expectation unknown"). Any other
plugin with 0 rows is reported as "no rows, not expected".

## 5. N2: stock plugins against device records

Time skew is measured from the device clock in every run and reported, never hidden: the image
start and end (`capture.json` `root_status`), the P2B all-PID section start (P2B header `started`)
and end (trailer `all_pids_done`), and `T2.meta` (its first line). Reported per image: P2B start −
image end, P2B start − image start, image start − `T2.meta`.

### 5.1 N2a: process list (`pslist` against the P2B all-PID list)

Key: PID. P2B lists every directory `/proc/<pid>` (thread-group leaders, kernel threads
included; kernel threads have a section but no VMAs). Reported: matched, plugin-only, device-only;
for device-only PIDs, how many are larger than the largest `pslist` PID (allocated after the task
list was read, PIDs being allocated in increasing order) and how many are not; plugin-only PIDs are
"present in the image, gone by P2B" (exited during the capture or before P2B; not checkable).

Name rule. Device comm is `/proc/<pid>/comm`, which on 6.8 shows the full name of a kernel thread
and appends the workqueue description to a worker's name; the plugin shows `task->comm` (15
characters). A matched PID agrees on the name if the names are equal, or the plugin name has 15
characters and is a prefix of the device name, or the device name is the plugin name followed by
`-` and a suffix (workqueue worker). Each rule is counted separately.

**Pass** (N2a, gives `pslist` `compared with device records` together with N2b): matched ≥ 0.95
of the P2B PIDs, and name agreement ≥ 0.99 of the matched PIDs.

### 5.2 N2b: target process (`pslist`, `pstree`, `psaux` against `T2.meta`)

`T2.meta` was taken about 3 s before the image started. Compared: PPID (`ps` and `status` PPid)
against `pslist` and `pstree` PPID; real UID and real GID (`status` `Uid`/`Gid` first field)
against `pslist` UID/GID; the full command line (`ps -o args`) against `psaux` ARGS, compared as
strings after trimming trailing white space; the process name (`status` Name) against `pslist`
COMM.

**Pass**: every compared field equal. `pslist`: PPID, UID, GID, name (and N2a). `pstree`: PPID.
`psaux`: PPID and command line.

### 5.3 N2c: VMAs (`proc.Maps` against the P2B all-PID VMAs)

Every PID present in `proc.Maps` output and with at least one VMA in the P2B all-PID section. A
VMA is identified by `(start, end)`. Per image: device VMAs, plugin VMAs, VMAs with the identical
range, of those the share with the same permissions (`r`, `w`, `x` compared; the private/shared
flag compared where the plugin prints it), and of those with a comparable path (device path
starting with `/`, not ending in ` (deleted)`) the share with the same path. Also: processes whose
VMA set is identical, plugin VMAs not on the device (by process), and the target process alone.
P2B processes with VMAs but no `proc.Maps` rows are counted separately (the stock `is_valid`
filter and the error-guard of `linux_compat` can drop a whole process; see
[plugins.md](../plugins.md#known-limits-all-plugins)).

**Pass** (gives `proc.Maps` `compared with device records`): identical range ≥ 0.95 of the device
VMAs of the compared processes; of those, same permissions ≥ 0.99; same path ≥ 0.99 of the
comparable ones; and for the target process alone, identical range ≥ 0.99 of its device VMAs.

### 5.4 N2d: boot time (`boottime` against the device clocks)

Device boot time = P2B header `started.realtime − started.boottime` (both clocks read at the same
moment). **Pass**: |plugin boot time − device boot time| ≤ 1 s.

### 5.5 N2e: open files of the target (`lsof` against `T2.meta`)

The `ls -l /proc/<pid>/fd` listing in `T2.meta` against the `lsof` rows of the target PID. Compared:
the set of fd numbers; for every fd in both, the target string; regular-file targets (starting
with `/`) are the scored kind, other kinds (`socket:`, `pipe:`, `anon_inode:`) are reported.
**Pass**: identical fd sets, and the same target on ≥ 0.99 of the regular-file fds.

## 6. Expected limits

1. **Not simultaneous.** P2B starts seconds after the image ends but 7–12 minutes after it starts;
   `T2.meta` is seconds before. Processes started or exited during the capture, and VMAs of active
   processes (heap, stacks, thread stacks, GPU mappings), can differ.
2. **The image is not atomic.** The task list and VMA trees were read at different moments.
3. **Acquisition processes.** The capture and the P2B collector (and their shells) exist on one side
   only.
4. **Names.** See 5.1.
5. **Stock `is_valid` VMA filter.** Drops file VMAs mapped past end-of-file; can make a process's
   map list incomplete (known before this plan: one target VMA on the GPU-workload image).
6. **One device, one kernel.** These checks show agreement with the device's own view at these
   moments, on these images; they do not establish correctness elsewhere.
