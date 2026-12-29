# N1/N2 results: stock Volatility 3 Linux plugins on the Jetson images

Procedure and criteria: [n1n2-plan.md](n1n2-plan.md), written 2026-11-03 before any N1 output was
looked at and before any N2 comparison was run (plan SHA-256
`7a83eeb0dbfb2e36f5df223c5f214c7716ec5b543ae5658405dec80ac6428846`, recorded 2026-11-03 09:00 UTC;
the first N1 output, test-buffer `pslist`, had been written 21 s earlier and was not opened before
then). No criterion was changed; three dated deviations are listed in section 5. Counts, statuses
and generic causes only: plugin outputs stay under `work/n1n2/` (git-ignored, mode 0700).

**State of this record (2026-11-20).** Complete for all six images: the test-buffer, GPU-workload
and CPU-workload development images (D-1, B-1, A-1) and the three hold-out images (D-2, B-2, A-2),
each with 32 N1 runs and every N2 check. Nothing below is extrapolated. Deviation D3 (section 5) is
procedural: on 2026-11-03 at 11:34 UTC the host memory guard `heavy.sh` refused 84 runs (D-2 from
`malfind` to `timeliner`, all of B-2 and all of A-2) because less than 6 GiB of memory was available;
no plugin started in those runs. The refused folders are kept under
`work/n1n2/_refused-20261103T113451Z/` and `work/n1n2/_refused-retry/`. A retry driver repeated the
runs with the same code, plan and 6 GiB cap; the final runs ended 2026-11-03 18:26 UTC. The N1
matrix and the N2 summaries below were generated on 2026-11-20 from `work/n1n2/matrix.md` and
`work/n1n2/<RUN>/n2.json` (top-level summary keys only).

## 1. Versions

| Item | Value |
| --- | --- |
| Volatility 3 | 2.28.2 (`volatility3.framework.interface_version()` = 2.28.2), Python 3.14.4 |
| Repository | branch `v3/main`, commit `581d1a3cd4219122a6b06c4e3bef5f422b0b291c`, clean tree except the new N1/N2 files (`validation/n1_run_stock.sh`, `validation/n1_matrix.py`, `validation/compare_device_records.py`, two tests, these two documents); `plugins/` and `symbols/` unchanged |
| `plugins/jetson/linux_compat.py` | SHA-256 `009bad1a4c39306b9c2b215af4e8e2e7503b24336da50e4f5fbcc4fbefdff7be` (the only repository code the stock plugins load) |
| Kernel ISF | `symbols/linux/jetson-orin-6.8.12-1021-tegra-dwarf.json.xz`, SHA-256 `23caf6c5eadea72ce80864a1926af90fa603f7ccd77e38f1cd05c3e439a30eae` |
| Module ISFs in `symbols/` (present, not needed by stock plugins) | `…-nvgpu-dwarf.json.xz` `98a106cf5b516e50b9f903bcf02798adfc8196889820ebfecbbb4c9c63892e59`; `…-nvmap-dwarf.json.xz` `0f705c9f07f241f9f07b8b3547065922fa2f68264e43f34e8e21b8c1c0817c42` |
| Images | read in place; SHA-256 as in [validation.md](../validation.md#images) (not re-hashed) |
| Run conditions | `vol -q -r csv -s symbols --plugin-dirs plugins`, one run at a time through the host-wide lock, 6 GiB memory cap, `timeout 1800`, default plugin options; `VmaRegExScan --pid <target> --pattern '\x7fELF'` |

Wall time is `time -v` elapsed time of one `vol` process, including stacking and symbol loading
(the shortest D-1 run took 27 s; over all six images the runs took 14 s to 439 s, apart from `timeliner`, which the cap stopped after 141 s to 423 s). Peak memory is the maximum resident set size.

## 2. N1 status matrix

`device` = compared with device records; `cross` = cross-checked; `rows` = runs, not validated;
`empty` = runs, no rows; `ERROR`; `TIMEOUT`; `n/a` = not applicable on AArch64; `pending` = not
yet run (no cell has this status now). Numbers are output rows.

| Plugin (rank order of the runner) | test-buffer dev (D-1) | GPU dev (B-1) | CPU dev (A-1) | test-buffer hold-out (D-2) | GPU hold-out (B-2) | CPU hold-out (A-2) |
| --- | --- | --- | --- | --- | --- | --- |
| `linux.pslist.PsList` | device (300) | device (300) | device (294) | device (298) | device (298) | device (300) |
| `linux.pstree.PsTree` | device (300) | device (300) | device (294) | device (298) | device (298) | device (300) |
| `linux.psaux.PsAux` | device (300) | device (300) | device (294) | device (298) | device (298) | device (300) |
| `linux.proc.Maps` | device (18,413) | device (18,525) | device (18,453) | device (18,388) | device (18,509) | ERROR, 18,817 rows before the error [i] |
| `linux.psscan.PsScan` | cross (701) | cross (673) | cross (688) | cross (677) | cross (691) | cross (680) |
| `linux.pidhashtable.PIDHashTable` | cross (573) | cross (588) | cross (582) | cross (572) | cross (587) | cross (587) |
| `linux.lsmod.Lsmod` | cross (150) | cross (150) | cross (150) | cross (150) | cross (150) | cross (150) |
| `linux.malware.check_modules.Check_modules` | empty (0), expected [a] | empty (0), expected [a] | empty (0), expected [a] | empty (0), expected [a] | empty (0), expected [a] | empty (0), expected [a] |
| `linux.malware.hidden_modules.Hidden_modules` | rows (1) [a] | rows (1) [a] | rows (1) [a] | rows (1) [a] | rows (1) [a] | rows (1) [a] |
| `linux.malware.modxview.Modxview` | cross (151) | cross (151) | cross (151) | cross (151) | cross (151) | cross (151) |
| `linux.malware.check_syscall.Check_syscall` | rows (465) [b] | rows (465) [b] | rows (465) [b] | rows (465) [b] | rows (465) [b] | rows (465) [b] |
| `linux.sockstat.Sockstat` | rows (2,872) | rows (2,900) | rows (2,903) | rows (2,896) | rows (2,897) | rows (2,910) |
| `linux.malware.malfind.Malfind` | rows (15) [c] | rows (15) [c] | rows (17) [c] | rows (18) [c] | rows (16) [c] | ERROR, 15 rows before the error [i] |
| `linux.bash.Bash` | empty (0), expectation unknown | empty (0), expectation unknown | empty (0), expectation unknown | empty (0), expectation unknown | empty (0), expectation unknown | empty (0), expectation unknown |
| `linux.lsof.Lsof` | device (6,903) [d] | device (7,594) [d] | device (6,968) [d] | device (6,960) [d] | device (7,563) [d] | device (7,002) [d] |
| `linux.elfs.Elfs` | cross (3,609) | cross (3,622) | cross (3,626) | cross (3,605) | cross (3,622) | ERROR, 3,705 rows before the error [i] |
| `linux.library_list.LibraryList` | rows (2,570) [e] | rows (2,605) [e] | rows (2,605) [e] | rows (2,570) [e] | rows (2,604) [e] | ERROR, 2,673 rows before the error [i] |
| `linux.kmsg.Kmsg` | rows (1,870) | rows (1,869) | rows (1,870) | rows (1,872) | rows (1,870) | rows (1,870) |
| `linux.ebpf.EBPF` | rows (19) | rows (19) | rows (19) | rows (19) | rows (19) | rows (20) |
| `linux.tracing.ftrace.CheckFtrace` | empty (0), expected [g] | empty (0), expected [g] | empty (0), expected [g] | empty (0), expected [g] | empty (0), expected [g] | empty (0), expected [g] |
| `linux.tracing.tracepoints.CheckTracepoints` | empty (0), expected | empty (0), expected | empty (0), expected | empty (0), expected | empty (0), expected | empty (0), expected |
| `linux.ip.Addr` | rows (15) | rows (15) | rows (15) | rows (15) | rows (15) | rows (15) |
| `linux.ip.Link` | rows (12) | rows (12) | rows (12) | rows (12) | rows (12) | rows (12) |
| `linux.envars.Envars` | rows (2,336) | rows (2,327) | rows (2,337) | rows (2,336) | rows (2,320) | rows (2,340) |
| `linux.pagecache.Files` | rows (56,197) | rows (56,213) | rows (55,947) | rows (55,434) | rows (55,456) | rows (56,176) |
| `linux.mountinfo.MountInfo` | rows (1,142) | rows (1,142) | rows (1,142) | rows (1,142) | rows (1,142) | rows (1,207) |
| `linux.malware.netfilter.Netfilter` | rows (32) [h] | rows (32) [h] | rows (32) [h] | rows (32) [h] | rows (32) [h] | rows (32) [h] |
| `linux.malware.check_afinfo.Check_afinfo` | empty (0), expected | empty (0), expected | empty (0), expected | empty (0), expected | empty (0), expected | empty (0), expected |
| `linux.malware.process_spoofing.ProcessSpoofing` | rows (300) | rows (300) | rows (294) | rows (298) | rows (298) | rows (300) |
| `linux.vmaregexscan.VmaRegExScan` | cross (83) | cross (100) | cross (51) | cross (83) | cross (100) | rows (51) [i] |
| `linux.boottime.Boottime` | device (1) | device (1) | device (1) | device (1) | device (1) | device (1) |
| `timeliner.Timeliner` | ERROR: killed by the 6 GiB cap [f] | ERROR: killed by the 6 GiB cap [f] | ERROR: killed by the 6 GiB cap [f] | ERROR: killed by the 6 GiB cap [f] | ERROR: killed by the 6 GiB cap [f] | ERROR: killed by the 6 GiB cap [f] |
| `linux.malware.check_idt.Check_idt` (rank 29) | n/a (not run) | n/a | n/a | n/a | n/a | n/a |

`linux.pagecache.InodePages` is not repeated here (see
[plugins.md](../plugins.md#stock-linux-plugins-on-jetson-images)).

### 2.1 Cause list for every non-pass (all six images)

The causes [a]–[h] hold on every image: the matrix notes and the per-run table of `matrix.md` give
the same status, return code and stderr signature for the plugin concerned on all six images, with
the exceptions stated per row. [i] is new and applies to the CPU-workload hold-out image (A-2) only.

| Mark | Plugin | Status | Cause |
| --- | --- | --- | --- |
| [a] | `check_modules`, `hidden_modules` | empty / rows | The pre-specified cross-check with `modxview` passes on all six images (no module in sysfs but not in the list; the one scan-only record has the same address in both). Both plugins call the same gatherer functions as `modxview`, so by the plan's own rule they are not an independent view (deviation D2): not counted as cross-checked. The one `hidden_modules` row is the nameless scan-only record already described in [plugins.md](../plugins.md#stock-linux-plugins-on-jetson-images) |
| [b] | `check_syscall` | rows | 465 rows on all six images. On D-1: 462 entries resolve to `__arm64_sys_*`; entries 462–464 print `UNKNOWN`: the plugin reads three slots past the end of the 462-entry AArch64 table (no tampering). The same three `UNKNOWN` entries were counted on all six images (checked 2026-11-20). The compat table is not checked. No independent view was run |
| [c] | `malfind` | rows | Rows: 15 (D-1), 15 (B-1), 17 (A-1), 18 (D-2), 16 (B-2); 15 on A-2 before the run failed [i], so 15–18 across images. On D-1: 15 anonymous executable regions (6 `rwx`, 9 `r-x`) in 4 processes, none in the target. `proc.Maps` shows 6 `rwx` VMAs on each of the five images where the check ran, and 16, 16, 18, 19, 17 file-less executable VMAs other than `[vdso]` (D-1, B-1, A-1, D-2, B-2), so rows were expected on each. Not validated: no record says which regions are benign. On every image the rows fall in 4 processes and none is in the target (counted from the PID column on 2026-11-20; the A-2 rows are those written before the error) |
| [d] | `lsof` | device | passes N2e on all six images (section 3.5). Not scored, but measured: the anonymous-inode fds of the target (31 on D-1, B-1, D-2 and B-2; 2 on A-1 and A-2) print as `anon_inode:[<inode>]` instead of their names that the device shows: 0 of 31 (or 0 of 2) are the same |
| [e] | `library_list` | rows, cross-check failed | X4 (section 2.2): 14.8 % (379 of 2,568) of the rows with an absolute path name a file that `proc.Maps` maps in that process on D-1; 14.8–15.0 % on B-1, A-1, D-2 and B-2 (not computed on A-2, where `proc.Maps` failed). Diagnostic on D-1 only (not a criterion): of the other 2,189, 1,871 are a prefix of a mapped file's name (the loader's soname path, such as `…/libX.so.1`, against the versioned file the kernel resolves), 303 have the same file name in another directory (`/lib` against `/usr/lib`), 15 neither. The exact-path rule cannot see symbolic links; whether all of these are links was not checked |
| [f] | `timeliner` | error | Return code 143 and peak memory 6,144 MiB (the cap) on all six images, after 141 s to 423 s; recorded as killed by the cap, not as a timeout; 0 rows written. On D-1 it ran every timeline-capable Linux plugin in one process; after 5 min 45 s the kernel OOM killer acted at the 6 GiB cap and systemd stopped the scope (journal: result `oom-kill`, 6 GiB peak). Return code 143 because `heavy.sh` died with the scope. The journal was read for D-1 only |
| [g] | `ftrace` | empty, expected | on all six images: return code 0, but the plugin logs `ERROR … symbol table does not include the "ftrace_ops_list" symbol`. Not an ISF fault: the kernel is built without `CONFIG_FUNCTION_TRACER` (kernel config), so the symbol does not exist (absent from `System.map` too). The plugin's message suggests a broken symbol table instead |
| [h] | `netfilter` | rows | 32 rows on all six images. A `UserWarning` from the stock module lookup (an address fits two adjacent module ranges, ambiguous owner) appears on three images: 1 warning on D-1, 4 on A-1, 2 on B-2; none on B-1, D-2 and A-2. Symbol column known to print `-` ([plugins.md](../plugins.md#stock-linux-plugins-on-jetson-images)) |
| [i] | `proc.Maps`, `elfs`, `malfind`, `library_list`; `vmaregexscan` (consequence) | error (A-2 only) | Each of the four plugins exits with return code 1 after one Volatility warning that the maple tree of one process has depth 0 but a node of depth 1 was reached, followed by `Page error 0x… in layer … (User half not mapped in this layer)`. Rows written before the error: 18,817 (`proc.Maps`), 3,705 (`elfs`), 15 (`malfind`), 2,673 (`library_list`). The last rows of `proc.Maps` and `elfs` belong to the PID whose `pslist` name is the acquisition tool, which was running during the capture. `vmaregexscan` ran without an error and returned 51 rows, but its cross-check partner `elfs` failed, so the X5 values are empty and the plugin takes the status `rows`. The other 28 A-2 runs show no such error and no Python traceback appeared in any run. **Not re-run:** a re-run on the same image would give the same result, so the A-2 errors stay in the record as measured |
| – | `bash` | empty | no history entry recovered on any image; the plan could not fix an expectation (it depends on whether an interactive shell held history) |
| – | `sockstat`, `kmsg`, `ebpf`, `ip.Addr`, `ip.Link`, `envars`, `pagecache.Files`, `mountinfo`, `process_spoofing` | rows | ran without an error on all six images; no independent view or device record was compared (same-source views, such as `ip.Addr`/`ip.Link`, do not count) |

No run on any image timed out (the longest wall time of a run other than `timeliner` is 439 s against
the 1800 s limit) and no stderr file of the 192 runs holds a Python traceback. Apart from the version
banner, stderr signatures in `matrix.md` are: [g] on all six images; [h] on D-1, A-1 and B-2; [i]
on A-2 (four runs). The `timeliner` stderr was not separately examined.

### 2.2 Cross-checks on all six images

| Check | D-1 | B-1 | A-1 | D-2 | B-2 | A-2 | Pass |
| --- | --- | --- | --- | --- | --- | --- | --- |
| X1 `pslist` PIDs | 300 | 300 | 294 | 298 | 298 | 300 | |
| X1 `pidhashtable` thread-group leaders | 300 | 299 | 294 | 297 | 299 | 297 | |
| X1 `psscan` live PIDs (records: live + `EXIT_DEAD`) | 300 (701: 573 + 128) | 301 (673: 589 + 84) | 295 (688: 590 + 98) | 299 (677: 575 + 102) | 298 (691: 586 + 105) | 301 (680: 592 + 88) | |
| X1 `pslist` PIDs that are leaders in `pidhashtable` (L_in_H) | 1.0 | 0.9967 (299/300) | 1.0 | 0.9966 (297/298) | 1.0 | 0.990 (297/300) | all ≥ 0.99 |
| X1 leaders in `pidhashtable` that are in `pslist` (H_in_L) | 1.0 | 1.0 | 1.0 | 1.0 | 0.9967 (298/299) | 1.0 | all ≥ 0.99 |
| X1 `pslist` PIDs that are live PIDs in `psscan` (L_in_S) | 1.0 | 1.0 | 1.0 | 1.0 | 1.0 | 1.0 | yes |
| X2 `lsmod` = `modxview` "In procfs" = sysfs; `modxview` rows (scan-only) | 150 = 150 = 150; 151 (1) | same | same | same | same | same | `lsmod`, `modxview` yes; `check_modules`, `hidden_modules` see [a] |
| X3 `elfs` rows that start a `proc.Maps` VMA of the same PID with the same path | 3,609 of 3,609 | 3,622 of 3,622 | 3,626 of 3,626 | 3,605 of 3,605 | 3,622 of 3,622 | not computed ([i]) | yes on five |
| X4 `library_list` | 0.148 | 0.150 | 0.150 | 0.148 | 0.150 | not computed ([i]) | **no** on five ([e]) |
| X5 `vmaregexscan` ELF-magic hits in the target; `elfs` header addresses of the target found among them | 83; 20 of 20 | 100; 37 of 37 | 51; 37 of 37 | 83; 20 of 20 | 100; 37 of 37 | 51 hits; not computed ([i]) | yes on five |

X1 on D-1: all 300 `pslist` PIDs are thread-group leaders in `pidhashtable` and live PIDs in `psscan`,
and 0 leaders in `pidhashtable` are missing from `pslist`. The process cross-check is not exact on
every image: on B-1, D-2 and A-2 some `pslist` PIDs are not leaders in `pidhashtable` (1, 1 and 3
PIDs; L_in_H 0.9967, 0.9966, 0.990) and on B-2 one leader in `pidhashtable` is not in `pslist`
(H_in_L 0.9967). All values are at or above the 0.99 threshold, and the A-2 value of 0.990 is at it, so
`pslist`, `pidhashtable` and `psscan` pass on all six images. X2 gives the same counts on all six images
(`check_modules` 0 rows = sysfs minus list; `hidden_modules` 1 row = the scan-only record, same address).
The A-2 X3 and X5 values are empty because `proc.Maps` and `elfs` failed ([i]); `matrix.md` stores
no X4 value for A-2 either.

## 3. N2 results

All values are the top-level summaries of `work/n1n2/<RUN>/n2.json`; the `detail` section is not used.

### 3.1 Time skew (device clock)

| | D-1 | B-1 | A-1 | D-2 | B-2 | A-2 |
| --- | --- | --- | --- | --- | --- | --- |
| image duration | 474.7 s | 704.1 s | 448.6 s | 459.4 s | 432.9 s | 457.8 s |
| `T2.meta` → image start | 3.1 s | 3.2 s | 3.1 s | 2.8 s | 3.4 s | 3.0 s |
| image end → P2B start | 4.3 s | 3.8 s | 4.3 s | 2.7 s | 1.9 s | 2.5 s |
| image start → P2B start | 479.1 s | 707.9 s | 452.9 s | 462.1 s | 434.9 s | 460.3 s |
| image end → end of the P2B all-PID pass | 6.5 s | 6.3 s | 6.7 s | 4.9 s | 4.4 s | 4.9 s |

Any kernel structure in the image was read between 435 s (B-2) and 708 s (B-1) and about 2 s to 4 s
before P2B began, depending on the image.

### 3.2 N2a process list (`pslist` against the P2B all-PID list)

| | D-1 | B-1 | A-1 | D-2 | B-2 | A-2 |
| --- | --- | --- | --- | --- | --- | --- |
| `pslist` PIDs / P2B PIDs (with VMAs) | 300 / 293 (119) | 300 / 296 (120) | 294 / 293 (119) | 298 / 297 (119) | 298 / 293 (119) | 300 / 292 (120) |
| matched | 284 = 0.969 of P2B (≥ 0.95: **pass**) | 283 = 0.956 (**pass**) | 283 = 0.966 (**pass**) | 286 = 0.963 (**pass**) | 284 = 0.969 (**pass**) | 284 = 0.973 (**pass**) |
| plugin-only (in the image, gone by P2B) | 16 | 17 | 11 | 12 | 14 | 16 |
| device-only | 9, all with a PID above the largest `pslist` PID (allocated after the task list was read); 0 below | 13, all above; 0 below | 10, all above; 0 below | 11, all above; 0 below | 9, all above; 0 below | 8, all above; 0 below |
| name agreement on matched PIDs | 284/284 = 1.0 (≥ 0.99: **pass**): 205 equal, 35 truncated to 15 characters, 44 workqueue workers whose device name adds the `-<workqueue>` suffix | 283/283 = 1.0 (**pass**): 204 / 35 / 44 | 283/283 = 1.0 (**pass**): 204 / 35 / 44 | 286/286 = 1.0 (**pass**): 204 / 35 / 47 | 284/284 = 1.0 (**pass**): 205 / 35 / 44 | 284/284 = 1.0 (**pass**): 206 / 35 / 43 |

Kernel threads have a P2B section without VMAs (293 − 119 = 174 such PIDs on D-1; 176, 174, 178, 174
and 172 on B-1, A-1, D-2, B-2 and A-2), so they are compared by PID and name only. B-1 passes with the
least margin (0.956 against 0.95): its capture took 704 s, and more processes started (13) or ended
(17) around it.

### 3.3 N2b target process (against `T2.meta`)

| Field | D-1 | B-1 | A-1 | D-2 | B-2 | A-2 |
| --- | --- | --- | --- | --- | --- | --- |
| `pslist` PPID, UID, GID, name | all equal | all equal | all equal | all equal | all equal | all equal |
| `pstree` PPID | equal | equal | equal | equal | equal | equal |
| `psaux` PPID; command line | equal; equal (183 characters) | equal; equal (329 characters) | equal; equal (328 characters) | equal; equal (183 characters) | equal; equal (329 characters) | equal; equal (328 characters) |
| **Pass** | `pslist`, `pstree`, `psaux` | `pslist`, `pstree`, `psaux` | `pslist`, `pstree`, `psaux` | `pslist`, `pstree`, `psaux` | `pslist`, `pstree`, `psaux` | `pslist`, `pstree`, `psaux` |

### 3.4 N2c VMAs (`proc.Maps` against the P2B all-PID VMAs)

| | D-1 | B-1 | A-1 | D-2 | B-2 | A-2 |
| --- | --- | --- | --- | --- | --- | --- |
| processes compared (in both, with VMAs) | 114; 111 with an identical VMA set | 114; 109 | 114; 109 | 114; 110 | 114; 109 | 115; 110 |
| P2B processes with VMAs but no `proc.Maps` rows | 5 (574 VMAs), all 5 device-only in N2a (started after the image) | 6 (943 VMAs), all 6 device-only | 5 (574 VMAs), all 5 not in `pslist` | 5 (574 VMAs), all 5 not in `pslist` | 5 (574 VMAs), all 5 not in `pslist` | 5 (574 VMAs), all 5 not in `pslist` |
| device VMAs / plugin VMAs | 17,677 / 17,673 | 17,792 / 17,786 | 17,721 / 17,713 | 17,648 / 17,647 | 17,791 / 17,786 | 18,109 / 18,095 |
| identical range | 17,670 = 0.9996 of device VMAs (≥ 0.95: **pass**) | 17,780 = 0.9993 (**pass**) | 17,708 = 0.9993 (**pass**) | 17,642 = 0.9997 (**pass**) | 17,782 = 0.9995 (**pass**) | 18,090 = 0.9990 (**pass**) |
| same permissions, of identical ranges | 17,670 = 1.0 (≥ 0.99: **pass**) | 17,780 = 1.0 (**pass**) | 17,708 = 1.0 (**pass**) | 17,642 = 1.0 (**pass**) | 17,782 = 1.0 (**pass**) | 18,090 = 1.0 (**pass**) |
| same path, of comparable paths | 14,739 / 14,831 = 0.9938 (≥ 0.99: **pass**) | 14,811 / 14,904 = 0.9938 (**pass**) | 14,812 / 14,845 = 0.9978 (**pass**) | 14,739 / 14,831 = 0.9938 (**pass**) | 14,811 / 14,904 = 0.9938 (**pass**) | 15,139 / 15,172 = 0.9978 (**pass**) |
| path differences | all 92 are dma-buf mappings, which the device names `/dmabuf…` and stock `proc.Maps` prints as `<unsupported d_op symbol> …` (59 of them in the target) | all 93 are dma-buf mappings (60 in the target) | all 33 are dma-buf mappings (0 in the target) | all 92 (59 in the target) | all 93 (60 in the target) | all 33 (0 in the target) |
| device VMAs not in the plugin / plugin VMAs not on the device | 7 / 3 | 12 / 6 | 13 / 5 | 6 / 5 | 9 / 4 | 19 / 5 |
| target alone: identical range | 158/158 = 1.0 (≥ 0.99: **pass**) | 287/288 = 0.9965 (**pass**) | 222/223 = 0.9955 (**pass**) | 158/158 = 1.0 (**pass**) | 289/290 = 0.9966 (**pass**) | 221/222 = 0.9955 (**pass**) |
| **Pass** | yes | yes | yes | yes | yes | yes |

A-2: `proc.Maps` stopped with an error ([i]), so the comparison used the 18,817 rows written before it
stopped. All five P2B processes with VMAs but no plugin rows are processes that are not in `pslist`
(`of_those_not_in_pslist` = 5), so every `pslist` process with VMAs on the device has rows.

The one missing target VMA on B-1, A-1, B-2 and A-2 is a file-backed `---p` mapping of 1,296 KiB
(1.3 MiB); the report author verified this on 2026-11-20 against `logical/T2.maps`. D-1 and D-2 have
no missing target VMA. The same 287/288 on B-1 is recorded in
[plugins.md](../plugins.md#stock-linux-plugins-on-jetson-images) and attributed there to the stock
`is_valid` filter (file mapped past end-of-file); that attribution was not re-checked here.

### 3.5 N2d boot time and N2e open files of the target

| | D-1 | B-1 | A-1 | D-2 | B-2 | A-2 |
| --- | --- | --- | --- | --- | --- | --- |
| N2d `boottime` − device (`realtime − boottime` at P2B start) | 0.000 s (≤ 1 s: **pass**) | 0.000 s (**pass**) | 0.000 s (**pass**) | 0.000 s (**pass**) | 0.000 s (**pass**) | 0.000 s (**pass**) |
| N2e fd numbers: device / plugin / both | 45 / 45 / 45 (identical sets) | 46 / 46 / 46 | 13 / 13 / 13 | 45 / 45 / 45 | 46 / 46 / 46 | 13 / 13 / 13 |
| N2e regular-file fds with the same target | 6/6 = 1.0 (≥ 0.99: **pass**) | 6/6 (**pass**) | 6/6 (**pass**) | 6/6 (**pass**) | 6/6 (**pass**) | 6/6 (**pass**) |
| N2e other kinds (reported) | pipes 8/8 same; anonymous inodes 0/31 same (format, see [d]) | pipes 8/8; sockets 1/1; anonymous inodes 0/31 | pipes 4/4; sockets 1/1; anonymous inodes 0/2 | pipes 8/8; anonymous inodes 0/31 | pipes 8/8; sockets 1/1; anonymous inodes 0/31 | pipes 4/4; sockets 1/1; anonymous inodes 0/2 |

## 4. What this shows and what it does not

* All N2 checks (N2a–N2e) pass on all six images, within the pre-specified thresholds: the stock
  process list, process tree, command line, VMA list, boot time and the target's open files agree
  with what the device itself reported seconds before or after the image. The disagreements are
  explained by process start/exit around the capture, kernel-thread name formatting, and the dma-buf
  path rendering of stock `proc.Maps`. On A-2 the N2c result rests on the rows `proc.Maps` wrote
  before it stopped ([i]).
* The N1 statuses are identical across the six images except the four A-2 errors ([i]) and the
  `vmaregexscan` status that follows from them; row counts differ between images, statuses do not.
* The hold-out images repeat the development results: the same checks pass and the same causes
  [a]–[h] hold. This is on one device and one kernel only; the hold-out images are a second run of
  each workload and do not test other devices or kernels.
* "Cross-checked" means two independent kernel views agree, not that the output is correct.
* "Runs, not validated" means the plugin produced rows without an error; nothing was compared.
* The A-2 errors were not re-run (a re-run would give the same result on the same image), so
  `proc.Maps`, `elfs`, `malfind` and `library_list` have no complete result for the CPU-workload
  hold-out image. `malfind` has 15 partial rows on A-2 and 15–18 rows on the other five images.

## 5. Deviations

| ID | Date (UTC) | Deviation | Direction |
| --- | --- | --- | --- |
| D1 | 2026-11-03 (coded in `n1_matrix.py` before any `malfind` output existed) | Plan 4.3 `malfind` expectation: `[vdso]` is not counted as a file-less executable VMA, because stock `malfind` skips it by name. No effect on D-1: `malfind` returned rows | clarification |
| D2 | 2026-11-03 09:27, after the D-1 X2 values had been computed | `check_modules` and `hidden_modules` call the same functions as their cross-check partner `modxview` (`Modules.get_kset_modules`/`list_modules`; `Modules.get_hidden_modules`). The plan's section-4 rule says same-source views do not give `cross-checked`, so they take the next status; the plan-rule result is kept in the matrix note | stricter |
| D3 | 2026-11-03 11:34 (recorded 11:39) | 84 runs (D-2 `malfind` to `timeliner`, all of B-2 and A-2) were refused by the host memory guard `heavy.sh` because less than 6 GiB was available (other host sessions). No plugin started. Refused folders kept under `work/n1n2/_refused-20261103T113451Z/` and `work/n1n2/_refused-retry/`; the runs were repeated by a retry driver with the same code, plan and 6 GiB cap, ending 2026-11-03 18:26. The later `runs.txt` line wins in `n1_matrix.py` | procedural, no effect on results |

## 6. How to regenerate

The runs come from `validation/n1_run_stock.sh` (log `work/n1n2/runs.txt`). To rebuild the matrix and
the N2 summaries, then copy the counts of `work/n1n2/matrix.md` and each `work/n1n2/<RUN>/n2.json`
(never the `detail` section) into sections 2 and 3:

```sh
E04=<study-dir>
for RUN in D-1 B-1 A-1 D-2 B-2 A-2; do
  python3 validation/compare_device_records.py --run-dir $E04/evidence/formal/$RUN --n1-dir work/n1n2/$RUN
done
python3 validation/n1_matrix.py        # writes work/n1n2/matrix.md and matrix.json
```

The P2B, `T2.meta` and `capture.json` records of the hold-out runs stay in the run directory (only
the images were relocated).
