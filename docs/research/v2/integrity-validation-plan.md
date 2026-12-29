# Validation plan: arm64 kernel integrity suite (jetson.syscalls, modules, bpf, callstack, integrity)

Written 2026-10-12, **before any of the five plugins has been run on a memory image**. The
criteria below are fixed now. A criterion changed after data is recorded in
[integrity.md](integrity.md) as a dated deviation, and the original criterion is kept; a failed
check is never relabelled as passed.

What was known when this plan was written: the output of the stock Volatility 3 2.28.2 plugins on
the GPU-workload image (development), through the repository's compatibility shim (B-1 stock
test, outside this repository). Summary: 462 native syscall entries resolve to `__arm64_sys_*`
(147 to `__arm64_sys_ni_syscall`), the stock sizing reads three entries past the table, the compat
table is not checked; 150 modules agree in the list, sysfs and scan views, plus one nameless
scan-only record with nonsense sizes; 19 eBPF programs (17 systemd: `sd_devices`, `sd_fw_egress`,
`sd_fw_ingress`; 2 `read_kernel_mem`, kprobe and XDP, from the acquisition tool LEMON); 1 perf
uprobe owned by `lemon.nocoreuni`; 0 tracepoint probes; 0 keyboard notifiers; 0 afinfo findings;
4 ttys whose line discipline points to `n_tty_receive_buf`; 32 netfilter hooks, all in modules;
the kernel has no `CONFIG_FUNCTION_TRACER` (`ftrace_ops_list` absent) and no `CONFIG_KPROBES`.

## 1. Images

Images are read in place and never modified. Descriptive names are used in all text; run codes
appear only in this table and in paths.

| Name in documents | Run | Path | Use |
| --- | --- | --- | --- |
| test-buffer image (development) | D-1 | `<study-dir>/evidence/formal/D-1/T2/D-1-T2.lime` | negative control |
| GPU-workload image (development) | B-1 | `…/formal/B-1/T2/B-1-T2.lime` | negative control; source of the synthetic positive controls |
| CPU-workload image (development) | A-1 | `…/formal/A-1/T2/A-1-T2.lime` | negative control |
| test-buffer image (hold-out) | D-2 | `<archive>/formal/D-2/T2/D-2-T2.lime` | negative control, code frozen |
| GPU-workload image (hold-out) | B-2 | `<archive>/formal/B-2/T2/B-2-T2.lime` | negative control, code frozen |
| CPU-workload image (hold-out) | A-2 | `<archive>/formal/A-2/T2/A-2-T2.lime` | negative control, code frozen |

A hold-out image is copied to `~/.cache/` one at a time, its SHA-256 compared with
`receiver.json` (in `<study-dir>/…/formal/<RUN>/T2/`), used, and the copy deleted.

## 2. Status rules (fixed before data)

Every check reports each examined item as **OK**, **INFO** (notable but explained, or a check that
cannot apply) or **ALERT** (needs an analyst). "Known code" means: kernel text `[_stext, _etext)`;
the core text (`MOD_TEXT`) of a module seen in the module list; a BPF JIT image or BPF trampoline
registered in `bpf_kallsyms`.

| Check | ALERT when | INFO when |
| --- | --- | --- |
| native syscalls (`sys_call_table`, size `__NR_syscalls`) | entry outside kernel text; or inside a module / BPF image; or not the start of a symbol; or the symbol name is not `__arm64_sys_*` | entry is `__arm64_sys_ni_syscall` (counted, not flagged) |
| compat syscalls (`compat_sys_call_table`, size `__NR_compat_syscalls`) | same rules; allowed names `__arm64_compat_sys_*`, `__arm64_sys_*` | ni entries counted |
| modules cross-view (list, sysfs kobjects, `mod_tree`, memory scan) | a record that passes every sanity check and is missing from the module list ("possibly hidden"); a LIVE module in the list but missing from sysfs or `mod_tree` | a record that fails a sanity check and appears in no other view ("stale/freed record") |
| eBPF programs, links, perf attachments | a program, or a perf event carrying a program, that matches no allow-list rule | allow-listed: `BENIGN` (systemd `sd_devices` CGROUP_DEVICE, `sd_fw_egress`/`sd_fw_ingress` CGROUP_SKB) or `ACQUISITION_ARTEFACT` (`read_kernel_mem` KPROBE/XDP, LEMON; its uprobe perf event). Maps and links are listed, not flagged |
| netfilter hooks (all net namespaces; IPv4, IPv6, ARP, bridge; netdev ingress/egress) | hook function not in known code | – |
| tracepoint probes (core and module tracepoints) | probe function not in known code | probe in known code (listed) |
| keyboard notifier chain | callback not in known code | – |
| tty driver operations and line-discipline operations | a non-NULL function pointer not in known code | – |
| `/proc/net` seq_operations (afinfo) | a non-NULL member not in known code | – |
| ftrace / kprobes | ftrace ops or kprobes present with a callback not in known code | not compiled in (from the image's own kernel config, else from symbol absence) |
| kernel stacks (`jetson.callstack`) | a frame chain that is fully consistent (frame pointers inside the task stack, increasing, ending at the task's final frame record) holds a return address, PAC-stripped, outside known code; tasks on a CPU at capture are exempt | chain inconsistent (smeared by the non-atomic capture) or task running |

Table sizes come from the ISF array type when it has a count, else from `__NR_syscalls` /
`__NR_compat_syscalls` of the kernel source (462 and 462 for 6.8.12-1021-tegra), checked against
the next symbol in the ISF; never from scanning memory.

## 3. Negative controls (all six images)

**N1 (criterion).** On each of the six images, `jetson.integrity` reports **0 ALERT** in every check.
Items that are expected and pre-listed as explained (INFO, not ALERT):

* the two LEMON eBPF programs (`read_kernel_mem`, KPROBE and XDP) and the LEMON perf uprobe
  (acquisition artefacts of the tool that took the image);
* systemd cgroup programs (`sd_devices`, `sd_fw_egress`, `sd_fw_ingress`);
* scan-only module records triaged as "stale/freed record";
* ftrace and kprobes "not compiled in";
* kernel stacks that are inconsistent or belong to running tasks.

Descriptive (recorded, no threshold): per-check item counts, the number of stale module records
and why each failed triage, the number of tasks unwound and how many chains were consistent, run
time.

**N2.** Any ALERT on a development image (D-1, B-1, A-1) is a false positive. It is recorded
(item, reason) before any code change. A fix is allowed during development and is recorded as a
dated deviation in integrity.md with the image that triggered it; all development images are then
re-run with the fixed code.

**N3.** After development and positive controls, the code is frozen (git tag
`v2-integrity-freeze-<date>`). The hold-out images (D-2, B-2, A-2) are run once with the frozen
code. A hold-out ALERT is reported as a hold-out failure; it is not fixed inside this validation.

## 4. Positive controls (synthetic, development only)

**These are synthetic tampered copies of the GPU-workload image (development). They show that the
detection logic finds a pointer or list that has been changed; they do not show that a real
rootkit would be caught** (a real rootkit can also hide from the views used here, or tamper with
the structures the checks read).

Procedure: copy B-1 to `~/.cache/tamper/` (one copy per control, deleted after use), verify that
the copy's SHA-256 equals `receiver.json`, then patch exactly one thing. The physical address of
the item is found through the AArch64 layer (virtual → physical) and converted to a file offset
through the LiME range headers. Every patch (file offset, old bytes, new bytes, virtual address,
physical address, reason) is written to a lab-only manifest `work/tamper/manifest.json`
(git-ignored); documents give descriptions and counts only. After patching, the copy's new
SHA-256 is recorded and a byte comparison with the original must show differences only inside the
patched range.

| ID | Patch (exactly one) | Expected detection |
| --- | --- | --- |
| P0 | none (copy, hash equal to the original) | same result as the B-1 negative control |
| P1 | native syscall entry 61 (`getdents64`): 8-byte pointer → the `MOD_TEXT` base of a loaded module (nvgpu) | `jetson.syscalls` native entry 61 ALERT, reason "in module text" |
| P2 | compat syscall entry 217 (`getdents64` in the arm32 numbering): pointer → the address of `init_task` (kernel data, outside text, not in a module) | compat entry 217 ALERT, reason "outside kernel text" |
| P3 | unlink one module from the module list: previous entry's `next` and next entry's `prev` are set to skip it (two 8-byte writes; counted as one tamper). Module chosen from the B-1 negative-control output before patching: a module that no other check references (no tty driver, netfilter hook, tracepoint probe, notifier or kernel-stack frame points into it); the choice is recorded in the manifest | `jetson.modules` reports that module "possibly hidden" (in sysfs, `mod_tree`, scan; not in list) ALERT |
| P4 | one function pointer (`write`) of one `tty_operations` structure in the kernel image → the address of `init_task` | tty check ALERT on that one pointer slot (if several ttys share the structure, they all report the same slot; the criterion counts unique slots) |
| P5 (optional) | the 16-byte name of the LEMON KPROBE program (`bpf_prog_aux.name`) → `synthetic_prog` | `jetson.bpf`: that program is no longer allow-listed → ALERT; its perf attachment (same program object) may also be flagged. The criterion counts unique program objects |

**Criterion for each Pk (k = 1…5):** (a) the expected check reports ALERT for exactly the tampered
item (P3: exactly the unlinked module; P4: exactly one unique pointer slot; P5: exactly one program
object); (b) every other check has the same ALERT count as P0 (that is, 0); (c) P0 equals the B-1
negative-control result. P5 is run only if the program's name can be patched in one contiguous
write; if it is skipped, the reason is recorded.

## 5. Runs and outputs

* `TMPDIR=~/.cache`, `--cache-path ~/.cache/vol-v2int-cache`, one `vol` process at a time.
* Command: `vol -q -r csv --cache-path … -s symbols -p plugins -f <image> jetson.integrity`
  (and the four specific plugins for detail); outputs under `work/integrity/<RUN>/` and
  `work/tamper/<Pk>/` (git-ignored), timed with `/usr/bin/time -v`.
* Order: B-1, D-1, A-1 (development), P0–P5 on B-1 copies, freeze, D-2, B-2, A-2.
* Recorded in `docs/v2/integrity.md`: design, per-check method, negative-control table (six
  images), positive-control table, timings, deviations, limits. No restricted values (no
  addresses of user data, no markers); syscall indices, module names, eBPF program names and
  kernel symbol names are not restricted.

## 6. Amendment A1 (2026-10-13, before any plugin has been run on an image): positive-control method

Recorded before any run of the five plugins, so no result informed it. The original section 4
procedure is kept above for the record; this amendment replaces only **how** a tampered state
is produced. The controls (P0–P5), the expected detections and the criteria are unchanged.

**Reason.** Writing a patched 8 GiB copy per control costs about 50 GiB of writes and needs a
LiME file-offset conversion that is itself a source of error. A test-only layer gives the
same tampered view without writing any image file.

**New method.** The test harness `tests/integrity_controls.py` (test tooling, not a plugin)
puts a *byte-overlay layer* between the LiME layer and the AArch64 layer. The overlay passes
every read through unchanged except for a few physical ranges, for which it returns substituted
bytes. The original image is opened read-only and never copied or modified. The harness
registers a test-only stacker that wraps the LiME layer in the overlay; the AArch64 layer and
every plugin then read through it, so each plugin sees exactly one changed pointer (P3: two
8-byte writes, counted as one tamper, as in section 4).

* The physical address of each substituted item is found through the AArch64 layer
  (virtual → physical) on an unmodified run; no file offsets are used.
* The lab-only manifest (git-ignored, `work/integrity/controls/manifest.json`) lists for each
  control: the item, its virtual and physical address, the old and new bytes, and the reason.
  Documents give descriptions and counts only.
* The section 4 hash steps (copy hash, post-patch hash, byte comparison) are replaced by:
  (i) the image's SHA-256 is compared with `receiver.json` before and after the control runs
  (unchanged = not modified); (ii) the harness checks before each run that every substituted
  range's old bytes equal the bytes read through the unmodified layer, and that the overlay
  changes no other byte of the ranges it is asked to cover.
* P0 is the overlay with no substitutions; it must give the same result as the plain run of the
  GPU-workload image (development), which also checks that the overlay is transparent.
* P5 (optional in section 4) is run: with the overlay the 16-byte program name is one
  contiguous write.

**Label (unchanged in substance).** These synthetic controls show that the detection logic
reports a pointer or list that has been changed; they are not evidence that a real implant
would be caught.
