# arm64 kernel integrity suite: `jetson.syscalls`, `jetson.modules`, `jetson.bpf`, `jetson.callstack`, `jetson.integrity`

Status (2026-10-13): **validated against the pre-registered plan
([integrity-validation-plan.md](integrity-validation-plan.md), amendment A1 for the positive-control
method).** On all six images (three development, three hold-out run once with the code frozen at tag
`v2-integrity-freeze-2026-10-13`) every check reports **0 ALERT** (criterion N1). Every INFO item is
one of the explanations listed in the plan before any run. All six synthetic positive controls
(P0–P5) meet their criteria.

**What the positive controls show, and what they do not.** They are synthetic: one pointer or list
link is substituted in the bytes the plugins read. They show that the detection logic reports the
changed item and nothing else. They are **not** evidence that a real implant would be caught. A real
rootkit can also hide from the views used here, or tamper with the structures these checks read.

The suite is the arm64 counterpart of Volatility 3's `linux.malware.*` checks. Those checks are x86-only, or
wrong on arm64 when the compatibility shim widens them
([stock-plugin results](../plugins.md#stock-linux-plugins-on-jetson-images)). All analysis is
read-only on memory images.

## 1. Plugins and options

| Plugin | What it reports | Options |
| --- | --- | --- |
| `jetson.syscalls` | every entry of `sys_call_table` (native) and `compat_sys_call_table` (AArch32), with symbol, location and status | `--table all\|native\|compat`, `--flagged` (non-OK only) |
| `jetson.modules` | every module record from four views (module list, sysfs kobjects, `mod_tree`, a scan of the module window), with triage and status; optional GNU Build-ID; optional arm64 ELF dump | `--build-id`, `--dump` (writes `<name>.<addr>.ko` to `-o`), `--name N…`, `--no-scan`, `--loose-scan` |
| `jetson.bpf` | eBPF programs, maps, links and perf events that carry a program, with owning processes (fd → anon-inode file) and allow-list rule | `--kind all\|program\|map\|link\|perf_event` |
| `jetson.callstack` | arm64 frame-pointer unwind of every task's kernel stack | `--pid N…`, `--frames` (one child row per frame) |
| `jetson.integrity` | one row per check with OK / INFO / ALERT counts and worst status | `--details` (child row per INFO/ALERT item), `--all-items` (OK items too), `--no-stacks` |

```sh
vol -s symbols -p plugins -f <image> jetson.integrity --details        # one-page summary + explanations
vol -s symbols -p plugins -f <image> jetson.syscalls --flagged
vol -s symbols -p plugins -f <image> -o work/<run> jetson.modules --build-id --dump --name nvmap
```

Output contains kernel addresses and process names. Write it under `work/` (git-ignored).

Code: `plugins/jetson/kcheck/status.py` holds the status rules, known-code map, syscall, module,
eBPF and frame-chain rules. It is pure Python and unit-tested. `plugins/jetson/kcheck/kernel.py`
holds the readers. The plugins are thin wrappers. The suite imports nothing from the other jetson
plugins (`rules`, `vmainfo`, `processes`, …). It uses only the AArch64 layer
(`leaf_mappings`, `memory_layer`) and the stock `PsList.list_tasks`, IDR walk and module section list.

## 2. Status rules and "known code"

Rules as fixed in plan section 2, implemented in `kcheck/status.py`. **Known code** is:

* kernel text `[_stext, _etext)`;
* the `MOD_TEXT` range of every module in the module list;
* every BPF JIT image or trampoline registered in `bpf_kallsyms`.

A code pointer is OK when it lies in known code. Otherwise it is ALERT, except where a rule below
says INFO.

## 3. Method per check

| Check | Method (Linux 6.8, arm64) | Not done by the stock plugin |
| --- | --- | --- |
| syscalls.native / .compat | Table size: the ISF array type has count 0 (dwarf2json kept the declaration). The size is therefore taken from a documented constant table keyed by kernel version: `__NR_syscalls` = `__NR_compat_syscalls` = 462 for 6.8. It is accepted only if the next ISF symbol leaves room for 462 pointers (native: next symbol 465 slots away; compat: exactly 462). Each entry is classified by known-code region. It must start a symbol whose name starts with `__arm64_sys_` (native), or with `__arm64_compat_sys_` or `__arm64_sys_` (compat). `__arm64_sys_ni_syscall` is INFO | stock reads 3 entries past the table and never checks the compat table |
| modules | **list**: `modules` list. **sysfs**: `module_kset` kobjects → `module_kobject.mod`. **mod_tree**: both latch-tree copies of `mod_tree`, node → `module_memory` → `mtn.mod`. **scan**: every mapped page of the module windows (`module_direct_base` + 128 MiB, `module_plt_base` + 2 GiB, read from the image). A candidate is admitted when `mkobj.mod` points back to the structure and `mkobj.kobj.kset` is `module_kset`. Triage of each record: printable, terminated name; valid state; text size in (0, 64 MiB] and core ≥ 4 KiB; every non-empty `mem[]` range inside a module window; self-reference. Status as plan section 2 | stock: alignment scan without structural test; extraction writes `EM_X86_64`; boundary operator-precedence bug |
| bpf | `prog_idr`, `map_idr`, `link_idr` (stock IDR walk). Perf events come from every task's `perf_event_list` and from perf fds. Owners are found from every process's fd table: `f_op` ∈ {`bpf_prog_fops`, `bpf_map_fops`, `bpf_link_fops`, `perf_fops`}, then `private_data`. Allow-list (plan): `sd_devices` CGROUP_DEVICE and `sd_fw_egress`/`sd_fw_ingress` CGROUP_SKB are INFO `BENIGN`. `read_kernel_mem` KPROBE/XDP is INFO `ACQUISITION_ARTEFACT` (the LEMON acquisition tool), and so is a perf event carrying it. Maps and links are listed OK | stock lists programs only (no maps, links, owners or perf link) |
| netfilter | every net namespace: `nf.hooks_ipv4/ipv6/arp/bridge[]` → `nf_hook_entries` → each `hook`. Every net device: `nf_hooks_ingress/egress` | stock symbol lookup uses the loop variable (prints "-") |
| tracepoints | core: `__start/__stop___tracepoints_ptrs` (PREL32 offsets). Modules: each listed module's `tracepoints_ptrs`. Every attached `tracepoint_func.func` is checked; in known code it is INFO (listed) | stock: core tracepoints only |
| keyboard_notifiers | `keyboard_notifier_list` chain | – |
| tty | `tty_operations` of every driver, checked once per structure, so shared structures count as unique slots. `tty_ldisc_ops` of every registered (`tty_ldiscs[]`) and every in-use line discipline. Every non-NULL function pointer member is checked | stock checks `ldisc.receive_buf` only |
| procnet_seq_ops | every net namespace's `/proc/net` tree (`proc_dir_entry` subdir rb-trees). `proc_ops` = `proc_net_seq_ops`/`proc_seq_ops` → the 4 `seq_operations`. `proc_net_single_ops`/`proc_single_ops` → `single_show` | stock: 10 named structures, IPv6 ones missing (IPv6 is a module here) |
| ftrace / kprobes | the image's own kernel config (IKCONFIG, gunzipped from `kernel_config_data`): `CONFIG_FUNCTION_TRACER` and `CONFIG_KPROBES` are off, so INFO "not compiled in". Walkers for `ftrace_ops_list` and `kprobe_table` exist for kernels that have them (untested, see §8) | stock: 0 rows, no explanation |
| kernel_stacks | per task: start at `thread.cpu_context.{fp,pc}`; frame record `[fp]` = caller fp, `[fp+8]` = LR. PAC is stripped by setting bits [63, VA_BITS] (`CONFIG_ARM64_PTR_AUTH_KERNEL`). The chain must end exactly at `task_pt_regs(task)->stackframe` (`stack` + 16 KiB − 336 + 304). A chain is consistent when every fp is inside the 16 KiB stack, 8-aligned and increasing. A task with `on_cpu` set at capture is INFO | stock `pscallstack` reads x86 `thread.sp` and fails |

Module code addresses are named from the module's in-memory kallsyms only when they fall inside a
symbol's `st_size`. These modules keep only global symbols, so static functions such as netfilter
hooks are shown as `module+offset`.

## 4. Negative controls (N1; N3 for the hold-out)

Images: verified local copies of the E04 T2 images. Names used in this document:

| Name | Run | Use |
| --- | --- | --- |
| test-buffer image (development) | D-1 | N1/N2 |
| GPU-workload image (development) | B-1 | N1/N2, positive controls |
| CPU-workload image (development) | A-1 | N1/N2 |
| test-buffer image (hold-out) | D-2 | N3, frozen code |
| GPU-workload image (hold-out) | B-2 | N3, frozen code |
| CPU-workload image (hold-out) | A-2 | N3, frozen code |

`jetson.integrity --details`, counts OK / INFO / ALERT:

| Check | test-buffer (dev) | GPU-workload (dev) | CPU-workload (dev) | test-buffer (hold-out) | GPU-workload (hold-out) | CPU-workload (hold-out) |
| --- | --- | --- | --- | --- | --- | --- |
| syscalls.native (462) | 315 / 147 / 0 | 315 / 147 / 0 | 315 / 147 / 0 | 315 / 147 / 0 | 315 / 147 / 0 | 315 / 147 / 0 |
| syscalls.compat (462) | 409 / 53 / 0 | 409 / 53 / 0 | 409 / 53 / 0 | 409 / 53 / 0 | 409 / 53 / 0 | 409 / 53 / 0 |
| modules | 150 / 0 / 0 | 150 / 0 / 0 | 150 / 0 / 0 | 150 / 0 / 0 | 150 / 0 / 0 | 150 / 0 / 0 |
| bpf | 3 / 20 / 0 | 3 / 20 / 0 | 3 / 20 / 0 | 3 / 20 / 0 | 3 / 20 / 0 | 3 / 21 / 0 |
| netfilter | 32 / 0 / 0 | 32 / 0 / 0 | 32 / 0 / 0 | 32 / 0 / 0 | 32 / 0 / 0 | 32 / 0 / 0 |
| tracepoints | 0 probes | 0 | 0 | 0 | 0 | 0 |
| keyboard_notifiers | 0 callbacks | 0 | 0 | 0 | 0 | 0 |
| tty (unique slots) | 156 / 0 / 0 | 156 / 0 / 0 | 156 / 0 / 0 | 156 / 0 / 0 | 156 / 0 / 0 | 156 / 0 / 0 |
| procnet_seq_ops (unique slots) | 162 / 0 / 0 | 162 / 0 / 0 | 162 / 0 / 0 | 162 / 0 / 0 | 162 / 0 / 0 | 162 / 0 / 0 |
| ftrace, kprobes | INFO not compiled in | same | same | same | same | same |
| kernel_stacks (tasks) | 567 / 6 / 0 | 578 / 10 / 0 | 573 / 9 / 0 | 562 / 11 / 0 | 575 / 11 / 0 | 583 / 7 / 0 |
| **ALERT total** | **0** | **0** | **0** | **0** | **0** | **0** |

Every INFO item belongs to a category listed in plan section 3:

* syscalls: `__arm64_sys_ni_syscall` entries (147 native, 53 compat), identical on all images.
* bpf: 17 systemd programs (18 on the CPU-workload hold-out image), all `BENIGN`, all owned by
  PID 1 through program fds. 3 `ACQUISITION_ARTEFACT` items: the LEMON `read_kernel_mem` KPROBE and XDP
  programs and the uprobe perf event that carries the KPROBE program, all owned by the acquisition
  process. The 3 OK items are the two LEMON maps and its perf-event link.
* ftrace and kprobes: not compiled in (the image's own kernel config).
* kernel_stacks: tasks on a CPU at capture (2–5 per image) and inconsistent chains (4–9 per
  image: frame pointer outside the stack, not increasing, or ending before the final record). These
  are expected from a non-atomic capture of running threads.

Descriptive results:

* 150 modules agree in all four views on every image, and all 150 have a GNU Build-ID.
* With strict admission the scan finds no record outside the list. With `--loose-scan`
  (self-reference only, like the stock scan), 43–63 records per image are admitted. All are INFO
  "stale/freed record" (unprintable name, invalid state, sizes or memory outside the window), none
  is ALERT.
* All 32 netfilter hooks are in the initial namespace and in modules (`br_netfilter`,
  `nf_conntrack`, `nf_nat`, `nf_tables`, `nf_defrag_*`). No other namespace has a hook.
* 98–99 % of tasks have a consistent kernel chain. Every return address in those chains lies in
  known code (OK).

## 5. Positive controls (synthetic; GPU-workload image, development)

Method: amendment A1. A byte-overlay layer (`tests/integrity_controls.py`) replaces bytes at a few
physical ranges. The image is read-only, and its SHA-256 is unchanged before and after the controls
and equal to `receiver.json`. Before each run the harness checks that the old bytes at each range
are what the manifest recorded. Addresses and bytes are in the lab-only manifest
`work/integrity/controls/manifest.json`. Comparison: `integrity_controls.py compare`, using
`jetson.integrity --all-items` (every item of every check) against P0.

| Control | Substitution (bytes) | Result | New ALERT items | Other changes | Criterion |
| --- | --- | --- | --- | --- | --- |
| P0 | none | output byte-identical to the plain run | 0 | none | pass |
| P1 | native syscall 61 (`getdents64`) → start of `nvgpu` module text (8) | `syscalls.native` entry 61 ALERT "in module text (nvgpu)" | 1 | none | pass |
| P2 | compat syscall 217 (`getdents64`) → `init_task` (8) | `syscalls.compat` entry 217 ALERT "outside kernel text" | 1 | none | pass |
| P3 | `at24` unlinked from the module list: previous `next` and next `prev` (2 × 8, one tamper) | `at24` ALERT "possibly hidden: in sysfs, mod_tree, scan; not in list" | 1 | none (the module row moves from 4 views to 3) | pass |
| P4 | `write` of the `tty_operations` structure used by driver `ttyUTC` → `init_task` (8) | `tty` ALERT on that one slot (structure shared by 14 serial-core drivers, so one unique slot) | 1 | none | pass |
| P5 | `bpf_prog_aux.name` of the LEMON KPROBE program → `synthetic_prog` (16) | that program ALERT "matches no allow-list rule"; its perf event ALERT "carries program synthetic_prog" | 2 rows, 1 program object | the perf link's display name follows the program name (still OK) | pass (plan counts unique program objects) |

P3 module choice (plan section 4): `at24` is the smallest listed module that no other check
references. Its name appears in no netfilter, tty, `/proc/net`, tracepoint, notifier or
kernel-stack frame location in the B-1 negative control (`work/integrity/p3_candidates.py`).

## 6. Run times (lab host; image in page cache; one process at a time)

| Plugin | per image (six images) | peak RSS |
| --- | --- | --- |
| `jetson.integrity` (all checks) | 11.5–14.7 s | 0.75 GB |
| `jetson.syscalls` | 8.7–10.3 s | 0.72 GB |
| `jetson.modules --build-id` | 6.6–8.3 s | 0.53 GB |
| `jetson.bpf` | 6.8–7.9 s | 0.53 GB |
| `jetson.callstack` | 9.7–10.4 s | 0.73 GB |
| positive control (overlay) + `jetson.integrity --all-items` | 11.4–12.8 s | 0.75 GB |

About 5 s of each run is stacking and ISF loading.

## 7. Deviations and development changes (dated)

1. **2026-10-13, development (B-1, first run).** The `/proc/net` walker used the names of
   anonymous unions; the ISF flattens them into `proc_ops`/`seq_ops`. The run stopped with an
   error before that check, so no result was produced. Fixed, then all development images were run
   with the fixed code.
2. **2026-10-13, development (B-1, first run): scan admission tightened.** The first run admitted
   every page-window qword that points 144 bytes back, which is the stock-style test. It admitted 51
   records, all INFO, none ALERT. 50 of them were not module structures. The record the stock plugins
   report as "scan-only" is one of them: it has no kobject name, no kset and no module name. The
   admission now also requires `mkobj.kobj.kset == module_kset`, a field a hidden module keeps;
   `--loose-scan` restores the old test. Consequence for the plan: the pre-listed INFO item
   "scan-only module records triaged as stale/freed" does not occur with the default admission. With
   `--loose-scan` it does, as INFO (section 4). No criterion changed.
3. **2026-10-13, development (B-1): module symbol naming.** These modules' kallsyms hold only global
   symbols, so "nearest preceding symbol" attributed static netfilter hooks to unrelated functions.
   A module address is now named only inside a symbol's `st_size`. This changes display only; no
   status changed.
4. **2026-10-13: images read from verified local copies.** The plan's paths point to the evidence
   folders and the hold-out archive. On the operator's instruction, after host instability, every image was
   read from a verified local copy instead. Each copy's SHA-256 was checked against `receiver.json`
   by the staging step. Every Volatility process ran alone on the host under a 6 GiB memory cap.
5. **2026-10-13, test tooling (not plugin code): overlay memory.** The first P0 run stacked the
   overlay on the LiME layer. The image-wide banner scan then went through the stock LRU-cached
   `LinearlyMappedLayer.read` and peaked at 5.7 GB. Its output was already identical to the plain
   run. The overlay now copies the LiME segment table onto the file layer, so it peaks at 0.75 GB. P0
   was re-run with identical output, and P1–P5 were run with this version.

Plugin code is unchanged between the development runs and the freeze tag
(`git diff 31916db v2-integrity-freeze-2026-10-13 -- plugins` is empty).

## 8. Limits

* **Synthetic controls are not implants.** A real rootkit can unlink from all four module views,
  restore pointers after use, hook through code patching (inline hooks, which this suite does not
  hash), or tamper with the structures these checks read.
* **Text integrity is not checked.** Kernel and module code bytes are not compared with the on-disk
  `vmlinux`/`.ko`; only pointers into code are classified.
* **Kernel-version table.** Syscall-table sizes and `THREAD_SIZE` come from the table in
  `kcheck/status.py` (6.8 only). Another kernel needs an entry; without one the syscall check
  reports nothing for that table.
* **Non-atomic capture.** Running tasks and smeared chains are INFO and never ALERT. An implant whose
  frames are only on a running CPU's stack is not judged.
* **Allow-list by name and type.** A program that reuses an allow-listed name and type
  (`sd_devices`, `read_kernel_mem`, …) is INFO. Tags and owners are reported for the analyst but
  not used in the rule.
* **ftrace and kprobe walkers** are implemented but untested: both are compiled out of this kernel.
* **Module kallsyms** hold only global symbols, so many module addresses are shown as
  `module+offset`.
* **Unit tests** cover the rules, the unwinder, the ELF helpers and the overlay on synthetic data.
  The readers in `kcheck/kernel.py` are exercised only by the image runs above. The synthetic e2e
  image has no module, BPF or netfilter structures.
