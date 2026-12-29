# Plugin reference

Reference for every plugin of the profile: what it reports, its options and outputs, and its
evidence status. Evidence vocabulary (strongest first): **validated**, **partly validated**,
**plausibility-checked**, **runs-not-validated**, **experimental** (definitions in the
[README](../README.md#evidence-status-per-plugin)). **Validated** means that pre-specified criteria
(written and committed before any validation data were examined) passed on every image named in
the plan.

The validation images are captures from one Orin Nano taken during an earlier page-attribution
study: the test-buffer image (a known pinned CUDA buffer), the GPU-workload image and the
CPU-workload image (a local LLM server with GPU or CPU inference), each as a development and a
hold-out capture. Criteria and results: [validation.md](validation.md).

| Plugin | Group | Status |
| --- | --- | --- |
| [`jetson.gpubuffers`](#jetsongpubuffers) | GPU/camera shared buffers | validated |
| [`jetson.pageowner`](#jetsonpageowner) | page ownership | validated |
| [`jetson.files.Files`](#jetsonfilesfiles) | file recovery | content recovery validated on six images; listings plausibility-checked |
| [`jetson.files.VmemmapCheck`](#jetsonfilesvmemmapcheck) | file recovery self-check | validated |
| [`jetson.dmabufs`](#jetsondmabufs) | device artefacts | validated for list consistency on six images (nvmap exporter) |
| [`jetson.syscalls`](#jetsonsyscalls) | kernel integrity | partly validated |
| [`jetson.modules`](#jetsonmodules) | kernel integrity | partly validated |
| [`jetson.bpf`](#jetsonbpf) | kernel integrity | partly validated |
| [`jetson.integrity`](#jetsonintegrity) | kernel integrity | partly validated (kernel-stack check: plausibility-checked) |
| [standard `linux.*`](#standard-linux-plugins-on-jetson-images) | platform | see the table |

## Running

```sh
# outputs that can contain user data go to work/ (git-ignored), never to the repository
VOL=".venv/bin/vol -s symbols -p plugins -f <image.lime>"
$VOL -o work/<run> jetson.pageowner --target-pid <pid> --output-csv
$VOL jetson.integrity --details
$VOL linux.pslist.PsList          # standard plugins, see below
```

`-p` is `--plugin-dirs`. `-s symbols` holds the default (DWARF) ISF; `-s symbols-headers` selects
the header ISF instead. Never pass both: they have the same banner. Images stay in their evidence
folders; pass them by path. Run one `vol` at a time per `--cache-path`.

## Tests

Code: `plugins/jetson/`. `.venv/bin/python -m pytest -q tests`:

| Test | Covers |
| --- | --- |
| `test_aarch64.py` | layer on hand-built page tables: 4 KiB pages, 2 MiB/1 GiB blocks, PROT_NONE, swap entries, kernel/user halves, the hole, 39-bit VA, leaf walker, process-layer cloning, VMCOREINFO parameters |
| `test_rules.py` | owner-class rule (ai-inference and generic presets), vm_flags, PFN runs, pattern parsing/hashing |
| `test_rulesets.py` | TOML rule sets: loader, validation errors, `extends`/`mode` merging, built-in presets, process roles |
| `test_plugins.py` | plugin requirements/options, reverse map, class counts, block expansion, preset roles |
| `test_linux_compat.py` | standard Linux plugins accept `AArch64` and keep `Intel32`/`Intel64`; idempotent; x86-only `check_idt` not widened; `is_valid` guard |
| `test_compat_filerecovery.py` | AArch64 fixes (page → physical address, EM_AARCH64, bounded dentry names), page-cache XArray walker, `jetson.files` helpers |
| `test_dmabufs.py` | dma-buf helpers |
| `test_integrity_rules.py` | integrity status rules, known-code map, syscall/module/eBPF rules, AArch64 unwinder, ELF helpers |
| `test_integrity_overlay.py` | byte-overlay layer of `tools/integrity_controls.py` (LiME segment table), plugin requirements |
| `test_banner_index.py` | `symbols/banners.json` is current and in the Volatility remote-ISF format; `--base-url`, type-only ISFs |
| `test_e2e_synthetic.py` | the real `vol` CLI on a generated AArch64 image + minimal ISF: stacking via VMCOREINFO **and** via the init_task fallback (KASLR 2 MiB), `jetson.gpubuffers` and `jetson.pageowner` (built-in preset and user rules file), CSV output |

The synthetic image uses the pre-6.1 `mmap` VMA list and has no module, BPF or netfilter
structures; the maple tree, the real ISF layouts and the kernel readers were exercised by the
validation runs on real images ([validation.md](validation.md)), which cannot be re-run from this
repository.

## Why an AArch64 layer is included (`plugins/jetson/aarch64.py`)

Volatility 3 2.28.2 has no AArch64 support: `framework/layers/` holds Intel layers only, the Linux
stackers build `LinuxIntel*` layers, and the standard Linux plugins require `Intel32`/`Intel64`. The
module therefore provides:

| Piece | What it does |
| --- | --- |
| `LinuxAArch64` layer | 4 KiB granule, 39- or 48-bit VA (`va_bits`), full 64-bit address space. `[0, 2^va_bits)` uses the TTBR0 table (`page_map_offset`), `[2^64 − 2^va_bits, 2^64)` the TTBR1 table (`page_map_offset_kernel` = `swapper_pg_dir`); the hole between faults. Table, 2 MiB and 1 GiB block descriptors; Linux soft-present entries (`PTE_PROT_NONE` bit 58, `PMD_PRESENT_INVALID` bit 59) count as present, like `pte_present`; swap entries do not. Metadata `architecture = AArch64`. |
| process layers | `task_struct.add_process_layer()` clones the kernel layer and replaces `page_map_offset` with the translated `mm->pgd`. The kernel layer has `page_map_offset == page_map_offset_kernel`, which the layer reads as "no user half", so kernel and process layers come from one class and one configuration. |
| `leaf_mappings(start, end)` | Fast walk of the page tables yielding `(vaddr, paddr, size, descriptor)` for present leaves; used by every plugin instead of page-by-page translation. |
| `LinuxAArch64Stacker` (order 30) | On the physical (LiME) layer: (1) find the VMCOREINFO ELF note and require `NUMBER(kimage_voffset)`; `dtb = SYMBOL(swapper_pg_dir) − kimage_voffset`, KASLR = `KERNELOFFSET`, VA bits from `NUMBER(TCR_EL1_T1SZ)`/`NUMBER(VA_BITS)`; match the `Linux version <OSRELEASE> (` banner against the ISF cache. (2) Fallback without VMCOREINFO: banner → ISF (must contain `kimage_voffset` and `swapper_pg_dir`) → physical search for `init_task` ("swapper/0", pid 0) → `kimage_voffset` read at its physical offset relative to `init_task` → KASLR and `swapper_pg_dir`. Every candidate is accepted only if `init_task` translates through the new layer and reads pid 0, comm `swapper*`. |
| stacker exclusions | The stacker is excluded for the `windows` and `mac` plugin categories and runs for `jetson` and `linux`. On an x86 Linux image it finds no AArch64 VMCOREINFO (no `kimage_voffset`) and no AArch64 ISF and returns None; the cost is one extra VMCOREINFO/banner scan when this plugin directory is loaded. |
| Intel-stacker guard | After the AArch64 layer exists, the stacking loop offers it to the four Intel-only stackers (`LinuxIntelStacker`, `LinuxIntelVMCOREINFOStacker`, `MacIntelStacker`, `WindowsIntelStacker`), which would scan the 64-bit kernel space for banners and stack a bogus Intel layer on top. Their `stack` is wrapped to return None when the layer offered is a `LinuxAArch64`; on any other layer they run unchanged. They are also excluded outright for the `jetson` category. |
| `_entry_format = "<Q"` | The standard kallsyms reader takes the endianness from this Intel-layer attribute. |

Evidence: **validated** — every stable target page was found at the same virtual address and in the
same physical page (PFN) as the kernel's own pagemap, on six images
([validation.md](validation.md#1-page-ownership-and-gpu-buffers-against-pagemap-ground-truth)).

Limits: no 16/64 KiB granules, no 52-bit VA/PA (LPA/LPA2), no pointer-tag (TBI/KASAN) stripping,
no swap layer.

### `plugins/jetson/linux_compat.py`: standard plugins on AArch64

Imported when `-p plugins` is loaded; every change is a wrapper installed once (idempotent), and
Intel images take the standard code path.

| Change | Why |
| --- | --- |
| `AArch64` added to the translation-layer requirement of every standard Linux plugin that lists an Intel architecture (`check_idt` stays Intel-only) | the standard plugins declare Intel32/Intel64 only |
| `vm_area_struct.is_valid()` guard | an unreadable inode raised AttributeError and aborted a whole VMA list |
| `page.to_paddr()` on `LinuxAArch64`: `paddr = ((page − vmemmap) / sizeof(struct page)) << 12`, `vmemmap` from the image's VMCOREINFO (fallback: `memstart_addr` and the 6.8 `VMEMMAP_START` formula) | standard raises "vmemmap_start calculation isn't currently supported" for non-Intel layers, so `linux.pagecache.InodePages`, `RecoverFs` and `page.get_content()` failed |
| `ModuleExtract.extract_module()`: `e_machine` 0x3E → 0xB7 (EM_AARCH64) on an AArch64 kernel layer | standard always writes x86-64 |
| `qstr.name_as_str()`: a name longer than NAME_MAX (255) returns `""` | standard reads `d_name.len + 1` bytes; a stale dentry with a garbage length made one process allocate many GiB |

## Rule sets, kinds and owner classes

`jetson.gpubuffers` and `jetson.pageowner` take
`--preset NAME` (default `generic`) and `--rules FILE` (a TOML file layered on top of the preset;
`mode = "replace"` ignores the preset). The platform rules stay in code (`plugins/jetson/rules.py`):
vm_flags, the `/dmabuf` and NVIDIA device-path tests, VM_PFNMAP visibility and the class order.
The workload rules come from the rule set: the pinned-buffer threshold, file-match patterns
(suffix/prefix/glob/regex on the maps path) and process roles (parsed and checked with the rule
set; no plugin of this release prints them). Unknown keys, wrong types, bad
regular expressions and `extends` cycles are errors, so a typo cannot silently change a result.
How to write a rules file: [presets.md](presets.md). Regression against the 1.x baseline:
[validation.md](validation.md#2-regression-from-the-internal-1x-baseline-to-200).

| Preset | File match | Roles |
| --- | --- | --- |
| `generic` (default) | none | `INFERENCE_SERVER`, `CAMERA_VIDEO`, `CONTAINER_RUNTIME`, `REMOTE_ACCESS`, `BROWSER`, `DESKTOP`, `ACQUISITION`, `SYSTEM` |
| `ai-inference` | `*.gguf` | `LLM_RUNTIME`, `TEST_ALLOCATOR`, `WEBUI_BACKEND`, `BROWSER`, `AUTOMATION`, `REMOTE_ACCESS`, `CONTAINER_RUNTIME`, `PYTHON_CONTAINER` (the roles of the 1.x baseline) |
| `camera-video` | media and model files (`.mp4`, `.mkv`, `.h264`, `.engine`, `.onnx`, …) | `CAMERA_SERVICE`, `VIDEO_PIPELINE`, `MEDIA_TOOL`, then `generic` |
| `containers` | none | more `CONTAINER_RUNTIME`s, `CONTAINER_PROCESS` (any descendant of a container shim), then `generic` |

The validated numbers hold for `--preset ai-inference`. With `generic`, model files are ordinary
`FILE` pages unless named with `--rules`; every other class and kind is the same (checked on six
images).

Each VMA gets a process-independent **kind** (column `Kind`; Volatility forbids a column named
`Class`) and an **owner class** (column `Owner class`). The class rule works on the path as
`/proc/<pid>/maps` prints it, so `vmainfo.maps_path` rebuilds that text in `show_map_vma` order:
dma-buf files become `/dmabuf:<name>` (detected through `dma_buf_fops`, `dmabuffs_dname` or the
dentry name `dmabuf`); other files keep their path (with ` (deleted)`); special mappings take
their `vm_special_mapping` name; then `[heap]`, `[stack]`, `[anon:<name>]` or empty.

| Kind | Rule | Owner class | Finding behind it |
| --- | --- | --- | --- |
| `CUDA_HOST` | dma-buf VMA ≥ `cuda_host_min_bytes` (16 MiB) | `TARGET_CUDA_HOST` | a `cudaMallocHost` pinned buffer is nvmap-backed and maps as a big `/dmabuf:` VMA (119,670 pages on the GPU-workload development image; byte-exact on the test-buffer images) |
| `DMABUF_SMALL` | dma-buf VMA below the threshold | `TARGET_DRIVER` | small driver buffers |
| `DRIVER_DEVICE` | path matches nvgpu / nvhost / `/dev/nvmap` | `TARGET_DRIVER` | NVIDIA driver mappings of a CUDA process (including the CUDA driver library, see limits) |
| `PFNMAP_IO` | other VMA with VM_PFNMAP, VM_IO or VM_MIXEDMAP | by path (usually `TARGET_OTHER_MAPPING`) | pagemap skips VM_PFNMAP |
| `ANON` | `""`, `[heap]`, `[stack]`, `[anon:…]` | `TARGET_ANON` | most text the page-attribution study recovered from a target lay here; freed without zeroing |
| `FILE_MATCH` | path matches a rule-set file pattern | `TARGET_FILE_MATCH` | model weights in the page cache (CPU inference) |
| `FILE` | other file-backed (page cache, shmem, memfd) | `TARGET_OTHER_MAPPING` | |
| `SPECIAL` | other `[…]` names (`[vdso]`, `[vvar]`) | `TARGET_OTHER_MAPPING` | |

`TARGET_GPU_CPU_VISIBLE` is reserved (never assigned by the VMA rule; kept for the validation
report). Page-level outcomes (PageOwner):

| Outcome | Meaning | Ground-truth counterpart |
| --- | --- | --- |
| target owner class | `--target-pid` maps the PFN (if it maps it twice, the higher virtual address wins, as the ground truth keeps the last occurrence in stream order) | the same class |
| `OTHER_PROCESS` | only other processes map it | `OTHER_PROCESS` |
| `PAGEMAP_INVISIBLE` | mapped only through VM_PFNMAP VMAs | not observable through pagemap (reported there as not in any pagemap) |
| `UNMAPPED` | in the image, no user page table maps it: free (buddy), kernel, unmapped page cache, nvmap page pool | in no process's pagemap (kpageflags state recorded); the plugin does not split the state |
| `OUTSIDE_IMAGE` | mapped PFN the image does not contain (MMIO, carve-outs) | `OUTSIDE_IMAGE` |

The internal 1.x baseline used study-specific names for these classes; they map one to one onto
the names above ([rename table](validation.md#2-regression-from-the-internal-1x-baseline-to-200)).

## jetson.gpubuffers

Status: **validated** — VMA ranges and owner classes equal the recorded `/proc/<pid>/maps` for
every target VMA; the pinned-buffer dump is byte-exact on the test-buffer images; development and
hold-out images; 2.0.0 reproduces the validated 1.x output after the renames.

For each user process (`--pid` filter), every VMA that is a dma-buf, an NVIDIA device mapping
(nvgpu/nvhost/nvmap), or has VM_PFNMAP/VM_IO/VM_MIXEDMAP (`--all-vmas`: every VMA;
`--min-size B` skips smaller VMAs). Columns: PID, COMM, Start, End, Size, Perms, VmFlags (smaps
mnemonics), Path, Kind, Owner class, Pagemap visible, Present pages (page-table walk), In image,
PFN runs, first PFN runs, File output. `--pfn-list` writes
`pid.<pid>.<start>-<end>.<kind>.pfns.csv` (vaddr, pfn, in_image). `--dump` writes the VMA's bytes
(absent pages are zero-filled; `--maxsize`, default 1 GiB). A dump of `CUDA_HOST` can hold model
weights, and other buffers can hold user or camera data, so use `-o work/…`.

The page-table walk also reports device memory outside the image (counted in *In image*). Not
visible: GPU memory that is not CPU-mapped; with full GPU offload most of it appears only as
`UNMAPPED` in PageOwner. For buffers no process maps, use `jetson.dmabufs`.

## jetson.pageowner

Status: **validated** for page ownership under `--preset ai-inference` (six images against
pagemap ground truth; 2.0.0 reproduces the validated 1.x output line by line after the renames;
criteria and numbers in
[validation.md](validation.md#1-page-ownership-and-gpu-buffers-against-pagemap-ground-truth)).

Walks every user address space once (one walk per `mm_struct`) and builds the reverse map
PFN → [(pid, comm, VMA, vaddr)]. At most 64 owners are kept per PFN, but the true count is
reported, and owners of `--target-pid` are always kept (a shared-library page has about 100
owners on these images). Output:

* default: pages per outcome (columns Scope, Owner, Outcome, Owner class, Pages, MiB, CSV). With
  `--target-pid` the outcomes are target-centric (target owner classes, `OTHER_PROCESS`,
  `PAGEMAP_INVISIBLE`, `UNMAPPED`, `OUTSIDE_IMAGE`); without it they are kinds.
* `--by-process`: pages per (process, kind). Shared pages count once per process.
* `--pfn N …` / `--phys-offset A …`: the owners of the given physical pages, with VA, VMA, flags,
  path, kind and owner class.
* `--output-csv`: `pageowner.pfn.csv` in the output directory, one row per (PFN, owner): `pfn,
  phys, in_image, pid, comm, vaddr, vma_start, vma_end, vm_flags, pagemap_visible, kind,
  owner_class, n_owners`. This was the input of the comparison with the pagemap ground truth.

`PageOwner.build_reverse_map` (with `keep_pids` and `ruleset`), `class_counts` and
`physical_extent` are a versioned API (2.0.0); GpuBuffers uses `physical_extent`.

## jetson.files.Files

Status: content recovery **validated** on six images (criteria FR-0 to FR-2, the hold-out images
with frozen code) — recovered pages of packaged files are byte-identical to NVIDIA's signed packages
(0 mismatched pages among 27,071–30,774 per image), and every fully cached file of a reference hash
list hashed equal (14/14 per image). Only pages of packaged files can be checked this way: about 7 %
of the recovered pages on the test-buffer image (27,071 of 368,187); the other pages are not
independently verified. The listings (open, deleted, memfd, tmpfs counts) are
**plausibility-checked** (they agree with standard `RecoverFs --tmpfs-only`). Details:
[validation.md](validation.md#4-file-recovery-from-memory).

Options:

| Option | Effect |
| --- | --- |
| `--source open` (default) / `tree` / `both` | `open`: every regular file a process holds in an fd or maps in a VMA, including deleted-but-open files, memfd and SysV shared memory, which the mount tree does not reach; `tree`: the standard mount-tree walk; `both`: merged |
| `--tmpfs-only`, `--deleted-only`, `--cached-only`, `--path-prefix P…` | filters (tmpfs/ramfs/devtmpfs/hugetlbfs; link count 0; at least one cached page; path prefixes) |
| `--dump` | each listed file written page by page to its own sparse file (logical size = `i_size`), plus `files.manifest.csv` and `files.pages.csv` (index, PFN, in image, up to date, dirty), streamed to disk |

Columns: Source, FS, Inode, Ino, Size, Nlink, Deleted, Processes, PIDs, File pages, Cached, In
image, Up to date, Coverage, Shadows, Path, File output.

The page-cache walk is its own (XArray of `inode->i_mapping`, Linux 6.8 semantics: sibling, retry
and zero entries skipped, value entries counted as shadows, large folios expanded, a folio accepted
only if its `mapping` is the inode's). File, inode and `address_space` must point at each other, or
the reference is rejected as stale and counted. Names are read to NAME_MAX; the path walk has a
step limit and a cycle check. Nothing is accumulated in memory (standard `RecoverFs` builds its
archive in RAM). Recovered files can contain personal data: write them under `work/`.

## jetson.files.VmemmapCheck

Status: **validated** (both derivations agreed on six images; every present file page of the
target pointed back to its file and offset).

`--pid N…` (required). Reports the `struct page` base (`vmemmap`) from the kernel's VMCOREINFO and
from `memstart_addr`, whether they agree, and for each process the number of present file pages
whose struct page has the expected `mapping` and `index` (copy-on-write anonymous pages counted
separately, not scored). Columns: PID, COMM, vmemmap, Source, From VMCOREINFO, From memstart_addr,
Consistent, Scored, Agree, Mapping differs, Index differs, Anon (CoW), Unreadable, Agreement.
Run it first on a new image or kernel: page-cache recovery (`jetson.files`, standard `InodePages`,
`RecoverFs`) depends on this base.

## jetson.dmabufs

Status: **validated for list consistency** on six images, nvmap exporter (the list walk is
intact, every dma-buf VMA of the validated `jetson.gpubuffers` maps exactly one listed buffer,
pinned-buffer pages ⊆ buffer pages, target counts equal the recorded `/proc/<pid>/maps`). Other
exporters' page sources (attachment scatter lists, owner VMAs) ran on synthetic tests only.
Kernel-side holders of buffers that no process holds are attributed by inference. Details:
[validation.md](validation.md#6-dma-buf-inventory).

Every `struct dma_buf` on the kernel's own dma-buf list (`db_list`, the list behind
`/sys/kernel/debug/dma_buf/bufinfo`), including buffers that no process holds (150 of 241 on the
GPU-workload image; invisible to any process-based view). Such a buffer is attached to a device
and has a file reference count of 2 or more, from which a kernel-side holder is inferred. Options:
`--pid N…` (buffers held or mapped by these processes), `--exporter NAME…`, `--owners` (one row
per fd/VMA reference), `--pfn-list` (`dmabuf.<addr>.pfns.csv`), `--dump` (buffer bytes in buffer
order, when known; `--maxsize`, default 1 GiB). Columns: Address, Exporter, Size, Name, Inode, File
refs, Attachments, Devices, Processes (PID with `--owners`), COMM, References, Page source, Pages,
In image, Check, File output. Pages come from the nvmap handle (page array or carve-out base) when
the exporter is `nvmap_dmabuf`, else from an attachment's scatter list, else from owner VMAs. The
nvmap types come from `symbols/linux/…-nvmap-dwarf.json.xz`. Buffers can hold model weights,
camera frames or screen content: dumps go to `work/`.

## Kernel integrity: jetson.syscalls, modules, bpf, integrity

The AArch64 counterpart of Volatility's `linux.malware.*` checks, which are x86-only or wrong on
AArch64 (standard table below). Controls and results:
[validation.md](validation.md#3-kernel-integrity-suite). The suite (`plugins/jetson/kcheck/`)
imports nothing from the other jetson plugins.

**Status rule.** A code pointer is OK when it lies in known code: kernel text
`[_stext, _etext)`, the text of a listed module, or a registered BPF JIT image or trampoline.
Otherwise it is ALERT, except where a check's rule says INFO (explained, not suspicious by itself).

Status of `jetson.syscalls`, `jetson.modules`, `jetson.bpf` and `jetson.integrity`: **partly
validated** — no false alarms on six images with no known tampering; detection logic checked with
synthetic controls on one image; no real implants tested. In the false-alarm test no check raised
an ALERT on any of the six images; this means that no checked pointer or list was flagged, not
that the kernel was untampered. In each synthetic control (one pointer, list link or name
substituted through a test-only byte overlay; the image file is never modified) an ALERT was
raised on exactly the changed item, and no other item raised an ALERT (listed side effects: in
P3 the unlinked module's row moves from four views to three; in P5 the perf link's display name
follows the renamed program).

The rules, fixed before any image was analysed:

| Check | ALERT when | INFO when |
| --- | --- | --- |
| native syscalls (`sys_call_table`) | entry outside kernel text; or inside a module / BPF image; or not the start of a symbol; or the symbol name is not `__arm64_sys_*` | entry is `__arm64_sys_ni_syscall` |
| compat syscalls (`compat_sys_call_table`) | same rules; allowed names `__arm64_compat_sys_*`, `__arm64_sys_*` | ni entries |
| modules (list, sysfs kobjects, `mod_tree`, memory scan) | a record that passes every sanity check and is missing from the module list ("possibly hidden"); a live module in the list but missing from sysfs or `mod_tree` | a record that fails a sanity check and appears in no other view ("stale/freed record") |
| eBPF programs, perf attachments | a program, or a perf event carrying a program, that matches no allow-list rule | allow-listed: `BENIGN` (systemd `sd_devices`, `sd_fw_egress`, `sd_fw_ingress`) or `ACQUISITION_ARTEFACT` (LEMON's `read_kernel_mem` and its perf event). Maps and links are listed, not flagged |
| netfilter hooks, keyboard notifiers, tty operations, `/proc/net` seq_operations | a non-NULL function pointer not in known code | – |
| tracepoint probes | probe not in known code | probe in known code (listed) |
| ftrace / kprobes | a callback not in known code | not compiled in (from the image's own kernel config) |
| kernel stacks | a fully consistent frame chain holds a return address (PAC-stripped) outside known code | chain inconsistent (non-atomic capture) or task running at capture |

Table sizes come from a kernel-version table in `plugins/jetson/kcheck/status.py` (462 and 462
entries for 6.8), checked against the next symbol in the ISF; never from scanning memory. To test
the detection on your own image, see `tools/integrity_controls.py` and
[validation.md](validation.md#33-synthetic-positive-controls-p0p5).

### jetson.syscalls

Status: **partly validated** (see above; synthetic controls changed one native and one compat
entry). Every entry of `sys_call_table` and `compat_sys_call_table` (AArch32), sized from a
kernel-version table (462 entries for 6.8, checked against the next ISF symbol) instead of reading
past the end. Options: `--table all|native|compat`, `--flagged` (non-OK only). Columns: Table, Table
address, Index, Handler, Symbol, Location, Status, Reason, Size. `__arm64_sys_ni_syscall` entries
are INFO.

### jetson.modules

Status: **partly validated** (see above; all 150 modules agree in four views on six images; a
synthetic unlinked module was reported as possibly hidden; extracted modules carry the packaged
Build-ID). Module records from four
views: module list, sysfs kobjects, both `mod_tree` latch trees, and a scan of the module windows
(admission requires the kobject's `module_kset`; `--loose-scan` uses the standard-style
self-reference test). Options: `--build-id`, `--dump` (AArch64 ELF `<name>.<addr>.ko` to `-o`),
`--name N…`, `--no-scan`, `--loose-scan`. Columns: Name, Address, State, Text, Text size, In list,
In sysfs, In mod_tree, In scan, Build-ID, Status, Reason, File.

### jetson.bpf

Status: **partly validated** (see above; a synthetic renamed program was reported). eBPF programs,
maps and links (IDR walks) and perf events that carry a program, each with its owning processes (fd
→ anon-inode file) and the allow-list rule that applies. Option: `--kind
all|program|map|link|perf_event`. Columns: Kind, ID, Address, Name, Type, Attach, Tag, Code/Program,
Owners, Rule, Status, Reason. Allow-list: systemd device-cgroup and firewall programs are INFO
`BENIGN`; the LEMON acquisition tool's `read_kernel_mem` programs are INFO `ACQUISITION_ARTEFACT`.

### jetson.integrity

Status: **partly validated** (see above) — synthetic controls covered system calls, modules, tty
operations and eBPF; netfilter, tracepoints, keyboard notifiers, `/proc/net` operations and
kernel stacks had the false-alarm test only; the ftrace and kprobe walkers never ran on real data
(both compiled out of this kernel, which the plugin reads from the image's own kernel config and
reports as INFO).

One row per check with OK / INFO / ALERT counts and the worst status: `syscalls.native`,
`syscalls.compat`, `modules`, `bpf`, `netfilter` (every namespace and device hook), `tracepoints`
(core and module), `keyboard_notifiers`, `tty` (every `tty_operations` and line-discipline slot),
`procnet_seq_ops`, `ftrace`, `kprobes`, `kernel_stacks`. Options: `--details` (a child row per INFO
and ALERT item), `--all-items` (OK items too), `--no-stacks`. Columns: Check, Item, Address,
Location, Status, Reason, OK, INFO, ALERT.

The `kernel_stacks` check is the AArch64 frame-pointer unwind of every task's kernel stack from
`thread.cpu_context` (PAC bits stripped), ending at the task's final frame record. Its status is
**plausibility-checked**: 98–99 % of kernel chains were consistent on six images and every return
address in them was in known code; there was no control. A task running at capture, or a chain
smeared by the non-atomic capture, is INFO, never ALERT.

## Standard Linux plugins on Jetson images

Standard Volatility 3 2.28.2 plugins run through `linux_compat` (`vol -q -r csv -s symbols -p plugins
-f <image> <plugin>`, 2026-10-12/13, default DWARF ISF). Status is **runs-not-validated** unless the
note says otherwise. "Rows" are output rows; the image is the test-buffer development image unless
marked (GW = GPU-workload development image). Times are warm; a cold first run adds about 1
minute of stacking.

| Plugin | Result | Rows | Note |
| --- | --- | --- | --- |
| `linux.pslist.PsList` | works | 300 | GW 300, CPU-workload 294; creation times resolve with the DWARF ISF |
| `linux.pstree.PsTree` | works | 300 | |
| `linux.psaux.PsAux` | works | 300 | prints command lines: may hold user data |
| `linux.psscan.PsScan` | works | 701 | includes exited tasks |
| `linux.pidhashtable.PIDHashTable` | works | 573 | |
| `linux.lsmod.Lsmod` | works | 150 | |
| `linux.proc.Maps --pid` | works | 158 | target VMAs: 158/158 (test-buffer), 287/288 (GW), 222/223 (CPU-workload) against `/proc/<pid>/maps` (standard `is_valid` filter, see limits); all processes: 18,413 rows |
| `linux.lsof.Lsof --pid` | works | 180 | |
| `linux.elfs.Elfs --pid` | works | 20 | |
| `linux.envars.Envars --pid` | works | 34 | may hold user data |
| `linux.sockstat.Sockstat` | works | 2,872 | |
| `linux.sockscan.Sockscan` | works | 721 | |
| `linux.ip.Addr` / `linux.ip.Link` | works | 15 / 12 | |
| `linux.mountinfo.MountInfo` | works | 1,142 | |
| `linux.kmsg.Kmsg` | works | 1,870 | needs the repaired DWARF ISF (`prb` type) or `-s symbols-headers` |
| `linux.boottime.Boottime` | works | 1 | DWARF ISF only (timekeeper type) |
| `linux.kthreads.Kthreads` | works | 178 | DWARF ISF only |
| `linux.iomem.IOMem` | works | 215 | |
| `linux.vmcoreinfo.VMCoreInfo` | works | 111 | |
| `linux.pagecache.Files` | works | 56,197 | |
| `linux.pagecache.InodePages --find <file> --dump` | **validated on the development images** (with the AArch64 fix; hold-out not planned) | GW 85 | failed before the fix (`to_paddr` Intel-only). `nvmap.ko`: dump byte-identical to the package on every cached page (85/85), dump size = file size, on the three development images |
| `linux.pagecache.RecoverFs` | plausibility-checked (with the AArch64 fix) | – | failed after 13,213 rows before the fix. `--tmpfs-only`: about 540 dirs / 1,460 files / 615 symlinks, agrees with `jetson.files`. Builds the archive and each file in memory: use `jetson.files --dump` for large sets |
| `linux.module_extract.ModuleExtract --base` | **partly validated** (with the AArch64 fix) | GW 1 | the ELF said x86-64 before the fix; now an AArch64 ELF with the packaged Build-ID (149/149 modules, six images). The section-size criterion failed: section sizes are reconstructed from section addresses, so they differ from the `.ko` |
| `linux.graphics.fbdev.Fbdev` | works (needs Pillow); runs-not-validated | 1 | `fb0`, 1920×1080, 32 bpp. Without Pillow it prints no rows. An export is screen content: personal data (not opened) |
| `linux.ebpf.EBPF` | works | GW 19 | programs only; `jetson.bpf` adds maps, links, perf events and owners |
| `linux.tracing.perf_events.PerfEvents` | works | GW 1 | one uprobe of the acquisition tool |
| `linux.netfilter.Netfilter` | works, symbol column wrong | GW 32 | all hooks in modules, none hooked; standard lookup bug prints "-" (`jetson.integrity` names them) |
| `linux.malware.modxview.Modxview` | works | GW 151 | 150 modules agree in all views; 1 scan-only nameless record (rejected by `jetson.modules`' strict admission) |
| `linux.malware.hidden_modules.Hidden_modules` | runs | 1 | the same scan-only record, with an implausible size |
| `linux.malware.check_syscall.Check_syscall` | misleading on AArch64 | 465 | entries 0–461 are `__arm64_sys_*`; entries 462–464 are read past the end of the table; compat table not checked. Use `jetson.syscalls` |
| `linux.pscallstack.PsCallStack` | fails | 0 | reads the x86 `thread.sp`. Use `jetson.integrity` (check `kernel_stacks`) |
| `linux.malware.process_spoofing.ProcessSpoofing` | works | GW 300 (26 flagged) | all 26 flags benign (renamed helpers, truncated names) |
| `linux.malware.tty_check.tty_check` | runs | 4 | standard checks `receive_buf` only; `jetson.integrity` checks every slot |
| `linux.malware.check_afinfo.Check_afinfo`, `linux.malware.keyboard_notifiers.Keyboard_notifiers`, `linux.tracing.tracepoints.CheckTracepoints` | run, 0 rows | 0 | GW; nothing attached / every handler resolves |
| `linux.tracing.ftrace.CheckFtrace` | runs, 0 rows | 0 | GW; this kernel has no function tracer (the standard plugin does not say so) |
| `linux.capabilities.Capabilities --pids` | runs | 1 | |
| `linux.bash.Bash` | runs, 0 rows | 0 | one `bash` process; no history entries recovered |
| `linux.library_list.LibraryList --pids` | runs | 0; GW 35 | |
| `linux.vmaregexscan.VmaRegExScan` | works | GW 44 | |
| `linux.malfind.Malfind --pid`, `linux.ptrace.Ptrace`, `linux.check_modules`, `linux.check_creds` | run, 0 rows | 0 | nothing reported (output not checked) |
| `linux.kallsyms.Kallsyms` | partial | 214,176 | all 213,934 core kallsyms entries, then a standard `TypeError` in `kernel_symbol._do_get_name` (not AArch64-specific) |
| `linux.check_idt.Check_idt` | refused (by design) | – | x86 IDT |

Running several `vol` processes at the same moment with one `--cache-path` occasionally made one
of them fail requirement validation within seconds (symbol cache contention); re-running it
alone succeeded.

## Known limits (all plugins)

* One kernel, one device; no full-GPU-offload capture has been validated.
* VMAs come from `vmainfo.iter_vmas()`, which reads the maple tree (or mmap list) without the standard
  `vm_area_struct.is_valid()` filter. That filter drops a file VMA mapped past end-of-file (legal;
  one target VMA on the GPU-workload image) and raised on an unreadable inode, which aborted a whole
  process's list on the test-buffer image. The jetson plugins keep such VMAs after a geometry check
  (page-aligned, non-empty, user half, no duplicate range). Standard plugins still apply the filter;
  `linux_compat` only stops the crash.
* `DRIVER_DEVICE` follows the page-attribution study's path test, so the CUDA driver library
  (installed under an `nvgpu` directory on L4T) counts as a driver mapping (`TARGET_DRIVER`), not as
  `FILE`.
* A LiME/LEMON acquisition is not atomic (7–12 minutes for the six validation images). Page tables,
  page contents and kernel lists were read at different moments.
* `UNMAPPED` does not separate free (buddy) pages, nvmap pool pages, kernel pages and unmapped page
  cache.
* Swap entries are not followed (0 swapped target entries on the validation images).
* The integrity checks classify pointers; they do not compare code bytes with `vmlinux`/`.ko`.
