# Validation

This document records how the plugins were validated, the pre-specified criteria, and the
results. **Pre-specified** means written and committed to the author's git repository before any
validation data were examined; the commit timestamps are the only record (there is no external
registry), and no check was blinded. A plugin is **validated** when its pre-specified criteria
passed on every image named in the plan (evidence vocabulary:
[README](../README.md#evidence-status-per-plugin)). All numbers are page, file, item or VMA counts;
no page contents, page lists, file names from user homes or personal data are reported.

| Section | Plugins | Outcome |
| --- | --- | --- |
| [1. Page ownership and GPU buffers](#1-page-ownership-and-gpu-buffers-against-pagemap-ground-truth) | AArch64 layer, `jetson.pageowner`, `jetson.gpubuffers` | every applicable criterion passes on six images |
| [2. Regression 1.x → 2.0.0](#2-regression-from-the-internal-1x-baseline-to-200) | `jetson.gpubuffers`, `pageowner` (also the 2.0.0 process-role and text-search plugins, which are not part of release 3.0) | `--preset ai-inference` reproduces the validated baseline line by line on six images; `generic` differs only where expected |
| [3. Kernel integrity suite](#3-kernel-integrity-suite) | `jetson.syscalls`, `modules`, `bpf`, `integrity` (with its kernel-stack check) | false-alarm test: no ALERT on six images with no known tampering, every INFO explained by a rule fixed before any run; synthetic controls P1–P5 on one image: an ALERT on exactly the changed item, no other item raised an ALERT (listed side effects) |
| [4. File recovery](#4-file-recovery-from-memory) | `jetson.files`, `jetson.files.VmemmapCheck`; standard `InodePages`, `RecoverFs` | recovered pages of packaged files byte-identical to the signed packages on six images (about 7 % of the recovered pages on the test-buffer image could be checked this way); whole-file hashes equal |
| [5. Module extraction](#5-module-extraction) | standard `linux.module_extract` (with the AArch64 fix), `jetson.modules --dump` | AArch64 ELF with the packaged Build-ID; the section-size criterion **fails** (explained) |
| [6. dma-buf inventory](#6-dma-buf-inventory) | `jetson.dmabufs`; standard `graphics.fbdev` | the kernel's own dma-buf list is consistent with the validated per-process view, six images |

Standard `linux.*` plugins are covered only where
[plugins.md](plugins.md#standard-linux-plugins-on-jetson-images) says so.

**Can I re-run this?** Not from this repository. The images hold the data of the device's user,
and the ground-truth snapshots and comparison harnesses are tied to them; none of these is
published. This document is the record of the runs. The unit tests (`pytest tests`) use synthetic
data only. The synthetic integrity controls of section 3.3 can be run on your own image with
`tools/integrity_controls.py`.

## Images

All validation used six LiME captures of one Jetson Orin Nano (8 GiB RAM, L4T R39.2.1, kernel
`6.8.12-1021-tegra`), taken during an earlier page-attribution study. Each capture has one *target
process*:

| Image | Target process | What the image is for |
| --- | --- | --- |
| test-buffer image | a small test program holding one pinned CUDA host buffer of 485,449,728 B (`cudaMallocHost`), filled with a known per-page pattern | a buffer whose every byte is known |
| GPU-workload image | `llama-server` (llama.cpp) with GPU inference (CUDA, pinned `CUDA_Host` buffers) | a real GPU workload |
| CPU-workload image | `llama-server` with CPU-only inference (model weights in the page cache, large heap) | a real CPU workload |

Each image exists twice: a **development** capture, on which the plugins were developed and bugs
were fixed, and a **hold-out** capture of a second run of the same workload, analysed once with the
code frozen. Every image is 8,106,082,560 bytes (1,979,024 pages, 8 LiME ranges). A capture took
7–12 minutes, so an image is not atomic.

The hold-out images had already been analysed for the internal 1.x baseline (section 1). For the
plugins new in 2.0.0 the hold-out run was blind, but on the same device, workloads and
ground-truth pipeline: it tests **replication**, not generalisation to other devices, kernels or
workloads.

| Image | SHA-256 | Target PID | Capture time (acquisition record) |
| --- | --- | --- | --- |
| test-buffer (development) | `7e2964b24a33e7d6443fcfcaab6817fd206e1c60f13142986d5ad71d5fcd2690` | 7593 | 7 min 59 s |
| GPU-workload (development) | `113a4a2d05f9083984c5d774933e5a8372e02361c253651bc0126a4656710b48` | 7496 | 11 min 47 s |
| CPU-workload (development) | `d3b1a5a05c8288d11339087f9f6870bd0d968d14f90fa4f4f6a564a38dfabf40` | 7477 | 7 min 32 s |
| test-buffer (hold-out) | `137e3f016b6c0f0db535a83250e0aea7b6fde101a3dedca18e14061b9e23a674` | 7450 | 7 min 42 s |
| GPU-workload (hold-out) | `3c0337a59aa19244fa68d2bdc15963cd7dc78b407a9d3a49b26924d79442808f` | 7494 | 7 min 14 s |
| CPU-workload (hold-out) | `ad0cbe7bbc2641377d628cb0801126d8e377fbb98892d89ac54330879bab9b94` | 7447 | 7 min 40 s |

Software for every run: Volatility 3 2.28.2, the kernel ISF
`symbols/linux/jetson-orin-6.8.12-1021-tegra-dwarf.json.xz` (SHA-256
`23caf6c5eadea72ce80864a1926af90fa603f7ccd77e38f1cd05c3e439a30eae`), one Volatility process at a
time. The 2.0.0 runs read verified copies of the images (SHA-256 equal to the acquisition record)
under a 6 GiB memory cap.

**Released code and validated code.** Each validation below was run with recorded, frozen code.
Section 1 used the internal 1.x code; section 2 shows that 2.0.0 reproduces its output line by line.
Release 3.0.0 kept 16 of the 19 Python modules of the lab's 2.0.0 release candidate. They are
identical to it once docstrings are removed (abstract-syntax-tree comparison; comments are not part
of the tree): nine are byte-identical, and seven differ only in comments and docstrings. Release
3.0.1 then changed the code of four modules: `dmabufs.py`, `files.py`, `kcheck/kernel.py` and
`kcheck/status.py` (see [CHANGELOG.md](../CHANGELOG.md)). The six-image runs of `jetson.dmabufs`,
`jetson.files` and `jetson.integrity` below predate these changes and were not repeated as a whole.
Releases 3.0.2 and 3.0.3 change documentation only. The three 2.0.0 work streams (sections 2, 3 and 4–6) were developed
in parallel and merged into the release candidate afterwards, so two shared modules differ from what
some runs used: `plugins/jetson/linux_compat.py` gained the three AArch64 fixes of section 4 after
the regression and integrity runs, and `plugins/jetson/vmainfo.py` gained the rule-set plumbing of
section 2 after the file-recovery and dma-buf runs. After the merge, every plugin was run once more
on the GPU-workload development image and gave the documented counts (process roles, page-owner
summary, 93 dma-buf VMAs, 241 dma-bufs, 792 open files, 28,236/28,236 file pages, the integrity
counts, `nvmap.ko` dump byte-identical to the package). The tree of release 3.0.0 was run once more with
`jetson.integrity` and `jetson.dmabufs` on the GPU-workload development image, with the counts of
sections 3.1 and 6.

---

## 1. Page ownership and GPU buffers against pagemap ground truth

Validates the AArch64 layer, `jetson.pageowner` and `jetson.gpubuffers`. Criteria pre-specified on
2026-10-06; development results 2026-10-06 to 10-12; hold-out 2026-10-12. These runs used the
internal 1.x code, whose class names section 2 maps one to one onto the 2.0.0 names used here.

### 1.1 Ground truth

Around each image, two snapshots were taken on the device by reading `/proc` directly:

* **before** the image: the target's VMAs (`/proc/<pid>/maps`) and the `/proc/<pid>/pagemap`
  entry of every page;
* **after** the image: the same for the target, plus the pagemap of **every** process,
  `/proc/kpageflags` and `/proc/kpagecount` for every physical page, and the nvmap counters.

The ground-truth owner class of a physical page (PFN): if the target maps the PFN in both
snapshots with the same class, that class. If the classes differ, or only one snapshot has the
PFN, `UNSTABLE` (not scored). If the target maps it in neither, `OTHER_PROCESS` when another
process maps it in the after snapshot, otherwise `UNMAPPED` (in no process's pagemap; kpageflags
sub-states collapsed). The class of a VMA is the study's frozen rule, which the
`ai-inference` preset reproduces exactly (unit-tested in `tests/test_rules.py`).

Plugin side: `jetson.pageowner --target-pid <pid> --output-csv` (one row per PFN and owner) and
`jetson.gpubuffers --all-vmas --pid <pid>`. The class of a PFN is `rules.target_centric_class`
over the CSV rows of that PFN: target, then other process, then none. Owners in VM_PFNMAP VMAs are
ignored, as pagemap cannot see them; if they are the only owners, the class is `PAGEMAP_INVISIBLE`
(plugin-only). Before comparing anything, the comparison harness had to reproduce the study's own
per-class counts exactly (check V0).

### 1.2 Criteria

| ID | Check | Pass if |
| --- | --- | --- |
| VS | the AArch64 stacker builds the kernel layer; `init_task` verifies; the process list has the target PID with the expected name | all three |
| V0 | harness reproduces the study's own per-class counts for the target | exact equality; on mismatch, stop (the harness is wrong, not the plugin) |
| V1a | `TARGET_CUDA_HOST` PFNs stable in both snapshots recovered as `TARGET_CUDA_HOST` | recall ≥ 0.99 and precision ≥ 0.99 on the test-buffer and GPU-workload images (pinned buffers cannot move, so a miss is a bug) |
| V1b | `TARGET_DRIVER` | recall ≥ 0.95 |
| V1c | stable agreement over all ground-truth rows except `UNSTABLE` | reported, no threshold (heap and other processes move during the capture) |
| V2 | target virtual pages present with the same PFN in both snapshots: same PFN in the page-table walk | ≥ 0.98 overall; ≥ 0.99 for `TARGET_CUDA_HOST` |
| V3 | target VMAs of `/proc/<pid>/maps` against `gpubuffers --all-vmas` | ≥ 0.99 with the same range, and of those with the same class; the same number of `/dmabuf` VMAs |
| V4 | test-buffer images: dump of the `CUDA_HOST` VMA | 118,518 byte-exact pages, every page index present, 0 mismatches against the known fill pattern |
| V5 | plugin-only pages (VM_PFNMAP) | descriptive |

A run that fails VS is recorded as not evaluable, never as a classifier failure.

**Why agreement cannot be 1.0 everywhere.** (1) The snapshots bracket the image; they are not
simultaneous with it. Pages that changed owner inside the bracket are `UNSTABLE`. (2) The image
itself is not atomic: a page table and the pages it maps were read at different moments. (3) Other
processes' pages exist only in the after snapshot, so their activity during the capture shows up
as `OTHER_PROCESS` ↔ `UNMAPPED` disagreement. (4) VM_PFNMAP mappings are invisible to
pagemap. (5) GPU memory that is never CPU-mapped is in no page table on either side.
(6) kpageflags sub-states (buddy, slab, nvmap pool) are not compared.

### 1.3 Results

| ID | test-buffer dev | GPU-workload dev | CPU-workload dev | test-buffer hold-out | GPU-workload hold-out | CPU-workload hold-out |
| --- | --- | --- | --- | --- | --- | --- |
| VS | **PASS** | **PASS** | **PASS** | **PASS** | **PASS** | **PASS** |
| V0 | MATCH | MATCH | MATCH | MATCH | MATCH | MATCH |
| V1a R / P (pages) | **PASS** 1.0 / 1.0 (118,518) | **PASS** 1.0 / 1.0 (119,670) | n/a (no pinned buffer) | **PASS** 1.0 / 1.0 (118,518) | **PASS** 1.0 / 1.0 (119,652) | n/a |
| V1b R (pages) | **PASS** 1.0 (3,030) | **PASS** 1.0 (3,046) | **PASS** 1.0 (1,461) | **PASS** 1.0 (3,030) | **PASS** 1.0 (3,046) | **PASS** 1.0 (1,461) |
| V1c | 0.995027 | 0.993517 | 0.997953 | 0.997451 | 0.996255 | 0.988694 |
| V2 | **PASS** 1.0 (122,468) | **PASS** 1.0 (185,962) | **PASS** 1.0 (213,954) | **PASS** 1.0 (122,489) | **PASS** 1.0 (184,871) | **PASS** 1.0 (205,764) |
| V3 | **PASS** 158/158; dmabuf 59 = 59 | **PASS** 288/288; 60 = 60 | **PASS** 223/223; 0 = 0 | **PASS** 158/158; 59 = 59 | **PASS** 290/290; 60 = 60 | **PASS** 222/222; 0 = 0 |
| V4 | **PASS** 118,518 exact, 0 mismatches | n/a | n/a | **PASS** 118,518 exact, 0 mismatches | n/a | n/a |
| V5 | 1 `PAGEMAP_INVISIBLE`, 1 `OUTSIDE_IMAGE` | same | same | same | same | same |

**No hold-out failure.** Every thresholded criterion passes on every image where it applies. V1a
and V2 are 1.0 not because of a tolerance: on all six images every stable target page was found
at the same virtual address with the same PFN. `TARGET_FILE_MATCH` (model file pages, CPU-workload
images): 83,206 pages, recall and precision 1.0 on both.

Per-class recall / precision (stable rows):

| Class | test-buffer dev | GPU dev | CPU dev | test-buffer hold-out | GPU hold-out | CPU hold-out |
| --- | --- | --- | --- | --- | --- | --- |
| `TARGET_CUDA_HOST` | 1.0 / 1.0 | 1.0 / 1.0 | – | 1.0 / 1.0 | 1.0 / 1.0 | – |
| `TARGET_DRIVER` | 1.0 / 1.0 | 1.0 / 1.0 | 1.0 / 1.0 | 1.0 / 1.0 | 1.0 / 1.0 | 1.0 / 1.0 |
| `TARGET_ANON` | 1.0 / 1.0 | 1.0 / 1.0 | 1.0 / 1.0 | 1.0 / 1.0 | 1.0 / 1.0 | 1.0 / 1.0 |
| `TARGET_FILE_MATCH` | – | – | 1.0 / 1.0 | – | – | 1.0 / 1.0 |
| `TARGET_OTHER_MAPPING` | 1.0 / 1.0 | 1.0 / 1.0 | 1.0 / 1.0 | 1.0 / 1.0 | 1.0 / 1.0 | 1.0 / 1.0 |
| `OTHER_PROCESS` | 0.9725 / 0.9873 | 0.9620 / 0.9837 | 0.9944 / 0.9888 | 0.9901 / 0.9891 | 0.9808 / 0.9881 | **0.9259** / 0.9822 |
| `UNMAPPED` | 0.9981 / 0.9958 | 0.9975 / 0.9942 | 0.9982 / 0.9991 | 0.9984 / 0.9985 | 0.9982 / 0.9970 | 0.9973 / 0.9881 |

Apart from two pages (one `PAGEMAP_INVISIBLE`, one `OUTSIDE_IMAGE`), the only disagreements are
between `OTHER_PROCESS` and `UNMAPPED`, in both directions
(limit 3 above). The target classes, bracketed by both snapshots, have no disagreement at all.
The lowest value, `OTHER_PROCESS` recall 0.926 on the CPU-workload hold-out image, has no
threshold and is reported rather than averaged away: of the 18,092 pages that the ground truth has
mapped by another process and the plugin has unmapped, 17,516 belong to one long-running system
daemon, present in both sources with the same 28 VMAs. The image's page tables give it 31,003
present pages, the all-process snapshot taken after the image 44,635: the process grew by about
13,600 pages between the capture of its page tables and the snapshot.

Confusion matrix of the GPU-workload development image (rows: ground truth; columns: plugin;
only non-zero cells). The other images have the same
structure.

| GT \ plugin | CUDA_HOST | DRIVER | ANON | OTHER_MAPPING | OTHER_PROCESS | UNMAPPED | PAGEMAP_INVISIBLE | OUTSIDE_IMAGE |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `TARGET_CUDA_HOST` | 119,670 | | | | | | | |
| `TARGET_DRIVER` | | 3,046 | | | | | | |
| `TARGET_ANON` | | | 39,921 | | | | | |
| `TARGET_OTHER_MAPPING` | | | | 28,956 | | | | |
| `OTHER_PROCESS` | | | | | 225,649 | 8,921 | | |
| `UNMAPPED` | | | | | 3,749 | 1,524,738 | 1 | 1 |
| `UNSTABLE` (not scored) | | | 12,800 | | 634 | 10,939 | | |

### 1.4 GPU buffers (`jetson.gpubuffers --pid <target>`)

| Image | `CUDA_HOST` VMAs | present pages / VMA pages | `DMABUF_SMALL` present | `DRIVER_DEVICE` present (pagemap-visible) |
| --- | --- | --- | --- | --- |
| test-buffer dev / hold-out | 1 | 118,518 / 118,518 (1.0) | 811 | 2,219 |
| GPU-workload dev | 2 | 119,670 / 128,123 (0.934) | 811 | 2,235 |
| GPU-workload hold-out | 2 | 119,652 / 128,123 (0.934) | 811 | 2,235 |
| CPU-workload dev / hold-out | 0 | – | – | 1,461 |

The pagemap-visible `DRIVER_DEVICE` VMAs are the CUDA driver library's file mappings, which the
path rule classes as driver (`nvgpu` appears in the library's directory); their pages and the
small dma-bufs make up the `TARGET_DRIVER` count (2,219 + 811 = 3,030 on the test-buffer image).

V5: each target has exactly two VM_PFNMAP VMAs, the same two that the device's
`/proc/<pid>/smaps` lists with the `pf` flag: the nvgpu control-device node (its one present page
is MMIO outside the image, the single `OUTSIDE_IMAGE` page) and `[vvar]` (one present page in the
image, mapped only through VM_PFNMAP, the single `PAGEMAP_INVISIBLE` page). The plan expected an
nvgpu `pf` VMA of 8.6–9.3 MiB; none exists on these images (descriptive expectation, recorded as
not observed).

### 1.5 Bugs found on the development images

Three bugs were found on 2026-10-06 and fixed before the final development runs; no criterion was
changed.

1. **Owner cap hid the target** (`jetson.pageowner`). At most 64 owners were kept per PFN; a
   shared-library page has about 100 owners, so the target was often dropped
   (`TARGET_OTHER_MAPPING` recall 0.512 on the test-buffer image before the fix). Owners of the
   target are now always kept.
2. **The standard VMA iterator drops VMAs.** `mm_struct.get_vma_iter()` filters with
   `vm_area_struct.is_valid()`, which (a) rejects a file VMA mapped past the file's end (legal;
   one target VMA on the GPU-workload image, V3 287/288 before the fix) and (b) raises when the
   inode does not validate, which hid all 193 VMAs of one process. The jetson plugins now use an
   unfiltered iterator with a geometry check.
3. **Harness parsing** (deviation recorded at the time): `vol -r csv` prints an empty path as
   `-`; the harness treated only `N/A` as empty. Not a change of criterion.

Because these fixes were found on the development images, the development results are not an
independent test; the hold-out is.

---

## 2. Regression from the internal 1.x baseline to 2.0.0

The internal 1.x baseline is the code validated in section 1. 2.0.0 removed the study-specific
names and moved the workload-specific rules (model-file pattern, process roles, pinned-buffer
threshold) into TOML rule sets ([presets.md](presets.md)). This must not change any result. Plan
pre-specified on 2026-10-12, before any 2.0.0 code was run on an image; results 2026-10-13.

### 2.1 Rename table

The only differences allowed between 1.x and 2.0.0 output are these renames, applied to the 1.x
side before comparing. This is the only place where the study-specific 1.x names appear.

| Where | 1.x | 2.0.0 |
| --- | --- | --- |
| target owner class | `LLAMA_CUDA_HOST` | `TARGET_CUDA_HOST` |
| target owner class | `LLAMA_DRIVER_UNASSIGNED` | `TARGET_DRIVER` |
| target owner class | `LLAMA_ANON_HEAP` | `TARGET_ANON` |
| target owner class | `LLAMA_FILE_GGUF` | `TARGET_FILE_MATCH` |
| target owner class | `LLAMA_OTHER_MAPPING` | `TARGET_OTHER_MAPPING` |
| target owner class (reserved; never assigned) | `LLAMA_CUDA0_CPU_VISIBLE` | `TARGET_GPU_CPU_VISIBLE` |
| page with no user mapping, in plugin output | `NOT_IN_ANY_PAGEMAP` | `UNMAPPED` |
| VMA kind | `FILE_GGUF` | `FILE_MATCH` |

The study-specific class column and CSV field were renamed the same way: the column is now
`Owner class` (pageowner, gpubuffers and the 2.0.0 text search), the 2.0.0 process listing's column
`FILE_MATCH pages`, and the
`pageowner.pfn.csv` field `owner_class`.

### 2.2 Criteria (2.0.0 with `--preset ai-inference`, per image)

| ID | Output | Pass if |
| --- | --- | --- |
| R1 | `jetson.pageowner --output-csv --target-pid`: `pageowner.pfn.csv` | identical line by line after the renames |
| R2 | same run, summary table | identical rows |
| R3 | `jetson.gpubuffers --all-vmas --pid` and `jetson.gpubuffers --pid` | identical rows |
| R4 | 2.0.0 process listing with roles, all processes (plugin not part of release 3.0) | identical rows (roles unchanged) |
| R5 | test-buffer images: `jetson.gpubuffers --pid --min-size 16777216 --dump` | CSV identical; every dump file has the 1.x SHA-256; the V4 check gives the 1.x numbers |
| R6 | the section 1 harness on the 2.0.0 CSV | every key and number of the 1.x report equal |
| R7 | test-buffer development image: 2.0.0 text search with a public test string (plugin not part of release 3.0) | identical rows |

### 2.3 Results: PASS on all six images

| Image | R1 lines equal | R2 | R3 all-VMAs; default | R4 | R5 | R6 | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| test-buffer (dev) | 554,088 / 554,088 | 12 / 12 | 160 / 160; 67 / 67 | 125 / 125 | 4 / 4; 2 / 2 dumps identical (573,014,016 B); V4 equal | equal | **PASS** |
| GPU-workload (dev) | 626,324 / 626,324 | 12 / 12 | 290 / 290; 68 / 68 | 125 / 125 | n/a | equal | **PASS** |
| CPU-workload (dev) | 652,099 / 652,099 | 12 / 12 | 225 / 225; 8 / 8 | 125 / 125 | n/a | equal | **PASS** |
| test-buffer (hold-out) | 557,641 / 557,641 | 12 / 12 | 160 / 160; 67 / 67 | 125 / 125 | 4 / 4; 2 / 2 identical; V4 equal | equal | **PASS** |
| GPU-workload (hold-out) | 631,340 / 631,340 | 12 / 12 | 292 / 292; 68 / 68 | 125 / 125 | n/a | equal | **PASS** |
| CPU-workload (hold-out) | 648,006 / 648,006 | 12 / 12 | 224 / 224; 8 / 8 | 126 / 126 | n/a | equal | **PASS** |

Line counts include headers. R7: 21 / 21 lines equal after the renames (16 hits on unmapped pages
renamed to `UNMAPPED`): **PASS**.

### 2.4 What changes with the default `generic` preset (descriptive)

| Image | `pageowner.pfn.csv` rows changed | Summary | Target VMAs changed |
| --- | --- | --- | --- |
| test-buffer, GPU-workload (dev and hold-out) | 0 | unchanged | 0 |
| CPU-workload (dev and hold-out) | 83,206 rows `FILE_MATCH` / `TARGET_FILE_MATCH` → `FILE` / `TARGET_OTHER_MAPPING`; no other column differs | `TARGET_FILE_MATCH` 83,206 → 0 | 1 (the model file) |

With no file pattern the model-file pages are ordinary file pages; every other class, kind and
count is unchanged. Against the ground truth the CPU-workload images then show `TARGET_FILE_MATCH`
recall 0 and stable agreement 0.9557 / 0.9463 instead of 0.9980 / 0.9887. **The validated numbers
hold for `--preset ai-inference`; with `generic`, name model files with `--rules`.**

Process roles with `generic` (121 processes on the GPU-workload development image; the R4 counts
above are output lines including headers): 41–42 processes become `SYSTEM`, 46 `DESKTOP`, 3 more
`REMOTE_ACCESS` (a VPN daemon and two keyboard-and-mouse sharing processes), 1 `ACQUISITION`
(the LEMON acquisition process), 1 `CAMERA_VIDEO` (the Argus camera daemon); `LLM_RUNTIME` becomes
`INFERENCE_SERVER`; the test program has no role (it is study-specific). 21–22 processes per image
keep no role, against 113–114 with `ai-inference`.

Run time and memory are unchanged by the rule sets (for example `jetson.pageowner --output-csv`
45–60 s and 1.20–1.23 GB, the 2.0.0 process listing 41–46 s warm).

---

## 3. Kernel integrity suite

`jetson.syscalls`, `jetson.modules`, `jetson.bpf` and `jetson.integrity` are the
AArch64 counterpart of Volatility's `linux.malware.*` checks. The plan (status rules, expected INFO
items, positive controls and criteria) was pre-specified on 2026-10-12, before any of the five
plugins of the 2.x suite (these four and a stand-alone kernel-stack unwinder, which in release 3.0
is only the `kernel_stacks` check of `jetson.integrity`) was run on an image; the positive-control method was amended on 2026-10-13, also before any
run (byte overlay instead of patched image copies; same controls and criteria). The status rules are
in [plugins.md](plugins.md#kernel-integrity-jetsonsyscalls-modules-bpf-integrity).

### 3.1 False-alarm test (criterion N1: no ALERT on each of the six images)

A false-alarm test runs the checks on images with no known tampering and expects no ALERT.
Development images first; then the code was frozen and the hold-out images were run once. A
result without ALERT means that no checked pointer or list was flagged; it does not prove the
absence of tampering.
`jetson.integrity --details`, counts OK / INFO / ALERT:

| Check | test-buffer dev | GPU dev | CPU dev | test-buffer hold-out | GPU hold-out | CPU hold-out |
| --- | --- | --- | --- | --- | --- | --- |
| syscalls.native (462) | 315 / 147 / 0 | 315 / 147 / 0 | 315 / 147 / 0 | 315 / 147 / 0 | 315 / 147 / 0 | 315 / 147 / 0 |
| syscalls.compat (462) | 409 / 53 / 0 | 409 / 53 / 0 | 409 / 53 / 0 | 409 / 53 / 0 | 409 / 53 / 0 | 409 / 53 / 0 |
| modules | 150 / 0 / 0 | 150 / 0 / 0 | 150 / 0 / 0 | 150 / 0 / 0 | 150 / 0 / 0 | 150 / 0 / 0 |
| bpf | 3 / 20 / 0 | 3 / 20 / 0 | 3 / 20 / 0 | 3 / 20 / 0 | 3 / 20 / 0 | 3 / 21 / 0 |
| netfilter | 32 / 0 / 0 | 32 / 0 / 0 | 32 / 0 / 0 | 32 / 0 / 0 | 32 / 0 / 0 | 32 / 0 / 0 |
| tracepoints, keyboard_notifiers | 0 attached | 0 | 0 | 0 | 0 | 0 |
| tty (unique slots) | 156 / 0 / 0 | 156 / 0 / 0 | 156 / 0 / 0 | 156 / 0 / 0 | 156 / 0 / 0 | 156 / 0 / 0 |
| procnet_seq_ops (unique slots) | 162 / 0 / 0 | 162 / 0 / 0 | 162 / 0 / 0 | 162 / 0 / 0 | 162 / 0 / 0 | 162 / 0 / 0 |
| ftrace, kprobes | INFO not compiled in | same | same | same | same | same |
| kernel_stacks (tasks) | 567 / 6 / 0 | 578 / 10 / 0 | 573 / 9 / 0 | 562 / 11 / 0 | 575 / 11 / 0 | 583 / 7 / 0 |
| **ALERT total** | **0** | **0** | **0** | **0** | **0** | **0** |

Every INFO item belongs to a category listed in the plan before any run:

* syscalls: `__arm64_sys_ni_syscall` entries (147 native, 53 compat), identical on all images;
* bpf: 17 systemd cgroup programs (18 on one image), all `BENIGN` and owned by PID 1; 3
  `ACQUISITION_ARTEFACT` items, the LEMON `read_kernel_mem` KPROBE and XDP programs and the uprobe
  perf event that carries the KPROBE program, owned by the acquisition process;
* ftrace and kprobes: not compiled in (read from the image's own kernel config);
* kernel_stacks: tasks on a CPU at capture (2–5 per image) and inconsistent chains (4–9 per
  image), expected from a non-atomic capture of running threads.

Descriptive: 150 modules agree in all four views on every image and all have a GNU Build-ID; with
strict admission the module scan finds no record outside the list (with `--loose-scan`, 43–63
stale records per image, all INFO); all 32 netfilter hooks are in the initial namespace and in
modules; 98–99 % of tasks have a consistent kernel chain, and every return address in those chains
lies in known code.

### 3.2 Development changes (dated, before the freeze)

1. The `/proc/net` walker used the names of anonymous unions that the ISF flattens; the first run
   stopped with an error before that check. Fixed; all development images re-run.
2. **Module scan admission tightened.** The first run admitted any module-window qword that points
   back at itself (the standard-style test): 51 records, all INFO, 50 of them not module structures.
   Admission now also requires the kobject's kset to be `module_kset`, a field a hidden module
   keeps; `--loose-scan` restores the old test. No criterion changed.
3. Module code addresses are named only inside a symbol's size (these modules keep only global
   symbols, so "nearest preceding symbol" named static netfilter hooks wrongly). Display only.
4. Test tooling only: the overlay layer first wrapped the LiME layer and used 5.7 GB during the
   banner scan; it now copies the LiME segment table and peaks at 0.75 GB. Output unchanged.

The plugin code is unchanged between the development runs and the freeze.

### 3.3 Synthetic positive controls (P0–P5)

**These controls are synthetic.** Each control raised an ALERT on exactly the changed item, and no
other item raised an ALERT (listed side effects: P3 and P5 below). They show that the detection
logic reports a changed pointer or list; they are not evidence that a real implant would be
detected. The controls were defined by the author of the rules they test, on one image, and no
evasion technique was tried. A real rootkit can also hide from the views used here, patch code
(inline hooks, which the suite does not hash), restore pointers after use, or tamper with the
structures these checks read.

Method: `tools/integrity_controls.py` inserts a byte-overlay layer between the LiME layer and the
AArch64 layer. It passes every read through unchanged except at a few physical ranges, where it
returns substituted bytes. The image file is opened read-only and never copied or modified (its
SHA-256 was the same before and after the controls). The physical address of each item is found
through the AArch64 layer; before each run the harness checks that the old bytes at each range are
the recorded ones. Comparison: `jetson.integrity --all-items` (every item of every check) against
P0. All controls on the GPU-workload development image.

| Control | Substitution | Result | New ALERT items | Other changes | Criterion |
| --- | --- | --- | --- | --- | --- |
| P0 | none | output byte-identical to the plain run (the overlay is transparent) | 0 | none | pass |
| P1 | native syscall 61 (`getdents64`) → start of the `nvgpu` module text (8 B) | `syscalls.native` entry 61 ALERT "in module text (nvgpu)" | 1 | none | pass |
| P2 | compat syscall 217 (`getdents64`) → `init_task` (8 B) | `syscalls.compat` entry 217 ALERT "outside kernel text" | 1 | none | pass |
| P3 | module `at24` unlinked from the module list (2 × 8 B, one tamper) | `at24` ALERT "possibly hidden: in sysfs, mod_tree, scan; not in list" | 1 | the module's row moves from four views to three | pass |
| P4 | `write` of the `tty_operations` structure of one serial driver → `init_task` (8 B) | `tty` ALERT on that one slot (structure shared by 14 drivers, one unique slot) | 1 | none | pass |
| P5 | name of the LEMON KPROBE eBPF program → `synthetic_prog` (16 B) | program ALERT "matches no allow-list rule"; its perf event ALERT "carries program synthetic_prog" | 2 rows, 1 program object | the perf link's display name follows (still OK) | pass (criterion counts program objects) |

P3's module was chosen before patching as the smallest listed module that no other check
references.

**Running the controls on your own image.** The manifest holds kernel addresses and the original
bytes: keep it under the git-ignored `work/`.

```sh
python tools/integrity_controls.py define --image <image.lime> --p3-module <module> \
    --manifest work/controls/manifest.json --cache-path work/volcache
vol -r csv -s symbols -p plugins -f <image.lime> jetson.integrity --all-items > work/controls/plain.csv
python tools/integrity_controls.py run --manifest work/controls/manifest.json --control P1 -- \
    -r csv -s symbols -p plugins -f <image.lime> jetson.integrity --all-items > work/controls/p1.csv
python tools/integrity_controls.py compare --baseline work/controls/plain.csv --control P1=work/controls/p1.csv
```

`define` builds the six controls of the table and has prerequisites; check them first (for
example with `jetson.modules`, `jetson.bpf` and `jetson.integrity --all-items`):

* P1: the `nvgpu` module in the module list;
* P3: the module named with `--p3-module` (required) in the module list; pick one that no other
  check references;
* P4: a tty driver whose `tty_operations` structure lies in the kernel image and has a `write`
  pointer;
* P5: the LEMON acquisition tool's `read_kernel_mem` program of type KPROBE (present only in images
  taken with LEMON).

If one of these is missing, `define` stops with an uncaught Python error (`StopIteration` for P1,
P3 and P5; a `TypeError` for P4) and writes no manifest. Run it with the venv's Python, one
Volatility process at a time.

### 3.4 Run times (8 GiB image in the page cache)

`jetson.integrity` 11.5–14.7 s and 0.75 GB peak RSS; `jetson.syscalls` 8.7–10.3 s;
`jetson.modules --build-id` 6.6–8.3 s; `jetson.bpf` 6.8–7.9 s; the stand-alone 2.x kernel-stack unwinder
9.7–10.4 s.
About 5 s of each run is stacking and ISF loading.

### 3.5 Limits

* Synthetic controls are not implants (see above). Kernel and module code bytes are not compared
  with `vmlinux`/`.ko`; only pointers into code are classified.
* System-call table sizes and the kernel stack size come from a kernel-version table (6.8 only).
* Running tasks and smeared chains are INFO, never ALERT: an implant whose frames are only on a
  running CPU's stack is not judged.
* The eBPF allow-list matches by name and type; a program that reuses an allow-listed name and type
  is INFO. Tags and owners are reported for the analyst.
* The ftrace and kprobe walkers are implemented but untested (both compiled out of this kernel).
* The readers in `kcheck/kernel.py` are exercised only by the image runs; the unit tests cover the
  rules, the unwinder, the ELF helpers and the overlay.

---

## 4. File recovery from memory

Plan pre-specified on 2026-10-12, before the new code was run on an image. Results 2026-10-13 on
the three development images; then the code was frozen and the hold-out images were run with the
same criteria.

**Reference data.** Regular files of eight NVIDIA L4T R39.2.1 arm64 packages
(`nvidia-l4t-kernel`, `-kernel-headers`, `-kernel-oot-modules`, `-kernel-oot-headers`,
`-kernel-nvgpu`, `-core`, `-cuda`, `-3d-core`; 20,072 files), each `.deb` verified against the
signed `Packages` index of `repo.download.nvidia.com/jetson/som`. An image file matches a reference
file when the paths are equal after removing a leading `/usr` (merged `/usr`); it is in scope when
the image inode is a regular file of the same size (a size difference excludes it as "version
differs").

| ID | Criterion |
| --- | --- |
| FR-0 | the `struct page` base (`vmemmap`) from the kernel's VMCOREINFO equals the one derived from `memstart_addr`, `VA_BITS` and `sizeof(struct page)` |
| FR-1 | for every present page of every file-backed VMA of the target, the struct page at `vmemmap + PFN × 64` points back to the VMA's file (`mapping`) and offset (`index`): ≥ 1,000 pages scored, agreement ≥ 0.999 (copy-on-write anonymous pages counted, not scored) |
| FR-2 | every up-to-date page-cache page of an in-scope file is byte-identical to the reference bytes: 0 mismatches |
| FR-2s | standard `linux.pagecache.InodePages --find <nvmap.ko> --dump` (with the AArch64 fix) equals the reference on every cached page |
| FR-3 | development images (descriptive on the hold-out images): every file of the study's reference hash list (the inference software, its libraries, the model file, the study's tools and the test program: 14 distinct files) that is fully cached hashes equal (SHA-256 of the recovered file) |
| FR-4 | listings and standard `RecoverFs`: descriptive |

### 4.1 Results

| ID | test-buffer dev | GPU dev | CPU dev | test-buffer hold-out | GPU hold-out | CPU hold-out |
| --- | --- | --- | --- | --- | --- | --- |
| FR-0 | **PASS** `0xfffffbfffe000000` both | **PASS** | **PASS** | **PASS** | **PASS** | **PASS** |
| FR-1 | **PASS** 2,626/2,626 (356 CoW) | **PASS** 28,236/28,236 (2,954 CoW) | **PASS** 110,601/110,601 (2,954 CoW) | **PASS** 2,628/2,628 | **PASS** 28,217/28,217 | **PASS** 110,598/110,598 |
| FR-2 pages compared = identical | **PASS** 27,071 | **PASS** 30,774 | **PASS** 30,774 | **PASS** 27,071 | **PASS** 30,774 | **PASS** 30,774 |
| FR-2s | **PASS** 85/85 pages, dump size = file size | **PASS** | **PASS** | – (development only) | – | – |
| FR-3 | **PASS** 14/14 | **PASS** 14/14 | **PASS** 14/14 | 14/14 | 14/14 | 14/14 |

0 mismatched, 0 not up to date and 0 outside-the-image pages on every image. 201 reference files
were in scope, all with cached pages; 12 were excluded as "version differs", all `modules.*` index
files that `depmod` regenerates on the device. 183 in-scope files were fully cached.

**What this covers.** Only pages of packaged files can be checked this way. On the test-buffer
development image, 27,071 of the 368,187 recovered pages (about 7 %) were compared with package
bytes (the other images have no recovered-page total); the remaining recovered pages are not
independently verified.

| Package | Files | File pages | Pages compared = identical (test-buffer / GPU / CPU, development) |
| --- | --- | --- | --- |
| nvidia-l4t-kernel (in-tree modules) | 107 | 2,820 | 2,820 / 2,820 / 2,820 |
| nvidia-l4t-kernel-oot-modules | 51 | 2,841 | 2,841 / 2,841 / 2,841 |
| nvidia-l4t-kernel-nvgpu | 4 | 3,279 | 3,279 / 3,279 / 3,279 |
| nvidia-l4t-core | 20 | 916 | 824 / 824 / 824 |
| nvidia-l4t-cuda | 2 | 73 | 73 / 73 / 73 |
| nvidia-l4t-3d-core | 17 | 88,401 | 17,234 / 20,937 / 20,937 |
| **total** | 201 | 98,330 | **27,071 / 30,774 / 30,774** |

### 4.2 Listings (FR-4, descriptive, development images)

| | test-buffer | GPU-workload | CPU-workload |
| --- | --- | --- | --- |
| `jetson.files --source open`: regular files open or mapped | 778 | 792 | 793 |
| of which deleted-but-open (all tmpfs: 12 memfd, 1 SysV shm) | 13 | 13 | 13 |
| cached pages of open files / fully cached files | 143,647 / 626 | 183,460 / 635 | 302,467 / 637 |
| `--source both --tmpfs-only`: tmpfs files / with cached pages | 1,474 / 735 | 1,476 / 735 | 1,266 / 735 |
| standard `RecoverFs --tmpfs-only`: dirs / files / symlinks | 537 / 1,461 / 615 | 539 / 1,463 / 616 | 524 / 1,253 / 615 |

The `--source open` rows above were measured before release 3.0.1, when `jetson.files` missed files
held only by a descriptor. On the GPU-workload image, 3.0.1 lists 841 regular files open or mapped
(14 deleted-but-open), with 183,746 cached pages and 651 fully cached files. The test-buffer and
CPU-workload images were not re-measured.

Standard `RecoverFs --tmpfs-only` and `jetson.files` agree (770 vs 762 cached tmpfs pages on the
GPU-workload image; the 8 pages are files `jetson.files` lists under `open` first). A full
streaming recovery of every cached file of the test-buffer image wrote 5,614 files (368,187
pages, 1.51 GB) in 1 min 39 s at 0.75 GB peak RSS. The plan's full standard `RecoverFs` run (all file
systems) was **not run**, because standard `RecoverFs` builds its whole archive in memory; the
streaming run is a descriptive replacement, not the same check.

### 4.3 Bug found during development

A draft `jetson.files` run reached about 14 GB RSS: standard `qstr.name_as_str()` reads `d_name.len +
1` bytes, and one stale `struct file` had a garbage name length. Names are now bounded to NAME_MAX
(in `jetson.files` and, through `linux_compat`, in the standard helper), the path walk has a step
limit and cycle check, and file/inode/`address_space` references that do not point at each other
are rejected (42 on the GPU-workload image). Afterwards every run stayed at 0.53–0.75 GB.

### 4.4 Limits

* Large folios are handled but none occurred on these images; shadow-entry counting is
  unit-tested only (0 seen).
* A cached page's struct page and contents are read at different moments; files written during
  acquisition can differ. Pages not in the page cache are holes (zeros); `files.pages.csv` says
  which pages are real.

---

## 5. Module extraction

Standard `linux.module_extract.ModuleExtract` (with the AArch64 fix in `linux_compat`) for every loaded
module, compared with the packaged `.ko` files (section 4's packages), development images, then
hold-out:

| ID | Criterion | Result (six images) |
| --- | --- | --- |
| MX-1 | ELF header `e_machine` = 0xB7 (EM_AARCH64), ELF64, little-endian | **PASS** (nvmap, nvgpu, and all 149 modules with a packaged `.ko`) |
| MX-2 | `.note.gnu.build-id` equal to the packaged module's | **PASS** 149/149 |
| MX-3 | every section present in both files has the same `sh_size` | **FAIL** on every image |
| MX-4 | descriptive: identical-byte fraction of `.text` | development images: nvmap 0.897–0.917, nvgpu 0.870–0.873 |

**MX-3 fails on all six images, because the kernel does not keep section sizes.** The kernel records
section addresses only: `kernel/module/main.c` lays out allocated sections with alignment, and
`/sys/module/*/sections` holds addresses only. The standard extractor therefore sizes each section as
"next section address − address". Allocated sections come out equal or larger: alignment padding (+1
to +32 B), the last section of a region extended to the next region, and AArch64 sections sized at
load time (`.plt`, `.init.plt`, `.text.ftrace_trampoline`, 1-byte placeholders in the `.ko`).
`.symtab`, `.strtab` and `.shstrtab` are rebuilt by the extractor. Of 35 (nvmap) and 32 (nvgpu)
common sections, 16 and 15 have equal sizes. A descriptive check was added after seeing the data and
is labelled as post-hoc: "no allocated PROGBITS/NOBITS section is smaller than in the package" holds
for 149/149 modules on all six images. MX-3 stays FAIL; the `.text` byte differences are relocations
applied at load time. Standard module extraction is therefore **partly validated**: identity is shown
by the Build-ID, but the file is loaded code with reconstructed section sizes, not the original
`.ko`.

150 modules were loaded; 149 have a packaged `.ko` (`tegra_dce` has none in these packages).
An extracted module is the loaded code with relocations applied and reconstructed section sizes,
not the original `.ko`; init sections are freed after load. `jetson.modules --dump` uses the same
extractor.

---

## 6. dma-buf inventory

`jetson.dmabufs` walks the kernel's own dma-buf list (the list behind
`/sys/kernel/debug/dma_buf/bufinfo`). Plan pre-specified on 2026-10-12, before the plugin was run
on an image. The criteria test list consistency; who holds a buffer inside the kernel is not
checked.

| ID | Criterion |
| --- | --- |
| DB-1 | the walk returns to the list head; ≥ 0.99 of entries have a size > 0 and a multiple of 4096, and a file whose `private_data` points back to the buffer |
| DB-2a | every VMA that `jetson.gpubuffers` (validated, section 1) classes as a dma-buf maps exactly one inventory buffer: 100 % |
| DB-2b | each `CUDA_HOST` VMA's buffer is at least as large as the VMA: 100 % |
| DB-2c | when the buffer's pages are known (nvmap page array), the PFNs present in the `CUDA_HOST` VMA are a subset of the buffer's pages: 100 % |
| DB-2d | test-buffer images: an nvmap buffer of exactly 485,449,728 B is mapped by the target |
| DB-3 | the target's VMAs that map an inventory buffer = the `/dmabuf:` lines of the target's `/proc/<pid>/maps` taken on the device |
| DB-4 | descriptive |

| ID | test-buffer dev | GPU dev | CPU dev | test-buffer hold-out | GPU hold-out | CPU hold-out |
| --- | --- | --- | --- | --- | --- | --- |
| DB-1 | **PASS** 240/240 | **PASS** 241/241 | **PASS** 68/68 | **PASS** 244/244 | **PASS** 245/245 | **PASS** 72/72 |
| DB-2a | **PASS** 92/92 | **PASS** 93/93 | **PASS** 33/33 | **PASS** 92/92 | **PASS** 93/93 | **PASS** 33/33 |
| DB-2b / DB-2c | **PASS** 1/1, 1/1 | **PASS** 2/2, 2/2 | n/a | **PASS** 1/1, 1/1 | **PASS** 2/2, 2/2 | n/a |
| DB-2d | **PASS** | – | – | **PASS** | – | – |
| DB-3 | **PASS** 59 = 59 | **PASS** 60 = 60 | **PASS** 0 = 0 | **PASS** 59 = 59 | **PASS** 60 = 60 | **PASS** 0 = 0 |

DB-2c is stronger than a size check: the nvmap handle's page array, read from kernel memory, holds
every physical page that the validated page-table walk finds in the pinned-buffer mapping. On the
GPU-workload image the smaller pinned buffer (9,604 pages) had only 1,151 pages mapped by the
process; the inventory has all 9,604, in the image.

DB-4 (development images): 240 / 241 / 68 buffers (612,622,336 / 651,964,416 / 56,586,240 B),
exporter `nvmap_dmabuf` only, every known page in the image. 150 / 150 / 37 buffers have no owning
process: no fd or VMA in any process, but a file reference count of 2 or more and an attachment to
the GPU (one also to the display), from which kernel-side holders are attributed by inference. No
process view (`jetson.gpubuffers`, `/proc/<pid>/maps`) can see them. No camera (V4L2/videobuf2),
DRM-PRIME or dma-heap exporter was present (`CONFIG_DMABUF_HEAPS` is off in this kernel; no camera
pipeline was running). `jetson.dmabufs` took 13–15 s and 0.65 GB.

**Framebuffer (standard `linux.graphics.fbdev.Fbdev`, descriptive).** One framebuffer on all three
development images: `fb0`, driver id `nvidia-drmdrmfb`, 1920×1080, 32 bpp. With Pillow installed,
the export wrote one valid PNG per image (not opened for this report; a framebuffer is screen
content and personal data). Without Pillow the standard plugin prints no rows.

**Limits.** Only the nvmap exporter occurred, so the scatter-list and VMA page sources ran on
synthetic tests only. nvmap sub-handles, IVM/peer buffers and the nvmap page pool are not decoded.
Reference counts and the owner table come from different moments of a non-atomic capture.

---

## Limits of this validation (all sections)

* One kernel build and one device; six images from three workloads. The hold-out tests
  replication (the same device, workloads and ground-truth pipeline), not generalisation to other
  devices, kernels or workloads. No capture with full GPU offload was validated.
* The validation cannot be re-run outside the lab: images, ground-truth snapshots and comparison
  harnesses are not published.
* Pre-specification rests on commit timestamps in the author's repository; no external registry,
  no blinding.
* Only recovered pages of packaged files were compared with reference bytes (about 7 % of the
  recovered pages on the test-buffer image).
* The ground truth of section 1 is a pagemap bracket around a non-atomic image; agreement 1.0 on
  target classes means plugin and pagemap agree on stable pages.
* The integrity suite was tested with synthetic controls only, on one image; no real implant was
  tested, and a clean result does not prove the absence of tampering.
* Kernel-side holders of dma-bufs that no process holds are inferred, not read.
