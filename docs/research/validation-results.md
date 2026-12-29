# Validation results: Jetson plugins against E04 ground truth

Procedure and acceptance criteria: [validation-plan.md](validation-plan.md) (fixed 2026-10-06,
before any data). Results below are the **final runs of 2026-10-12**. Earlier runs (2026-10-06)
found three bugs; they are reported in section 5 with their numbers, not hidden. No criterion was
changed. Counts only: no PFN lists, evidence paths beyond the run layout, bytes, markers, prompts
or responses. Outputs (CSVs, JSON reports, dumps) are under `work/` (git-ignored).

## 1. Inputs

| Item | Value |
| --- | --- |
| Images | E04 `evidence/formal/<RUN>/T2/<RUN>-T2.lime`, LEMON, 8,106,082,560 B, 1,979,024 pages each, read in place |
| D-1 image SHA-256 (`receiver.json`) | `7e2964b24a33e7d6443fcfcaab6817fd206e1c60f13142986d5ad71d5fcd2690` |
| B-1 image SHA-256 | `113a4a2d05f9083984c5d774933e5a8372e02361c253651bc0126a4656710b48` |
| A-1 image SHA-256 | `d3b1a5a05c8288d11339087f9f6870bd0d968d14f90fa4f4f6a564a38dfabf40` |
| Ground truth | `pm/<RUN>-P2A.pm`, `pm/<RUN>-P2B.pm`, `logical/T2.maps`, `analysis-v2/<RUN>/analysis.json` |
| Targets (P2B header) | D-1 pid 7593 `e04-hostalloc`; B-1 pid 7496 `llama-server`; A-1 pid 7477 `llama-server` |
| ISF used by the final runs | `symbols/linux/jetson-orin-6.8.12-1021-tegra-dwarf.json.xz`, SHA-256 `1d3ac4b8f630323b0f8dca9c0f153d5b6fd89abd4693a61161ebb1396585ee51` (before the symbol-type repair, see below) |
| ISF committed | same file after `tools/isf/fix_symbol_types.py`, SHA-256 `23caf6c5eadea72ce80864a1926af90fa603f7ccd77e38f1cd05c3e439a30eae`. The repair changes the types of 6 symbols that no jetson plugin reads; D-1 `jetson.pageowner --output-csv` was re-run with it and `pageowner.pfn.csv` is byte-identical |
| Code | branch `feat/jetson-orin-vol3`: `4aa632e` (ISF default and repair) and the commit that adds this file; Volatility 3 2.28.2, Python 3.14 |
| Harness | `tests/validate_pageowner.py`, `tests/validate_hostalloc_dump.py` (stdlib only) |

## 2. Pass/fail against the pre-registered criteria

| ID | Criterion | D-1 | B-1 | A-1 |
| --- | --- | --- | --- | --- |
| VS | stacker builds the layer; `init_task` verifies; target pid with P2B comm listed | **PASS** (VMCOREINFO; dtb `0x180d63000`, kaslr `0x347394b80000`, VA 48) | **PASS** (VMCOREINFO; dtb `0x1b4963000`, kaslr `0x5f5f7e980000`) | **PASS** (VMCOREINFO; dtb `0x9ae03000`, kaslr `0x3f3f5f620000`) |
| V0 | harness reproduces E04's `P2_target_owner_table` | **MATCH** | **MATCH** | **MATCH** |
| V1a | `LLAMA_CUDA_HOST` recall ≥ 0.99 and precision ≥ 0.99 | **PASS** 1.0 / 1.0 (118,518) | **PASS** 1.0 / 1.0 (119,670) | n/a (CPU run, no CUDA_Host buffer; the criterion names D-1 and B-1) |
| V1b | `LLAMA_DRIVER_UNASSIGNED` recall ≥ 0.95 | **PASS** 1.0 (3,030) | **PASS** 1.0 (3,046) | **PASS** 1.0 (1,461) |
| V1c | stable agreement, all rows except `UNSTABLE` (no threshold) | 0.995027 | 0.993517 | 0.997953 |
| V2 | target VA agreement ≥ 0.98 overall, ≥ 0.99 for `LLAMA_CUDA_HOST` | **PASS** 1.0 (122,468/122,468); CUDA_HOST 1.0 | **PASS** 1.0 (185,962/185,962); CUDA_HOST 1.0 | **PASS** 1.0 (213,954/213,954); no CUDA_HOST |
| V3 | ≥ 0.99 of `T2.maps` VMAs same range and same E04 class; same number of `/dmabuf` VMAs | **PASS** 158/158, 158 same class; dmabuf 59 = 59 | **PASS** 288/288, 288 same class; dmabuf 60 = 60 | **PASS** 223/223, 223 same class; dmabuf 0 = 0 |
| V4 | D-1 CUDA_HOST dump: 118,518 byte-exact pages, all indices, 0 tagged mismatches | **PASS** 118,518 exact, indices 0…118,517 all present, 0 tagged mismatch, 0 zero, 0 other, 1 seed | n/a | n/a |
| V5 | plugin-only pages (descriptive) | see section 3.4 | see 3.4 | see 3.4 |

Every thresholded criterion passes on every run where it applies. V1a and V2 are 1.0 not
because of tolerance: in all three runs every stable target page was found at the same virtual
address with the same PFN.

## 3. Detail per run

### 3.1 V1 confusion matrices (rows: E04 ground truth; columns: plugin)

Only non-zero cells. `NIAP` = `NOT_IN_ANY_PAGEMAP` (the plugin's `UNMAPPED`; kpageflags
sub-states collapsed). `OTHER` = `OTHER_PROCESS`. The `NIAP → NIAP` cell includes the image pages
neither side maps (`--image` option of the harness).

**D-1** (arm D, `e04-hostalloc`)

| GT \ plugin | CUDA_HOST | DRIVER_UNASSIGNED | ANON_HEAP | OTHER_MAPPING | OTHER | NIAP | PAGEMAP_INVISIBLE | OUTSIDE_IMAGE |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| LLAMA_CUDA_HOST | 118,518 | | | | | | | |
| LLAMA_DRIVER_UNASSIGNED | | 3,030 | | | | | | |
| LLAMA_ANON_HEAP | | | 155 | | | | | |
| LLAMA_OTHER_MAPPING | | | | 764 | | | | |
| OTHER_PROCESS | | | | | 238,542 | 6,738 | | |
| NOT_IN_ANY_PAGEMAP | | | | | 3,071 | 1,602,050 | 1 | 1 |
| UNSTABLE (not scored) | | | 3,584 | | 106 | 2,465 | | |

**B-1** (arm B, llama-server with CUDA_Host)

| GT \ plugin | CUDA_HOST | DRIVER_UNASSIGNED | ANON_HEAP | OTHER_MAPPING | OTHER | NIAP | PAGEMAP_INVISIBLE | OUTSIDE_IMAGE |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| LLAMA_CUDA_HOST | 119,670 | | | | | | | |
| LLAMA_DRIVER_UNASSIGNED | | 3,046 | | | | | | |
| LLAMA_ANON_HEAP | | | 39,921 | | | | | |
| LLAMA_OTHER_MAPPING | | | | 28,956 | | | | |
| OTHER_PROCESS | | | | | 225,649 | 8,921 | | |
| NOT_IN_ANY_PAGEMAP | | | | | 3,749 | 1,524,738 | 1 | 1 |
| UNSTABLE (not scored) | | | 12,800 | | 634 | 10,939 | | |

**A-1** (arm A, llama-server CPU only)

| GT \ plugin | DRIVER_UNASSIGNED | ANON_HEAP | FILE_GGUF | OTHER_MAPPING | OTHER | NIAP | PAGEMAP_INVISIBLE | OUTSIDE_IMAGE |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| LLAMA_DRIVER_UNASSIGNED | 1,461 | | | | | | | |
| LLAMA_ANON_HEAP | | 101,933 | | | | | | |
| LLAMA_FILE_GGUF | | | 83,206 | | | | | |
| LLAMA_OTHER_MAPPING | | | | 28,889 | | | | |
| OTHER_PROCESS | | | | | 236,790 | 1,344 | | |
| NOT_IN_ANY_PAGEMAP | | | | | 2,686 | 1,513,019 | 1 | 1 |
| UNSTABLE (not scored) | | 4,609 | | | 228 | 4,858 | | |

### 3.2 Per-class recall / precision (stable rows)

| Class | D-1 R / P | B-1 R / P | A-1 R / P |
| --- | --- | --- | --- |
| LLAMA_CUDA_HOST | 1.0 / 1.0 | 1.0 / 1.0 | – |
| LLAMA_DRIVER_UNASSIGNED | 1.0 / 1.0 | 1.0 / 1.0 | 1.0 / 1.0 |
| LLAMA_ANON_HEAP | 1.0 / 1.0 | 1.0 / 1.0 | 1.0 / 1.0 |
| LLAMA_FILE_GGUF | – | – | 1.0 / 1.0 |
| LLAMA_OTHER_MAPPING | 1.0 / 1.0 | 1.0 / 1.0 | 1.0 / 1.0 |
| OTHER_PROCESS | 0.9725 / 0.9873 | 0.9620 / 0.9837 | 0.9944 / 0.9888 |
| NOT_IN_ANY_PAGEMAP | 0.9981 / 0.9958 | 0.9975 / 0.9942 | 0.9982 / 0.9991 |

The only disagreements are between `OTHER_PROCESS` and `NOT_IN_ANY_PAGEMAP`, in both directions.
This is the expected limit 3 of the plan: E04's all-PID pass exists only at P2b, after the
7–12 minute image, so pages other processes freed or faulted during the image disagree. B-1, the
run with the longest bracket (11.8 min image) and an active server, has the most; A-1 (7.5 min)
the fewest. The target classes, which are bracketed by P2a and P2b, have no disagreement at all.
In the `UNSTABLE` row (pages that changed owner inside the bracket) the plugin sees the state at
the moment the page table was read, which is what limit 1 predicts.

### 3.3 GPU buffers (`jetson.gpubuffers --pid <target>`)

| Run | Kind | VMAs | VMA pages | Present pages | In image | Coverage |
| --- | --- | --- | --- | --- | --- | --- |
| D-1 | CUDA_HOST | 1 | 118,518 | **118,518** | 118,518 | 1.0 |
| D-1 | DMABUF_SMALL | 58 | 8,676 | 811 | 811 | 0.093 |
| D-1 | DRIVER_DEVICE (pagemap-visible) | 4 | 22,243 | 2,219 | 2,219 | 0.100 |
| B-1 | CUDA_HOST | 2 | 128,123 | **119,670** | 119,670 | **0.934** |
| B-1 | DMABUF_SMALL | 58 | 8,676 | 811 | 811 | 0.093 |
| B-1 | DRIVER_DEVICE (pagemap-visible) | 4 | 22,243 | 2,235 | 2,235 | 0.100 |
| A-1 | DRIVER_DEVICE (pagemap-visible) | 4 | 22,243 | 1,461 | 1,461 | 0.066 |

D-1's buffer is the expected 118,518 pages (485,449,728 B, one VMA, 2 PFN runs). B-1's two
CUDA_Host VMAs give 119,670 present pages, equal to E04's `LLAMA_CUDA_HOST` count, with coverage
119,670 / 128,123 = 0.934. The four pagemap-visible DRIVER_DEVICE VMAs are the `libcuda.so` file
mappings, which E04's path rule classes as driver (`nvgpu` appears in the library's directory);
their pages are the E04 `LLAMA_DRIVER_UNASSIGNED` pages together with the small dma-bufs
(2,219 + 811 = 3,030 in D-1; 2,235 + 811 = 3,046 in B-1).

### 3.4 V5: pages only the plugin sees

In every run each target has exactly two VM_PFNMAP VMAs, the same two that E04's own
`T2.smaps` lists with the `pf` flag: the nvgpu control-device node (4 KiB; its one present page is MMIO
outside the image → the single `OUTSIDE_IMAGE` page) and `[vvar]` (8 KiB; one present page, in the
image, mapped only through VM_PFNMAP VMAs by every process → the single `PAGEMAP_INVISIBLE` page).
`plugin_only_target_pages_by_kind`: `DRIVER_DEVICE (VM_PFNMAP)` 1, `PFNMAP_IO (VM_PFNMAP)` 1, in all
three runs. The plan expected an nvgpu `pf` VMA of 8.6–9.3 MiB; on these three runs no such VMA
exists, in the image or in E04's smaps. That expectation was descriptive and is recorded here as
not observed.

## 4. Run time and memory (lab host: WSL2, 4 cores, 7.8 GiB RAM, 4 GiB swap)

| Run | Plugin | Wall time (warm) | Max RSS |
| --- | --- | --- | --- |
| D-1 | `jetson.processes --all` | 1 min 46 s | 1.19 GB |
| D-1 | `jetson.pageowner --output-csv --target-pid` | 0 min 48 s | 1.23 GB |
| D-1 | `jetson.gpubuffers --all-vmas --pid` | 11 s | 0.75 GB |
| D-1 | `jetson.gpubuffers --dump` (2 VMAs, 546.5 MiB) | 13 s | 1.19 GB |
| B-1 | processes / pageowner / gpubuffers | 1 min 44 s / 1 min 01 s / 10 s | 1.18 / 1.20 / 0.75 GB |
| A-1 | processes / pageowner / gpubuffers | 3 min 14 s / 1 min 01 s / 10 s | 1.18 / 1.23 / 0.73 GB |

"Warm" means the image was in the page cache. Cold first runs, with a second Volatility process
reading another image at the same time, took 3 min 21 s (D-1 pageowner) to 6 min 55 s (B-1
processes) at 0.8–0.9 GB. About 1 minute of each cold run is stacking (VMCOREINFO and banner scan
of the LiME layer). All runs are far below the 20-minute limit; no optimisation was needed. The
validation harness takes 4–6 s per run.

## 5. Bugs found on the images, and the numbers before the fixes

The 2026-10-06 runs (header ISF, now `symbols-headers/`) found three bugs. All three were fixed
before the final runs; the criteria were not touched.

1. **Owner cap hid the target** (`jetson.pageowner`). The reverse map kept at most 64 owners per
   PFN. On these images a shared-library page has about 100 owners (one per process), so the
   target was often dropped. D-1 before the fix: `LLAMA_OTHER_MAPPING` recall **0.512** (391 of
   764; 373 pages reported as `OTHER_PROCESS`), V2 agreement 0.9969 with 375 target pages missing.
   This would have failed V1 for that class. Fix: owners of `keep_pids` (the target) are always
   kept (`ReverseMap(keep_pids=…)`, PageOwner API 1.1.0). The plan's limit 7 ("a handful") was
   wrong.
2. **The stock VMA iterator drops VMAs.** `mm_struct.get_vma_iter()` filters with
   `vm_area_struct.is_valid()`, which (a) rejects a file VMA whose `vm_pgoff` lies past the file's
   `i_size`, and (b) raises `AttributeError` when the inode does not validate, which aborts the
   whole VMA list. (a) dropped one genuine B-1 target VMA (a 1.27 MiB file mapping at file offset
   678,150,144 B of a 607,792,080 B file; listed by `T2.maps` and by both E04 snapshots): V3 was
   287/288 before the fix. (A-1's target also loses one VMA to the stock filter, see section 6.) (b) hid all 193 VMAs and 4,735 pages of `deskflow-core` in
   D-1; E04's all-PID pass has every one of those 4,735 pages as `OTHER_PROCESS`. D-1
   `OTHER_PROCESS` recall rose from 0.953 to 0.973. Fix: `vmainfo.iter_vmas()` uses the
   unfiltered `_do_get_vma_iter()` and a geometry-only check.
3. **Harness parsing** (deviation, recorded here). `vol -r csv` prints an anonymous VMA's empty
   path as `-`; the harness treated only `N/A` as empty and so counted 20 D-1 VMAs as class
   mismatches (V3 138/158). Fixed in `tests/validate_pageowner.py` with a test; this is a parser
   fix, not a change of criterion.

Stable agreement (V1c), first run → final: D-1 0.992437 → 0.995027 (both fixes); B-1 0.991094
→ 0.993517 (fix 2 only; fix 1 was already in). The target-class results are unchanged by the choice of ISF; only the bug
fixes moved them.

## 6. Stock `linux.*` plugins on the same images

Not ground-truth validated, except where noted: `linux.proc.Maps --pid <target>` lists 158 VMAs
on D-1 (= `T2.maps`), but 287 of 288 on B-1 (the past-EOF VMA of bug 2(a)) and 222 of 223 on A-1,
because the stock `is_valid()` filter still applies to stock plugins; the shim only stops its crash
(bug 2(b)). The full list is in
[plugins.md](plugins.md#standard-linux-plugins-on-jetson-images).

## 7. Known limits of this validation

* One kernel build and one device; three runs (one per arm A, B, D). C-1 (full GPU offload) has not
  been run.
* Ground truth is a pagemap bracket around a non-atomic image (plan, section 5). Agreement of 1.0
  on target classes means the plugin and pagemap agree on stable pages; pages that changed inside
  the bracket are not scored.
* `NOT_IN_ANY_PAGEMAP` sub-states (buddy, slab, nvmap pool) are not compared; the plugin has no
  struct-page reader.
* TextScan was not validated (needs restricted inputs; plan section 6).
* The fixes in section 5 were found on the same images that the final runs score. They are general
  bugs (a hard cap, a stock filter, a CSV token), not tuning, but the development numbers are not an
  independent hold-out. Section 8 is that hold-out (D-2, B-2, A-2, code frozen).

## 8. Hold-out validation (D-2, B-2, A-2)

Run 2026-10-12 on the second replicate of each arm, which had not been opened by this project
before. **Code frozen at tag `holdout-freeze-20261012` = commit `04aca36`**; each run logged
`HEAD=04aca36`, 0 modified tracked files, and the default ISF
(`symbols/linux/jetson-orin-6.8.12-1021-tegra-dwarf.json.xz`, SHA-256 `23caf6c5…0eae`). No file under
`plugins/`, `tests/`, `tools/` or `symbols/` was edited during the hold-out, and the thresholds are
those of validation-plan.md. Outputs: `work/holdout/<RUN>/` (git-ignored).

### 8.1 Inputs

| Run | Target (P2B header) | Image SHA-256 (copy hashed = `receiver.json` = `analysis.json`) | Image window |
| --- | --- | --- | --- |
| D-2 | pid 7450 `e04-hostalloc` | `137e3f016b6c0f0db535a83250e0aea7b6fde101a3dedca18e14061b9e23a674` | 7 min 42 s |
| B-2 | pid 7494 `llama-server` | `3c0337a59aa19244fa68d2bdc15963cd7dc78b407a9d3a49b26924d79442808f` | 7 min 14 s |
| A-2 | pid 7447 `llama-server` | `ad0cbe7bbc2641377d628cb0801126d8e377fbb98892d89ac54330879bab9b94` | 7 min 40 s |

The images were read from the archive (`<archive>/formal/<RUN>/T2/`), copied to
a local cache for speed, hashed (all three equal the recorded SHA-256), and the copies were deleted
after the runs. Page-map snapshots, `T2.maps` and `analysis.json` were read in place. D-2's
expected pinned buffer, from its `analysis.json` (`H4.pinned_pfns_P2B`), is 118,518 pages.

**Aborted attempt (recorded, not a hold-out result).** The first D-2 invocation stopped within
4 s, before Volatility read the image: the run script passed `--cache-path` to a directory it had
not created (`sqlite3.OperationalError: unable to open database file`). This is an error in the
run script under `work/`, not in the frozen code; no plugin ran. The script was corrected to create
the directory, the logs were kept (`work/holdout/D-2.attempt0-missing-cache-dir/`), and D-2 was
started again 26 s later with the same frozen code. B-2 and A-2 ran once each.

### 8.2 Pass/fail

| ID | Criterion | D-2 | B-2 | A-2 |
| --- | --- | --- | --- | --- |
| VS | layer, `init_task`, target listed | **PASS** (VMCOREINFO; dtb `0x180d73000`, kaslr `0x216182b90000`) | **PASS** (dtb `0x186303000`, kaslr `0x5f5e7e920000`) | **PASS** (dtb `0xe5ec3000`, kaslr `0x4ac9e80e0000`) |
| V0 | harness = E04 table | **MATCH** | **MATCH** | **MATCH** |
| V1a | CUDA_HOST R ≥ 0.99, P ≥ 0.99 | **PASS** 1.0 / 1.0 (118,518) | **PASS** 1.0 / 1.0 (119,652) | n/a (CPU run) |
| V1b | DRIVER_UNASSIGNED R ≥ 0.95 | **PASS** 1.0 (3,030) | **PASS** 1.0 (3,046) | **PASS** 1.0 (1,461) |
| V1c | stable agreement (no threshold) | 0.997451 | 0.996255 | 0.988694 |
| V2 | target VA ≥ 0.98; CUDA_HOST ≥ 0.99 | **PASS** 1.0 (122,489/122,489) | **PASS** 1.0 (184,871/184,871) | **PASS** 1.0 (205,764/205,764) |
| V3 | maps VMAs, same range and class ≥ 0.99; dmabuf count equal | **PASS** 158/158; 59 = 59 | **PASS** 290/290; 60 = 60 | **PASS** 222/222; 0 = 0 |
| V4 | D-2 dump byte-exact | **PASS** 118,518 exact, all indices 0…118,517, 0 tagged mismatch, 0 zero, 0 other | n/a | n/a |
| V5 | plugin-only pages (descriptive) | 1 `PAGEMAP_INVISIBLE` (`[vvar]`), 1 `OUTSIDE_IMAGE` (nvgpu control node) | same | same |

**No hold-out failure.** Every thresholded criterion passes on every run where it applies.

### 8.3 Class metrics and the one weaker row

| Class (stable rows) | D-2 R / P | B-2 R / P | A-2 R / P |
| --- | --- | --- | --- |
| LLAMA_CUDA_HOST | 1.0 / 1.0 | 1.0 / 1.0 | – |
| LLAMA_DRIVER_UNASSIGNED | 1.0 / 1.0 | 1.0 / 1.0 | 1.0 / 1.0 |
| LLAMA_ANON_HEAP | 1.0 / 1.0 (174) | 1.0 / 1.0 (43,475) | 1.0 / 1.0 (97,842) |
| LLAMA_FILE_GGUF | – | – | 1.0 / 1.0 (83,206) |
| LLAMA_OTHER_MAPPING | 1.0 / 1.0 (766) | 1.0 / 1.0 (28,937) | 1.0 / 1.0 (28,886) |
| OTHER_PROCESS | 0.9901 / 0.9891 | 0.9808 / 0.9881 | **0.9259** / 0.9822 |
| NOT_IN_ANY_PAGEMAP | 0.9984 / 0.9985 | 0.9982 / 0.9970 | 0.9973 / 0.9881 |

Off-diagonal cells (GT → plugin): D-2 OTHER→NIAP 2,387, NIAP→OTHER 2,640; B-2 4,542 and 2,804;
A-2 18,092 and 4,083. All other off-diagonal cells are 0 apart from the two V5 pages.

A-2's `OTHER_PROCESS` recall (0.926) is the lowest of the six runs. It has no threshold (V1c is
descriptive), but it is reported here rather than averaged away. Of the 18,092 pages that E04 saw
mapped by another process at P2b and the plugin saw unmapped, 17,516 are mapped at P2b by one
process, `tailscaled` (and by no other), which is present in both sources: the image's page tables give it 31,003 present
pages, E04's all-PID pass after the image 44,635, in the same 28 VMAs. The process grew by 13,632 pages between the moment its page tables were captured and P2b. That is limit 3 of the
plan (the all-PID pass exists only after the image), not a missed mapping; it was not checked
further.

*Correction (2026-10-12, after a fact-check):* this paragraph first gave 17,521. That count was
taken over every P2b all-PID PFN of `tailscaled` absent from `pageowner.pfn.csv`, not over the
harness cell. Five of those PFNs are `UNSTABLE` in E04 (the target also maps them at P2a or P2b),
so they are not in the stable `OTHER_PROCESS → NOT_IN_ANY_PAGEMAP` cell. Within the cell the
count is 17,516 (distinct PFNs; 17,516 also counting every mapping). The conclusion is unchanged.

### 8.4 GPU buffers and stock plugins

| Run | CUDA_HOST VMAs | present pages | coverage | DMABUF_SMALL present | DRIVER_DEVICE present (pagemap-visible) |
| --- | --- | --- | --- | --- | --- |
| D-2 | 1 | 118,518 | 1.0 | 811 | 2,219 |
| B-2 | 2 | 119,652 | 0.934 (119,652 / 128,123) | 811 | 2,235 |
| A-2 | 0 | – | – | – | 1,461 |

Stock plugin smoke test (exit status 0 for all fifteen runs; rows):

| Plugin | D-2 | B-2 | A-2 |
| --- | --- | --- | --- |
| `linux.pslist.PsList` | 298 | 298 | 300 |
| `linux.pstree.PsTree` | 298 | 298 | 300 |
| `linux.lsmod.Lsmod` | 150 | 150 | 150 |
| `linux.proc.Maps --pid <target>` | 158 (= `T2.maps` 158) | 289 (`T2.maps` 290) | 221 (`T2.maps` 222) |
| `linux.lsof.Lsof --pid <target>` | 180 | 828 | 208 |

Stock `proc.Maps` is one VMA short on B-2 and A-2, as on B-1 and A-1: the stock `is_valid()` filter,
a known, documented limit of the stock plugins (section 5, bug 2a). `jetson.gpubuffers --all-vmas`
lists all of them (V3).

### 8.5 Run time (warm: each image had just been copied and hashed)

| Run | processes | pageowner | gpubuffers `--all-vmas` / default | dump | pslist / pstree / lsmod / proc.Maps / lsof |
| --- | --- | --- | --- | --- | --- |
| D-2 | 58 s, 1.12 GB | 48 s, 1.21 GB | 10 s / 10 s | 27 s | 7 / 7 / 10 / 10 / 10 s |
| B-2 | 60 s, 1.17 GB | 48 s, 1.20 GB | 11 s / 11 s | – | 8 / 7 / 10 / 10 / 11 s |
| A-2 | 1 min 56 s, 1.17 GB | 55 s, 1.22 GB | 11 s / 10 s | – | 8 / 6 / 10 / 7 / 10 s |

### 8.6 Hold-out against the development runs

| Measure | D-1 → D-2 | B-1 → B-2 | A-1 → A-2 |
| --- | --- | --- | --- |
| Target classes R / P | 1.0 → 1.0 | 1.0 → 1.0 | 1.0 → 1.0 |
| V2 target VA agreement | 1.0 → 1.0 | 1.0 → 1.0 | 1.0 → 1.0 |
| V3 VMAs | 158/158 → 158/158 | 288/288 → 290/290 | 223/223 → 222/222 |
| V4 byte-exact | 118,518 → 118,518 | – | – |
| CUDA_HOST present pages | 118,518 → 118,518 | 119,670 → 119,652 | – |
| V1c stable agreement | 0.9950 → 0.9975 | 0.9935 → 0.9963 | 0.9980 → 0.9887 |
| OTHER_PROCESS recall | 0.9725 → 0.9901 | 0.9620 → 0.9808 | 0.9944 → 0.9259 |

The hold-out reproduces the development results on every thresholded check. The only measure that
moves notably is the descriptive `OTHER_PROCESS` row, which depends on how much other processes
change during each 7–12 minute capture (A-2: one process). No post-hold-out fix was needed or made.
