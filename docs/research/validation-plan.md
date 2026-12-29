# Validation plan: Jetson plugins against E04 ground truth

Written 2026-10-06, before any plugin has been run on a real image. The acceptance criteria below
are fixed now, before any data is seen. If a criterion is changed after data, record it as a dated
deviation and keep the original criterion; never relabel a failed check as passed.

## 1. Ground truth: where it is and what it contains

All paths are relative to `<study-dir>/`. Everything is
read-only. Nothing from `evidence/` is copied into this repository, and no restricted value is committed.

| Item | Path | Content / format |
| --- | --- | --- |
| T2 image (B-1, D-1) | `evidence/formal/<RUN>/T2/<RUN>-T2.lime` | LEMON v2.0 LiME, 8,106,082,560 B; ranges from `0x80000000` (largest at `0x100000000`). B-1, D-1, A-1, C-1 and ANM-1R5 are kept on WSL. Other runs were relocated to `<archive>/formal/<RUN>/<Tn>/` (a `*.RELOCATED.json` pointer stays in place) |
| P2a snapshot | `evidence/formal/<RUN>/pm/<RUN>-P2A.pm` | target-process pagemap taken **just before** the T2 image |
| P2b snapshot | `evidence/formal/<RUN>/pm/<RUN>-P2B.pm` | target pagemap + **all-PID** pagemap + kpageflags/kpagecount + nvmap counters, taken **just after** the T2 image |
| T2 maps | `evidence/formal/<RUN>/logical/T2.maps` | `/proc/<target>/maps` at T2 |
| per-run analysis | `evidence/analysis-v2/<RUN>/analysis.json` | counts only. `target_pid`; `P2_target_owner_table.<class>.pages` = E04's own per-class count over every target PFN; `Z_owner_classes_P2`; `H4` (D) |
| aggregate | `evidence/analysis-v2/AGGREGATE.json` | cross-run counts, `L12` cross-checks |
| classifier code | `scripts/e04lib.py` (`g3d_class`, `read_snapshot`), `scripts/run_analysis_v2.py` (`PM`, `owner_codes`) | pipeline of record v2 |
| PFN ground truth image | `<archive>/g3/pfn-gt/image/G3-PFN-GT.lime` + `evidence/g3/g3c-ground-truth.json` | G3(c): pinned 118,518 and anon 16,384 pages byte-exact (not used yet; format not read) |

**E04PMAP1 format** (`e04lib.read_snapshot`). `b"E04PMAP1"` + zlib stream of records
`<u32 tag><u64 length><payload>`:

| Tag | Record |
| --- | --- |
| 1 | header JSON (`pid` = target, `comm`, `mode`) |
| 2 | VMA JSON (`index, start, end, perms, path, rss_kb, vmflags`) |
| 3 | pages: `<u64 vma index><u64 non-present count>` + pairs `<u64 virtual page index within the VMA><u64 pagemap entry>` (bit 63 present, bit 62 swapped, PFN = bits 0–54) |
| 7 | start of an all-PID process section (`pid`, `comm`); the VMAs and pages that follow belong to it |
| 4/5 | kpageflags / kpagecount (dense if the mode contains `k`) |
| 6, 9 | counters, trailer |

**E04 P2 owner of a PFN** (`run_analysis_v2.owner_codes`). The P2b target class (target section,
else the target PID's all-PID rows) is compared with the P2a target class. If they are equal, that
class is the owner. If they differ, or only one snapshot has the PFN, the owner is `UNSTABLE`. If
neither has it, the owner is `OTHER_PROCESS` when another PID maps it at P2b, otherwise
`NOT_IN_ANY_PAGEMAP/<kpageflags state>`. The class of a VMA is `g3d_class(path, size)`.

Reference counts (`analysis.json` `P2_target_owner_table.*.pages`; published in the E04 summary):

| Run | LLAMA_CUDA_HOST | LLAMA_DRIVER_UNASSIGNED | LLAMA_ANON_HEAP | LLAMA_OTHER_MAPPING | UNSTABLE |
| --- | --- | --- | --- | --- | --- |
| B-1 | 119,670 | 3,046 | 39,921 | 28,956 | 24,373 |
| D-1 | 118,518 | 3,030 | 155 | 764 | 6,155 |

## 2. Harness

`tests/validate_pageowner.py` (stdlib only; no numpy, no Volatility) reads the two snapshots and
`analysis.json`, re-derives the E04 owner of every PFN, collapses the `NOT_IN_ANY_PAGEMAP/*` state
sub-classes (they describe page state, not ownership), and compares the result with
`pageowner.pfn.csv`. On the plugin side, the class of a PFN is `rules.target_centric_class` over the
CSV rows of that PFN: target, then other, then none. Owners in VM_PFNMAP VMAs are ignored, as
pagemap cannot see them; if they are the only owners, the class is `PAGEMAP_INVISIBLE`.
`tests/validate_hostalloc_dump.py` checks a GpuBuffers dump of arm D's buffer byte by byte
against the `e04-hostalloc` fill pattern. Both write counts-only JSON under `work/`.

Unit tests already establish that (a) `rules.e04_class` equals `e04lib.g3d_class` on 18 cases and
(b) the harness owner logic equals `run_analysis_v2.owner_codes` on synthetic E04PMAP1 streams.
Both tests run E04's own code with bytecode writing disabled. `tests/test_e2e_synthetic.py` runs
the real `vol` CLI on a generated arm64 image (both stacker routes, all plugins). This shows that
the code paths work, not that they are correct on the Jetson kernel's real structures; only VS–V5
can show that.

## 3. Procedure (per run: D-1 first, then B-1)

```sh
E04=<study-dir>
RUN=D-1; IMG=$E04/evidence/formal/$RUN/T2/$RUN-T2.lime; mkdir -p work/$RUN
# VS: stacking
vol -vv -f $IMG -s symbols --plugin-dirs plugins -o work/$RUN jetson.processes --all > work/$RUN/processes.txt
# V1/V2 input (the target PID is the P2B header pid; the harness prints it as target_pid)
vol -f $IMG -s symbols --plugin-dirs plugins -o work/$RUN jetson.pageowner --output-csv --target-pid <pid> > work/$RUN/pageowner.txt
# V3 input
vol -r csv -f $IMG -s symbols --plugin-dirs plugins -o work/$RUN jetson.gpubuffers --all-vmas --pid <pid> > work/$RUN/vmas.csv
python3 tests/validate_pageowner.py --run-dir $E04/evidence/formal/$RUN \
  --analysis-json $E04/evidence/analysis-v2/$RUN/analysis.json \
  --pageowner-csv work/$RUN/pageowner.pfn.csv --image $IMG \
  --maps $E04/evidence/formal/$RUN/logical/T2.maps --vmas-csv work/$RUN/vmas.csv \
  --out work/$RUN/validation.json
# V4 (D runs only)
vol -f $IMG -s symbols --plugin-dirs plugins -o work/$RUN jetson.gpubuffers --pid <pid> --dump
python3 tests/validate_hostalloc_dump.py work/$RUN/pid.<pid>.*.CUDA_HOST.dmp --out work/$RUN/hostalloc.json
```

Record each result as a dated entry in `docs/validation-results.md`: run, image SHA-256 (from
`receiver.json`), ISF file and SHA-256, plugin commit, and every number below. Do not include
PFN lists, paths from the evidence, or bytes.

## 4. Checks and pre-registered acceptance criteria

| ID | Check | Pass if |
| --- | --- | --- |
| VS | the AArch64 stacker builds the kernel layer (log line `AArch64 layer: dtb=… kaslr=… va_bits=…` with the method used); `init_task` verifies; the process list has the target PID with the P2B header comm | all three |
| V0 | harness reproduces E04's own `P2_target_owner_table` | exact equality (status `MATCH`). On `MISMATCH`, stop: the harness is wrong, not the plugin |
| V1a | `LLAMA_CUDA_HOST` PFNs (stable at P2a/P2b) recovered as `LLAMA_CUDA_HOST` | recall ≥ 0.99 and precision ≥ 0.99 in both runs (D-1 118,518; B-1 119,670 pages). Pinned buffers cannot move during the bracket, so a miss means a bug |
| V1b | `LLAMA_DRIVER_UNASSIGNED` | recall ≥ 0.95 (some of these VMAs are small and short-lived) |
| V1c | stable agreement over all GT rows except `UNSTABLE` | reported, no threshold. The heap and `OTHER_PROCESS` move during the 7–13 min bracket |
| V2 | target virtual pages present with the same PFN at P2a and P2b: same PFN in the page-table walk | overall agreement ≥ 0.98; per class ≥ 0.99 for `LLAMA_CUDA_HOST` |
| V3 | target VMAs of `T2.maps` against `gpubuffers --all-vmas` | ≥ 0.99 of maps VMAs have the same range, and those have the same E04 class; the same number of `/dmabuf` VMAs |
| V4 | D-1 dump of the `CUDA_HOST` VMA | 118,518 byte-exact pages, every index 0…118,517 present, 0 tagged mismatches |
| V5 | plugin-only pages | descriptive: `PAGEMAP_INVISIBLE` pages (expected: the nvgpu `pf` VMA, 8.6–9.3 MiB, may lie outside the image), `plugin_only_target_pages_by_kind` |

A run that fails VS cannot be evaluated for V0–V5. That is recorded as NOT EVALUABLE, never as
a fail of the classifier.

## 5. Expected limits (why agreement cannot be 1.0)

1. **Bracketing, not simultaneity.** P2a is taken before the T2 image and P2b after it. In period
   2, B-1 and D-1 images took about 7–13 minutes (P2a→P2b 7.3–12.7 min). Pages that changed owner
   inside the bracket are `UNSTABLE` in E04 (B-1: 24,373 target PFNs, D-1: 6,155) and are kept as a
   separate row, not scored. A page that changed and changed back looks stable to E04 but may differ in the
   image.
2. **The image itself is not atomic.** LEMON reads RAM sequentially, so a page-table page and the
   pages it maps were captured at different moments. A mapping may point to a frame whose content
   (or later owner) belongs to another moment.
3. **`OTHER_PROCESS` exists only at P2b** (the all-PID pass runs only after the image), so
   process churn during the image (short-lived processes, `e04-pagemap` itself) shows up as
   disagreement in that row.
4. **VM_PFNMAP is invisible to pagemap in both directions.** E04 never saw the nvgpu `pf` VMA. The
   harness drops VM_PFNMAP owners before it compares, and reports their pages as plugin-only (V5).
5. **CUDA0 / never-faulted GPU memory** is in no CPU page table. Neither E04 (coverage 0.188/0.179
   for C/C-KV) nor the plugin can attribute it; both report it as unowned.
6. **State sub-classes are not compared.** `NOT_IN_ANY_PAGEMAP/{BUDDY_HEAD, FLAGS0_MAP0, SLAB, …}`
   comes from kpageflags at P2b. The plugin reports `UNMAPPED` only. A struct-page reader would be
   needed to compare these.
7. **Owner cap.** The plugin keeps 64 owners per PFN (the shared zero page has thousands). If the
   target is beyond the cap for such a PFN, that PFN can disagree. Expect at most a handful.
8. **Swap.** Swapped entries carry no PFN in either source (0 in B-1/D-1).

## 6. What remains after this plan

* Run VS–V5 on D-1 and B-1 once `symbols/linux/*.json.xz` exists, then on one CPU run (A-1:
  `LLAMA_FILE_GGUF` and a large heap) and one full-offload run (C-1: mostly unowned CUDA0).
* TextScan has no E04 ground truth that can be used without restricted inputs. Its attribution
  can be checked against `analysis.json` `markers.summary.T2.location_classes` (counts only) by
  the operator who holds the marker file, in a restricted session. That check is not part of
  this plan.
* G3(c) image (archive) as an independent byte-exact PFN check of the walker, after its JSON
  format has been reviewed.
