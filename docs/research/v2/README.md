# v2 validation documents

Each document pre-registers its criteria before any image run, then records the results, dated
deviations and limits. Counts only; no restricted values.

| Document | Covers | Plugins | Outcome |
| --- | --- | --- | --- |
| [generalisation.md](generalisation.md) | neutral owner classes, TOML rule sets and presets; regression of v2 against the validated v1 | `jetson.processes`, `gpubuffers`, `pageowner`, `textscan` | `--preset ai-inference` reproduces v1 line by line on all six images (R1–R7 PASS); `generic` differs only where expected (model files) |
| [integrity-validation-plan.md](integrity-validation-plan.md) | plan for the arm64 integrity suite (with amendment A1: byte-overlay positive controls) | – | – |
| [integrity.md](integrity.md) | method, negative controls (six images), synthetic positive controls P0–P5, run times | `jetson.syscalls`, `modules`, `bpf`, `callstack`, `integrity` | 0 ALERT on six images; every INFO pre-explained; P0–P5 pass |
| [file-recovery.md](file-recovery.md) | arm64 `vmemmap` fix, page-cache recovery against signed packages, whole-file hashes, module extraction | `jetson.files`, `jetson.files.VmemmapCheck`; stock `InodePages`, `RecoverFs`, `module_extract` | FR-0..FR-3 and MX-1/MX-2 PASS on six images; MX-3 FAIL by construction of the stock extractor (explained) |
| [device-artefacts.md](device-artefacts.md) | dma-buf inventory, framebuffer, module extraction | `jetson.dmabufs`; stock `graphics.fbdev` | DB-1..DB-3 PASS on six images |

v1 documents (the validated baseline): [../validation-plan.md](../validation-plan.md) and
[../validation-results.md](../validation-results.md) (AArch64 layer, `pageowner`, `gpubuffers`
against the kernel's pagemap). Plugin reference and evidence status: [../plugins.md](../plugins.md).

## Images

All validation used six captures of one Jetson Orin Nano (kernel `6.8.12-1021-tegra`) taken during
the page-attribution study. Run codes appear only here and in paths.

| Name in the documents | Run code |
| --- | --- |
| test-buffer image (development) | D-1 |
| GPU-workload image (development) | B-1 |
| CPU-workload image (development) | A-1 |
| test-buffer image (hold-out) | D-2 |
| GPU-workload image (hold-out) | B-2 |
| CPU-workload image (hold-out) | A-2 |

The test-buffer images contain one known pinned CUDA buffer (485,449,728 B); the GPU-workload and
CPU-workload images contain a local LLM server with GPU or CPU inference. Hold-out images were run
once with the code frozen at a recorded commit or tag (`v2-integrity-freeze-2026-10-13`, `8af7de4`
for file recovery and device artefacts).

## Merge smoke run (v2.0.0-rc1)

After the three feature branches were merged, every jetson plugin, stock `InodePages` and stock
`module_extract` were run once on the GPU-workload image (development) with the merged code. All
exited 0 and gave the counts documented above (process roles, page-owner summary, 93 dma-buf VMAs,
241 dma-bufs, 792 open files, 28,236/28,236 file pages, syscall/integrity counts, `nvmap.ko` dump
byte-identical to the package, extracted `nvmap` with the packaged Build-ID).
