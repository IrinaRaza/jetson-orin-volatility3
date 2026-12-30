# Evidence status, examples and limits

How far each result can be trusted, worked examples per question, and what the profile cannot do.

## Evidence status per plugin

From strongest to weakest:

* **validated**: pre-specified criteria (written and committed to git before any validation data
  were examined) passed, against ground truth or reference bytes, on every image named in the
  plan: three development images and, unless stated otherwise, three hold-out images analysed once
  with the code frozen;
* **partly validated**: some outputs validated, others not (named in the evidence column);
* **plausibility-checked**: consistent and as expected, without ground truth;
* **runs-not-validated**: runs and gives output; the output was not checked;
* **experimental**: not validated; interfaces may change.

| Plugin | Status | Evidence |
| --- | --- | --- |
| AArch64 layer and stacker | validated | on six images, every stable page of the target process found at the same virtual address and in the same physical page as the kernel's own pagemap |
| `jetson.pageowner` | validated (page ownership under `--preset ai-inference`) | owner classes against the pagemap ground truth, six images; 2.0.0 reproduces the validated internal 1.x output line by line after the renames |
| `jetson.gpubuffers` | validated | VMA ranges and classes against the recorded `/proc/<pid>/maps`; pinned-buffer dump byte-exact; six images, reproduced by 2.0.0 after the renames |
| `jetson.files.Files` | partly validated: content recovery validated on six images; the open-file listing missed its criterion | recovered pages of packaged files byte-identical to NVIDIA's signed packages (FR-0 to FR-2, including the hold-out images with frozen code); whole-file hashes equal (descriptive); only pages of packaged files can be checked (about 7 % of the recovered pages on the test-buffer image). On the second kernel, the open-file listing of release 3.0.1 gives both recorded files and five more, and the criterion requires equal sets |
| `jetson.files.VmemmapCheck` | validated | both derivations of the `struct page` base agree; every file page of the target points back to its file and offset; six images |
| `jetson.dmabufs` | partly validated: list consistency validated on six images (nvmap exporter); the holder comparison missed its criterion | the kernel's own dma-buf list is intact; every dma-buf mapping of the validated `jetson.gpubuffers` maps exactly one listed buffer; pinned-buffer pages are contained in the buffer's pages; target counts equal the recorded maps. Kernel-side holders of buffers no process holds are attributed by inference. Holders on a further image: recall 0.80, precision 0.60, criterion 0.99 each; on the second kernel all 115 recorded holders were found, with precision 1.000 |
| `jetson.syscalls`, `jetson.modules`, `jetson.bpf`, `jetson.integrity` | partly validated | no false alarms on six images with no known tampering; detection logic checked with synthetic controls on one image; no real implants tested |
| `jetson.integrity`, check `kernel_stacks` | plausibility-checked | 98–99 % of kernel chains consistent, every return address in known code; no control |
| standard `linux.pagecache.InodePages` (with the AArch64 fix) | validated on the development images (hold-out not planned) | dump of the `nvmap` module file byte-identical to the packaged file on every cached page, three development images |
| standard `linux.module_extract` (with the AArch64 fix) | partly validated | AArch64 ELF with the packaged Build-ID (149 of 149 modules, six images); the section-size criterion failed, because the kernel does not keep section sizes |
| standard `linux.pagecache.RecoverFs` (with the AArch64 fix) | plausibility-checked | `--tmpfs-only` agrees with `jetson.files`; builds its archive in memory |
| standard `linux.graphics.fbdev` | runs-not-validated | lists one framebuffer; the exported image was not opened |
| other standard `linux.*` | runs-not-validated | per-plugin results in [docs/plugins.md](plugins.md#standard-linux-plugins-on-jetson-images) |

**Where the validation data came from.** AI inference is one case study, not the scope of the
profile. The six validation images are captures of one Orin Nano taken during an earlier
page-attribution study: a *test-buffer* image (a test program holding one known pinned CUDA
buffer), a *GPU-workload* image and a *CPU-workload* image (a local LLM server with GPU or CPU
inference), each as a development and a hold-out capture. Ground truth was taken on the device
around each capture. The hold-out images had already been analysed for the internal 1.x baseline,
so for the new 2.0.0 plugins the hold-out tests replication, not generalisation. Details and every
number: [docs/validation.md](validation.md).

## Limits

* **One main kernel build, one device.** The main validation covers `6.8.12-1021-tegra` on one
  Orin Nano, six images and three workloads. The second kernel, `5.15.199-tegra` (L4T R36.5.2), was
  scored on one image of the same hardware: of ten criteria seven passed, two were missed (process
  names, open-file listing) and one was not counted because its test was faulty. Another kernel needs its own ISF and, for the
  integrity suite, an entry in the kernel-version table (`plugins/jetson/kcheck/status.py`).
* **The six-image validation cannot be re-run outside the lab.** The study images, their
  ground-truth snapshots and the comparison harnesses are not published (the images hold a
  person's data). [docs/validation.md](validation.md) is the record of those runs. The contest
  sample (a clean system, with its device records) can be checked by anyone with one command,
  `validation/check_sample.py`; [SAMPLE-VALIDATION.md](SAMPLE-VALIDATION.md) explains each check.
  The unit tests use synthetic data only.
* **Synthetic controls only.** The integrity checks were tested with synthetic changes on one
  image, made by the authors of the rules, without evasion techniques; no real implant was tested.
  They classify pointers; they do not compare kernel or module code with its files. A clean result
  does not prove the absence of tampering.
* **Pre-specification.** Criteria were committed to the authors' git repository before the data
  were examined; the commit timestamps are the only record (no external registry), and no check
  was blinded.
* **Platform.** 4 KiB granule and 39/48-bit VA only; no 16/64 KiB granules, no 52-bit VA/PA, no
  pointer-tag stripping; swap entries are not followed.
* **Non-atomic images.** A LiME capture takes minutes (7–12 minutes for the six validation
  images); page tables, page contents and kernel lists come from different moments.
* **GPU memory that is never CPU-mapped** is in no page table and cannot be attributed to a
  process. Only the nvmap dma-buf exporter was seen on the validation images; other exporters'
  page sources are tested on synthetic data only. The `camera-video` and `containers` presets are
  not validated.
* Standard `linux.*` plugins keep their standard behaviour apart from
  the AArch64 fixes (for example `linux.proc.Maps` drops a file VMA mapped past end-of-file; the
  `jetson.*` plugins do not; `linux.kallsyms` stops after the core symbols on a standard bug).
* Do not start several `vol` processes at the same instant with one `--cache-path`; one may fail
  symbol-table validation (re-run it).

## Example: Kernel integrity triage

```sh
$VOL jetson.integrity --details                    # one row per check; a child row per INFO/ALERT item
$VOL jetson.syscalls --flagged                     # native and AArch32 compat system-call tables
$VOL -o work/run jetson.modules --build-id --dump  # four module views, GNU Build-ID, AArch64 ELF dump
$VOL jetson.bpf                                    # eBPF programs, maps, links, perf events, owners
```

Every examined item is **OK**, **INFO** (notable but explained by a rule fixed before any run) or
**ALERT** (needs an analyst). A code pointer is OK when it lies in known code (kernel text, a
listed module's text, a registered BPF JIT image).

* **False-alarm test on images with no known tampering:** no check raised an ALERT on any of the
  six validation images. This means only that no checked pointer or list was flagged; a clean
  result does not prove that the kernel was not tampered with.
* **Synthetic positive controls** (one pointer, list link or name changed through a test-only
  byte overlay; the image file is never modified), on one image: each control raised an ALERT on
  exactly the changed item, and no other item raised an ALERT (listed side effects: an unlinked
  module's row moves from four views to three; a renamed eBPF program's perf link shows the new
  name). The controls show that the detection logic reports a changed pointer or list; no real
  implant was tested.

You can run the same synthetic controls on your own image with `tools/integrity_controls.py`
([validation, section 3.3](validation.md#33-synthetic-positive-controls-p0p5), including the
prerequisites of its `define` step).

## Example: File recovery from memory

```sh
$VOL jetson.files.VmemmapCheck --pid <pid>                                  # run first on a new image
$VOL jetson.files.Files --source open                                       # open/mapped, deleted, memfd, SysV shm
$VOL -o work/run jetson.files.Files --source both --cached-only --dump      # streaming recovery of cached files
$VOL linux.pagecache.InodePages --find <path> --dump                        # standard, works with the AArch64 fix
```

`--dump` writes each file page by page to a sparse file of its logical size, with a manifest and a
per-page CSV (which pages are real, which are holes). Nothing is held in memory, unlike standard
`linux.pagecache.RecoverFs`. On all six validation images, recovered pages of packaged files are
byte-identical to NVIDIA's signed packages. Only pages of packaged files can be checked this way:
about 7 % of the recovered pages on the test-buffer image (27,071 of 368,187); the other recovered
pages are not independently verified.

## Example: Device artefacts

```sh
$VOL jetson.dmabufs                                   # every dma-buf: exporter, size, devices, owners, pages
$VOL -o work/run jetson.dmabufs --pid <pid> --dump    # buffer bytes (may be camera frames, weights, screen)
$VOL -o work/run jetson.modules --build-id --dump --name nvmap
$VOL linux.graphics.fbdev.Fbdev                       # standard; needs Pillow
```

`jetson.dmabufs` walks the kernel's own dma-buf list, so it also finds buffers that no process
holds (150 of 241 buffers on the GPU-workload validation image), which no process-based view can
see. Who holds those buffers inside the kernel is attributed by inference (GPU attachments and
file reference counts), not read directly.
