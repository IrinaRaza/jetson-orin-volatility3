# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [3.0.4] - 2026-12-30

Documentation only: eight text files changed and one was added. Every other file is byte-identical
to 3.0.3, among them all plugins, tools, tests, validation scripts and symbol tables.

- Changed: `NOTICE`, `README.md`, `SECURITY.md`, `docs/status-and-limits.md` and
  `docs/validation.md` name the authors of the contest submission as the authors of the software.
- Added: `docs/report-details.md`, the implementation and validation details that the contest report
  summarises.
- Changed: version and archive name in the README, the guide, `docs/validation.md` and
  `docs/symbol-index.md`.

## [3.0.3] - 2026-12-30

Documentation only: seven Markdown files changed. Every other file is byte-identical to 3.0.2,
among them all plugins, tool scripts, tests, validation scripts and symbol tables.

- Fixed: the note on the samples in the README and in `docs/SAMPLE-VALIDATION.md` describes the
  capture system as the capture records and the laboratory's capture log show it: installed on a
  USB stick for these captures, a throw-away login, and the direct USB link as the only network
  interface with a carrier and an address when each image was started. The earlier note said that
  the stick is used on no network, which the records do not show.
- Fixed: `docs/SAMPLE-VALIDATION.md` and `tools/test-module/README.md` name the sections of the
  contest report by title.
- Fixed: `docs/symbol-index.md` no longer says that the repository is not public.
- Changed: version and archive name in the README, the guide, `docs/validation.md` and
  `docs/symbol-index.md`.

## [3.0.2] - 2026-12-27

Documentation only. Plugins, tools, tests, validation scripts and symbol tables are byte-identical
to 3.0.1.

- Fixed: `NOTICE`, `SECURITY.md` and the guide no longer contain fill-in fields.
- Fixed: `docs/validation.md` states which modules changed after the 2.0.0 release candidate.
- Changed: `docs/status-and-limits.md` gives the missed criteria of `jetson.files` and
  `jetson.dmabufs` and the result on the second kernel; the README names the second kernel.

## [3.0.1] - 2026-12-24

- Fixed: `jetson.files` and the `jetson.dmabufs` holder list now read the whole descriptor table, so files held only by a descriptor are listed.
- Added: symbol tables for kernel 5.15.199-tegra (L4T R36.5.2) and its banner-index entry.
- Changed: the README author line needs no fill-in.

Kernel 5.15.199-tegra (second-kernel plugin changes):

- Added: `jetson.dmabufs` picks the nvmap types by the image's kernel release; `jetson.integrity` reads the 5.15 module layout, module window, `tty_ldisc_ops` flags and system-call constants. Scored on one R36.5.2 image.

Symbol tool (5.15 kernel layout):

- Fixed: `tools/kallsyms_extract.py` read a Linux 5.15 Image with the 6.8 layout and wrote a wrong System.map with exit code 0; it now detects the 6.8 and 5.15 layouts and stops without a map when the table is inconsistent.

## [3.0.0] - 2026-12-13

Volatility Plugin Contest entry: the AArch64 translation layer and the plugins developed for it.
The code of every plugin in this release is unchanged from 2.0.0 apart from docstrings.

### Included

- **Platform**: `LinuxAArch64` translation layer and stacker (`plugins/jetson/aarch64.py`);
  `linux_compat` (`plugins/jetson/linux_compat.py`), which lets the standard `linux.*` plugins use the
  layer and fixes standard helpers on AArch64.
- **Symbol tables and builders**: `symbols/`, `symbols-headers/`, `tools/isf/`, `tools/dwarf/`,
  `tools/kallsyms_extract.py`, `tools/isf_restrict_to_map.py`, `tools/lime.py`.
- **Plugins**: `jetson.pageowner`, `jetson.gpubuffers`, `jetson.dmabufs`, `jetson.files`
  (`Files`, `VmemmapCheck`), and `jetson.integrity` with `jetson.syscalls`, `jetson.modules` and
  `jetson.bpf` (`kcheck/`). The kernel-stack unwind is the `kernel_stacks` check of
  `jetson.integrity`. Rule sets: `rules.py`, `vmainfo.py`, `presets/`.
- **Standard-plugin study tools**: `validation/n1_matrix.py` (status matrix of 32 standard plugins on
  the six validation images, from the runs of `validation/n1_run_stock.sh`) and
  `validation/compare_device_records.py` (comparison of standard-plugin output with the records saved
  on the device), with their tests; plan and results in `docs/research/n1n2-*`.
- Validation harnesses (`validation/`), integrity positive controls (`tools/integrity_controls.py`),
  release export (`tools/release/`).

### Removed from the release

- Plugins `jetson.processes`, `jetson.textscan` and `jetson.callstack` of 2.0.0. The kernel-stack
  unwind of `jetson.callstack` remains the `kernel_stacks` check of `jetson.integrity`. The
  preset-role checks call `rules.RuleSet.role_for`, and the end-to-end rules-file and `init_task`
  fallback checks run through `jetson.gpubuffers` and `jetson.pageowner`.
- The guide screenshots that showed only removed plugins.

Process role rules stay in the rule-set format and are still checked when a rule set is loaded; no
plugin of this release prints them. The text-pattern helpers stay in `rules.py`, unused.

## [2.0.0] - 2026-10-13

First public release. A general-purpose profile for Jetson Orin Nano memory images: robots,
drones, smart cameras, edge gateways and local AI servers. It grew out of an internal 1.x
baseline (AArch64 layer, symbol tables and four page-ownership plugins, built for an AI-inference
case study), which was not published.

### Added

- **Platform**: `LinuxAArch64` translation layer (4 KiB granule, 39/48-bit VA) and stacker
  (VMCOREINFO, with an `init_task` search fallback); `linux_compat` lets every standard Linux plugin
  use the layer and fixes three standard helpers on AArch64: `struct page` to physical address through
  `vmemmap` (standard `linux.pagecache.InodePages` and `RecoverFs` now work), EM_AARCH64 in
  `linux.module_extract`, dentry names bounded to NAME_MAX; guard for a standard
  `vm_area_struct.is_valid()` crash.
- **Processes, buffers, page ownership**: `jetson.processes`, `jetson.gpubuffers`,
  `jetson.pageowner`, and `jetson.textscan` (experimental).
- **Rule sets**: `--preset generic|ai-inference|camera-video|containers` and `--rules FILE` (TOML:
  pinned-buffer threshold, file-match patterns, process roles), validated on load
  ([docs/presets.md](docs/presets.md)). Neutral owner classes (`TARGET_CUDA_HOST`, `TARGET_DRIVER`,
  `TARGET_ANON`, `TARGET_FILE_MATCH`, `TARGET_OTHER_MAPPING`) and kind `FILE_MATCH`.
- **File recovery**: `jetson.files.Files` (open, mapped, deleted, memfd, SysV shm and tmpfs files
  with page-cache coverage; streaming `--dump`) and `jetson.files.VmemmapCheck`.
- **Device artefacts**: `jetson.dmabufs` (the kernel's own dma-buf list: exporters, attached
  devices, owning processes, nvmap pages, dumps).
- **Kernel integrity**: `jetson.syscalls`, `jetson.modules`, `jetson.bpf`, `jetson.callstack`,
  `jetson.integrity` (package `plugins/jetson/kcheck/`), and `tools/integrity_controls.py` to run
  synthetic byte-overlay positive controls on an image.
- **Symbols**: ISFs for kernel `6.8.12-1021-tegra` (Jetson Linux R39.2.1): DWARF kernel ISF, nvmap
  type ISF (used by `jetson.dmabufs`), nvgpu type ISF (reference), header-based alternative kernel
  ISF; banner index `symbols/banners.json` in Volatility's remote ISF format and
  `tools/isf/banner_index.py`.
- **Tools and guides**: symbol recovery and ISF build tools, [build your own
  symbols](docs/build-your-own-symbols.md), [symbol index](docs/symbol-index.md), [upstream
  notes](docs/upstream-notes.md), [survey of other profiles](docs/survey.md).
- **Validation** ([docs/validation.md](docs/validation.md)): pre-specified criteria on six images
  of one device (three development, three hold-out analysed with the code frozen): page ownership
  and GPU buffers against pagemap ground truth; the regression from the 1.x baseline (identical
  output under `--preset ai-inference` after the renames); the integrity suite (a false-alarm test
  on images with no known tampering, and synthetic positive controls on one image); file recovery
  against NVIDIA's signed packages; module extraction (the section-size criterion failed); and
  the dma-buf list. Evidence status per plugin: [README](README.md#evidence-status-per-plugin).
- Unit and end-to-end tests on synthetic data (Python 3.11, 3.12, 3.14).

### Changed (compared with the internal 1.x baseline)

- Default rule set is `generic`; `--preset ai-inference` gives the baseline's behaviour and is the
  validated configuration. Python 3.11 or later is required (tomllib).
- Plugin API 2.0.0 for `jetson.processes`, `gpubuffers`, `pageowner`, `textscan`
  (`ReverseMap.owner_class`, `ruleset` argument of `PageOwner.build_reverse_map`); column
  `Owner class`, CSV field `owner_class`; unmapped pages are `UNMAPPED` everywhere.

### Fixed (compared with the internal 1.x baseline)

- `jetson.processes --pid` without PID 1 showed every process in the host mount namespace.

