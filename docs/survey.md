# Other Volatility 3 profiles and plugin suites, and how this one compares

A survey of nine other Volatility 3 packages (state of 2026-10-12) shaped the scope of release
2.0.0. They were chosen as the publicly available Volatility 3 projects closest to this profile's
scope (AArch64 support, Linux symbol coverage, Linux kernel and user-space plugins, GPU forensics),
plus the macOS integrity plugins as a reference for a mature platform profile; this was a targeted
selection, not a systematic search, and some rows group a pull request and its forks, or two
symbol collections. Main finding: among the nine packages surveyed, none reports a validated
AArch64 Linux profile with kernel-integrity checks, and mainline Volatility 3 2.28.2 (released
2026-09-17) still has no AArch64 layer.

| # | Package | What it offers | Limits | Relation to this profile |
| --- | --- | --- | --- | --- |
| 1 | Volatility 3 core Linux suite ([repository](https://github.com/volatilityfoundation/volatility3), VSL 1.0) | processes, files, network; since 2.26: `graphics.fbdev`, `ip`, `kallsyms`, `module_extract`, `modxview`, `pscallstack`, `tracing.ftrace/perf_events/tracepoints`, `vmaregexscan`, `vmcoreinfo`; in 2.28.2 `malfind` can dump what it finds | Linux plugins declare Intel32/Intel64 only; `check_syscall` sizes the table by disassembling x86 code; `pscallstack` reads the x86 `thread.sp` | the base this profile runs on; its standard plugins run on Jetson images through `linux_compat` ([results](plugins.md#standard-linux-plugins-on-jetson-images)) |
| 2 | AArch64 layer, [PR #1088](https://github.com/volatilityfoundation/volatility3/pull/1088), and forks ([Panchajanya1999/volatility3-arm64](https://github.com/Panchajanya1999/volatility3-arm64), [eurecom-s3/volatility3-arm64](https://github.com/eurecom-s3/volatility3-arm64)) | AArch64 layer and stacker; tested on Raspberry Pi, Android, Pixel and a `4.9.201-tegra` Jetson | not merged (open since 2024-01); AArch64 must be added to each plugin by hand; no validation of the malware plugins; a Raspberry Pi 6.8 test reported results from 15 of 30 plugins | an independent peer of this profile's layer; the natural place to contribute upstream ([upstream notes](upstream-notes.md)) |
| 3 | Pre-built symbol collections ([Abyss-W4tcher/volatility3-symbols](https://github.com/Abyss-W4tcher/volatility3-symbols), [leludo84/vol3-linux-profiles](https://github.com/leludo84/vol3-linux-profiles)) | thousands of ISFs and a banner-to-ISF index for `--remote-isf-url` | x86 only; no L4T kernels | the model for `symbols/banners.json` ([symbol index](symbol-index.md)) |
| 4 | [LEMON](https://github.com/eurecom-s3/lemon) and [btf2json](https://github.com/vobst/btf2json) | eBPF-based memory capture on x86-64 and AArch64; ISF from BTF plus System.map | needs BTF, which the L4T R39.2.1 kernel lacks (`CONFIG_DEBUG_INFO_BTF` unset) | LEMON took the validation images (its eBPF programs are allow-listed by `jetson.bpf`); btf2json is the symbol route for kernels that have BTF |
| 5 | [BPFVol3](https://github.com/vobst/BPFVol3) | BPF programs, maps, links, owning processes, LSM and netdev attachments | alpha; written for Volatility 2.4/2.5 | design input for `jetson.bpf` |
| 6 | [volatility-docker](https://github.com/amir9339/volatility-docker) | container detection, container process lists, capabilities, mounts, networks | assumes cgroup v1; heuristics | useful for edge gateways; not taken up here (no running containers on the validation images); the `containers` preset gives container roles only |
| 7 | Community user-space plugins ([Fox-IT OpenSSH session keys](https://github.com/fox-it/OpenSSH-Session-Key-Recovery), [scrings](https://github.com/airbus-cert/scrings), [community3](https://github.com/volatilityfoundation/community3)) | SSH session keys, scripts held in memory, YARA, syslog | output is sensitive | possible later additions |
| 8 | GPU memory forensics for NVIDIA desktop drivers ([FSI: Digital Investigation, 2024](https://par.nsf.gov/servlets/purl/10572190)) | NVIDIA desktop driver objects (`CheckNvidia`, NVOC scan) | Volatility 2.6; desktop `nvidia.ko`; code not available | method reference; the Orin uses nvgpu/nvmap instead, which `jetson.gpubuffers` and `jetson.dmabufs` cover |
| 9 | macOS `mac.*` plugins ([repository](https://github.com/volatilityfoundation/volatility3)) | syscall, trap, sysctl and kauth hook checks | deprecation warning since 2.28.2 | shows what a mature platform profile offers: integrity checks |

## How this profile compares

| | Mainline Volatility 3 2.28.2 | PR #1088 and forks | This profile (2.0.0) |
| --- | --- | --- | --- |
| AArch64 layer | none | framework layer, 4/16/64 KiB granules | plugin-directory layer, 4 KiB granule, 39/48-bit VA |
| Install | `pip install volatility3` | patched framework | standard `volatility3==2.28.2` plus `-p plugins` (core untouched) |
| Symbols for NVIDIA L4T | none | none shipped | ISF for `6.8.12-1021-tegra`, nvmap/nvgpu type ISFs, banner index, tools and guides to build more |
| Standard `linux.*` on AArch64 | refused (Intel only) | per plugin, by hand | every standard Linux plugin accepted at load time (except the x86-only `check_idt`); AArch64 fixes for `page.to_paddr`, module extraction, dentry names |
| GPU/camera shared buffers | none | none | per-process dma-buf/nvmap/nvgpu mappings, kernel dma-buf inventory with owners and pages |
| Physical page ownership | none | none | reverse map PFN → processes with owner classes |
| File recovery | `pagecache` plugins (Intel only; archive built in memory) | – | open/deleted/memfd/tmpfs listing, streaming page-cache recovery, `vmemmap` self-check |
| Kernel integrity on AArch64 | x86-only or wrong on AArch64 (system-call table read past its end, `pscallstack` fails) | not validated | system calls (native and AArch32 compat), four module views, eBPF/perf with owners, netfilter, tty, `/proc/net`, tracepoints, notifiers, AArch64 stack unwinder |
| Validation | general test suite | plugin runs on several devices | pre-specified criteria against ground truth or reference bytes, development and hold-out images, a false-alarm test and synthetic positive controls ([validation.md](validation.md)); one device and one kernel |

**What this profile does not have** that others do: 16/64 KiB granules and more devices
(PR #1088), many kernels (the symbol collections), container attribution (volatility-docker),
credential and script recovery (community plugins).

**Why the scope of 2.0.0.** The survey pointed first to AArch64 kernel-integrity checks (among the
nine packages surveyed, none offered them validated), then to file recovery from memory and device
artefacts. Those are the three additions of 2.0.0. Container attribution was deferred until there
are images with running containers to validate against.
