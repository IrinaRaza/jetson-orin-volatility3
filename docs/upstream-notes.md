# Upstream notes: this profile and Volatility 3 AArch64 work

Checked against Volatility 3 2.28.2 (released 2026-09-17) and the public state of PR #1088 on
2026-10-13. Mainline Volatility 3 has no AArch64 layer; this profile carries its own in
`plugins/jetson/aarch64.py` and patches standard plugins at load time in
`plugins/jetson/linux_compat.py`, without modifying the installed Volatility.

## Relation to PR #1088 and its forks

[PR #1088](https://github.com/volatilityfoundation/volatility3/pull/1088) ("AArch64 support", opened
2024-01-20, still a draft and unmerged) adds an AArch64 layer to the framework
(`framework/layers/arm.py`) and reworks the Linux stacker to try Intel and AArch64 sub-stackers. It
supports 4, 16 and 64 KiB pages and was tested on Raspberry Pi, Android, a Pixel 6A, an NXP board
and a Jetson running `4.9.201-tegra`. Plugins must list `AArch64` in their kernel requirement, one
by one. In review (January 2026) the maintainers suggested merging the layer first, without the
stacker changes. Forks that build on it:
[Panchajanya1999/volatility3-arm64](https://github.com/Panchajanya1999/volatility3-arm64) and
[eurecom-s3/volatility3-arm64](https://github.com/eurecom-s3/volatility3-arm64). Among the nine
packages surveyed ([survey](survey.md), 2026-10-12), none reports a validated kernel-integrity suite
for AArch64.

| | PR #1088 | This profile |
| --- | --- | --- |
| Where | framework layer + reworked core Linux stacker | plugin directory (`-p plugins`); core untouched |
| Granules / VA | 4, 16, 64 KiB | 4 KiB only; 39/48-bit VA |
| Finding the kernel page table and KASLR | AArch64 sub-stacker in the reworked core Linux stacker | VMCOREINFO note (`kimage_voffset`, `KERNELOFFSET`, `swapper_pg_dir`); fallback from `init_task` found physically; every candidate verified through `init_task` |
| Standard plugins | requirement edited per plugin | requirements of every standard Linux plugin widened at import (`check_idt` excluded); Intel stackers guarded so they do not stack on top of an AArch64 layer |
| Validation | plugin runs on several devices | layer and page ownership against the kernel's own pagemap; recovered pages of packaged files against signed packages; integrity checks with a false-alarm test and synthetic positive controls (one kernel, one device) |
| Swap | TODO | not followed |

The two layers are independent implementations. If #1088 is merged, the natural path for this
profile is to drop `aarch64.py` and keep the Jetson plugins and fixes on top of the upstream layer
(after re-running the validation).

## What could be contributed

Each item is a small, self-contained change; the first four are implemented here as load-time
wrappers and would become direct patches upstream.

| Item | Upstream code | Problem on AArch64 / bug | Fix here |
| --- | --- | --- | --- |
| AArch64 `page.to_paddr()` | `framework/symbols/linux/extensions` (`page`) | only Intel computes the `vmemmap` base, so `linux.pagecache.InodePages`, `RecoverFs` and `page.get_content()` fail | `vmemmap` from VMCOREINFO (`VMEMMAP_START`, `PHYS_OFFSET`), fallback from `memstart_addr` and the 6.8 formula; checked on every file page of a process (`jetson.files.VmemmapCheck`) |
| EM_AARCH64 in module extraction | `plugins/linux/module_extract.py` | the ELF header always says x86-64 (0x3E) | write 0xB7 when the kernel layer is AArch64; extracted modules carry the packaged Build-ID |
| Bounded dentry names | `qstr.name_as_str()` | reads `d_name.len + 1` bytes with no upper bound; one stale dentry made a process allocate many GiB | lengths above NAME_MAX (255) give `""` |
| `vm_area_struct.is_valid()` | VMA extension | raises AttributeError on an unreadable inode, aborting a whole VMA list; also drops file VMAs mapped past end-of-file, which is legal | guard (exception → not valid); the jetson plugins use an unfiltered iterator with a geometry check |
| AArch64 system-call table size | `plugins/linux/malware/check_syscall.py` | the size comes from disassembling an x86 entry function (capstone, `CS_ARCH_X86`); on AArch64 it falls back to the distance to the next symbol, which is 465 slots, so entries 462–464 are read **past the end of the table**; the compat (AArch32) table is not checked | size from a kernel-version table (`__NR_syscalls` = 462 for 6.8) accepted only if the next symbol leaves room; both tables checked (`jetson.syscalls`) |
| AArch64 kernel-stack unwinder | `plugins/linux/pscallstack.py` | reads the x86-only `thread.sp` and fails | frame-pointer unwind from `thread.cpu_context`, PAC bits stripped, chain must end at the task's final frame record (`jetson.integrity`, check `kernel_stacks`) |
| `module_lookup_by_address` loop variable | `framework/symbols/linux/utilities/modules.py` | after finding `match`, the symbol is looked up with `module.offset`, the **loop variable** of the earlier `for module in modules` loop (the last module in the list), so module symbol names are wrong or missing; visible as "-" in `linux.netfilter`, and it affects every caller (tty_check, keyboard_notifiers, tracepoints, ftrace, kthreads) | not patched; the integrity suite names module addresses itself |
| `get_module_address_boundaries` precedence | `framework/symbols/linux/extensions` (`module`) | `last_symbol.st_value & layer.address_mask + last_symbol.st_size` parses as `st_value & (address_mask + st_size)`; parentheses are missing | not patched; the suite reads module memory ranges from `mem[]` |

Also seen, not AArch64-specific: `linux.kallsyms` stops after the core symbols with a `TypeError` in
`kernel_symbol._do_get_name` (an int passed to `pointer_to_string`), and `linux.graphics.fbdev`
prints no rows without Pillow.

The x86 symbol collections
([Abyss-W4tcher/volatility3-symbols](https://github.com/Abyss-W4tcher/volatility3-symbols),
[leludo84/vol3-linux-profiles](https://github.com/leludo84/vol3-linux-profiles)) have no L4T
kernels. `symbols/banners.json` uses the same remote identifier-list format, so the validated Jetson
ISF could be offered there or hosted alongside ([symbol-index.md](symbol-index.md)).

Sources: [survey of Volatility 3 profiles](survey.md) (2026-10-12); Volatility 3 2.28.2 source;
[volatility3 repository](https://github.com/volatilityfoundation/volatility3).
