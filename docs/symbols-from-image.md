# Symbol table from the memory image (route A, provenance)

This is the record of how the alternative kernel ISF in `symbols-headers/linux/` was made: symbol
addresses recovered from a memory image, types compiled from NVIDIA's kernel headers package. For
how to do the same for another kernel, see [build-your-own-symbols.md](build-your-own-symbols.md).

The DWARF-route ISF in `symbols/linux/` ([symbols-from-debuginfo.md](symbols-from-debuginfo.md))
has the same banner and far better type coverage (18,719 user types against 3,364), so it is the
default. Both files carry the same `linux_banner`, and Volatility's symbol cache keeps one location
per banner, so they cannot share a symbol path (`-s` is searched recursively). Use this ISF with
`-s symbols-headers` instead of `-s symbols`.

| Output | Path | SHA-256 |
| --- | --- | --- |
| ISF (Volatility 3, format 6.2.0, xz) | `symbols-headers/linux/jetson-orin-6.8.12-1021-tegra.json.xz` | `a634121a42ae7814327a5c40cfedd4b5e6460d5e36910e935f46d056386d159d` |
| System.map recovered from memory (213,934 lines, link-time addresses; not published) | `work/System.map` | `9a4ed26870d2c13bb08a82e413c35d3856d01d1b3271dc0f50b5630c75fff4dc` |
| Embedded kernel config (IKCONFIG, from memory; not published) | `work/config-6.8.12-1021-tegra` | `ccad905310c272a88cf71de1eff83eb95f5fdf573468141112cfcf11af887612` |

ISF content: 3,364 user types, 979 enums, 16 base types and 154,366 symbols (unique names), of
which 956 have a type. The file is byte-reproducible: two runs of `build_isf.sh` gave the same
`.json.xz` file. It is valid against Volatility's `schema-6.2.0.json` (checked with `jsonschema`).

## Result in one paragraph

The kernel has **no BTF**, so a BTF-based route does not work. The image does hold the kernel's
full kallsyms table and its embedded config. The symbol addresses were recovered from memory. They
are identical, symbol for symbol, to the kallsyms in NVIDIA's `nvidia-l4t-kernel` package for
R39.2.1, so the running kernel is that package's `Image`. The types come from DWARF: a small unit
was compiled with debug info against the matching `nvidia-l4t-kernel-headers` package, plus four
internal headers from NVIDIA's R39.2.1 kernel source. `dwarf2json` then joined the DWARF types and
the recovered System.map into the ISF. With this ISF, Volatility's own `PsList.list_tasks` lists
309 processes (591 tasks including threads) and `list_modules` lists 152 modules, including
`nvmap`, `nvgpu` and `nvidia`.

## Inputs

| Input | Identity |
| --- | --- |
| Memory image (read in place, not copied) | a validation image of the device without test strings: LiME, 8 ranges, 8,106,082,560 bytes, SHA-256 `fa02b1cd66ce39487ae00722b9a26a9dddfe9a65a2614eb2f49784b11b8d85ee` |
| `nvidia-l4t-kernel_6.8.12-tegra-39.2.1-20260806224157_arm64.deb` (repo.download.nvidia.com/jetson/som) | SHA-256 `91e8def02dcc45846a4f6ba70a258e29f436072ae42d0b547b86b3216dfe8d4f`; `boot/Image` SHA-256 `8e3738af56e08768157ef7fd225638d35a4f06e18201102338c6f537f866761e`; modules dir `6.8.12-1021-tegra` |
| `nvidia-l4t-kernel-headers_6.8.12-tegra-39.2.1-20260806224157_arm64.deb` | SHA-256 `e1c2bf37109913197b31293ce53ca642608fdb7f6d5859bfb372893fd721a17d`; tree `usr/src/linux-headers-6.8.12-1021-tegra-ubuntu24.04_aarch64/3rdparty/canonical/linux-noble` |
| NVIDIA R39.2.1 `public_sources.tbz2` (developer.download.nvidia.com/embedded/L4T/r39_Release_v2.1/sources/) | SHA-256 `8346f0371649a92c42293b2d4a7bf3d69e4dd1de23009e1463ea910994a81371`; inner `kernel_src.tbz2` SHA-1 `9adff63ace83f00e05934abd7322fb9ac056b8c7` (matches NVIDIA's `.sha1sum`) → `kernel/kernel-noble` |
| Arm GNU Toolchain 13.2.rel1 x86_64 → aarch64-none-linux-gnu | SHA-256 `12fcdf13a7430655229b20438a49e8566e26551ba08759922cdaf4695b0d4e23` (gcc 13.2.1; the kernel was built with crosstool-NG gcc 13.2.0) |
| dwarf2json v0.9.0 `dwarf2json-linux-amd64` (GitHub release) | SHA-256 `e2e75ba5bc9c22bc38a48edffbb050456d089d54998d54f46cb580223d9fbc6b` |
| marin-m/vmlinux-to-elf | commit `19683fb95b29cd31362d49e6f48ab8368f96cbdf`, used only as a cross-check |

All downloads and extractions were kept under the git-ignored `work/`.

## 1. Banner

The exact `linux_banner` (234 bytes including the trailing `\n\0`, SHA-256
`afa07f6591fb1eabbee75e3632151d8d25bb3a39ef95a6e4027b6b699fcf487c`):

```
Linux version 6.8.12-1021-tegra (buildbrain@74e043fc-6c96-4a54-a660-50b30a72108d-97k4-j97dd) (aarch64-none-linux-gnu-gcc (crosstool-NG 1.26.0) 13.2.0, GNU ld (crosstool-NG 1.26.0) 2.40) #1 SMP PREEMPT Thu Aug  6 21:56:04 PDT 2026 ()\n\0
```

In that image the real `linux_banner` is at physical `0x17e9e0028`, which is `_text` + `0x1b10028`.
Other full copies appear in printk and syslog text, and there is a template with an empty version
(`# SMP PREEMPT  ()`): the weak `linux_banner` from `init/version.c`, which the linker replaces with
the strong one from `version-timestamp.o`. The ISF stores the banner as
`symbols.linux_banner.constant_data`, which is how Volatility's symbol cache matches it.

## 2. BTF: absent from this kernel

* **Scan:** a scan for BTF headers (`9F EB 01 00`, `hdr_len` 24, `type_off` 0,
  `str_off == type_len`, NUL at the string start) finds 11 blobs of 43 to 3,137 bytes: the BTF of
  loaded BPF programs, not vmlinux BTF.
* **Config:** the embedded config has no `CONFIG_DEBUG_INFO_BTF` line at all, and
  `CONFIG_PAHOLE_VERSION=0`: the build host had no pahole, so the option could not be selected. It
  has `CONFIG_DEBUG_INFO_REDUCED=y`.
* **kallsyms:** there is no `__start_BTF` or `__stop_BTF` symbol, and `/sys/kernel/btf/vmlinux` is
  absent on the device.

## 3. Symbols: kallsyms recovered from memory

`tools/kallsyms_extract.py` parses the Linux 6.8 kallsyms layout (it also supports 5.15; see `docs/build-your-own-symbols.md`): `kallsyms_num_syms`, `names`
(ULEB128 lengths), `markers`, `token_table`, `token_index`, 32-bit `offsets` from
`kallsyms_relative_base`, then `seqs_of_names`. It finds the token table from the tokens
`'0'..'9'`, as vmlinux-to-elf does, and accepts a candidate only when `token_index`, `markers`,
`names` and `num_syms` agree. vmlinux-to-elf itself stops on this kernel with "2 candidates for
kallsyms_token_table", both in memory and in the package `Image`; with the memory window cut to
begin after the false candidate, it gives the same symbols.

| Item | Value |
| --- | --- |
| Kernel image in RAM | `_text` at physical `0x17ced0000`. The arm64 `Image` header page at `_text` has been reused, so a search for the "ARM\x64" header magic does not find it. |
| `kallsyms_token_table` | physical `0x17ec58598` (= `_text` + `0x1d88598`, the same offset as in the package `Image`) |
| `kallsyms_num_syms` | 213,934 |
| `kallsyms_relative_base` in RAM (runtime `_text`) | `0xffffa8e9892d0000` |
| link-time `_text` | `0xffff800080000000`. This is `KIMAGE_VADDR` for 48-bit VA, 4 KiB pages and 2 GiB of modules space, confirmed by the `Image`'s own `R_AARCH64_RELATIVE` entry for `kallsyms_relative_base`. |
| KASLR slide (this boot) | `0x28e9092d0000` = runtime − link-time |
| `kimage_voffset` (read in RAM) | `0xffffa8e80c400000` = runtime `_text` − physical `_text` |
| `memstart_addr` (PHYS_OFFSET, read in RAM) | `0x80000000` |
| Cross-check | System.map from memory, rebased to the link-time `_text`, is byte-identical to the System.map from the package `Image`. The kallsyms tables (3.3 MiB) in RAM are byte-identical to the `Image`. |

**Addresses in the ISF are link-time (unslid) addresses**, the same addresses a vmlinux would
give. The runtime address of a symbol is its ISF address plus the slide; the physical address of a
kernel-image symbol is its ISF address − `0xffff800080000000` + physical `_text`. The stacker gets
the slide per image: from VMCOREINFO (`KERNELOFFSET`, `NUMBER(kimage_voffset)`,
`SYMBOL(swapper_pg_dir)`), or from `init_task` and `kimage_voffset` as a fallback.

Key symbols (link-time):

| Symbol | Address | | Symbol | Address |
| --- | --- | --- | --- | --- |
| `_text` | `ffff800080000000` | | `init_task` | `ffff800082d54380` |
| `_stext` | `ffff800080010000` | | `init_mm` | `ffff800082e07b40` |
| `_etext` | `ffff8000814d0000` | | `init_files` | `ffff800082e10940` |
| `linux_banner` | `ffff800081b10028` | | `modules` | `ffff800082de2f40` |
| `swapper_pg_dir` | `ffff8000821e3000` | | `mod_tree` | `ffff800082d46980` |
| `kimage_voffset` | `ffff800082123d68` | | `prb` | `ffff800082d6c828` |
| `memstart_addr` | `ffff800082123cd8` | | `vmcoreinfo_data` | `ffff800083333f80` |
| `_end` | `ffff8000833b0000` | | | |

`swapper_pg_dir` (physical `0x17f0b3000` in that image) is the kernel's TTBR1 table, which the
`LinuxAArch64` layer uses as its DTB. There is no `init_top_pgt` or `init_level4_pgt`: those are x86
names.

## 4. Types: DWARF from the exact headers, converted by dwarf2json

`tools/isf/jetson_types.c` includes about 200 kernel headers (scheduler, mm, VFS, modules, net,
BPF, tty, printk and so on). It is compiled with `-g -fno-eliminate-unused-debug-types` against the
exact headers package (the same config as the running kernel), so every type declared in those
headers is emitted with this kernel's layout. Four internal headers are not in the headers package
and are taken from the matching NVIDIA source tree `kernel/kernel-noble`:

* `fs/mount.h` (`struct mount`)
* `kernel/printk/printk_ringbuffer.h` (`prb`)
* `mm/slab.h` (`struct kmem_cache`)
* `kernel/module/internal.h` (`mod_tree`)

That tree is Canonical noble plus NVIDIA changes, including PREEMPT_RT-related backports. Its
headers differ from upstream v6.8.12: for example, `task_struct` has extra fields and there is no
`MNT_ONRB`. **Upstream headers would give wrong offsets.** The tree's `include/` is identical to the
headers package except `include/soc/tegra/mc.h`.

Config check: the headers package `.config` and the config embedded in RAM differ only in
toolchain lines (`CC_VERSION_TEXT`, `AS_VERSION`, `GCC_PLUGINS`). Struct layout randomisation is
off (`CONFIG_RANDSTRUCT_NONE=y`).

`dwarf2json linux --elf-types jetson_types.o --system-map System.map` gives the types and all
symbol addresses. `tools/isf/finalize_isf.py` then types the symbols that the unit declares (using
`dwarf2json --elf` on the same object, for example `init_task` → `task_struct` and `prb` →
`printk_ringbuffer *`), sets `linux_banner` to `char[234]` with the banner as `constant_data`, and
writes the `.json.xz` file. Layout checks: `task_struct.comm` is at offset `0x7f8`, where
`"swapper/0"` sits relative to `init_task` in RAM; `task_struct` is 4,800 bytes.

## 5. Checks on the image

**Standard Volatility** (`vol -s symbols -f <image> linux.pslist.PsList`, without `-p plugins`) prints
no rows, because standard Volatility 3 2.28.2 cannot run Linux plugins on AArch64: it has no AArch64
layer; `LinuxIntelStacker` matches the banner and finds the correct DTB (`0x17f0b3000`) but then
builds a 32-bit `LinuxIntel` layer, because the ISF has no `init_top_pgt`; and the standard `linux.*`
plugins require `Intel32`/`Intel64`. With `-p plugins`, `plugins/jetson/aarch64.py` supplies the
layer and `plugins/jetson/linux_compat.py` lets the standard plugins use it.

**Standard pslist/lsmod logic through the AArch64 layer** (`tools/isf/check_isf.py`):

* **Stacking:** through VMCOREINFO with `dtb=0x17f0b3000`, `kaslr=0x28e9092d0000` and `va_bits=48`,
  the same values as derived independently in section 3. The stacker accepts the layer only after
  it reads `init_task` as pid 0, comm `swapper*`, with this ISF.
* **Banner through the kernel VA:** `linux_banner`, read through the kernel virtual address, starts
  with `Linux version 6.8.12-1021-tegra`.
* **`PsList.list_tasks`:** 309 processes, 278 distinct names, 591 tasks including threads; 193
  kernel threads and 116 user processes, with 0 mismatches between `PF_KTHREAD` and a NULL `mm`.
  PID 1 has 111 VMAs through the maple tree, and `mm->pgd` is a linear-map address.
* **`list_modules`:** 152 modules, including `nvmap`, `nvgpu`, `nvidia`, `nvidia_drm`,
  `nvidia_modeset`, `host1x`, `tegra_drm`, `nf_tables`, `bridge` and `veth`.

These are internal-consistency checks, not a ground-truth validation of plugin results
([validation.md](validation.md)).

## Limitations

* **Coverage:** 3,364 user types, what the included headers declare. 190 struct types are
  referenced only through pointers and are not defined (for example `aa_label`, `rq`, `cfs_rq`,
  `io_wq`); dereferencing such a pointer fails. Types private to `.c` files are absent, except for
  the four internal headers. NVIDIA out-of-tree driver types (nvmap, nvgpu) are not included.
* **Symbol types:** only 956 symbols have a type, namely those whose extern declarations the unit
  references. Other symbols have an address and type `void`.
* **Duplicate names:** System.map has 213,934 entries but 154,366 unique names. For duplicate static
  names, dwarf2json keeps one address.
* **Compiler:** the types were compiled with Arm GNU gcc 13.2.1, not NVIDIA's crosstool-NG gcc
  13.2.0. The ABI and struct layout are the same for this GCC series; the comm offset, the
  pslist/lsmod checks and the comparison with the DWARF ISF (2,823 shared types, 0 layout
  differences) agree.

## Commands

```sh
IMG=/path/to/image.lime

# 1. symbols from memory (kernel image window; rebased to link-time _text) and the banner
.venv/bin/python tools/kallsyms_extract.py lime $IMG --phys-start 0x17c000000 --phys-end 0x181000000 \
    --link-text 0xffff800080000000 -o work/System.map
.venv/bin/python tools/lime.py $IMG cstring 0x17e9e0028 work/linux_banner.bin
# cross-check against the package kernel (stored relative_base is 0 in the file)
.venv/bin/python tools/kallsyms_extract.py image work/pkgs/x-nvidia-l4t-kernel/boot/Image \
    --relative-base 0xffff800080000000 -o work/System.map.from-Image
cmp work/System.map work/System.map.from-Image

# 2. inputs (see the table above): extract the two .deb packages under work/pkgs/x-<package>/,
#    public_sources -> kernel_src.tbz2 -> work/src/kernel/kernel-noble, the Arm toolchain and dwarf2json under work/toolchain/

# 3. ISF (compile the type unit, dwarf2json, finalize, jsonschema check)
bash tools/isf/build_isf.sh

# 4. checks
.venv/bin/vol -q -s symbols-headers -f $IMG banners.Banners
.venv/bin/python tools/isf/check_isf.py $IMG
```

The physical addresses in these commands are those of the image described above; they differ per
boot and per device.
