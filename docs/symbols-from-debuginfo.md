# Symbols from debug info (route B, provenance)

This is the record of how the default ISFs in `symbols/linux/` were made: a full-DWARF rebuild of
the Jetson Orin Nano kernel `6.8.12-1021-tegra` (AArch64, L4T R39.2.1 / JetPack 7.2.1) from NVIDIA's
public sources, with symbol addresses from the device kernel. The other route (symbols from a
memory image, types from headers) is in [symbols-from-image.md](symbols-from-image.md); how to do
either for another kernel is in [build-your-own-symbols.md](build-your-own-symbols.md). This route
needed no device access and no root.

## Result

| File | Content |
|---|---|
| `symbols/linux/jetson-orin-6.8.12-1021-tegra-dwarf.json.xz` | Kernel ISF: 18,719 user types, 3,572 enums and 154,366 symbols, of which 55,657 are typed. Types from a full-DWARF `vmlinux` rebuilt from NVIDIA's source with the device's own config and compiler; addresses from the device kernel's link-time `System.map`. SHA-256 `23caf6c5eadea72ce80864a1926af90fa603f7ccd77e38f1cd05c3e439a30eae` |
| `symbols/linux/jetson-orin-6.8.12-1021-tegra-nvmap-dwarf.json.xz` | Types only, from `nvmap.ko` built with DWARF: `nvmap_handle`, `nvmap_client`, `nvmap_handle_ref`, `nvmap_device`, `nvmap_heap`, `nvmap_pgalloc`, `nvmap_vma_list` and 860 types in total. SHA-256 `0f705c9f07f241f9f07b8b3547065922fa2f68264e43f34e8e21b8c1c0817c42` |
| `symbols/linux/jetson-orin-6.8.12-1021-tegra-nvgpu-dwarf.json.xz` | Types only, from `nvgpu.ko` built with DWARF: `gk20a`, `nvgpu_mem`, `nvgpu_os_linux` and 2,873 types in total. SHA-256 `98a106cf5b516e50b9f903bcf02798adfc8196889820ebfecbbb4c9c63892e59` |
| `tools/isf_restrict_to_map.py` | Keeps only the symbols that are in the reference `System.map`, checks their addresses and the banner, and gives `linux_banner` a concrete array length. |
| `tools/dwarf/build-dwarf-isf.sh` | The full pipeline: fetch, config, vmlinux, out-of-tree modules, nvgpu, ISF. |

The module ISFs have no `linux_banner`, so Volatility's banner matching ignores them. A plugin
loads one explicitly, by file name, as a second symbol table: `jetson.dmabufs` loads the nvmap ISF
to read the nvmap handle (page array or carve-out) behind each `nvmap_dmabuf` buffer. The nvgpu ISF
is shipped as a type reference; no plugin of this release loads it.

**Banner:** the kernel ISF's `linux_banner` is byte-identical to the banner in device memory images
(section 5).

**Summary:** published debug symbols do not exist for this kernel, but NVIDIA's packages supply
the exact kernel `Image`, config, `Module.symvers` and shipped modules. The build from source
produced the DWARF. The built out-of-tree modules are byte-identical to NVIDIA's shipped modules in
code and data. The built `vmlinux` matches NVIDIA's config, compiler and banner; it differs in code
generation by one hardening flag and in a few Tegra SoC driver sources (section 4), neither of
which changes struct layout.

## 1. Who publishes the kernel, and is there a debug-symbol package?

* **Ubuntu (Canonical)**
  * `linux-nvidia-tegra` on Launchpad is the `6.8.0-10xx` series (`uname -r`
    `6.8.0-NNNN-nvidia-tegra`), a different kernel from `6.8.12-1021-tegra`.
  * `http://ddebs.ubuntu.com/pool/main/l/linux-nvidia-tegra/` is empty; `linux-tegra` and
    `linux-nvidia-tegra-6.8` do not exist on ddebs.
* **NVIDIA**
  * The running kernel is NVIDIA's own package `nvidia-l4t-kernel 6.8.12-tegra-39.2.1-20260806224157`
    from the `https://repo.download.nvidia.com/jetson/som` suite `r39.2` (Release dated 14 Sep 2026).
  * The kernel source tree is Canonical's `linux-nvidia-tegra 6.8.0-1021.21`, rebased by NVIDIA to
    6.8.12. NVIDIA's `kernel/Makefile` derives `LOCALVERSION=-1021-tegra` from the first line of
    `debian.nvidia-tegra/changelog`.
  * Neither the `som` suite nor the `common` suite has a `-dbg`, dbgsym or `vmlinux` package.
* **Conclusion:** no published DWARF exists. The packages still give the exact build inputs:

| Package (som r39.2, arm64) | sha256 (matches `Packages.gz`) | Used for |
|---|---|---|
| `nvidia-l4t-kernel_6.8.12-tegra-39.2.1-20260806224157` | `91e8def02dcc45846a4f6ba70a258e29f436072ae42d0b547b86b3216dfe8d4f` | `/boot/Image` (banner, IKCONFIG, kallsyms) |
| `nvidia-l4t-kernel-headers_…` | `e1c2bf37109913197b31293ce53ca642608fdb7f6d5859bfb372893fd721a17d` | `.config`, `Module.symvers` |
| `nvidia-l4t-kernel-oot-modules_…` | `636577601b61612d254db45e2034c10263d899d766a9699c7827a7ca82ce409d` | shipped `nvmap.ko` and 106 others, used for comparison |
| `nvidia-l4t-kernel-nvgpu_…` | `33f322d0ac248f315a5385f35146c84007d05fabdd5569ea5dd07862b53a1cb8` | shipped `nvgpu.ko`, used for comparison |
| `nvidia-l4t-kernel-oot-headers_…` | `e8fb55e923bc4dfdda04c3ebb62f5f486f164321d5c4d08844a76218eba35740` | not needed |

**Chain of trust:** `Release` (sha256 `f895c3ac…b879`) has a good signature from "NVIDIA
Corporation <linux-tegra-bugs@nvidia.com>", primary key fingerprint
`3C6D 1FF3 100C 8C3A BB08 69C0 E654 3461 A999 6195` (`jetson-ota-public.asc`). `Packages.gz`
(`b9427326…f394`) matches its `Release` entry, and each `.deb` matches its `Packages` entry. The key
was fetched over HTTPS from the same host; it was not certified through any other channel.

Package `Image` (sha256 `8e3738af56e08768157ef7fd225638d35a4f06e18201102338c6f537f866761e`):

* **Banner:** `Linux version 6.8.12-1021-tegra (buildbrain@74e043fc-6c96-4a54-a660-50b30a72108d-97k4-j97dd) (aarch64-none-linux-gnu-gcc (crosstool-NG 1.26.0) 13.2.0, GNU ld (crosstool-NG 1.26.0) 2.40) #1 SMP PREEMPT Thu Aug  6 21:56:04 PDT 2026 ()`
* **IKCONFIG:** `CONFIG_IKCONFIG=y`; extracted with `scripts/extract-ikconfig`: 11,244 lines, sha256
  `ccad905310c272a88cf71de1eff83eb95f5fdf573468141112cfcf11af887612`, the same file the image
  route recovered from RAM.
* **BTF:** the kernel has no `CONFIG_DEBUG_INFO_BTF`.

## 2. Build inputs

| Input | Source | Integrity |
|---|---|---|
| `public_sources.tbz2` (R39.2.1) | `developer.download.nvidia.com/embedded/L4T/r39_Release_v2.1/sources/` | sha256 `8346f0371649a92c42293b2d4a7bf3d69e4dd1de23009e1463ea910994a81371` |
| `kernel_src.tbz2` → `kernel/kernel-noble` (Makefile 6.8.12) | inside the above | sha1 `9adff63ace83f00e05934abd7322fb9ac056b8c7` = `public_sources_sha.txt` |
| `kernel_oot_modules_src.tbz2` → `nvidia-oot`, `hwpm`, `nvethernetrm` | inside the above | sha1 `f2d68964b2de81504bcd47f0fc905ad287c7d305` = `public_sources_sha.txt` |
| `kernel_nvgpu_src.tbz2` → `nvgpu` | inside the above | listed in `public_sources_sha.txt` |
| Toolchain `x-tools.tbz2` | `developer.nvidia.com/downloads/embedded/L4T/r38_Release_v2.0/release/x-tools.tbz2`, the link on the Jetson Linux page; the R39.2.1 guide names "Crosstool-NG gcc 13.2.0" | sha256 `6bf10ad05bc6a5f296e592a78d87771b87f0dc917337ba9f4ab4b0f7aabad889` (computed by us; NVIDIA publishes no hash). It reports `aarch64-none-linux-gnu-gcc (crosstool-NG 1.26.0) 13.2.0` and `GNU ld (crosstool-NG 1.26.0) 2.40`, the same strings as the device banner. |
| Host tools without root: flex 2.6.4, bison 3.8.2, m4 1.4.21, libssl-dev 3.5.5 | `apt-get download` from the Ubuntu archive, unpacked with `dpkg-deb -x` into `$K/hostroot` | apt-verified download |
| Go 1.27.1 | `go.dev/dl` | sha256 `63d339f0da5ab53635a56f2490a7984dfe12dfcff22ad749f63edaf590168445` = go.dev JSON |
| dwarf2json v0.9.0 | `github.com/volatilityfoundation/dwarf2json`, commit `9f14607e0d339d463ea725fbd5c08aa7b7d40f75` | git |

Large files stay outside the repository, under `$K` (default `$HOME/.cache/jetson-kbuild`). The
host compiler is used only for host programs and GCC plugins.

## 3. Config provenance

* **Config used:** the IKCONFIG from the package `Image`, which is the config of the running kernel.
* **Change:** one option only, `CONFIG_DEBUG_INFO_REDUCED=y → n`. The device build has reduced
  debug info (`-femit-struct-debug-baseonly`), which drops most struct bodies. This option changes
  only the DWARF emitted, not code or layout. The DWARF version stays at
  `CONFIG_DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT=y` (DWARF 5 with gcc 13).
* **`olddefconfig` check:** after `olddefconfig`, the diff against the IKCONFIG is exactly that one
  line. All toolchain-detected values are unchanged, including `CC_VERSION_TEXT`, `AS_VERSION`,
  `LD_VERSION` and `GCC_PLUGINS`. `RANDSTRUCT_NONE=y`, so struct layout is not randomised.

Other configs were checked and rejected: the in-tree `arch/arm64/configs/defconfig` (used by
NVIDIA's `kernel/Makefile`) lacks `CONFIG_DMA_NUMA_CMA=y`, so NVIDIA's release build did not use it
unchanged; the headers package's `.config` has toolchain values regenerated at packaging time
(`CC_VERSION_TEXT="gcc (Ubuntu 13.2.0-23ubuntu4) 13.2.0"`, `AS/LD_VERSION=24200`, no `GCC_PLUGINS`)
that do not describe the kernel build.

## 4. Build, and how close it is to NVIDIA's build

```sh
tools/dwarf/build-dwarf-isf.sh fetch     # once
tools/dwarf/build-dwarf-isf.sh config vmlinux oot nvgpu isf
```

The script sets `ARCH=arm64`, `CROSS_COMPILE=aarch64-none-linux-gnu-` and `LOCALVERSION=-1021-tegra`,
and `KBUILD_BUILD_USER=buildbrain`, `KBUILD_BUILD_HOST=74e043fc-…-97k4-j97dd`,
`KBUILD_BUILD_VERSION=1` and `KBUILD_BUILD_TIMESTAMP="Thu Aug  6 21:56:04 PDT 2026"`. These four
values are copied from the device banner, so that `linux_banner` matches exactly. The compiler part
of the banner matches without any override, because the toolchain is the same.

| Build | Wall time (4 cores) | Output |
|---|---|---|
| `vmlinux` (full DWARF) | 47 min 38 s | 512 MB `vmlinux`, sha256 `ebaf556cd87f2588e0c2ddb9b2816f1b9d3313e5863ee2eafe360ed216e43a52` |
| conftest + hwpm + nvidia-oot (175 modules) | 9 min 49 s | `nvmap.ko` sha256 `5540f857…edbb` (with DWARF) |
| nvgpu | 4 min 10 s | `nvgpu.ko` sha256 `d56b9ae1…c8eb` (with DWARF) |
| dwarf2json on `vmlinux` | 54 s, 4.2 GB RSS | 67 MB raw JSON |

**Out-of-tree modules: exact match.** For 106 of the 107 modules shipped in
`nvidia-l4t-kernel-oot-modules`, including `nvmap.ko`, `.text`, `.data` and `.rodata` are
byte-identical to the rebuilt modules (relocations are applied at load time, so a relocatable
object's section bytes can be compared directly). `nvgpu.ko` is also byte-identical in `.text`,
`.data`, `.rodata` and `.init.text`. The one module that differs is `nvhwpm.ko`. The nvmap and
nvgpu struct layouts in the module ISFs are therefore those of the device modules.

**`vmlinux`: same config, compiler and banner, but code generation differs.** The package `Image`
is 983,040 bytes (0xF0000) larger than the rebuilt one. Two causes were found:

1. **SLS hardening.** In the package `Image`, 102,253 of 102,455 `ret` instructions are followed by
   `dsb sy; isb`; the rebuilt image has none. This is gcc's `-mharden-sls=all`, which nothing in the
   public kernel or build scripts sets, so NVIDIA's release build passes it externally (for example
   in `KCFLAGS`). The modules do not have it. Check: `fs/read_write.o` recompiled with
   `KCFLAGS=-mharden-sls=all` gives `vfs_read` 816 bytes and `vfs_write` 896 bytes, exactly the
   spans in the device `System.map` (784 and 864 without the flag). The function bodies, including
   struct field offsets such as `ldr x5, [x4, #1560]`, are otherwise identical.
2. **A few Tegra SoC driver sources differ from `public_sources`.** The device kernel has
   `tegra264_super_cpufreq_soc`, `emc_debugfs_root`, `mc_debugfs_root` and `tegra234_cbb_hp_state`,
   which the public source lacks, and its `gpio-tegra186` initcall is at line 1531, not 1525. These
   are driver-private statics in `drivers/{cpufreq,memory,soc}/tegra` and
   `drivers/gpio/gpio-tegra186.c`; no core kernel structure is involved.

Neither cause changes struct layout: hardening adds instructions, not data. They do change code
addresses, so the rebuilt `vmlinux` symbol addresses are not used.

## 5. ISF assembly and banner comparison

```sh
dwarf2json linux --elf vmlinux --system-map work/System.map > isf-raw.json
python3 tools/isf_restrict_to_map.py --isf isf-raw.json --system-map work/System.map \
    --expect-banner-file device-banner.txt --out symbols/linux/jetson-orin-6.8.12-1021-tegra-dwarf.json.xz
```

* **Addresses:** `work/System.map` (sha256 `9a4ed26870d2c13bb08a82e413c35d3856d01d1b3271dc0f50b5630c75fff4dc`)
  is the link-time map recovered by the image route, identical to the kallsyms of the package
  `Image`. dwarf2json lets the map override the addresses of symbols that exist in both inputs.
  `isf_restrict_to_map.py` then drops the 109,142 symbols that exist only in the rebuilt ELF:
  file-name symbols, `$x`/`$d` mapping symbols and build-local names.
* **Address check:** every remaining address equals the map; 0 of 154,366 differ from the image
  route's ISF.

**Symbol-type repair.** dwarf2json types a symbol from the first DWARF variable with that name,
and in a full `vmlinux` six globals share their name with a file-static variable of a driver. Their
addresses were right (System.map) but their types came from the static, e.g. `prb` was typed
`struct sil24_prb *` (from `drivers/ata/sata_sil24.c`) instead of `struct printk_ringbuffer *`, so
the standard `linux.kmsg` failed. `tools/isf/fix_symbol_types.py` copies the type of every symbol that
the header-route ISF (`symbols-headers/`, typed from the extern declarations in the kernel headers)
types differently, when both types are non-void and every named type exists in the DWARF ISF:

| Symbol | DWARF type (wrong) | Repaired type |
| --- | --- | --- |
| `prb` | `struct sil24_prb *` | `struct printk_ringbuffer *` |
| `node_data` | `struct imx_icc_node *` | `pg_data_t *[]` |
| `irq_stat` | `unsigned int` | `irq_cpustat_t` |
| `nr_swap_pages` | `long int` | `atomic64_t` |
| `movable_zone` | `struct zone *` | `int` |
| `_data` | `struct _gpiochip_for_each_data` | `char[]` |

```sh
python3 tools/isf/fix_symbol_types.py --isf symbols/linux/jetson-orin-6.8.12-1021-tegra-dwarf.json.xz \
    --reference symbols-headers/linux/jetson-orin-6.8.12-1021-tegra.json.xz \
    --out symbols/linux/jetson-orin-6.8.12-1021-tegra-dwarf.json.xz
```

SHA-256 before `1d3ac4b8f630323b0f8dca9c0f153d5b6fd89abd4693a61161ebb1396585ee51`, after
`23caf6c5eadea72ce80864a1926af90fa603f7ccd77e38f1cd05c3e439a30eae`. A second run changes nothing.
Other symbols that only the DWARF ISF types (about 54,700) could not be checked this way: the header
ISF has no type for them. A static/global collision there is still possible.

Banner comparison (exact bytes, 234 bytes including the trailing newline and NUL):

| Source | `linux_banner` |
|---|---|
| Device RAM: memory images from two different boots (3 copies each) | `Linux version 6.8.12-1021-tegra (buildbrain@74e043fc-6c96-4a54-a660-50b30a72108d-97k4-j97dd) (aarch64-none-linux-gnu-gcc (crosstool-NG 1.26.0) 13.2.0, GNU ld (crosstool-NG 1.26.0) 2.40) #1 SMP PREEMPT Thu Aug  6 21:56:04 PDT 2026 ()` |
| Package `Image` | identical |
| Rebuilt `vmlinux` | identical (build host, user, version and timestamp set from the banner, see section 4) |
| `…-dwarf.json.xz` `constant_data` | identical (checked by `isf_restrict_to_map.py`) |

Both kernel ISFs carry the same banner. Volatility's symbol cache keeps one location per banner and
searches every `-s` directory recursively, so the two files cannot share a symbol path. The DWARF
ISF is the default and stays in `symbols/linux/` (with the nvmap and nvgpu type ISFs, which have no
banner); the header-route ISF is in `symbols-headers/linux/` and is used only with
`-s symbols-headers`.

## 6. Checks

1. **Same checks as the image route** (`tools/isf/check_isf.py` with a symbol path holding only the
   DWARF ISF, on the same validation image): the output is identical line for line to the image
   route's; the AArch64 stacker accepts the layer (dtb `0x17f0b3000`, kaslr `0x28e9092d0000`), which
   requires `init_task` to read as pid 0 with comm `swapper*`; `linux_banner` reads correctly through
   the kernel VA; 309 processes and 591 tasks; 193 kthreads and 116 user processes, with 0
   `PF_KTHREAD`/`mm` mismatches; 152 modules; PID 1 has 111 VMAs.
2. **Type layouts against the header-compiled ISF:** the two ISFs share 2,823 user types; size,
   member set and every member offset are equal for all of them (0 differences), e.g. `task_struct`
   4800, `mm_struct` 1216, `vm_area_struct` 176, `page` 64, `folio` 192. The image route compiled its
   types with a different compiler (Arm GNU gcc 13.2.1) from a different input (the headers
   package), so this is an independent cross-check. The 541 types that only the header ISF has are
   declared in headers but never used by built-in code (netfilter, KVM and Bluetooth types used only
   by modules).
3. **Coverage gained:** the 190 pointer-only structs that the header ISF leaves undefined are now
   defined (e.g. `rq` 3584, `cfs_rq` 512, `aa_label` 88, `io_wq` 808); types private to `.c` files
   are present; 55,657 symbols are typed, against 956.
4. **Module ISFs against the kernel ISF:** nvmap shares 698 kernel types with the kernel ISF, with 0
   layout differences; nvgpu shares 753, and 1 name differs (nvgpu defines its own
   `struct notification`).

These are internal-consistency checks. The ground-truth validation of the plugins is described in
[validation.md](validation.md).

## Limitations

* **Rebuild, not the original DWARF.** The types are from a rebuild, not from NVIDIA's own debug
  info. The config and compiler match, and every checked layout agrees, but the device kernel was
  built from slightly different Tegra driver sources (section 4). Types private to those few
  drivers (`drivers/{cpufreq,memory,soc}/tegra`, `gpio-tegra186`) may differ from the device. Core
  kernel, mm, fs, net and scheduler types are unaffected.
* **Symbols** are typed only where the rebuilt DWARF has a variable with the same name. For
  duplicate static names, both ISFs keep one address (System.map has 213,934 entries but 154,366
  unique names).
* **Module ISFs** are type-only. Module symbol addresses depend on the load address and are
  resolved at run time from the module list. Because each module ISF holds its own copy of the
  kernel types it uses, a plugin should take kernel types from the kernel ISF and only driver types
  from the module ISF.
* **Toolchain hash:** `x-tools.tbz2` is hashed here, but NVIDIA publishes no checksum for it.
