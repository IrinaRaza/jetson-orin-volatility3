# Build your own symbols

The symbol tables in `symbols/` fit exactly one kernel build: `6.8.12-1021-tegra` from L4T R39.2.1.
Volatility identifies a Linux kernel by its full `linux_banner` string, so a different L4T release,
a different kernel package version, or a self-built kernel needs its own symbol table (ISF). This
chapter shows how to make one, using the tools in `tools/`. It generalises what was done for the
shipped ISFs; the exact record of that is in [symbols-from-image.md](symbols-from-image.md) and
[symbols-from-debuginfo.md](symbols-from-debuginfo.md).

An ISF has three parts, and each comes from a different place:

| Part | What | Where it comes from |
| --- | --- | --- |
| symbols | name → link-time address of every kernel symbol | the device kernel's kallsyms (from the memory image, or from NVIDIA's kernel package) |
| types | struct/union/enum layouts (`task_struct`, `mm_struct`, …) | DWARF debug info that you compile yourself, because NVIDIA publishes none |
| banner | `symbols.linux_banner.constant_data`: the exact banner bytes | the memory image (must match byte for byte) |

There are two routes to the types. Both use the same symbol addresses.

| | Route A: from the memory image | Route B: from NVIDIA's public sources |
| --- | --- | --- |
| Inputs | the image, NVIDIA's kernel headers package, four internal headers from the kernel source | NVIDIA's `public_sources.tbz2`, the kernel package (for its config), NVIDIA's toolchain |
| Effort | minutes | about 1 hour of build on 4 cores, plus downloads |
| Types | about 3,400 (what the headers declare) | about 18,700 (the whole kernel), plus nvmap/nvgpu module types |
| Enough for | `pslist`, `lsmod`, `proc.Maps`, and `jetson.gpubuffers`, `pageowner` | everything: also `kmsg`, `boottime`, `kthreads`, other standard plugins that need `.c`-private types, and the file-recovery, dma-buf and integrity plugins (validated with this route's ISF only) |

Do route A first even if you want route B: it gives the System.map and the banner that route B
needs, and its ISF is the reference for the symbol-type repair in step B5.

**Never put a memory image or anything recovered from it that holds user data into the repository.**
Keep work files under the git-ignored `work/` directory. The kernel config, System.map, banner and
the resulting ISF contain no user data.

## Prerequisites

* Python 3 with `volatility3==2.28.2` (the `.venv` from the README).
* An aarch64 cross compiler. Use the compiler named in the banner where possible (L4T R39.2.1:
  NVIDIA's crosstool-NG gcc 13.2.0, `x-tools.tbz2` from the Jetson Linux download page). For route A
  any gcc of the same major version works (the shipped header ISF used Arm GNU Toolchain 13.2.rel1).
* [dwarf2json](https://github.com/volatilityfoundation/dwarf2json) **v0.9.0** (release binary, or
  `go build` from the tag).
* For route B: GNU make, flex, bison, m4, OpenSSL headers, about 4.5 GB of free RAM for
  dwarf2json, and several GB of disk outside the repository.

## Step 0: identify the kernel

Read the banner from the image. This needs no symbols:

```sh
IMG=/path/to/image.lime
.venv/bin/vol -f $IMG banners.Banners
```

Several hits are normal: the strong `linux_banner` inside the kernel image, copies in printk and
syslog buffers, and an empty template (`#  SMP PREEMPT  ()`) from `init/version.c`. Note the
physical offset of each full copy. From the banner you get:

* the release (`6.8.12-1021-tegra`) and build date, which identify the `nvidia-l4t-kernel` package
  version (on the device: `dpkg -l nvidia-l4t-kernel`; otherwise match the date against the
  package index of `https://repo.download.nvidia.com/jetson/som` or `/common`);
* the compiler and linker version;
* the build user, host, version number and timestamp, which route B reproduces.

Also check the page size and VA size the layer supports: this repository handles 4 KiB pages with
39- or 48-bit VA, which is the L4T default.

## Route A: symbols and types from the memory image

### A1. Kernel config (IKCONFIG)

L4T kernels embed their config (`CONFIG_IKCONFIG=y`). It is gzip data after the marker `IKCFG_ST`:

```python
# save as work/ikconfig.py; run: python3 work/ikconfig.py $IMG > work/config
import mmap, sys, zlib
with open(sys.argv[1], "rb") as f:
    m = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    i = m.find(b"IKCFG_ST\x1f\x8b")
    if i < 0:
        sys.exit("no IKCONFIG in image (CONFIG_IKCONFIG not set?)")
    sys.stdout.write(zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(m[i + 8:i + 8 + (1 << 20)]).decode())
```

With the kernel package instead of an image: `scripts/extract-ikconfig boot/Image` from any kernel
source tree. Check in the config:

* `CONFIG_ARM64_4K_PAGES=y` and `CONFIG_ARM64_VA_BITS=48` (or 39);
* `CONFIG_RANDSTRUCT_NONE=y`: with struct layout randomisation, header-compiled types are wrong;
* `CONFIG_DEBUG_INFO_BTF`: if it is set, the kernel carries BTF, which is an easier source of types
  (not covered here; L4T R39.2.1 has no BTF, `CONFIG_PAHOLE_VERSION=0`).

### A2. Symbols (kallsyms → System.map)

`tools/kallsyms_extract.py` finds the kallsyms tables in a physical window of the image and writes
a System.map. Pick a window around the banner copy that lies inside the kernel image (for
R39.2.1 the kernel image is about 52 MiB and the banner sits 27 MiB after `_text`), for example
banner offset ± 64 MiB. If the window holds no consistent table, try the next banner copy.

```sh
mkdir -p work
.venv/bin/python tools/kallsyms_extract.py lime $IMG \
    --phys-start 0x17c000000 --phys-end 0x181000000 \
    --link-text 0xffff800080000000 -o work/System.map
```

`--link-text` rebases the runtime (KASLR-slid) addresses to link-time addresses, which is what an
ISF holds. `0xffff800080000000` is `KIMAGE_VADDR` for AArch64 with 48-bit VA, 4 KiB pages and 2 GiB of
module space (Linux 6.x); confirm it with the package `Image` (step A2b). The tool prints
`num_syms`, the stored relative base and the KASLR slide; the slide must be a multiple of 64 KiB.

**A2b. Cross-check with the package kernel** (recommended). Download
`nvidia-l4t-kernel_<version>_arm64.deb` from NVIDIA's repository, extract `boot/Image`, and:

```sh
.venv/bin/python tools/kallsyms_extract.py image work/pkgs/boot/Image \
    --relative-base 0xffff800080000000 -o work/System.map.from-Image
cmp work/System.map work/System.map.from-Image     # identical: the image runs this package's kernel
```

The tool supports two kallsyms layouts and prints the one it used (`layout=6.8` or `layout=5.15`):

* **6.8** (Linux 6.2 and later): `num_syms`, `names`, `markers`, `token_table`, `token_index`, then the
  base-relative 32-bit `offsets`, `relative_base` and `seqs_of_names`.
* **5.15**: the `offsets` and `relative_base` come first, followed by `num_syms`, `names`, `markers`,
  `token_table` and `token_index`. There is no `seqs_of_names`.

The tool picks the layout by checking which offsets table is in ascending order. `--layout 6.8` or
`--layout 5.15` forces one. Before it writes a map, it checks the decoded table: `_text`, `_stext`,
`_end`, `init_task` and `linux_banner` exist and lie between `_text` and `_end`, `_text` equals the
relative base, and the symbols inside that range are in ascending address order. When a check fails, the
tool prints the reason, exits with a non-zero status and writes no map. Other kernel versions may need
changes to the tool; the check shows this at once.

### A3. Banner bytes

Save the banner from the kernel-image copy, including the trailing `\n\0`:

```sh
.venv/bin/python tools/lime.py $IMG cstring 0x17e9e0028 work/linux_banner.bin
```

The offset must be the strong `linux_banner` (inside the kernel image), not the empty template.

### A4. Types from the headers package

1. Download `nvidia-l4t-kernel-headers_<version>_arm64.deb` (same version as the kernel package)
   and extract it under `work/pkgs/x-nvidia-l4t-kernel-headers/`. The tree you need is
   `usr/src/linux-headers-<release>-ubuntu24.04_aarch64/3rdparty/canonical/linux-noble`.
2. Four internal headers are not in that package. Take them from the matching NVIDIA source tree
   (`public_sources.tbz2` → `kernel_src.tbz2` → `kernel/kernel-noble`): `fs/mount.h`,
   `kernel/printk/printk_ringbuffer.h`, `mm/slab.h`, `kernel/module/internal.h`. Use NVIDIA's
   tree, not upstream Linux: NVIDIA's kernel has extra fields (for example in `task_struct`), and
   upstream headers give wrong offsets.
3. Put the dwarf2json binary at `work/toolchain/dwarf2json-linux-amd64` (`finalize_isf.py` looks
   for it there).
4. Build:

```sh
HDR=work/pkgs/x-nvidia-l4t-kernel-headers/usr/src/linux-headers-<release>-ubuntu24.04_aarch64/3rdparty/canonical/linux-noble \
INTERNAL=work/src/kernel/kernel-noble \
CC=/path/to/aarch64-none-linux-gnu-gcc \
D2J=work/toolchain/dwarf2json-linux-amd64 \
SYSMAP=work/System.map BANNER_FILE=work/linux_banner.bin \
OUT=work/jetson-orin-<release>.json.xz \
bash tools/isf/build_isf.sh
```

`build_isf.sh` compiles `tools/isf/jetson_types.c` (about 200 kernel headers, never linked) with
`-g -fno-eliminate-unused-debug-types`, runs `dwarf2json linux --elf-types … --system-map …`, and
then `tools/isf/finalize_isf.py`, which types the symbols that the unit declares (for example
`init_task` → `struct task_struct`), stores the banner as `constant_data` and writes the `.json.xz`.
Set `VALIDATE_PY` to a Python with `jsonschema` to validate the result against Volatility's ISF
schema. If a header fails to compile for your kernel, remove its `#include` from
`jetson_types.c`.

Go to [Check the result](#check-the-result). For the `jetson.*` plugins and the common standard
plugins, the route A ISF is enough.

## Route B: full DWARF from NVIDIA's public sources

NVIDIA publishes no debug symbols for L4T kernels, but it publishes the exact sources, the config
(embedded in the kernel) and the toolchain. Rebuilding `vmlinux` with full DWARF gives every type
with the device's layout. Addresses still come from the device's System.map (step A2): a rebuilt
kernel's code addresses differ (for example, NVIDIA's release build of R39.2.1 used
`-mharden-sls=all`, which the public build scripts do not set), but struct layouts do not.

`tools/dwarf/build-dwarf-isf.sh` runs the whole pipeline for R39.2.1. For another release, edit
the variables at its top first:

| Variable / place | Set to |
| --- | --- |
| `NVREPO`, the `dists/r39.2` suite in `fetch` | the repository suite of your release |
| `PKGVER` | the `nvidia-l4t-kernel` package version |
| `public_sources.tbz2` URL and SHA-256 | the sources of your release (Jetson Linux download page) |
| `x-tools.tbz2` URL | the toolchain your release names |
| `KBUILD_BUILD_USER`, `KBUILD_BUILD_HOST`, `KBUILD_BUILD_VERSION`, `KBUILD_BUILD_TIMESTAMP` | `user@host`, `#N` and the date from your banner |
| `LOCALVERSION` | the suffix of your release string (`-1021-tegra`) |
| headers path in `oot` | your release's headers directory (for `Module.symvers`) |
| banner text in `isf` | your banner, exactly |
| output file names in `isf` | names with your release (they go to `symbols/linux/`) |

Large files go to `$K` (default `$HOME/.cache/jetson-kbuild`), never into the repository. The
`isf` step reads the device System.map from `work/System.map` (route A, step A2). Steps:

```sh
tools/dwarf/build-dwarf-isf.sh fetch                          # downloads, signature and hash checks
tools/dwarf/build-dwarf-isf.sh config vmlinux oot nvgpu isf
```

**B1. Config.** `config` extracts the IKCONFIG from the package `Image` and changes one option,
`CONFIG_DEBUG_INFO_REDUCED=y → n` (full struct DWARF; no effect on code or layout), then runs
`olddefconfig`. The diff it prints must be that one line. If `olddefconfig` changes toolchain
values (`CC_VERSION_TEXT`, `GCC_PLUGINS`, …), you are not using the same compiler as NVIDIA.

**B2. Banner.** With the four `KBUILD_BUILD_*` values and the same compiler, the rebuilt
`linux_banner` is byte-identical to the device's. Check it before you go further:
`strings -a $K/out-vmlinux/vmlinux | grep '^Linux version'`.

**B3. vmlinux and modules.** `vmlinux` took 48 minutes on 4 cores (512 MB with DWARF). `oot` and
`nvgpu` build NVIDIA's out-of-tree modules; only `nvmap.ko` and `nvgpu.ko` are used. To confirm the
module build matches the device, compare `.text`, `.data` and `.rodata` with the modules in
`nvidia-l4t-kernel-oot-modules` and `nvidia-l4t-kernel-nvgpu` (`objcopy -O binary --only-section`).
For R39.2.1, 106 of 107 shipped modules, including nvmap and nvgpu, were byte-identical.

**B4. ISF.** The `isf` step runs:

```sh
dwarf2json linux --elf vmlinux --system-map work/System.map > isf-raw.json
python3 tools/isf_restrict_to_map.py --isf isf-raw.json --system-map work/System.map \
    --expect-banner-file device-banner.txt --out symbols/linux/jetson-orin-<release>-dwarf.json.xz
dwarf2json linux --elf-types nvmap.ko | xz -9 > symbols/linux/jetson-orin-<release>-nvmap-dwarf.json.xz
dwarf2json linux --elf-types nvgpu.ko | xz -9 > symbols/linux/jetson-orin-<release>-nvgpu-dwarf.json.xz
```

dwarf2json takes addresses from the System.map where a symbol is in both inputs.
`isf_restrict_to_map.py` drops the symbols that exist only in the rebuild (file names, `$x`/`$d`
mapping symbols, build-local names), checks that every remaining address equals the map, sizes
`linux_banner` (dwarf2json emits `char[0]`) and refuses a banner that differs from the expected
one. dwarf2json on `vmlinux` needed about 4.2 GB of RAM. The module ISFs are type-only (no banner);
the plugins in this release do not use them (they are type references for future driver parsing).

**B5. Symbol-type repair.** dwarf2json types a symbol from the first DWARF variable with that
name. In a full `vmlinux` a global can share its name with a static variable of some driver, and
then gets the driver's type: in R39.2.1, `prb` (the printk ring buffer, needed by `linux.kmsg`) was
typed `struct sil24_prb *`. Repair with the route A ISF as reference, which types symbols only from
the kernel headers' extern declarations:

```sh
python3 tools/isf/fix_symbol_types.py \
    --isf symbols/linux/jetson-orin-<release>-dwarf.json.xz \
    --reference work/jetson-orin-<release>.json.xz \
    --out symbols/linux/jetson-orin-<release>-dwarf.json.xz      # add --dry-run to only list
```

For R39.2.1 it changed six symbols (`prb`, `node_data`, `irq_stat`, `nr_swap_pages`,
`movable_zone`, `_data`). A second run must change nothing. Symbols that only the DWARF ISF types
cannot be checked this way.

## Check the result

1. **Banner match.** Volatility matches the ISF to the image by the complete banner bytes. Compare
   the image's banner with the ISF's:

   ```sh
   .venv/bin/vol -f $IMG banners.Banners
   .venv/bin/vol -s symbols isfinfo.IsfInfo --filter <release>           # "Identifying information"
   xz -dc symbols/linux/<file>.json.xz | python3 -c 'import base64, json, sys; print(base64.b64decode(json.load(sys.stdin)["symbols"]["linux_banner"]["constant_data"]))'
   ```

   One differing character (a date, a build host, a trailing `()`) and Volatility will not use the
   ISF.
2. **One kernel ISF per banner per symbol path.** Volatility keeps one file per banner and searches
   every `-s` directory recursively, so two ISFs with the same banner must not share a symbol path
   (that is why the header ISF here lives in `symbols-headers/`). ISFs with different banners can
   sit side by side in `symbols/linux/`.
3. **Stacking and structures.** `tools/isf/check_isf.py $IMG` stacks the AArch64 layer with the ISFs
   in `symbols/`, reads `linux_banner` through the kernel virtual address, lists processes and
   modules, and checks that kernel threads (`PF_KTHREAD`) and a NULL `mm` agree. Expect `swapper`
   as pid 0, `systemd` as pid 1, and `nvgpu`/`nvmap` among the modules. Then:

   ```sh
   .venv/bin/vol -s symbols -p plugins -f $IMG linux.pslist.PsList
   .venv/bin/vol -s symbols -p plugins -f $IMG linux.lsmod.Lsmod
   ```

   The stacker logs `AArch64 layer: dtb=… kaslr=… va_bits=…` with `-vv`. It needs either a
   VMCOREINFO note in the image or the symbols `kimage_voffset`, `swapper_pg_dir` and `init_task`
   in the ISF.
4. **Plausibility of layouts.** `task_struct.comm` must point at `"swapper/0"` relative to
   `init_task`; a pid list with sensible names and parents is a good sign, garbage names mean
   wrong offsets (usually upstream headers instead of NVIDIA's, or a config mismatch).

These are consistency checks. They do not show that a plugin's results are correct; see
[validation.md](validation.md) for how the shipped plugins were validated against ground truth.

5. **Kernel-version-dependent parts.** Run `jetson.files.VmemmapCheck --pid <pid>` (both
   derivations of the `struct page` base must agree), and add an entry for the new kernel version
   to the table in `plugins/jetson/kcheck/status.py` (system-call table sizes, kernel stack size);
   without it the integrity suite reports no system-call entries. Then index the new ISF with
   `tools/isf/banner_index.py`. Details: [symbol-index.md](symbol-index.md).

## Sharing your symbols

An ISF holds kernel types, link-time addresses and the banner; it contains no user data. If you
build one for another L4T release, please open a "symbols for another kernel" issue or a pull
request with the ISF, the banner, the package versions and the route you used. **Do not attach
memory images, kernel logs, process lists or plugin outputs.**
