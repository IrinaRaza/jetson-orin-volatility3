# File recovery from memory (v2)

Status: validation plan fixed 2026-10-12, before the new code was run on any image. Results are
added below the plan; the plan itself is not edited afterwards. A criterion changed after data is
recorded as a dated deviation and the original criterion is kept.

Summary (2026-10-13): on all six images (three development, three hold-out) every page-cache page
recovered for a packaged file is byte-identical to the package (0 mismatches in 27,071–30,774 pages
per image), all 14 fully cached E04 L7 files hash-equal, the struct-page base checks out on every
file page of the target, and extracted modules are AArch64 ELF with the packaged Build-ID. MX-3
(equal section sizes) fails by construction of the stock extractor and is explained below.

## Validation plan

### Images

Run codes appear only in this table and in paths. Images are read in place and never copied into this repository.

| Name in this document | Run | Path |
| --- | --- | --- |
| test-buffer image (development) | D-1 | `<study-dir>/evidence/formal/D-1/T2/D-1-T2.lime` |
| GPU-workload image (development) | B-1 | `…/formal/B-1/T2/B-1-T2.lime` |
| CPU-workload image (development) | A-1 | `…/formal/A-1/T2/A-1-T2.lime` |
| test-buffer / GPU-workload / CPU-workload image (hold-out) | D-2 / B-2 / A-2 | `<archive>/formal/<RUN>/T2/<RUN>-T2.lime` (copied one at a time to `~/.cache`, SHA-256 checked against `receiver.json`, deleted after use) |

### FR-0 Struct-page base (vmemmap)

The stock helpers (`page.to_paddr`, used by `linux.pagecache.InodePages` and `RecoverFs`) need the
virtual base of the `struct page` array. On arm64 Linux 6.8:
`vmemmap = VMEMMAP_START − (memstart_addr >> PAGE_SHIFT) × sizeof(struct page)`.
Two derivations from the image are computed independently:

* (a) the kernel's VMCOREINFO text, read through `vmcoreinfo_data` in kernel memory:
  `NUMBER(VMEMMAP_START)` and `NUMBER(PHYS_OFFSET)` (= `memstart_addr`);
* (b) `memstart_addr` read from its symbol, `VA_BITS` from the layer, `sizeof(struct page)` from the
  ISF, with the 6.8 definition `VMEMMAP_START = −2^(VA_BITS − (PAGE_SHIFT − log2(sizeof(struct page))))`.

**Criterion FR-0:** (a) = (b) on each development image.

### FR-1 Known PFNs

Sample: every present page of every file-backed VMA (no VM_PFNMAP/VM_IO, not a dma-buf, not a
device node) of the E04 target process. The PFN comes from the page-table walk, which v1 validated
against E04 pagemap (V2 = 1.0). For each sampled PFN, the struct page at `vmemmap + pfn × 64` is
read and its folio checked: `folio->mapping == vma->vm_file->f_mapping` and
`folio->index + (page − head) == vm_pgoff + (va − vm_start) / 4096`. Pages whose mapping has the
anonymous bit (private copy-on-write pages of a file mapping) are counted separately and not
scored.

**Criterion FR-1:** on each development image, at least 1,000 pages scored and agreement ≥ 0.999.

### FR-2 Page content against package bytes

Reference set: regular files of these Debian packages (L4T R39.2.1, arm64), whose `.deb` SHA-256
must equal the entry in the signed `Packages` index (`repo.download.nvidia.com/jetson/som`, key
fingerprint in `docs/symbols-from-debuginfo.md`):

* already downloaded: `nvidia-l4t-kernel`, `nvidia-l4t-kernel-headers`,
  `nvidia-l4t-kernel-oot-modules`, `nvidia-l4t-kernel-oot-headers`, `nvidia-l4t-kernel-nvgpu`;
* to be downloaded: `nvidia-l4t-core`, `nvidia-l4t-cuda`, `nvidia-l4t-3d-core`.

Matching: an image file and a reference file match when their paths are equal after removing a
leading `/usr` on both sides (merged `/usr`). A matched file is **in scope** when the image inode is
a regular file whose `i_size` equals the reference size. A size difference excludes the file as
"version differs" (both sizes reported, nothing compared).

For each in-scope file, every page-cache page with index `i < ceil(size / 4096)` and `PG_uptodate`
set is compared with reference bytes `[4096·i, min(size, 4096·(i+1)))`. Pages without
`PG_uptodate` are counted, not compared. Reported per image: files in scope, files with at least
one cached page, pages compared, identical, mismatched, not up-to-date, and coverage (cached pages /
file pages, per file and in total).

**Criterion FR-2:** 0 mismatched pages on each development image. Any mismatch is a failure unless
explained with evidence (for example hash evidence that the installed file differs); an explained
mismatch is still reported with its count.

**FR-2s (stock path):** `linux.pagecache.InodePages --find <nvmap.ko path> --dump` runs through the
compat fix, and its output equals the reference bytes on every page `jetson.files` reports as cached
(pages not cached are zero in the stock output). Criterion: identical on each development image.

### FR-3 Whole-file hashes

E04's `logical/L7-T0.sha256` lists the SHA-256 of the llama.cpp build, the E04 tools and the model
file. For each listed file whose every page is cached and up to date (coverage 1.0), the SHA-256 of
the recovered file is compared with the listed hash.

**Criterion FR-3:** every fully covered listed file matches, on each development image. Files with
coverage below 1.0 are reported (coverage only).

### FR-4 Listings and RecoverFs (descriptive, no threshold)

* Stock `linux.pagecache.RecoverFs --tmpfs-only` on each development image: exit status, objects
  by type, recovered bytes, wall time, peak RSS.
* Stock `RecoverFs` over all file systems on the test-buffer image, under an address-space limit
  of 6 GiB (it builds the archive in memory): outcome, counts, time, peak RSS.
* `jetson.files`: number of tmpfs/shmem files, deleted-but-open files and memfd files, cached
  bytes, per image. Counts only; names only for system files, nothing from user homes.

### MX Module extraction

Stock `linux.module_extract.ModuleExtract` for `nvmap` and `nvgpu` on each development image,
compared with `nvmap.ko` (`nvidia-l4t-kernel-oot-modules`) and `nvgpu.ko`
(`nvidia-l4t-kernel-nvgpu`):

* MX-1: ELF header `e_machine` = 0xB7 (EM_AARCH64), 64-bit, little-endian.
* MX-2: `.note.gnu.build-id` descriptor equal to the packaged module's.
* MX-3: every section present in both files has the same `sh_size`. A difference is a failure
  unless explained from the module loader source.
* MX-4 (descriptive): identical-byte fraction of `.text`; for all loaded modules with a packaged
  `.ko`, the number with an equal Build-ID.

### Hold-out

After the development criteria pass, the code is frozen at a recorded commit and FR-0, FR-1, FR-2
and MX-1..3 are run on the three hold-out images with the same criteria. If time does not allow,
the hold-out is recorded as not run; it is not replaced by a weaker check.

---

## Design

### What was broken on arm64

| Stock piece | Problem on these images | Fix (`plugins/jetson/linux_compat.py`) |
| --- | --- | --- |
| `page.to_paddr()` (used by `linux.pagecache.InodePages`, `RecoverFs`, `page.get_content()`, `page.is_valid()`) | Intel only: "vmemmap_start calculation isn't currently supported" | `_enable_aarch64_page_to_paddr()`: on a `LinuxAArch64` kernel layer, `paddr = ((page − vmemmap) / sizeof(struct page)) << 12`; Intel layers still call the stock code |
| `ModuleExtract.extract_module()` (`linux.module_extract`) | always writes `e_machine` = 0x3E (x86-64) | `_enable_aarch64_module_extract()`: rewrites `e_machine` to 0xB7 (EM_AARCH64) when the kernel layer is AArch64 and the header says x86-64 |
| `qstr.name_as_str()` (every dentry name) | reads `d_name.len + 1` bytes whatever the length; a stale dentry with a garbage length made one process allocate many GiB (see "Memory incident") | `_bound_qstr_name()`: a length above NAME_MAX (255) returns `""`, the stock value for an unreadable name |

All three are wrappers installed once when `-p plugins` is loaded (idempotent, marked like the existing
`is_valid` guard); the stock plugin classes and versions are unchanged. The deprecated duplicate
`utilities/module_extract.py` is not patched (no stock plugin uses it).

`vmemmap` comes from the image, never from a constant (`linux_compat.vmemmap_info`, cached on the layer):

* (a) the kernel's own VMCOREINFO text, read through the `vmcoreinfo_data`/`vmcoreinfo_size`
  variables: `NUMBER(VMEMMAP_START) − (NUMBER(PHYS_OFFSET) >> 12) × sizeof(struct page)`;
* (b) `memstart_addr` read from memory, `VA_BITS` of the layer, `sizeof(struct page)` from the ISF,
  with the 6.8 definition `VMEMMAP_START = −2^(VA_BITS − (12 − log2 sizeof(struct page)))`.

(a) is used when present; a disagreement is logged. Both gave `0xfffffbfffe000000` on all images.

### `jetson.files` (new, `plugins/jetson/files.py`)

The stock plugins are the interface for the mount tree (`linux.pagecache.Files`, `InodePages`,
`RecoverFs` now work). `jetson.files.Files` adds what a Jetson examination needed and the stock
ones lack:

* `--source open` (default): every regular file a process holds in an fd or maps in a VMA,
  including deleted-but-open files, memfd and SysV shared memory, which the mount tree does not
  reach; owning PIDs per file. `--source tree` uses the stock tree walk; `both` merges them.
* coverage per file from its own page-cache walk (XArray of `inode->i_mapping`, Linux 6.8
  semantics: child nodes, sibling/retry/zero entries skipped, value entries counted as shadows,
  folios of order *n* expanded to 2^n pages, a folio accepted only if its `mapping` is the inode's
  `address_space`); cached, in-image and up-to-date page counts.
* `--dump`: each listed file is written page by page to its own sparse file (logical size =
  `i_size`), plus `files.manifest.csv` and `files.pages.csv` (index, PFN, in image, up to date,
  dirty) streamed to disk. Nothing is accumulated in memory, unlike stock `RecoverFs`, which builds
  the whole archive and each file in RAM.
* filters `--tmpfs-only`, `--deleted-only`, `--cached-only`, `--path-prefix`.
* path reconstruction with a step limit and cycle check, file/inode/address_space consistency
  check (stale references rejected and counted), names read to NAME_MAX.

`jetson.files.VmemmapCheck --pid N` is the FR-1 self-check: it reports both `vmemmap`
derivations and checks every present file page of the process against its struct page.

Pillow is an optional dependency for stock `linux.graphics.fbdev` only (`pip install Pillow`);
it is not vendored and nothing here needs it (see device-artefacts.md).

### Usage

```sh
VOL=".venv/bin/vol -s symbols -p plugins -f $IMG"
$VOL linux.pagecache.InodePages --find /usr/lib/modules/<release>/updates/nvgpu.ko --dump   # stock, now works
$VOL -o work/run linux.pagecache.RecoverFs --tmpfs-only          # stock; keep to small sets (in-memory archive)
$VOL jetson.files.Files --source open                            # open/mapped files, deleted, memfd
$VOL jetson.files.Files --source both --tmpfs-only               # tmpfs and shmem
$VOL -o work/run jetson.files.Files --source both --cached-only --dump [--path-prefix /usr/lib/]  # streaming recovery
$VOL jetson.files.VmemmapCheck --pid <pid>
$VOL -o work/run linux.module_extract.ModuleExtract --base <module address from linux.lsmod>
```

Recovered files can contain personal data; write them under `work/` or another git-ignored place.

## Method

Inputs and tools: all six images were read from verified local copies in `~/.cache/v2-images/`
(SHA-256 equal to `receiver.json`, staged by the coordinator under the host rule of 2026-10-13), not
in place as the plan's image table says. This is a recorded deviation; the bytes are the same. Lab venv
(Volatility 3 2.28.2, Python 3.14), ISF `symbols/linux/*-dwarf.json.xz`. Every `vol` ran alone
under a 6 GiB memory cap. Reference packages: the five kernel `.deb` already verified in
`docs/symbols-from-debuginfo.md`, and `nvidia-l4t-core`, `nvidia-l4t-cuda`, `nvidia-l4t-3d-core`
`39.2.1-20260806224157` downloaded from `repo.download.nvidia.com/jetson/som` on 2026-10-13; SHA-256
equal to the signed `Packages` index (`277a6fb2…008b`, `a8f65b17…ab51`, `77fcb6c2…8631`).
20,072 reference files in total.

| Step | Command (per image) | Harness |
| --- | --- | --- |
| FR-0/FR-1 | `jetson.files.VmemmapCheck --pid <E04 target>` | table output |
| FR-2/FR-3 | `jetson.files.Files --source both --cached-only --dump --path-prefix <package dirs, /opt tool dirs, the model file>` | `tests/validate_filerecovery.py` |
| FR-2s | stock `linux.pagecache.InodePages --find <nvmap.ko> --dump` | `tests/validate_stock_inodepages.py` |
| MX | `volshell -l --script tests/volshell_extract_modules.py` (stock `ModuleExtract` for every loaded module, one process) | `tests/validate_modules.py` |
| FR-4 | `jetson.files.Files --source open`, `--source both --tmpfs-only`; stock `RecoverFs --tmpfs-only` | counts |

## Results (development images, 2026-10-13)

Code: branch `v2/filerecovery`, development runs at `3ff4570` (plugin code unchanged since
`08c452f`). Counts only.

### Pass/fail

| ID | Criterion | test-buffer (dev) | GPU-workload (dev) | CPU-workload (dev) |
| --- | --- | --- | --- | --- |
| FR-0 | VMCOREINFO = memstart_addr derivation | **PASS** both `0xfffffbfffe000000` | **PASS** same | **PASS** same |
| FR-1 | ≥ 1,000 file pages scored, agreement ≥ 0.999 | **PASS** 2,626/2,626 (356 CoW not scored) | **PASS** 28,236/28,236 (2,954 CoW) | **PASS** 110,601/110,601 (2,954 CoW) |
| FR-2 | 0 mismatched pages | **PASS** 27,071 compared, 27,071 identical | **PASS** 30,774 / 30,774 | **PASS** 30,774 / 30,774 |
| FR-2s | stock InodePages dump = package bytes | **PASS** 85/85 pages (`nvmap.ko`, fully cached), dump size = file size, same page set as `jetson.files` | **PASS** same | **PASS** same |
| FR-3 | fully covered L7 files hash-equal | **PASS** 14/14 match | **PASS** 14/14 | **PASS** 14/14 |
| MX-1 | EM_AARCH64, ELF64 LSB | **PASS** nvmap, nvgpu (and all 149 modules with a package file) | **PASS** | **PASS** |
| MX-2 | Build-ID equal | **PASS** nvmap, nvgpu (149/149 modules) | **PASS** (149/149) | **PASS** (149/149) |
| MX-3 | every common section same size | **FAIL** (by construction, see below) | **FAIL** | **FAIL** |

FR-1 means the struct page found at `vmemmap + PFN × 64` for every file page of the target points
back to the right file (`mapping`) and the right file offset (`index`), so the base is right.

### FR-2 detail

Identical on all three images: 201 reference files in scope, all with cached pages; 12 excluded
as "version differs" (all `modules.*` index files under `/lib/modules/<release>/`, which `depmod`
regenerates on the device, so their size differs from the packaged copy; some appear twice because a
stale inode of the earlier version is still cached). Coverage of in-scope files: 183 files fully
cached, 9–10 at ≥ 0.5, 8–9 below.

| Package | Files | File pages | Compared = identical: test-buffer / GPU-workload / CPU-workload |
| --- | --- | --- | --- |
| nvidia-l4t-kernel (in-tree `.ko`) | 107 | 2,820 | 2,820 / 2,820 / 2,820 |
| nvidia-l4t-kernel-oot-modules | 51 | 2,841 | 2,841 / 2,841 / 2,841 |
| nvidia-l4t-kernel-nvgpu | 4 | 3,279 | 3,279 / 3,279 / 3,279 |
| nvidia-l4t-core | 20 | 916 | 824 / 824 / 824 |
| nvidia-l4t-cuda | 2 | 73 | 73 / 73 / 73 |
| nvidia-l4t-3d-core | 17 | 88,401 | 17,234 / 20,937 / 20,937 |
| **total** | 201 | 98,330 | **27,071 / 30,774 / 30,774**, 0 mismatched, 0 not up to date, 0 outside the image |

Every loaded module's `.ko` page that is in the page cache is byte-identical to the package.
`libcuda.so.1.1` (`/opt/nvidia/l4t-gpu-libs/nvgpu/`) is not in these packages and was not checked.

### FR-3 detail

All 14 distinct files of E04's L7 list (llama-server, 8 llama.cpp/ggml libraries, the GGUF model
file of 491 MB, three E04 tools and the test allocator) are fully cached on all three images, and
the SHA-256 of each recovered file equals the L7 hash: 14/14 on each image. (The list has 23 paths;
9 are symlink aliases of the same files, grouped by hash.)

### MX detail

| Module | `.text` extracted / package | identical bytes in `.text` | sections in both | equal size |
| --- | --- | --- | --- | --- |
| nvmap | 97,764 / 97,764 | 0.917 / 0.917 / 0.897 | 35 | 16 |
| nvgpu | 1,849,416 / 1,849,412 | 0.873 / 0.873 / 0.870 | 32 | 15 |

MX-3 fails as written. Explanation from the loader and the extractor: the kernel does not record
section sizes. `kernel/module/main.c` lays out allocated sections in the module's memory regions with
alignment, and `/sys/module/*/sections` (the `sect_attrs` the extractor reads) holds addresses only.
Stock `ModuleExtract` therefore sizes each section as "next section address − address". Allocated
sections come out equal or larger: alignment padding (+1 to +32 B), the last section of a region
extended to the next region (`.bss`, `__jump_table`, `__ksymtab_strings`), and arm64 sections the
loader sizes at load time (`.plt`, `.init.plt`, `.text.ftrace_trampoline`, which are 1-byte
placeholders in the `.ko`, `module_frob_arch_sections`). `.symtab`, `.strtab` and `.shstrtab` are
rebuilt by the extractor. The `.text` byte differences are relocations applied at load time.

Dated deviation (2026-10-13, after data): a descriptive check was added and labelled post-hoc,
"no allocated PROGBITS/NOBITS section is smaller than in the package". It holds for nvmap and
nvgpu and for 149/149 modules on all three images. MX-3 stays FAIL.

Module identity: 150 modules loaded; 149 have a packaged `.ko` (`tegra_dce` has none in these
packages); all 149 have an equal Build-ID. Two names (`host1x`, `tegra_drm`) exist both in-tree and
in `/updates/`; the loaded ones are the `/updates/` builds (depmod precedence), which is what the
harness compares.

### FR-4 listings (descriptive)

| | test-buffer (dev) | GPU-workload (dev) | CPU-workload (dev) |
| --- | --- | --- | --- |
| `jetson.files --source open`: regular files open or mapped | 778 (ext4 757, tmpfs 17, squashfs 4) | 792 (771, 17, 4) | 793 (772, 17, 4) |
| of which deleted-but-open | 13 (all tmpfs: 12 memfd, 1 SysV shm) | 13 (12, 1) | 13 (12, 1) |
| deleted-but-open on disk file systems | 0 | 0 | 0 |
| cached pages of open files / fully cached files | 143,647 / 626 | 183,460 / 635 | 302,467 / 637 |
| stale fd/VMA file references rejected | logged per run (42 on the GPU-workload image) | | |
| `--source both --tmpfs-only`: tmpfs files / with cached pages / cached pages | 1,474 / 735 / 1,361 | 1,476 / 735 / 1,361 | 1,266 / 735 / 1,361 |
| stock `RecoverFs --tmpfs-only`: dirs / files / symlinks, recovered bytes | 537 / 1,461 / 615, 346,139 B | 539 / 1,463 / 616, 346,716 B | 524 / 1,253 / 615, 346,693 B |
| shadow (evicted) entries seen | 0 | 0 | 0 |

The memfd objects are the NVIDIA GL driver's, PipeWire's and PulseAudio's; names of user files are
not reported. Stock `RecoverFs --tmpfs-only` and `jetson.files` agree: 770 vs 762 cached tmpfs
pages on the GPU-workload image (the 8-page difference is files that `jetson.files` lists under
`open` first).

Full recovery of every cached file (test-buffer image, `jetson.files --source both --cached-only
--dump`): 5,614 files (4,839 from the tree, 775 open-only; ext4 4,658, tmpfs 735, rootfs 161,
squashfs 60), 368,187 pages = 1.51 GB written, 5,296 files fully cached, 24 deleted, 0 write
errors; 1 min 39 s, 0.75 GB peak RSS.

Deviation (2026-10-13): the plan's full stock `RecoverFs` run on the test-buffer image was **not
run**. After two whole-host out-of-memory freezes the host rule forbids building large outputs in
RAM, and stock `RecoverFs` builds the gzip archive and each file in `BytesIO` (this image holds
1.51 GB of cached file data). The streaming run above replaces it as a descriptive result; it is
not the same check.

### Run time and memory (6 GiB cap, one job at a time)

| Step | Wall time | Peak RSS |
| --- | --- | --- |
| `VmemmapCheck --pid` | 7–10 s | 0.53 GB |
| `jetson.files --source open` | 20–21 s | 0.68 GB |
| `jetson.files --source both --tmpfs-only` | 1 min 14 s – 1 min 17 s | 0.73 GB |
| `jetson.files … --dump --path-prefix …` (≈ 1,235 files, ≈ 0.98 GB) | 1 min 23 s – 1 min 27 s | 0.74–0.75 GB |
| stock `InodePages --find --dump` | 44–46 s | 0.69 GB |
| stock `RecoverFs --tmpfs-only` | 1 min 03 s – 1 min 06 s | 0.71 GB |
| all-module extraction (volshell, 150 modules) | 21–24 s | 0.73 GB |

Most of each run is stacking and the stock tree walk; images were in the host page cache.

### Memory incident (2026-10-13)

A `jetson.files` run (draft code, `--source both --dump`) reached about 14 GB RSS in under a minute
and, with the host's swap, froze the VM. Reproduced under the 6 GiB cap: `--source open` alone hit
the cap in 17 s. A run with an address-space limit gave the traceback: stock
`qstr.name_as_str()` → `pointer_to_string(name, d_name.len + 1)` on the dentry of one open file
whose `d_name.len` is garbage (a stale `struct file`), so a single string read asked for gigabytes.
Fixes: names are read to at most NAME_MAX bytes (in `jetson.files` and in the stock helper through
`linux_compat`); the path walk has a step limit and cycle check; fd/VMA file references whose
`file->f_mapping`, `inode->i_mapping` and `mapping->host` do not point at each other are rejected
(42 on the GPU-workload image); the manifest and page CSVs are streamed. Afterwards every run stayed
at 0.53–0.75 GB (1.18 GB for `jetson.gpubuffers`).

## Hold-out (code frozen at `8af7de4`, 2026-10-13)

Same commands and harnesses; plugin code unchanged since `08c452f`.

| ID | test-buffer (hold-out) | GPU-workload (hold-out) | CPU-workload (hold-out) |
| --- | --- | --- | --- |
| FR-0 | **PASS** both `0xfffffbfffe000000` | **PASS** | **PASS** |
| FR-1 | **PASS** 2,628/2,628 (356 CoW) | **PASS** 28,217/28,217 (2,954 CoW) | **PASS** 110,598/110,598 (2,954 CoW) |
| FR-2 | **PASS** 27,071 compared, 0 mismatched | **PASS** 30,774, 0 | **PASS** 30,774, 0 |
| FR-3 | 14/14 match | 14/14 | 14/14 |
| MX-1 / MX-2 | **PASS** nvmap, nvgpu; 149/149 modules AArch64 and Build-ID equal | **PASS** | **PASS** |
| MX-3 | **FAIL** (as on development; post-hoc check holds for 149/149) | **FAIL** | **FAIL** |

FR-2 exclusions were the same 12 `modules.*` index files on every image. FR-2s and FR-4 were
development-only by plan.

## Limits

* One kernel (6.8.12-1021-tegra), 4 KiB pages; the 6.8 `VMEMMAP_START` formula is only the fallback
  (later kernels moved the region; VMCOREINFO is used when present).
* Large folios are handled (order from `_flags_1`, capped at 9) but none was checked on these
  images: ext4 in 6.8 has no large folios and tmpfs huge pages are off by default. Shadow-entry
  counting is unit-tested only (0 seen).
* A LiME image is not atomic; a cached page's struct page and its contents are read at different
  moments. No mismatch was seen on read-only files; files written during acquisition can differ.
* Pages not in the page cache are holes (zeros) in recovered files; `files.pages.csv` says which
  pages are real.
* Module extraction gives loaded code with relocations applied and reconstructed section sizes, not
  the original `.ko`; init sections are freed after load.
