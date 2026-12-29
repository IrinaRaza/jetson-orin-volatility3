# Device artefacts: dma-buf inventory, framebuffer, module extraction (v2)

Status: validation plan fixed 2026-10-12, before `jetson.dmabufs` was run on any image. Results are
added below the plan; the plan is not edited afterwards. Changes after data are dated deviations.

Summary (2026-10-13): DB-1, DB-2 and DB-3 pass on all six images (three development, three
hold-out). Images were read from verified local copies in `~/.cache/v2-images/` (host rule), not in
place as the plan's table says; the bytes are the same (SHA-256 checked against `receiver.json`).

## Validation plan

### Images

| Name in this document | Run | Path |
| --- | --- | --- |
| test-buffer image (development) | D-1 | `<study-dir>/evidence/formal/D-1/T2/D-1-T2.lime` |
| GPU-workload image (development) | B-1 | `…/formal/B-1/T2/B-1-T2.lime` |
| CPU-workload image (development) | A-1 | `…/formal/A-1/T2/A-1-T2.lime` |
| hold-out images | D-2 / B-2 / A-2 | `<archive>/formal/<RUN>/T2/<RUN>-T2.lime` |

E04 targets: the test-buffer image's target is the `cudaMallocHost` test allocator (one pinned
buffer of 485,449,728 B); the GPU-workload and CPU-workload images' target is `llama-server`.

### What `jetson.dmabufs` reports

Every `struct dma_buf` on the kernel's export list (`db_list.head`, the list behind
`/sys/kernel/debug/dma_buf/bufinfo`): size, exporter name (`exp_name`), buffer name, file
reference count, inode number, attachments and the attached device names, the processes that hold
the buffer's file in a file descriptor or map it in a VMA, and the buffer's pages when the exporter
lets them be found (nvmap: the handle's page array or carve-out base; other exporters: the
attachments' cached scatter lists), with how many of those pages are in the image.

### DB-1 List integrity

The walk returns to the list head without a loop or unreadable link, and each entry is checked:
`size > 0` and a multiple of 4096, and `file->private_data` points back to the `dma_buf`.

**Criterion DB-1:** on each development image, the walk ends at the head and ≥ 0.99 of entries pass
both checks.

### DB-2 Consistency with `jetson.gpubuffers` (validated in v1)

* DB-2a: every VMA that `jetson.gpubuffers --all-vmas` (all processes) classes as a dma-buf
  (`CUDA_HOST` or `DMABUF_SMALL`) has its `vm_file` equal to the file of exactly one inventory
  entry. Criterion: 100 % on each development image.
* DB-2b: for each `CUDA_HOST` VMA, the matching buffer's size is ≥ the VMA size. Criterion: 100 %.
* DB-2c: when the buffer's pages are known (nvmap page array), the set of PFNs present in the
  `CUDA_HOST` VMA (page-table walk) is a subset of the buffer's page set. Criterion: 100 % of
  `CUDA_HOST` VMAs whose buffer pages are known.
* DB-2d: test-buffer image: an nvmap buffer of exactly 485,449,728 B is mapped by the target, and
  the number of `CUDA_HOST` buffers and their total size are reported for all images.

### DB-3 E04 counts

For the E04 target process, the number of its VMAs that map an inventory buffer equals the number
of `/dmabuf:` lines in E04's `logical/T2.maps` (59, 60 and 0 on the test-buffer, GPU-workload and
CPU-workload images). Criterion: equal on each development image.

### DB-4 Descriptive (no threshold)

Per image: buffers and bytes per exporter, attachment device names, number of owning processes,
buffers with no owner, pages known / in the image.

### FB Framebuffer (descriptive)

Stock `linux.graphics.fbdev.Fbdev` lists the framebuffers (device, driver id, resolution, bpp);
with Pillow installed it can export each one as PNG. The PNG is screen content: it is written only
under `work/` or `~/.cache`, is not opened for this report, and is never committed. Reported: the
listing and whether the export succeeded.

### MX Module extraction

Criteria MX-1..MX-4 are in [file-recovery.md](file-recovery.md#mx-module-extraction).

### Hold-out

After the development criteria pass and the code is frozen at a recorded commit, DB-1, DB-2 and DB-3
are run on the hold-out images (DB-3 against each run's own `T2.maps`). If time does not allow, the
hold-out is recorded as not run.

---

## Design: `jetson.dmabufs.DmaBufs` (`plugins/jetson/dmabufs.py`)

* **Walk:** `db_list.head` (static `struct dma_buf_list db_list` in `drivers/dma-buf/dma-buf.c`, in
  the DWARF ISF) through `dma_buf.list_node`, with a loop guard; this is the list debugfs `bufinfo`
  prints. Per buffer: `size`, `exp_name`, `name`, `priv`, `file`; from the file: `f_count`, inode
  number, and the back-pointer check `file->private_data == dma_buf`; attachments through
  `dma_buf.attachments` / `dma_buf_attachment.node`, each device named as `dev_name()` does
  (`init_name`, else `kobj.name`).
* **Owners:** one pass over every thread-group leader's fd table (raw read of the fd array) and VMA
  list builds `struct file → [(pid, comm, "fd n" | "vma start-end")]`; a buffer's owners are the
  entries for its `file`. `--owners` prints one row per reference, `--pid` filters.
* **Pages**, in order of preference:
  1. exporter `nvmap_dmabuf` (L4T's allocator for CUDA, NvMedia, camera and display): `priv` is
     `struct nvmap_handle_info` → `handle`; a page-allocated handle has `pgalloc.pages`
     (`struct page *` array, low 2 bits are nvmap tags, masked as `nvmap_to_page()` does), a
     carve-out handle has `carveout->base` (contiguous). Types come from the nvmap module ISF
     (`symbols/linux/jetson-orin-6.8.12-1021-tegra-nvmap-dwarf.json.xz`), the first plugin to use it;
  2. other exporters: the scatter list cached in an attachment (`attach->sgt`, chained entries
     followed);
  3. otherwise the pages present in owner VMAs (page-table walk), which may be a subset.
  PFNs come from `struct page` addresses through the image's `vmemmap` (see file-recovery.md).
* **Output:** address, exporter, size, name, inode, file refs, attachments, devices, owners
  (count, comm, fd/VMA references), page source, pages known, pages in the image, check (`ok` or the
  failed list checks). `--pfn-list` writes `dmabuf.<addr>.pfns.csv`; `--dump` writes the buffer
  bytes in buffer order (only when the order is known: nvmap pages/carve-out or sgt; `--maxsize`,
  default 1 GiB). Buffers can hold model weights, camera frames or screen content: dumps go to
  `work/`.

Dependencies: `jetson.vmainfo` (process layers, VMA iteration, physical extent), `jetson.files`
(open-file table) and `jetson.linux_compat` (`vmemmap`). It does not import `rules`, `gpubuffers`
or `pageowner`; the cross-check with `jetson.gpubuffers` is done by `tests/validate_dmabufs.py`
on CSV output (kind names matched by substring, so the v2 `TARGET_*` renames are accepted).

```sh
$VOL jetson.dmabufs                                   # one row per buffer
$VOL jetson.dmabufs --owners --pid <pid>              # one row per (buffer, fd/VMA reference)
$VOL -o work/run jetson.dmabufs --exporter nvmap_dmabuf --pfn-list
$VOL -o work/run jetson.dmabufs --pid <pid> --dump    # buffer bytes (may be personal data)
```

## Results (development images, 2026-10-13)

Code at `3ff4570` (plugin code unchanged since `08c452f`). Target PIDs from E04 `analysis.json`.

### Pass/fail

| ID | Criterion | test-buffer (dev) | GPU-workload (dev) | CPU-workload (dev) |
| --- | --- | --- | --- | --- |
| DB-1 | walk ends at head; ≥ 0.99 entries pass size + back-pointer | **PASS** 240/240 | **PASS** 241/241 | **PASS** 68/68 |
| DB-2a | every gpubuffers dma-buf VMA → exactly one buffer | **PASS** 92/92 | **PASS** 93/93 | **PASS** 33/33 |
| DB-2b | buffer size ≥ CUDA_HOST VMA size | **PASS** 1/1 | **PASS** 2/2 | n/a (no CUDA_HOST VMA) |
| DB-2c | CUDA_HOST VMA PFNs ⊆ buffer pages | **PASS** 1/1 (118,518 ⊆ 118,518) | **PASS** 2/2 (118,519 ⊆ 118,519; 1,151 ⊆ 9,604) | n/a |
| DB-2d | test-buffer image: nvmap buffer of exactly 485,449,728 B mapped by the target | **PASS** | – | – |
| DB-3 | target dma-buf VMAs = `/dmabuf:` lines in `T2.maps` | **PASS** 59 = 59 | **PASS** 60 = 60 | **PASS** 0 = 0 |

DB-2c is stronger than a size check: the nvmap handle's page array, read from kernel memory, holds
every physical page that the page-table walk of `jetson.gpubuffers` (validated against E04 pagemap in
v1) finds in the CUDA_Host mapping. On the GPU-workload image the smaller CUDA_Host buffer
(9,604 pages) had only 1,151 pages mapped by the process; the inventory has all 9,604, in the image.

### DB-4 inventory (descriptive)

| | test-buffer (dev) | GPU-workload (dev) | CPU-workload (dev) |
| --- | --- | --- | --- |
| buffers / bytes | 240 / 612,622,336 | 241 / 651,964,416 | 68 / 56,586,240 |
| exporters | `nvmap_dmabuf` only | `nvmap_dmabuf` only | `nvmap_dmabuf` only |
| pages known (nvmap page arrays) / in image | 149,566 / 149,566 | 159,171 / 159,171 | 13,815 / 13,815 |
| CUDA_Host buffers (≥ 16 MiB, mapped) | 1, 485,449,728 B | 2, 524,791,808 B (485,453,824 + 39,337,984) | 0 |
| attached to `17000000.gpu` only / gpu + `13800000.display` / `13800000.display:nvdisplay-niso` / none | 236 / 2 / 1 / 1 | 237 / 2 / 1 / 1 | 65 / 2 / 1 / 0 |
| buffers with an owning process / without | 90 / 150 | 91 / 150 | 31 / 37 |
| owners (buffers per process) | target 59, gnome-shell 20, Xorg 13 | llama-server 60, gnome-shell 20, Xorg 13 | gnome-shell 20, Xorg 13 |

No camera (V4L2/videobuf2), DRM-PRIME or dma-heap exporter was present on these images
(`CONFIG_DMABUF_HEAPS` is off in this kernel; no camera pipeline was running; the display's
buffers are nvmap buffers attached to `13800000.display`). The 150 (37) buffers without an owner
have no fd or VMA in any process, but their file reference count is 2 or more and each is attached
to the GPU (one also to the display), so kernel-side users keep them alive. A process-based view
(`jetson.gpubuffers`, `/proc/<pid>/maps`) cannot see them; their pages are all in the image. The 1-page difference between the
GPU-workload CUDA_Host buffer (118,519 pages) and the test-buffer one (118,518) is the allocation
sizes, not the plugin: both equal their VMA.

### Run time

`jetson.dmabufs`: 13–15 s, 0.65–0.66 GB (with `--owners --pfn-list` 14–20 s). Most of it is
stacking; the walk and the owner table take a few seconds.

## Hold-out (code frozen at `8af7de4`, 2026-10-13)

| ID | test-buffer (hold-out) | GPU-workload (hold-out) | CPU-workload (hold-out) |
| --- | --- | --- | --- |
| DB-1 | **PASS** 244/244 | **PASS** 245/245 | **PASS** 72/72 |
| DB-2a | **PASS** 92/92 | **PASS** 93/93 | **PASS** 33/33 |
| DB-2b / DB-2c | **PASS** 1/1, 1/1 | **PASS** 2/2, 2/2 | n/a |
| DB-2d | **PASS** 485,449,728 B buffer mapped by the target | – | – |
| DB-3 | **PASS** 59 = 59 | **PASS** 60 = 60 | **PASS** 0 = 0 |
| buffers / bytes / pages in image | 244 / 612,884,480 / 149,630 | 245 / 652,226,560 / 159,235 | 72 / 56,848,384 / 13,879 |
| CUDA_Host buffers | 1, 485,449,728 B | 2, 524,791,808 B | 0 |

Exporter `nvmap_dmabuf` only on every hold-out image; every known page is in the image.

## Framebuffer (`linux.graphics.fbdev.Fbdev`, stock)

Runs unchanged through `linux_compat`. All three development images: one framebuffer, `fb0`,
driver id `nvidia-drmdrmfb`, 1920×1080, 32 bpp, 8,294,400 B, state RUNNING, 9–11 s. With Pillow
installed (separate venv, Pillow 12.3.0; the lab venv does not have it) `--dump` wrote one PNG per
image (valid PNG header, 1920×1080, about 10 KiB each, mode 0600 under `~/.cache`). The PNGs were not
opened. Their small size suggests a nearly uniform image, which would fit a DRM fbdev emulation
buffer that the desktop does not scan out. That is an inference, not a check. A framebuffer can show
what was on screen; treat exports as personal data.

Pillow is an optional dependency: `pip install Pillow` in the venv that runs `vol`. Stock 2.28.2
`fbdev` needs it even for the listing: without Pillow it logs "PIL (pillow) module is required"
and prints no rows.

## Module extraction

Results and the MX-3 deviation are in [file-recovery.md](file-recovery.md#mx-detail).

## Limits

* Only the nvmap exporter was seen, so the sgt and VMA page sources ran on synthetic tests only.
* nvmap sub-handles, IVM/peer buffers and the nvmap page pool (freed pages kept by nvmap) are not
  decoded; pool pages appear as unowned memory, as in v1.
* `f_count` and the owner table come from different moments of a non-atomic acquisition.
* Device names are `dev_name()`; the inventory does not resolve them to drivers.
