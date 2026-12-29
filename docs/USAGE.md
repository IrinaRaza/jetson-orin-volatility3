# Usage manual for the contest sample

## Before you start

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
VOL=".venv/bin/vol -s symbols -p plugins -f sample.lime"
sha256sum -c --ignore-missing contest-sample-1.SHA256SUMS
$VOL banners.Banners
```

The sample is rebuilt from the download as `sample.lime` (see the README); `contest-sample-1.SHA256SUMS` lists the downloaded files. The examples below use the target process of the sample, `e04-hostalloc` with PID 13907; the outputs are cut to the first rows. Check its digest before analysis. `banners.Banners` prints the kernel banner. The supplied symbols target kernel `6.8.12-1021-tegra`. A different banner needs matching symbols. Recovered bytes go under `work/`.

## The analysis curve

Run the same standard plugin first with the base installation, then with this repository's symbols and plugins:

```sh
.venv/bin/vol -f sample.lime linux.pslist.PsList
$VOL linux.pslist.PsList
```

The first command runs Volatility 3 without this repository. Volatility 3 2.28.2 has no AArch64 layer, so it cannot build a kernel layer for the image. The second command prints the process list through the supplied AArch64 layer and kernel symbols.

```text
Volatility 3 Framework 2.28.2

Unsatisfied requirement plugins.PsList.kernel.layer_name: 
Unsatisfied requirement plugins.PsList.kernel.symbol_table_name: 

A translation layer requirement was not fulfilled.  Please verify that:
...
```

```text
Volatility 3 Framework 2.28.2

OFFSET (V)  PID  TID  PPID  COMM  UID  GID  EUID  EGID  CREATION TIME  File output
0xffff00008018a580  1  1  0  systemd  0  0  0  0  2026-12-11 06:06:45.000000 UTC  Disabled
0xffff0000801892c0  2  2  0  kthreadd  0  0  0  0  2026-12-11 06:06:45.000000 UTC  Disabled
0xffff00008018ddc0  3  3  2  pool_workqueue_  0  0  0  0  2026-12-11 06:06:45.000000 UTC  Disabled
0xffff00008018b840  4  4  2  kworker/R-rcu_g  0  0  0  0  2026-12-11 06:06:45.000000 UTC  Disabled
0xffff00008018cb00  5  5  2  kworker/R-rcu_p  0  0  0  0  2026-12-11 06:06:45.000000 UTC  Disabled
0xffff000080188000  6  6  2  kworker/R-slub_  0  0  0  0  2026-12-11 06:06:45.000000 UTC  Disabled
0xffff0000801a12c0  7  7  2  kworker/R-netns  0  0  0  0  2026-12-11 06:06:45.000000 UTC  Disabled
0xffff0000801a3840  9  9  2  kworker/0:1  0  0  0  0  2026-12-11 06:06:45.000000 UTC  Disabled
0xffff0000801a4b00  10  10  2  kworker/0:0H  0  0  0  0  2026-12-11 06:06:45.000000 UTC  Disabled
0xffff0000801a2580  12  12  2  kworker/R-mm_pe  0  0  0  0  2026-12-11 06:06:45.000000 UTC  Disabled
... (270 more rows)
```

The layer, stacker, symbols and AArch64 compatibility code enable this standard plugin. Each row comes from the kernel's task list in the image. Compare the rows with the process list in the device records shipped with the sample (see [SAMPLE-VALIDATION.md](SAMPLE-VALIDATION.md)).

## jetson.pageowner

**Question it answers.** Which process and mapping can be associated with each captured physical page?

**Command.**

```sh
$VOL -o work/sample-pageowner jetson.pageowner --target-pid 13907 --preset ai-inference --output-csv
$VOL jetson.pageowner --pfn 0x138310
```

**Main options.**

| Option | Meaning |
| --- | --- |
| `--target-pid <pid>` | Summarize ownership relative to one target process. |
| `--preset ai-inference` | Apply the rule set used for the recorded page attribution validation. |
| `--rules <file>` | Layer a TOML rule file over the preset. |
| `--output-csv` | Write one row per PFN and retained owner to `pageowner.pfn.csv`. |
| `--pfn <pfn>` | Show owners of a physical frame number. |
| `--phys-offset <address>` | Show owners of the page containing a physical address. |
| `--by-process` | Summarize mapped pages by process and kind. |

**Output columns.** The summary and page query have different schemas.

| Column | Meaning |
| --- | --- |
| `Scope`, `Owner` | Summary scope and its owner label. |
| `Outcome`, `Owner class` | Page outcome and target-oriented class. |
| `Pages`, `MiB`, `CSV` | Count, size and optional CSV name. |
| `Query`, `PFN`, `Physical`, `In image` | Requested page, frame, address and capture presence. |
| `PID`, `COMM`, `Virtual` | Owning process and virtual address. |
| `VMA start`, `VMA end`, `VmFlags`, `Path` | Mapping range, flags and path. |
| `Kind`, `Owners` | Mapping kind and total owner count. |

The query also prints `Owner class`. A shared page can have several rows. `UNMAPPED` covers pages without a user page-table owner, including kernel and free pages. `OUTSIDE_IMAGE` identifies a mapped PFN absent from LiME ranges. Use the same preset for ground-truth classification.

**Example on the sample.**

```text
Volatility 3 Framework 2.28.2

Scope	Owner	Outcome	Owner class	Pages	MiB	CSV

none		UNMAPPED	UNMAPPED	1701247	6645.5	
other		OTHER_PROCESS	OTHER_PROCESS	151709	592.61	
other		PAGEMAP_INVISIBLE	PAGEMAP_INVISIBLE	1	0.0	
process		OUTSIDE_IMAGE	OUTSIDE_IMAGE	1	0.0	
target		TARGET_ANON	TARGET_ANON	3708	14.48	
target		TARGET_CUDA_HOST	TARGET_CUDA_HOST	118518	462.96	
target		TARGET_DRIVER	TARGET_DRIVER	3096	12.09	
target		TARGET_OTHER_MAPPING	TARGET_OTHER_MAPPING	761	2.97	

# jetson.pageowner --pfn 0x138310
Volatility 3 Framework 2.28.2

Query	PFN	Physical	In image	PID	COMM	Virtual	VMA start	VMA end	VmFlags	Path	Kind	Owner class	Owners

pfn 0x138310	0x138310	0x138310000	True	13907	e04-hostalloc	0x100000000	0x100000000	0x100200000	rd wr sh mr mw me ms dc de dd	/dmabuf:	DMABUF_SMALL	N/A	1
```

**How far to trust it.** validated (page ownership under `--preset ai-inference`) — owner classes against the pagemap ground truth, six images; 2.0.0 reproduces the validated internal 1.x output line by line after the renames.

## jetson.gpubuffers

**Question it answers.** Which process mappings represent GPU or device buffers, and which pages are present in the capture?

**Command.**

```sh
$VOL jetson.gpubuffers --pid 13907
```

**Main options.**

| Option | Meaning |
| --- | --- |
| `--pid <pid>` | Restrict rows to the selected process. |
| `--all-vmas` | Include every VMA and its classification. |
| `--min-size <bytes>` | Skip smaller mappings. |
| `--pfn-list` | Write virtual-address, PFN and image-presence CSV records. |
| `--dump` | Write mapped bytes, filling absent pages with zeroes. |
| `--maxsize <bytes>` | Limit the mapping size accepted for a dump. |
| `--preset ai-inference`, `--rules <file>` | Choose or extend the classification rules. |

**Output columns.**

| Column | Meaning |
| --- | --- |
| `PID`, `COMM` | Process ID and task name. |
| `Start`, `End`, `Size` | Mapping bounds and byte length. |
| `Perms`, `VmFlags`, `Path` | Access permissions, VMA flags and mapped path. |
| `Kind`, `Owner class` | Mapping kind and page attribution class. |
| `Pagemap visible` | Whether pagemap can expose this mapping. |
| `Present pages`, `In image`, `PFN runs` | Present pages, captured pages and contiguous PFN runs. |
| `PFNs`, `File output` | PFN summary and optional written file. |

`--all-vmas` is useful for comparing the target with its saved `/proc/<pid>/maps`. A dump is meaningful when the page table and buffer bytes remained stable through acquisition. Check the known pinned-buffer pattern before interpreting recovered content.

**Example on the sample.**

```text
Volatility 3 Framework 2.28.2

PID  COMM  Start  End  Size  Perms  VmFlags  Path  Kind  Owner class  Pagemap visible  Present pages  In image  PFN runs  PFNs  File output
13907  e04-hostalloc  0x100000000  0x100200000  2097152  rw-s  rd wr sh mr mw me ms dc de dd  /dmabuf:  DMABUF_SMALL  TARGET_DRIVER  yes  16  16  16  0x138310+1,0x138312+1,0x138314+1,0x138316+1,(+12 runs)  Disabled
13907  e04-hostalloc  0x100200000  0x100400000  2097152  rw-s  rd wr sh mr mw me ms dc de dd  /dmabuf:  DMABUF_SMALL  TARGET_DRIVER  yes  9  9  2  0x15fdd0+8,0x15fed0+1  Disabled
13907  e04-hostalloc  0x100400000  0x100410000  65536  rw-s  rd wr sh mr mw me ms dc de dd  /dmabuf:  DMABUF_SMALL  TARGET_DRIVER  yes  16  16  1  0x15ffd0+16  Disabled
13907  e04-hostalloc  0x100410000  0x100420000  65536  rw-s  rd wr sh mr mw me ms dc de dd  /dmabuf:  DMABUF_SMALL  TARGET_DRIVER  yes  16  16  1  0x15ffe0+16  Disabled
13907  e04-hostalloc  0x100420000  0x100620000  2097152  rw-s  rd wr sh mr mw me ms dc de dd  /dmabuf:  DMABUF_SMALL  TARGET_DRIVER  yes  2  2  2  0x15fff0+1,0x1600f0+1  Disabled
13907  e04-hostalloc  0x100620000  0x100820000  2097152  rw-s  rd wr sh mr mw me ms dc de dd  /dmabuf:  DMABUF_SMALL  TARGET_DRIVER  yes  2  2  2  0x1601f0+1,0x1602f0+1  Disabled
13907  e04-hostalloc  0x100820000  0x100a20000  2097152  rw-s  rd wr sh mr mw me ms dc de dd  /dmabuf:  DMABUF_SMALL  TARGET_DRIVER  yes  2  2  2  0x15f380+1,0x15f490+1  Disabled
13907  e04-hostalloc  0x100a20000  0x100c20000  2097152  rw-s  rd wr sh mr mw me ms dc de dd  /dmabuf:  DMABUF_SMALL  TARGET_DRIVER  yes  3  3  2  0x15ed30+1,0x15f5a0+2  Disabled
... (57 more rows)
```

**How far to trust it.** validated — VMA ranges and classes against the recorded `/proc/<pid>/maps`; pinned-buffer dump byte-exact; six images, reproduced by 2.0.0 after the renames.

## jetson.dmabufs

**Question it answers.** Which dma-bufs exist in the kernel list, and which processes or devices refer to them?

**Command.**

```sh
$VOL jetson.dmabufs --owners
```

**Main options.**

| Option | Meaning |
| --- | --- |
| `--owners` | Show one row per buffer reference. |
| `--pid <pid>` | Select buffers held or mapped by a process. |
| `--exporter <name>` | Select an exporter name. |
| `--pfn-list` | Write a CSV of known buffer PFNs. |
| `--dump` | Write buffer bytes in buffer order when its pages are known. |
| `--maxsize <bytes>` | Cap the size of a buffer dump. |

**Output columns.** With `--owners`, `PID` and `Reference` replace `Processes` and `References`.

| Column | Meaning |
| --- | --- |
| `Address`, `Exporter`, `Size`, `Name` | Kernel object address, exporter, byte size and buffer name. |
| `Inode`, `File refs` | Associated inode and file reference count. |
| `Attachments`, `Devices` | Attachment count and device names. |
| `Processes` / `PID`, `COMM` | Holder count or owner PID, and task name. |
| `References` / `Reference` | Reference summary or individual fd/VMA reference. |
| `Page source`, `Pages`, `In image` | Source of PFNs, page count and captured count. |
| `Check`, `File output` | Internal consistency note and optional dump name. |

The kernel list includes buffers without a user process reference. Compare mapped buffers with `jetson.gpubuffers` and the saved maps. A page source derived from an owner VMA carries different evidence from one read from an nvmap handle. Dumps may contain camera frames or application data.

**Example on the sample.**

```text
Volatility 3 Framework 2.28.2

Address  Exporter  Size  Name  Inode  File refs  Attachments  Devices  PID  COMM  Reference  Page source  Pages  In image  Check  File output
0xffff0000e113f800  nvmap_dmabuf  485449728    512  3  1  17000000.gpu  13907  e04-hostalloc  vma 0x1021c4000-0x11f0ba000  nvmap-pages  118518  118518  ok  Disabled
0xffff0000e113ee00  nvmap_dmabuf  19660800    511  2  1  17000000.gpu  -1      nvmap-pages  4800  4800  ok  Disabled
0xffff0000c6152e00  nvmap_dmabuf  2097152    510  2  1  17000000.gpu  -1      nvmap-pages  512  512  ok  Disabled
0xffff0000c6153a00  nvmap_dmabuf  3825664    509  2  1  17000000.gpu  -1      nvmap-pages  934  934  ok  Disabled
0xffff0000c6153c00  nvmap_dmabuf  147456    508  2  1  17000000.gpu  -1      nvmap-pages  36  36  ok  Disabled
0xffff0000c6153e00  nvmap_dmabuf  5451776    507  3  1  17000000.gpu  13907  e04-hostalloc  vma 0x101c91000-0x1021c4000  nvmap-pages  1331  1331  ok  Disabled
0xffff0000c6152800  nvmap_dmabuf  65536    506  3  1  17000000.gpu  13907  e04-hostalloc  vma 0x101c81000-0x101c91000  nvmap-pages  16  16  ok  Disabled
0xffff0000c6153600  nvmap_dmabuf  2097152    505  3  1  17000000.gpu  13907  e04-hostalloc  vma 0x101a81000-0x101c81000  nvmap-pages  512  512  ok  Disabled
... (239 more rows)
```

**How far to trust it.** validated for list consistency on six images (nvmap exporter) — the kernel's own dma-buf list is intact; every dma-buf mapping of the validated `jetson.gpubuffers` maps exactly one listed buffer; pinned-buffer pages are contained in the buffer's pages; target counts equal the recorded maps. Kernel-side holders of buffers no process holds are attributed by inference.

## jetson.files.Files

**Question it answers.** Which open, mapped or mounted files retain cached pages that can be recovered?

**Command.**

```sh
$VOL -o work/sample-files jetson.files.Files --source both --cached-only --dump
```

**Main options.**

| Option | Meaning |
| --- | --- |
| `--source open|tree|both` | Select process references, mount tree entries or both. |
| `--tmpfs-only` | Keep memory-file-system entries. |
| `--deleted-only` | Keep entries with zero links. |
| `--cached-only` | Keep files with at least one cached page. |
| `--path-prefix <prefix>` | Restrict paths by prefix. |
| `--dump` | Stream cached pages to sparse files and write manifest and page CSVs. |

**Output columns.**

| Column | Meaning |
| --- | --- |
| `Source`, `FS` | Discovery view and file-system type. |
| `Inode`, `Ino`, `Size`, `Nlink` | Inode address, number, byte size and link count. |
| `Deleted`, `Processes`, `PIDs` | Deletion marker and process references. |
| `File pages`, `Cached`, `In image`, `Up to date` | Logical pages and cache/capture state. |
| `Coverage`, `Shadows` | Cached fraction and XArray shadow entries. |
| `Path`, `File output` | Reconstructed path and optional sparse file. |

The manifest records which logical pages were written. A hole in a sparse output file is missing evidence, even when a file viewer displays zero bytes. The `open` source can include deleted files and memory files held by a process. Use `VmemmapCheck` before recovery on a new image.

**Example on the sample.**

```text
Volatility 3 Framework 2.28.2

Source  FS  Inode  Ino  Size  Nlink  Deleted  Processes  PIDs  File pages  Cached  In image  Up to date  Coverage  Shadows  Path  File output
open  ext4  0xffff0000833cdc68  2229595  1800  1  no  2  13762,13875  1  1  1  1  1.000  0  /etc/sudoers  file.ffff0000833cdc68.sudoers.dat
open  ext4  0xffff00008830c598  2229257  4206  1  no  1  297  2  2  2  2  1.000  0  /etc/systemd/nv-tee-supplicant.sh  file.ffff00008830c598.nv-tee-supplicant.sh.dat
open  ext4  0xffff0000887925a8  2229271  2727  1  no  1  867  1  1  1  1  1.000  0  /etc/systemd/nvmemwarning.sh  file.ffff0000887925a8.nvmemwarning.sh.dat
open  ext4  0xffff000089c4d348  1966107  6032  1  no  1  13876  2  2  2  2  1.000  0  /home/sample/dev/contest-sample/collect.sh  file.ffff000089c4d348.collect.sh.dat
open  ext4  0xffff000089c4e588  1966108  1060376  1  no  1  13907  259  259  259  259  1.000  0  /home/sample/dev/contest-sample/e04-hostalloc  file.ffff000089c4e588.e04-hostalloc.dat
open  ext4  0xffff000089c4fc58  1966109  1850632  1  no  1  13965  452  452  452  452  1.000  0  /home/sample/dev/contest-sample/lemon.nocoreuni.aarch64  file.ffff000089c4fc58.lemon.nocoreuni.aarch64.dat
open  ext4  0xffff0000ac12a118  1966133  2365  1  no  1  13965  1  1  1  1  1.000  0  /home/sample/dev/contest-sample/out/CONTEST-SAMPLE-1/T2/lemon.log  file.ffff0000ac12a118.lemon.log.dat
open  tmpfs  0xffff00008a7a8660  3097  8192  0  yes  1  2445  2  2  2  2  1.000  0  /memfd:/.glXXXXXX (deleted)  file.ffff00008a7a8660..glXXXXXX__deleted_.dat
... (8147 more rows)
```

**How far to trust it.** content recovery validated on six images; listings plausibility-checked — recovered pages of packaged files byte-identical to NVIDIA's signed packages (FR-0 to FR-2, including the hold-out images with frozen code); whole-file hashes equal (descriptive); only pages of packaged files can be checked (about 7 % of the recovered pages on the test-buffer image).

## jetson.files.VmemmapCheck

**Question it answers.** Does the inferred `struct page` array point file-backed process pages to the expected file offsets?

**Command.**

```sh
$VOL jetson.files.VmemmapCheck --pid 13907
```

**Main options.**

| Option | Meaning |
| --- | --- |
| `--pid <pid>` | Required process whose file pages are checked. |

**Output columns.**

| Column | Meaning |
| --- | --- |
| `PID`, `COMM` | Process ID and task name. |
| `vmemmap`, `Source` | Selected page-array base and its source. |
| `From VMCOREINFO`, `From memstart_addr`, `Consistent` | Independent base derivations and agreement. |
| `Scored`, `Agree` | Checked file pages and matches. |
| `Mapping differs`, `Index differs`, `Anon (CoW)`, `Unreadable` | Mismatch and excluded-page counts. |
| `Agreement` | Scored match fraction. |

Run this before file recovery when the image or symbol table changes. Read the mismatch counts alongside `Scored`: a small agreement fraction can follow from a wrong page-array base or a damaged capture.

**Example on the sample.**

```text
Volatility 3 Framework 2.28.2

PID	COMM	vmemmap	Source	From VMCOREINFO	From memstart_addr	Consistent	Scored	Agree	Mapping differs	Index differs	Anon (CoW)	Unreadable	Agreement

13907	e04-hostalloc	0xfffffbfffe000000	vmcoreinfo	0xfffffbfffe000000	0xfffffbfffe000000	yes	2689	2689	0	0	356	0	1.000000
```

**How far to trust it.** validated — both derivations of the `struct page` base agree; every file page of the target points back to its file and offset; six images.

## jetson.integrity

**Question it answers.** Which checked kernel pointers, lists and objects need closer examination?

**Command.**

```sh
$VOL jetson.integrity --details
```

**Main options.**

| Option | Meaning |
| --- | --- |
| `--details` | Include INFO and ALERT items beneath check summaries. |
| `--all-items` | Include OK items too. |
| `--no-stacks` | Skip the kernel-stack unwind. |

**Output columns.**

| Column | Meaning |
| --- | --- |
| `Check`, `Item` | Check name and summary or examined object. |
| `Address`, `Location` | Object address and classified code location. |
| `Status`, `Reason` | Rule result and its explanation. |
| `OK`, `INFO`, `ALERT` | Counts on a summary row. |

An ALERT requires examination of the item and its surrounding kernel state. INFO marks an explained condition under the rule set. The stack check can report inconsistent chains when capture pages came from different moments. Read the per-item rows before drawing a conclusion from summary counts.

**Example on the sample.**

```text
Volatility 3 Framework 2.28.2

Check  Item  Address  Location  Status  Reason  OK  INFO  ALERT
syscalls.native  462 items  N/A  -  INFO  -  315  147  0
* syscalls.native  native[18]  0xffffa828c87f00c0  kernel!__arm64_sys_ni_syscall  INFO  not implemented (ni_syscall)  N/A  N/A  N/A
* syscalls.native  native[42]  0xffffa828c87f00c0  kernel!__arm64_sys_ni_syscall  INFO  not implemented (ni_syscall)  N/A  N/A  N/A
* syscalls.native  native[244]  0xffffa828c87f00c0  kernel!__arm64_sys_ni_syscall  INFO  not implemented (ni_syscall)  N/A  N/A  N/A
* syscalls.native  native[245]  0xffffa828c87f00c0  kernel!__arm64_sys_ni_syscall  INFO  not implemented (ni_syscall)  N/A  N/A  N/A
* syscalls.native  native[246]  0xffffa828c87f00c0  kernel!__arm64_sys_ni_syscall  INFO  not implemented (ni_syscall)  N/A  N/A  N/A
* syscalls.native  native[247]  0xffffa828c87f00c0  kernel!__arm64_sys_ni_syscall  INFO  not implemented (ni_syscall)  N/A  N/A  N/A
* syscalls.native  native[248]  0xffffa828c87f00c0  kernel!__arm64_sys_ni_syscall  INFO  not implemented (ni_syscall)  N/A  N/A  N/A
* syscalls.native  native[249]  0xffffa828c87f00c0  kernel!__arm64_sys_ni_syscall  INFO  not implemented (ni_syscall)  N/A  N/A  N/A
* syscalls.native  native[250]  0xffffa828c87f00c0  kernel!__arm64_sys_ni_syscall  INFO  not implemented (ni_syscall)  N/A  N/A  N/A
* syscalls.native  native[251]  0xffffa828c87f00c0  kernel!__arm64_sys_ni_syscall  INFO  not implemented (ni_syscall)  N/A  N/A  N/A
* syscalls.native  native[252]  0xffffa828c87f00c0  kernel!__arm64_sys_ni_syscall  INFO  not implemented (ni_syscall)  N/A  N/A  N/A
* syscalls.native  native[253]  0xffffa828c87f00c0  kernel!__arm64_sys_ni_syscall  INFO  not implemented (ni_syscall)  N/A  N/A  N/A
* syscalls.native  native[254]  0xffffa828c87f00c0  kernel!__arm64_sys_ni_syscall  INFO  not implemented (ni_syscall)  N/A  N/A  N/A
... (221 more rows)
```

**How far to trust it.** partly validated — no false alarms on six images with no known tampering; detection logic checked with synthetic controls on one image; no real implants tested. The `kernel_stacks` check is plausibility-checked.

## jetson.syscalls

**Question it answers.** Where do native and compatibility system-call entries point?

**Command.**

```sh
$VOL jetson.syscalls --flagged
```

**Main options.**

| Option | Meaning |
| --- | --- |
| `--table all|native|compat` | Select system-call tables. |
| `--flagged` | Show entries whose status differs from OK. |

**Output columns.**

| Column | Meaning |
| --- | --- |
| `Table`, `Table address`, `Index` | Table identity, base address and entry number. |
| `Handler`, `Symbol`, `Location` | Handler pointer, resolved symbol and code location. |
| `Status`, `Reason`, `Size` | Rule result, explanation and table-size note. |

**Example on the sample.**

```text
Volatility 3 Framework 2.28.2

Table  Table address  Index  Handler  Symbol  Location  Status  Reason  Size
native  0xffffa828c9ca0980  18  0xffffa828c87f00c0  __arm64_sys_ni_syscall  kernel  INFO  not implemented (ni_syscall)  kernel 6.8.12-1021-tegra source constant; next-symbol check passed
native  0xffffa828c9ca0980  42  0xffffa828c87f00c0  __arm64_sys_ni_syscall  kernel  INFO  not implemented (ni_syscall)  kernel 6.8.12-1021-tegra source constant; next-symbol check passed
native  0xffffa828c9ca0980  244  0xffffa828c87f00c0  __arm64_sys_ni_syscall  kernel  INFO  not implemented (ni_syscall)  kernel 6.8.12-1021-tegra source constant; next-symbol check passed
native  0xffffa828c9ca0980  245  0xffffa828c87f00c0  __arm64_sys_ni_syscall  kernel  INFO  not implemented (ni_syscall)  kernel 6.8.12-1021-tegra source constant; next-symbol check passed
native  0xffffa828c9ca0980  246  0xffffa828c87f00c0  __arm64_sys_ni_syscall  kernel  INFO  not implemented (ni_syscall)  kernel 6.8.12-1021-tegra source constant; next-symbol check passed
native  0xffffa828c9ca0980  247  0xffffa828c87f00c0  __arm64_sys_ni_syscall  kernel  INFO  not implemented (ni_syscall)  kernel 6.8.12-1021-tegra source constant; next-symbol check passed
native  0xffffa828c9ca0980  248  0xffffa828c87f00c0  __arm64_sys_ni_syscall  kernel  INFO  not implemented (ni_syscall)  kernel 6.8.12-1021-tegra source constant; next-symbol check passed
native  0xffffa828c9ca0980  249  0xffffa828c87f00c0  __arm64_sys_ni_syscall  kernel  INFO  not implemented (ni_syscall)  kernel 6.8.12-1021-tegra source constant; next-symbol check passed
... (192 more rows)
```

**How far to trust it.** partly validated — no false alarms on six images with no known tampering; detection logic checked with synthetic controls on one image; no real implants tested.

## jetson.modules

**Question it answers.** Do module records agree across the kernel list, sysfs, trees and memory scan?

**Command.**

```sh
$VOL -o work/sample-modules jetson.modules --build-id --dump --name nvmap
```

**Main options.**

| Option | Meaning |
| --- | --- |
| `--build-id` | Read GNU Build-ID notes. |
| `--dump` | Write an AArch64 ELF for listed modules. |
| `--name <name>` | Select a module name. |
| `--no-scan` | Skip the memory scan. |
| `--loose-scan` | Use the less restrictive scan admission rule. |

**Output columns.**

| Column | Meaning |
| --- | --- |
| `Name`, `Address`, `State` | Module identity, address and state. |
| `Text`, `Text size` | Code address and length. |
| `In list`, `In sysfs`, `In mod_tree`, `In scan` | Presence in each view. |
| `Build-ID`, `Status`, `Reason`, `File` | Build identifier, verdict, explanation and optional dump. |

**Example on the sample.**

```text
Volatility 3 Framework 2.28.2

Name	Address	State	Text	Text size	In list	In sysfs	In mod_tree	In scan	Build-ID	Status	Reason	File

nvmap	0xffffa828c08fd100	LIVE	0xffffa828c08db000	102400	True	True	True	True	b44a5ecc61a8f9e46f245ab9a275c9e7460a725f	OK	-	nvmap.0xffffa828c08fd100.ko
```

**How far to trust it.** partly validated — no false alarms on six images with no known tampering; detection logic checked with synthetic controls on one image; no real implants tested.

## jetson.bpf

**Question it answers.** Which eBPF objects and perf attachments remain in the kernel, and who owns them?

**Command.**

```sh
$VOL jetson.bpf
```

**Main options.**

| Option | Meaning |
| --- | --- |
| `--kind all|program|map|link|perf_event` | Restrict the object kind. |

**Output columns.**

| Column | Meaning |
| --- | --- |
| `Kind`, `ID`, `Address`, `Name` | Object category, ID, address and name. |
| `Type`, `Attach`, `Tag` | Kernel type, attachment and program tag. |
| `Code/Program`, `Owners`, `Rule` | Code or linked-program address, process owners and matched rule. |
| `Status`, `Reason` | Rule result and explanation. |

**Example on the sample.**

```text
Volatility 3 Framework 2.28.2

Kind  ID  Address  Name  Type  Attach  Tag  Code/Program  Owners  Rule  Status  Reason
program  21  0xffff800081c87000  sd_devices  BPF_PROG_TYPE_CGROUP_DEVICE  -  3a0ef5414c2f6fca  0xffff800081ce99bc  1:systemd  BENIGN  INFO  systemd device cgroup program
program  22  0xffff800081c89000  sd_fw_egress  BPF_PROG_TYPE_CGROUP_SKB  -  6deef7357e7b4530  0xffff800081ceb9fc  1:systemd  BENIGN  INFO  systemd firewall program
program  23  0xffff800081c8b000  sd_fw_ingress  BPF_PROG_TYPE_CGROUP_SKB  -  6deef7357e7b4530  0xffff800081d29bd4  1:systemd  BENIGN  INFO  systemd firewall program
program  24  0xffff800081ce7000  sd_devices  BPF_PROG_TYPE_CGROUP_DEVICE  -  40ddf486530245f5  0xffff800081d2b8e4  1:systemd  BENIGN  INFO  systemd device cgroup program
program  25  0xffff800081d27000  sd_fw_egress  BPF_PROG_TYPE_CGROUP_SKB  -  6deef7357e7b4530  0xffff800081d8ba20  1:systemd  BENIGN  INFO  systemd firewall program
program  26  0xffff800081d87000  sd_fw_ingress  BPF_PROG_TYPE_CGROUP_SKB  -  6deef7357e7b4530  0xffff800081fc93f0  1:systemd  BENIGN  INFO  systemd firewall program
program  27  0xffff800081d89000  sd_fw_egress  BPF_PROG_TYPE_CGROUP_SKB  -  6deef7357e7b4530  0xffff8000835477fc  1:systemd  BENIGN  INFO  systemd firewall program
program  28  0xffff800081fc7000  sd_fw_ingress  BPF_PROG_TYPE_CGROUP_SKB  -  6deef7357e7b4530  0xffff80008354b7bc  1:systemd  BENIGN  INFO  systemd firewall program
program  29  0xffff800081fcb000  sd_devices  BPF_PROG_TYPE_CGROUP_DEVICE  -  ee0e253c78993a24  0xffff800083789734  1:systemd  BENIGN  INFO  systemd device cgroup program
program  33  0xffff800083803000  sd_devices  BPF_PROG_TYPE_CGROUP_DEVICE  -  40ddf486530245f5  0xffff800083844aac  1:systemd  BENIGN  INFO  systemd device cgroup program
... (13 more rows)
```

**How far to trust it.** partly validated — no false alarms on six images with no known tampering; detection logic checked with synthetic controls on one image; no real implants tested.

## Standard plugins on AArch64

This short selection records results from the six-image study. The full matrix, including image-specific failures and checks against device records, is in [n1n2-results.md](research/n1n2-results.md).

| Standard plugin | Recorded result |
| --- | --- |
| `linux.pslist.PsList`, `linux.pstree.PsTree`, `linux.psaux.PsAux` | Device-record checks passed on all six images. |
| `linux.proc.Maps` | Device-record checks passed; one hold-out run stopped after partial output. |
| `linux.lsof.Lsof`, `linux.boottime.Boottime` | Device-record checks passed on all six images. |
| `linux.psscan.PsScan`, `linux.pidhashtable.PIDHashTable`, `linux.lsmod.Lsmod` | Independent kernel views agreed within the stated criteria. |
| `linux.pagecache.InodePages` | Cached pages of a packaged module matched its reference bytes on development images. |
| `linux.pagecache.RecoverFs` | plausibility-checked. |

The symbols and validation cover one device and one kernel build. GPU pages without a CPU mapping cannot be assigned to a process through its page tables. A LiME capture spans minutes, so a page table, kernel list and data page can represent different instants. Keep the sample outputs with their capture record when reporting findings.
