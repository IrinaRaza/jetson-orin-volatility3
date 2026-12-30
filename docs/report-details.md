# Details behind the contest report

This file holds the implementation and validation details that the contest report "Volatility 3
Support for the NVIDIA Jetson Orin Nano" summarises in its appendix. "The entry" is this release.
Section numbers and Tables 1, 3 and 4 refer to the report. Tables A to E are in this file. The
file adds no new measurement.

## 1. Implementation details

This section compares the entry with pull request #1088, lists the six framework methods that the entry replaces in memory and presents details absent from the other documents. Those documents describe the implementation: `docs/plugins.md`, `docs/upstream-notes.md` (each change to standard code, and four further faults of standard code), `docs/symbols-from-image.md` and `docs/symbols-from-debuginfo.md` (the two symbol routes).

**Layer and stacker.** Without an accepted table from a VMCOREINFO note, the stacker searches the physical image for `swapper/0`, derives the position of `init_task`, tries 48-bit and 39-bit widths and applies the same `init_task` check as with the note. In a test that hid the note, the stacker built on all six study images the same page table, boot-time address offset and address width as with the note, and `pslist` produced identical output. This exploratory test was added after the main validation, outside the pre-specified criteria. On the real images, 2 MiB blocks also occur in the kernel mappings.

**Plugins.** `jetson.dmabufs` reads NVIDIA's `nvmap` driver structures; the others read standard Linux structures.

**The six replaced methods.** Volatility imports every module of a plugin directory given with `-p`, and its automagic (the step that prepares layers and symbol tables without input from the user) then uses the layer and stacker classes that these modules define. At that import, the six replacements of Table A are made (Section 2). The entry's stacker has stack order 30, ahead of the Intel Linux stackers, and is excluded for Windows and macOS plugins. According to its code, the stacker finds no AArch64 note or symbol table on an x86 image and returns nothing. Each plugin class declares 2.11.0 as its minimum framework version, the only check of the framework release at load. The release records no upstream issue or pull request for the replaced methods. Unit tests check that the widened requirements keep the Intel architectures, and cover the guarded stackers.

The widened requirement is one that lists an Intel architecture, and an Intel layer still meets it; the x86-only `check_idt` keeps its requirement. The entry's own plugins are also added to the exclusion lists of the Intel stackers. The address conversion uses the page array (`vmemmap`, in which the kernel keeps one entry for each physical page), and `linux.pagecache` relies on this conversion. For an unreadable file inode the standard code raises an error, and the last row of Table A concerns directory-entry names.

| Method replaced in memory | Change | Acts on |
| ---------------------------------- | ---------------------------------------- | ---------------------- |
| `get_requirements` of each standard Linux plugin class | adds `AArch64` to the layer requirement | every run |
| `stack` of the four Intel stackers | returns nothing on an AArch64 layer | AArch64 layers; the entry's plugins |
| `page.to_paddr()` | adds the AArch64 conversion of a `struct page` address to a physical address | AArch64 layers only |
| `ModuleExtract.extract_module()` | writes the AArch64 machine type of ELF, the file format of programs and modules | AArch64 kernels only |
| `vm_area_struct.is_valid()` | judges an area with an unreadable file inode by its address range | every image |
| `qstr.name_as_str()` | returns an empty string for a name longer than 255 bytes | every image |

**Table A.** Framework methods replaced in memory.

| Area | Pull request #1088 | This entry |
| ------------------------ | ---------------------------------- | ---------------------------------------- |
| Installation | a change to the framework | plugin and symbol directories beside Volatility 3 2.28.2 |
| Page sizes | 4, 16 and 64 KiB | 4 KiB |
| Address width | up to 52 bits | 48 bits on real images; 39 bits in synthetic tests |
| Tested hardware | per its description, several devices, among them a Jetson with an older kernel | one Jetson Orin Nano with two L4T kernels |
| How the page table is found | a search for `init_task`, then a trial of page sizes and address widths | the VMCOREINFO note; a search as the fallback |
| Standard Linux plugins | accept only Intel layers as shipped | run through a compatibility module |
| Symbol tables | built by the user from a debug kernel | recovered from the image and rebuilt from NVIDIA's sources |
| Device plugins | none given in its description | five |
| Validation against device records | none given in its description | Section 5 |

**Table B.** Pull request #1088 and this entry.

**Comparison run with pull request #1088.** On contest sample 1, #1088, run with this entry's symbol table, independently recovered the same page-table base and boot-time address offset. This comparison checks one layer against the other; the two layers identified both values by different methods. A separate copy of the #1088 source tree was edited so that its standard plugins accept an AArch64 layer (125 lines in 123 files, no layer code). The run of 15 December 2026 used #1088's head commit, `5ee05ce7` of 20 October 2024. `pslist`, `proc.Maps` and `elfs` then ran on its layer. The layers agreed on the target task, user ELF headers and memory-area geometry. Their dma-buf path text differed.

**Symbol tables.** About 54,700 symbols typed only by the full route lack the comparison of Section 2, and the running kernel's other bytes remain subject to the image's separate forensic checks. The symbol addresses of the second Jetson kernel come from the device's `/proc/kallsyms`, and criterion C0 of Table C shows that the symbol tool rebuilds the same list from the image.

## 2. Validation details

The other documents contain every comparison on the six study images with its numbers and its criterion: `docs/validation.md` (layer, device plugins, file content, module extraction, integrity tests) and `docs/research/n1n2-results.md` (each of the 32 standard plugins on each image, and the cross-checks between plugins).

**Standard plugins.** Linux forensic capabilities were ranked from the sources in reference [12] of the report before any plugin output was examined, and the 23 highest-ranked map to the 32 plugins (`docs/research/n1n2-plan.md`). Of the five plugins that print no rows, none are expected from four on these images; the expectation for the shell-history plugin `bash` is unknown. The standard `check_syscall` prints `UNKNOWN` for three entries that it reads beyond the 462-entry AArch64 table. In the cross-check of `pslist` with `pidhashtable`, the share was exactly 0.990 (297 of 300; criterion 0.99) on the second image of the CPU-only workload; the cause of these few differences was not examined.

**Device plugins.** The dma-buf areas are ordinary page mappings, and the pagemap reports their pages. A process can map only a part of a pinned buffer. On the first image of the GPU workload, the two pinned areas contain 118,519 and 9,604 pages; the process had mapped all of the first and 1,151 of the second, and the split on the second image was not recorded. On the seventh image, four buffer kinds were characterised with `jetson.gpubuffers`, and its two pinned host buffers (64 MiB and 4 MiB) had 0 content mismatches.

**Code versions.** Eleven documentation files differ between release 3.0.1 and the submitted release 3.0.4, among them the README of the test module and this new file. The results fall into two groups. *Measured with release 3.0.1:* the second run on the second Jetson kernel, both sample validators and every result for which the report or this file names that release. *Measured with earlier code:* all other results. Release 3.0.0 is the version directly before 3.0.1 and was not published. The six study images used release 3.0.0 or the earlier code that `docs/validation.md` records. Three defects were found on the first images and fixed before their final runs: one in `jetson.pageowner`, one in the handling of memory areas and one in the comparison tool. No criterion was changed, and the second images repeated the results. Four parts have identical files in releases 3.0.0 and 3.0.1: the layer, the compatibility module, `jetson.pageowner` and `jetson.gpubuffers`. Release 3.0.1 contains the changes for Linux 5.15 and corrects how `jetson.files` and the holder search of `jetson.dmabufs` read the descriptor table. The first run on the second Jetson kernel used an interim version: release 3.0.0 with the changes for Linux 5.15 (`jetson.dmabufs`, integrity checks, symbol tool), before the correction of the descriptor table.

**Table 3 of the report, further notes.** *Six standard plugins:* the six plugins are `pslist`, `pstree`, `psaux`, `proc.Maps`, `lsof` and `boottime`. The five checks are the process list, the fields of the target process, the memory areas, the boot time and the open files of the target. The names of the found processes match (criterion 0.99). *Buffer list of `jetson.dmabufs`:* the two views agree on the six study images. The second-kernel result used release 3.0.1. *Hidden test module:* the outcome follows the written pass rule. The item count of one other check differed from the prediction (Section 5.4). *Layer, user pages:* the criterion for pinned pages was 0.99. *Memory areas:* the criterion covers range and class and an equal count of dma-buf areas. *`jetson.gpubuffers`:* its counts of mapped pages equal those of the page records. *Five deliberate changes:* two system-call entries, one unlinked module, one driver function pointer and one renamed eBPF program.

**Runs with release 3.0.1.** Both sample validators pass: 14 of 14 checks on sample 1 and 2 of 2 on sample 2. The two checks on sample 2 are the kernel banner and ALERTs in the three expected integrity checks only. On sample 1, `pslist`, `jetson.gpubuffers`, `jetson.pageowner` and `jetson.integrity` produced identical output, and `jetson.dmabufs --owners` reported the same 245 buffers. The holder runs on the first image of the GPU workload and on the seventh image produced identical output. The open-file listing was run on sample 1 (766 rows; 729 with release 3.0.0), on the first image of the GPU workload (841 files; 792), on the second-kernel image and on a further image of the main kernel. Of the regular files that the standard `lsof` shows open on the second-kernel image, release 3.0.1 lists 143 of 143 held only through a descriptor and 19 of 19 also mapped (release 3.0.0: 0 of 143 and 19 of 19); on the further image it lists 35 of 35 held only through a descriptor. The integrity tests and buffer lists of the six study images and the comparison of file content were not repeated as a whole with release 3.0.1.

**Holders on the seventh image.** The device records listed 113 pairs of a process and an item, and `jetson.dmabufs` reported 149 pairs. The plugin found all 90 recorded pairs whose item is a dma-buf. The 23 recorded pairs that the plugin lacks are GPU device nodes, other GPU descriptors and two driver library files. The 59 reported pairs that the records lack belong to the second test program.

**Second Jetson kernel.** Each criterion is scored on its own. The image was run twice, and Table C reports the second run, with release 3.0.1; its notes name each difference. The rule written before the capture calls the layer and symbols *validated* when four criteria all pass: symbol tool, layer, process and page translation. Here one of the four could not be counted (layer) and one was missed (process), so the layer and symbols of this kernel are not *validated*. The status *partly validated* was assigned after the runs (definitions before Table 1 of the report).

| Criterion | Pass rule | Result | Outcome |
| --------------------- | ------------------------------------ | ------------------------------- | ---------- |
| C0 Symbol tool | the symbol list rebuilt from the image equals the reference list | 192,061 lines, equal byte for byte | passed |
| C1 Layer | `init_task` reads as process 0, `swapper/0` | scripted test faulty (note below) | uncounted |
| C2 Processes | `pslist` finds 0.95 of the recorded processes, with equal names | 299 of 327 names equal; 327 of 327 PIDs found | missed |
| C3 Page translation | 0.99 of the test pages translate to the recorded physical pages | 4,096 of 4,096 | passed |
| C4 Standard plugins | the 31 plugins other than `timeliner` finish without error | 31 of 31, in the first run | passed |
| C5 `jetson.pageowner` | 0.99 of the test and pinned-buffer pages go to the right process | 4,096 of 4,096; 8,192 of 8,192 | passed |
| C6 `jetson.gpubuffers` | the pinned buffer is reported, and its dump has 0 mismatches | 8,192 pages dumped, 0 mismatches | passed |
| C7 `jetson.dmabufs` | 0.99 of the stable dma-bufs match | 285 of 285 | passed |
| C8 dma-buf holders | recall and precision of 0.99 | recall 1.000 (115 of 115); precision 1.000 | passed |
| C9 `jetson.files` | the open files of the marker process, with the recorded paths | both recorded files, and five more | missed |

**Table C.** The ten criteria of the second Jetson kernel.

Each threshold is a minimum ("at least"). C0 passed in both runs, against this kernel's reference list. C1 requires that the layer is built and verified. C4: with release 3.0.1, 12 plugins were rerun with byte-identical output, and 19 were carried over; the layer, the compatibility module and the three symbol tables of this kernel (kernel, `nvmap`, `nvgpu`) are the same. C6 reports the buffer with its size and present pages. C7 matches by inode, size and exporter. C8 compares with the recorded dma-buf holders; the first run found 114 of 115, and the descriptor fix finds one more holder, which holds a buffer through a descriptor only. C9 covers open regular files; in the first run both recorded files were missing, and Section 5.3 explains the cause for C2 and C9. Note on C1: the test script looked for process 0 in the `pslist` output, which never lists that process, so the scripted test could pass on no image. The layer's own check of `init_task` and a separate read of `init_task` made after the runs both show process 0, `swapper/0`. The scores of C3 and C5 to C7, and the output of the integrity checks and of `pslist`, are the same in both runs.

**Ubuntu virtual machine.** The first image had a boot-time address offset of 0 and checks chosen after its capture, so it counts as a run only. The two later images had a random offset (`0x24ae04e20000` and `0x2e59e2740000`) and six checks written before the capture. Five checks passed in both runs, among them the recovery of the offset and the read-back of all 4,096 test pages. The process-name check was missed: the names matched for 83 of 96 and 77 of 92 processes, and every mismatch is a kernel thread whose recorded name is longer than the 15 characters that the kernel keeps. Under the rule written before the captures, a missed check keeps the status *runs, not validated*. The symbol table of these images was converted from the kernel's own type data (BTF) for this test. The false ALERT of the eBPF check is for the kernel's own HID tail-call program for input devices.

## 3. Results tables in full

The labels L and 1 to 5 are the steps of Figure 1 of the report. An asterisk marks a study-image result whose last full run used code before release 3.0.1.

| Capability | Compared with | Result | Outcome |
| ------------------------ | --------------------------- | ------------------------------------- | ---------- |
| L: Layer: user pages of the target | page records, six study images | 122,468 to 213,954 pages per image, all matched (criterion 0.98) | passed |
| L: Layer: kernel addresses | no page records exist for kernel pages | indirect evidence (note a) | no criterion |
| 3: Memory areas of the target (`jetson.gpubuffers --all-vmas`) | the device's `maps` record, six study images | 158 to 290 areas per image, all matched (criterion 0.99) | passed |
| L: Content read through the layer | the known pattern, two test-buffer images | 118,518 pages in the right order, 0 byte mismatches | passed |
| 3: `jetson.pageowner` | page records, six study images | recall and precision 1.0 for every class of target-process pages (note b) | passed |
| 1: Six standard plugins | device records, six study images | 5 of 5 checks passed; `pslist` found 0.956 to 0.973 of the recorded processes (criterion 0.95) | passed |
| 3: `jetson.gpubuffers` | page records, four images with a pinned buffer | recall and precision 1.0 for the pages of pinned buffers (criterion 0.99) | passed |
| 2: `jetson.dmabufs`: buffer list&ast; | its per-process view; the device's buffer list | 229 of 229 buffers on the seventh image; 285 of 285 stable buffers on the second Jetson kernel (with release 3.0.1) | passed |
| 4: `jetson.files`: content&ast; | NVIDIA's signed package, six study images | 27,071 to 30,774 pages per image, 0 differ (note c) | passed |
| 5: `jetson.integrity`: clean images&ast; | rules fixed before the runs; six study images and sample 1 | 0 ALERT | passed |
| 5: `jetson.integrity`: five deliberate changes&ast; | the changed item, in a temporary edited view of one study image | 5 of 5 raised their ALERT | passed |
| 5: `jetson.integrity`: hidden test module | a written prediction, sample 2 | the 3 predicted ALERTs and no ALERT on another check (Section 5.4) | passed |

**Table D.** Results that met their criterion or had none.

Notes to Table D (section 2 has the notes on the other rows):

- (a) Each kernel area has its own evidence.
    - Kernel image mapping: the first task reads as process 0 on every image.
    - Linear map of RAM: the process list passed its comparison.
    - Module area: 149 of 149 module Build-IDs equal the packaged ones. A Build-ID is the identifier that the build stores in each module.
    - Page array: 85 of 85 cached pages of a module file equal the package on the first image of each workload.
- (b) Criteria existed for the pinned-buffer class (0.99 each, four images) and the driver class (recall 0.95) only. Two other pages of each target have separate classes without a criterion (Section 5.4).
- (c) These are the recovered pages that have a packaged copy, about 7 % of the recovered pages on one image. The other pages were not compared page by page.

| Missed criterion | Measured, against the criterion | Cause | Recommended action |
| -------------------- | ------------------------- | ------------------------------ | ------------------------- |
| 2: Holders of dma-bufs (`jetson.dmabufs`), seventh image | recall 0.80, precision 0.60; criterion 0.99 for each | The holder records also count GPU items that are not dma-bufs, and a second test program ran between the two records. | Treat a reported holder as a lead; for a buffer that the process maps, confirm it with `jetson.gpubuffers --pid`. |
| 4: Open-file listing (`jetson.files`), second-kernel image | both recorded files and five more; the rule requires equal sets | The plugin also lists two empty files and three mapped library files. | Expect the files that a process maps in the list. |
| 1: Section sizes of extracted modules, six study images | sizes differ; the rule requires equal sizes | The kernel keeps no section sizes. | Identify a module by its Build-ID (149 of 149 equal). |
| 1: Library paths of the standard `library_list`, five study images | 0.15 of paths equal; criterion 0.99 | On the one image examined, most differing paths are a shorter, link-style form; whether they are links remains open. | Use `proc.Maps`, which passed its comparison. |
| 1: Process names, second Jetson kernel | 299 of 327 equal; criterion 0.95 | The device record adds a work-queue name to 28 kernel workers. | Match a kernel worker by its PID (327 of 327 found). |
| 5: No criterion: eBPF check on other kernels | virtual machine: 1 false ALERT per image; second Jetson kernel: 16 ALERT rows among 22 programs | The allow-list contains the programs of `systemd` and of the acquisition tool on the main kernel. | Read such an ALERT as: the program is absent from that allow-list. |

**Table E.** Missed criteria, causes and actions.
