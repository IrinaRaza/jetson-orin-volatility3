# Step-by-step guide: memory forensics of NVIDIA Jetson Orin Nano images with Volatility 3

This guide shows how to analyse a RAM image of an NVIDIA Jetson Orin Nano with Volatility 3 and
this repository (version 3.0.4). It is written for forensic analysts who may be new to Volatility,
to the Jetson, or to both. Every step follows the same pattern:

1. **Command**: what to type, ready to copy.
2. **You see**: a real screenshot, with numbered call-outs.
3. **What the numbers show**: one line per call-out, directly under the screenshot.
4. **What it means**, and **what it does not prove**.

**Example images.** The screenshots come from three of the six images of the validation set
([validation.md](validation.md)): the *GPU-workload image*, the *test-buffer image* and the
*CPU-workload image*, all three in their development capture. The images are not published: they
are lab evidence of about 7.5 GiB each. In the screenshots they appear as
`images/gpu-workload-dev.lime`, `images/test-buffer-dev.lime` and `images/cpu-workload-dev.lime`.

| Example image | What was running on the Jetson | Target process |
| --- | --- | --- |
| GPU-workload image (development) | a local language-model server, `llama-server` (llama.cpp), with GPU inference; a desktop session; the Argus camera daemon, with no camera pipeline running | PID 7496 |
| test-buffer image (development) | the validation test program, which holds one pinned CUDA buffer of 463 MiB filled with a known pattern | PID 7593 |
| CPU-workload image (development) | `llama-server` with CPU-only inference | PID 7477 |

The validation test program is called `e04-hostalloc`; that name, and its page tag `E04GTPG`, appear
in real output in chapter 7. Neither means anything outside the validation. The images hold no case
data, and the screenshots show no personal data.

> [!NOTE]
> In the screenshots, `vol` is a small wrapper that runs Volatility 3 2.28.2 under a memory cap
> with its own cache folder; plain `vol` gives the same output. To keep the text readable, long
> lines in the screenshots are wrapped at 112 columns and wide tables are cropped to the columns
> that matter: a dotted vertical line marks omitted columns. No character is changed.

## Contents

- [0. What this is and what it supports](#0-what-this-is-and-what-it-supports)
- [1. Requirements and installation](#1-requirements-and-installation)
- [2. Getting a memory image](#2-getting-a-memory-image)
- [3. First run](#3-first-run)
- [4. Rule sets and presets](#4-rule-sets-and-presets)
- [5. Processes and kernel modules](#5-processes-and-kernel-modules)
- [6. Triage the kernel first](#6-triage-the-kernel-first)
- [7. GPU, camera and display buffers](#7-gpu-camera-and-display-buffers)
- [8. Who owns each physical page](#8-who-owns-each-physical-page)
- [9. Files in memory](#9-files-in-memory)
- [10. How accurate is it](#10-how-accurate-is-it)
- [11. Case study: an AI inference server](#11-case-study-an-ai-inference-server)
- [12. Handling outputs safely](#12-handling-outputs-safely)
- [13. Troubleshooting](#13-troubleshooting)
- [Appendix A. Command cheat sheet](#appendix-a-command-cheat-sheet)
- [Appendix B. Glossary](#appendix-b-glossary)

## 0. What this is and what it supports

Volatility 3 is the standard open-source framework for analysing memory images. Without additions
it cannot read a Jetson image: it has no translation layer for 64-bit Arm (AArch64), there is no
symbol table for NVIDIA's kernels, and several standard plugins compute AArch64 values the x86 way.
This repository adds the layer, the symbol tables and the AArch64 fixes, so that the standard `linux.*`
plugins run, and adds nine Jetson plugins (`jetson.*`).

A Jetson can be the computer of a **robot**, a **drone**, a **smart camera**, an **edge gateway**
or a **local AI inference server**. Whatever it runs, an examiner of its RAM needs the same things:
which processes ran, the buffers shared with the GPU, camera and display,
which process owned a given physical page, which files were open or cached, whether the kernel was
tampered with, and what the device's drivers held. The guide follows that order.

![Six capability cards with their plugins and evidence status: processes (the 2.x process-role plugin partly validated; linux.pslist, pstree, psaux runs not validated); GPU and camera shared buffers (jetson.gpubuffers and jetson.dmabufs validated); physical page ownership (jetson.pageowner validated; the 2.x text-search plugin experimental); file recovery from memory (jetson.files and jetson.files.VmemmapCheck validated; linux.pagecache.InodePages validated on development images; linux.pagecache.RecoverFs plausibility-checked); kernel integrity (jetson.syscalls, modules, bpf partly validated: no false alarms on six images, synthetic controls on one image, no real implants tested; jetson.integrity partly validated; the 2.x kernel call-stack plugin plausibility-checked); device artefacts (linux.module_extract partly validated; linux.graphics.fbdev and kmsg, iomem, lsmod runs not validated). Underneath: the AArch64 layer and stacker (validated) and the kernel 6.8.12-1021-tegra symbol tables. Footnote: a clean integrity result never proves absence of tampering.](images/fig2-capabilities.png)

*Figure 1. What the profile lets an investigator see, with the evidence status of each plugin. Drawn
for version 2.x: release 3.0 does not include the process-role and text-search plugins, and its
kernel call stacks are the `kernel_stacks` check of `jetson.integrity`.*

**Supported.** One device and one kernel build:

| Item | Supported |
| --- | --- |
| Device | NVIDIA Jetson Orin Nano (AArch64, 4 KiB pages, 48-bit virtual addresses) |
| Software | JetPack 7.2.1 / Jetson Linux (L4T) R39.2.1 |
| Kernel | `6.8.12-1021-tegra` |
| Image format | LiME |
| Volatility | Volatility 3, version **2.28.2** (the tested version); Python 3.11 or later |

Volatility recognises a kernel by its full *banner* string. The symbol tables here match this
banner exactly, character for character:

```text
Linux version 6.8.12-1021-tegra (buildbrain@74e043fc-6c96-4a54-a660-50b30a72108d-97k4-j97dd) (aarch64-none-linux-gnu-gcc (crosstool-NG 1.26.0) 13.2.0, GNU ld (crosstool-NG 1.26.0) 2.40) #1 SMP PREEMPT Thu Aug  6 21:56:04 PDT 2026 ()
```

Any other kernel build, even another `6.8.12-*-tegra`, needs its own symbol table. Step 3.1 shows
how to read the banner of your image. If it differs, see the [symbol index](symbol-index.md) and
[Build your own symbols](build-your-own-symbols.md) before you continue.

**Evidence status.** Each result in this guide carries one of five labels. Use them when you report
findings.

| Label | Meaning | Examples |
| --- | --- | --- |
| **validated** | pre-specified criteria passed against ground truth or reference bytes, on three development images and on three hold-out images (a replication with the code frozen), unless noted; this device and kernel build only | `jetson.pageowner`, `jetson.gpubuffers`, `jetson.dmabufs` (nvmap exporter), `jetson.files` (content recovery), standard `linux.pagecache.InodePages` (development images) |
| **partly validated** | some outputs validated, others not (named where they appear) | the integrity plugins `jetson.syscalls`, `jetson.modules`, `jetson.bpf` and `jetson.integrity`; standard `linux.module_extract` |
| **plausibility-checked** | checked for consistency and against expectations; no ground truth | the `kernel_stacks` check of `jetson.integrity`, standard `linux.pagecache.RecoverFs` |
| **runs-not-validated** | runs and gives output; the output was not checked | most standard `linux.*` plugins |
| **experimental** | not validated; interfaces may change; a hit is a lead, not a finding | none in release 3.0 |

> [!NOTE]
> **Key terms used throughout** (full list in [Appendix B](#appendix-b-glossary))
>
> - **Memory image**: a file holding a copy of the device's RAM, here in **LiME** format.
> - **Page**, **physical page**, **PFN**: 4 KiB blocks of memory and their numbers (Appendix B).
> - **Process**: a running program, identified by its **PID**. Its memory is a set of **regions**
>   (**VMAs**, virtual memory areas).
> - **Page table**: the structure that tells the CPU which physical page backs each virtual page.
>   Reading it from the image is a **page-table walk**.
> - **dma-buf**: a buffer that the kernel shares between drivers and processes (GPU, camera,
>   display). A **CUDA_Host buffer** is pinned memory that a CUDA program shares with the GPU; on
>   this Jetson it is an nvmap dma-buf. The plugins label such regions `CUDA_HOST`.
> - **Units**: KiB, MiB and GiB are binary units (1 KiB = 1,024 bytes, 1 MiB = 1,024 KiB,
>   1 GiB = 1,024 MiB).

## 1. Requirements and installation

You need a Linux (or WSL2) workstation with Python 3.11 or later and git, and enough free disk for
your images and outputs (the 8 GB Jetson Orin Nano gives an image of about 7.5 GiB). The Jetson
plugins used 0.5–1.2 GB of RAM in the validation runs on a workstation with 7.8 GiB of RAM.

### Step 1.1 Install Volatility 3 in a virtual environment

**Command**

```sh
unzip jetson-orin-volatility3-3.0.4.zip
cd jetson-orin-volatility3-3.0.4
python3 -m venv .venv                 # the system Python creates the environment
.venv/bin/pip install volatility3==2.28.2 pytest
.venv/bin/pip install Pillow          # optional: only the standard framebuffer plugin needs it (step 7.6)
```

**You see** (the screenshot used a scratch environment called `demo-venv` and installed Pillow in
the same command)

![Terminal: python3 -m venv demo-venv, then demo-venv/bin/pip install volatility3==2.28.2 pillow, filtered with tail -n 4. pip ends with "Successfully installed pefile-2024.8.26 pillow-12.3.0 volatility3-2.28.2".](images/v2-05-install.png)

*Figure 2. Installing the tested Volatility version into its own Python environment.*

1. A virtual environment keeps this Volatility version apart from any other Python software on the
   workstation.
2. The version is pinned to **2.28.2**, the version the plugins and symbol tables were tested with.
   Pillow is optional.
3. The installation succeeded. Volatility 3 needs one extra package (`pefile`).

**What it means.** A pinned version makes your analysis repeatable: record "Volatility 3 2.28.2"
and the repository version (`git rev-parse HEAD`) in your notes.

Activate the environment so that the command `vol` is found, as in all later screenshots. Run the
commands of this guide **from the repository folder**, because `-s symbols` and `-p plugins` are
paths relative to it.

```sh
source .venv/bin/activate
vol -h > /dev/null && echo ok          # prints: ok
```

### Step 1.2 (optional) Run the test suite

**Command**

```sh
python -m pytest -q tests
```

**You see**

![Terminal: python -m pytest -q tests prints a row of dots, the [100%] marker wrapped onto a second line, and "101 passed, 360 subtests passed in 10.83s" (the screenshot is from an earlier version of the suite).](images/v2-04-tests.png)

*Figure 3. The test suite passes. It needs no memory image. The screenshot is from an earlier version of the suite; release 3.0.1 prints "132 passed, 4 skipped, 362 subtests passed".*

1. The tests build their own AArch64 page tables and a small synthetic image, then run the real
   `vol` command on it.
2. **101 passed**: the AArch64 layer, the rule sets, the AArch64 fixes and the plugin logic work on this
   workstation.

**What it means.** The installation works. The tests use synthetic data only; they say nothing about
accuracy on real images (chapter 10).

### Step 1.3 Check that Volatility finds the Jetson plugins

**Command**

```sh
vol -p plugins -s symbols --help | grep -E '^ +jetson\.'
vol -p plugins -s symbols --help | grep -c -E '^ +jetson\.'
```

**You see**

![Terminal (version 2.x): vol -p plugins -s symbols --help filtered with grep lists twelve plugins: the nine of release 3.0 (jetson.bpf.Bpf, jetson.dmabufs.DmaBufs, jetson.files.Files, jetson.files.VmemmapCheck, jetson.gpubuffers.GpuBuffers, jetson.integrity.Integrity, jetson.modules.Modules, jetson.pageowner.PageOwner, jetson.syscalls.Syscalls) and three 2.x plugins that release 3.0 does not include. The count command prints 12.](images/v2-01-plugins-list.png)

*Figure 4. The Jetson plugins (screenshot of version 2.x; release 3.0 lists nine, and the count
prints 9).*

1. `-p plugins` (long form `--plugin-dirs`) loads this repository's plugin folder; `-s symbols`
   (`--symbol-dirs`) adds its symbol tables.
2. The plugins by full name. For most, the short name works on the command line
   (`jetson.integrity`, `jetson.gpubuffers`, …).
3. Two plugins live in one module: call them by full name, `jetson.files.Files` and
   `jetson.files.VmemmapCheck`.
4. Nine plugins in release 3.0 (the 2.x screenshot shows twelve).

**What it means.** If the `jetson.*` lines are missing, Volatility did not load the plugin folder:
check that you are in the repository folder, or give the full path after `-p`.

## 2. Getting a memory image

This guide starts from an existing image. This chapter is a checklist, not an acquisition manual.

> [!IMPORTANT]
> **Authorisation first.** Acquire memory only with legal authority (warrant, consent or another
> lawful basis) and within its scope. A memory image holds everything that was in RAM: passwords,
> keys, messages, documents, camera frames and screen content of every user of the device.

![Diagram: the Jetson Orin Nano developer kit (8 GB memory shared by CPU and GPU, AArch64, L4T R39.2.1, kernel 6.8.12-1021-tegra) is captured with LEMON, a LiME-format capture of all RAM, over an SSH tunnel into a RAM image (.lime, 8,106,082,560 B in 8 ranges, 1,979,024 pages of 4 KiB, SHA-256 recorded, read-only), analysed on a workstation (Linux on WSL2, 4 cores, 7.8 GiB RAM) with Volatility 3 2.28.2 and the Jetson profile. Footnote: a capture is not instantaneous (7 to 12 minutes for each of the six images used here), so page tables and page contents are read at slightly different moments.](images/fig2-setup.png)

*Figure 5. The set-up used for the validation images.*

**Checklist**

1. **Do not reboot or power down the device before the capture.** RAM is lost when power is
   removed. Capturing memory needs root access (`sudo`) on the device.
2. **Use a LiME-format capture of all RAM.** The plugins read the LiME format, as written by LiME
   or by LEMON. Other formats were not tested.
3. **Example only: a network capture with LiME.** Follow the documentation of the tool and version
   you use ([LiME](https://github.com/504ensicsLabs/LiME), or LEMON's own documentation); the lines
   below only illustrate the idea. LiME is a kernel module and must be built for the exact running
   kernel (on the Jetson, with the matching kernel headers package). Send the image over the
   network rather than writing it to the device's own storage, which would overwrite deleted data:

   ```sh
   # example: on the Jetson (LiME waits for one connection on port 4444)
   sudo insmod ./lime.ko "path=tcp:4444 format=lime"
   ```

   ```sh
   # example: on the workstation, through an SSH tunnel to the Jetson
   ssh -N -L 4444:localhost:4444 <user>@<jetson-address> &
   nc localhost 4444 > jetson.lime
   ```

   Remove the module afterwards (`sudo rmmod lime`). The validation images were captured with LEMON
   over an SSH tunnel (figure 5).
4. **Write down what you did**: date and time with time zone, tool and version, how you logged in,
   and every command. The acquisition changes RAM, and the acquisition tool appears in the image:
   as a process (step 5.1), and, for LEMON, as eBPF programs (step 6.4).
5. **Expect a long capture.** The five validation captures whose time was recorded (8 GB of RAM)
   took 7–12 minutes each. The image is not a snapshot of one instant: page tables, page contents and kernel lists
   are read at different moments (chapter 10).
6. **Hash the image at once and keep it read-only.** In the image's folder:

   ```sh
   sha256sum jetson.lime | tee jetson.lime.sha256
   chmod a-w jetson.lime
   ```

   Check the hash again before each analysis session (`sha256sum -c jetson.lime.sha256`, in the same
   folder).
7. **Check that the file is a valid LiME image.** `tools/lime.py` lists its address ranges (headers
   only; it changes nothing):

   ```sh
   python tools/lime.py /evidence/case-01/jetson.lime      # with the virtual environment active
   ```

   Each line is one range of physical RAM. The validation images had 8 ranges and 1,979,024 pages.
8. **Never put an image into the repository**, not even temporarily. Pass it to `vol` by its path.
   `*.lime` files and the `work/` folder are git-ignored as a precaution; that is not a storage
   place for evidence.

## 3. First run

Set two variables once per session: the image, and an output folder for the case.

```sh
cd jetson-orin-volatility3
source .venv/bin/activate
IMG=/evidence/case-01/jetson.lime        # your image; it is read in place, never copied
OUT=work/case-01                         # git-ignored output folder
mkdir -p "$OUT"
PID=7496                                 # the process you examine (see below)
```

Many steps examine one process, given by its `PID`. Find it in the process list of step 3.3 (or
the process tree of step 5.1) and set the variable, for example for `llama-server`:

```sh
PID=$(awk -F'|' '$6 ~ /^ *llama-server *$/ {gsub(/ /, "", $3); print $3; exit}' "$OUT/pslist.txt")
echo "$PID"
```

Field 3 of that file is `PID`, field 6 `COMM`. The screenshots use PID 7496 (`llama-server`) on the
GPU-workload image, 7593 (the validation test program) on the test-buffer image and 7477
(`llama-server`) on the CPU-workload image.

![Diagram: a Jetson RAM image (LiME, 8.1 GB, read in place) goes to one command (vol -s symbols -p plugins -f image.lime -o work/case plugin). The profile loads: the AArch64 layer with page-table root and KASLR shift from VMCOREINFO, and the symbol table chosen by the kernel banner. Then standard linux.* plugins (pslist, pstree, lsmod, proc.Maps, lsof, sockstat, kmsg) and jetson.* plugins (processes, gpubuffers, pageowner, files, dmabufs, integrity) produce tables on screen, CSV files (-r csv) and files in work/case (page lists, buffer dumps, recovered files, modules). Stacking takes 5 to 10 s warm and about 1 minute cold.](images/fig2-pipeline-analyse.png)

*Figure 6. How one `vol` command works with this profile. Volatility options (`-s`, `-p`, `-f`,
`-o`, `-r`) go before the plugin name; plugin options (`--pid`, `--dump`, …) go after it. Drawn
for version 2.x, whose process-role plugin release 3.0 does not include.*

### Step 3.1 Read the kernel banner

**Command**

```sh
vol -f "$IMG" banners.Banners | grep -F "Linux version 6.8.12-1021-tegra"
```

This needs no symbols, but it scans the whole image (about a minute for 8 GB). Each output line
gives an offset in the image followed by a banner string.
Several lines are normal (copies in log buffers). At least one line must contain the full banner of
chapter 0, from `Linux version 6.8.12-1021-tegra (buildbrain@…` to `… Thu Aug  6 21:56:04 PDT 2026 ()`,
identical character for character. If no line matches, stop and see the
[symbol index](symbol-index.md).

### Step 3.2 Standard Volatility fails

**Command**

```sh
vol -f "$IMG" linux.pslist.PsList
```

**You see** (GPU-workload image)

![Terminal: vol -f images/gpu-workload-dev.lime linux.pslist.PsList. Volatility 3 Framework 2.28.2 reports "Unsatisfied requirement plugins.PsList.kernel.layer_name" and "Unsatisfied requirement plugins.PsList.kernel.symbol_table_name", then "A translation layer requirement was not fulfilled" and "A symbol table requirement was not fulfilled", and ends with "Unable to validate the plugin requirements".](images/v2-02-standard-fails.png)

*Figure 7. Without the profile, Volatility cannot read the Jetson image.*

1. No `-s` and no `-p`: this is standard Volatility.
2. Two requirements are not met: the **layer** (how to translate addresses) and the **symbol
   table** (where kernel structures are).
3. No translation layer: Volatility 3 2.28.2 has Intel layers only; the Jetson CPU is AArch64.
4. No symbol table: Volatility has none for this NVIDIA kernel, and NVIDIA publishes no debug
   symbols for it.

**What it means.** The image is not damaged; Volatility lacks the two pieces this repository
provides.

![Diagram comparing standard Volatility 3 with the Jetson profile on the same image. Standard: translation layer fails (only Intel layers exist), symbol table fails (no table for 6.8.12-1021-tegra), no Linux plugin runs. With the profile: AArch64 layer built (page-table root, KASLR shift from VMCOREINFO), kernel banner matches the 6.8.12-1021-tegra table; plugins run on the test-buffer image (development): linux.pslist 300 processes, linux.lsmod 150 kernel modules, jetson.pageowner owner of 1,979,024 RAM pages, jetson.integrity 12 checks with 0 ALERT.](images/fig2-before-after-schematic.png)

*Figure 8. The same image without and with the profile.*

### Step 3.3 The same command with the profile

**Command**

```sh
vol -s symbols -p plugins -f "$IMG" -r pretty linux.pslist.PsList > "$OUT/pslist.txt"
head -n 30 "$OUT/pslist.txt"
```

**You see** (GPU-workload image)

![Terminal: vol -s symbols -p plugins -r pretty -f images/gpu-workload-dev.lime linux.pslist.PsList redirected to work/pslist.txt, then head -n 30. A table with columns OFFSET (V), PID, TID, PPID, COMM, UID, GID, EUID, EGID, CREATION TIME and File output lists systemd (PID 1), kthreadd (PID 2) and kernel worker threads, created 2026-09-28 10:54:36 UTC.](images/v2-03-pslist.png)

*Figure 9. With `-s symbols -p plugins`, the standard process list runs on the Jetson image (first 28
of 300 processes).*

1. `-s symbols -p plugins`: the two additions. Every command in this guide needs both.
2. The output goes to a file, which you can read, search and hash. Avoid piping `vol` straight
   into `head`: Volatility may stop with a "broken pipe" error when `head` closes early.
3. **OFFSET (V)**: the kernel address of the process structure (`task_struct`). Use it to cite
   exactly which structure a row came from.
4. **PID** and **PPID** (parent's PID). PID 1 is `systemd`; PID 2 is `kthreadd`, the parent of all
   kernel threads.
5. **COMM**: the process name, cut to 15 characters by the kernel (`pool_workqueue_`).
6. **CREATION TIME** in UTC; these boot-time processes show when the device booted.

**What it means.** The image is readable. The first run on an image spends about one minute
on **stacking** (Appendix B); later runs take 5–10 s for it.

**What it does not prove.** `linux.pslist.PsList` follows the kernel's list of running processes;
an exited or unlinked process does not appear (`linux.psscan.PsScan` also finds exited tasks).
Status: **runs-not-validated**.

> [!NOTE]
> **Reading the tables with `cut`.** With `-r pretty`, columns are separated by `|`. Field 1 of
> `cut -d'|' -f…` is the tree-marker column before the first `|`, so the first named column is
> field 2. Run `head -n 3 file` to see the column names and count the fields. Without `-r pretty`,
> Volatility prints tab-separated columns and `cut -f1` is the first named column. The `cut`
> selections in this guide only narrow the view to fit a screenshot; the files hold every column.
> `-r csv` gives machine-readable output for scripts.

<details>
<summary>How the AArch64 translation layer finds a byte (optional background)</summary>

![Diagram: a 48-bit program address is split into four 9-bit table indexes and a 12-bit offset; starting from the page-table root, each table entry points to the next table and the last gives the 4 KiB physical page; a level 1 or 2 entry can map a 1 GiB or 2 MiB block. The KASLR shift read from VMCOREINFO relocates kernel symbols.](images/fig2-concept-pagewalk.png)

*Figure 10. What the AArch64 layer does for every address. The example address is illustrative.*

</details>

## 4. Rule sets and presets

Two memory plugins (`jetson.gpubuffers` and `jetson.pageowner`) classify memory regions. What
depends on the **platform** is fixed
in code: dma-buf and NVIDIA device mappings, VM_PFNMAP visibility and the order of the class rule.
What depends on the **workload** comes from a **rule set**, a TOML file: file patterns that mark
a mapped file as the workload's own data, the size from which a dma-buf mapping counts as a pinned
CUDA buffer (16 MiB), and process roles. The loader checks the role rules like every other rule;
no plugin of release 3.0 prints them.

`--preset NAME` picks a built-in rule set; `--rules FILE` adds your own on top.

![Diagram: what a rule set decides (fixed in code: dma-buf and NVIDIA device mappings, VM_PFNMAP visibility, the owner-class order; from the TOML rule set: file patterns, process roles, the pinned-buffer threshold of 16 MiB). Four built-in presets: generic (default; no file pattern; roles INFERENCE_SERVER, CAMERA_VIDEO, CONTAINER_RUNTIME, REMOTE_ACCESS, BROWSER, DESKTOP, ACQUISITION, SYSTEM; for any device), ai-inference (validated configuration; *.gguf model files; LLM roles), camera-video (extends generic; .mp4, .mkv, .h264, .engine, .onnx; camera and video roles), containers (extends generic; CONTAINER_PROCESS for every descendant of a container shim). The one measured difference between ai-inference and generic: on the CPU-workload images 83,206 model-file pages move from TARGET_FILE_MATCH to TARGET_OTHER_MAPPING; processes without a role drop from 113–114 to 21–22.](images/fig2-presets.png)

*Figure 11. What a rule set changes, and the four built-in presets. The role counts come from
the 2.x process-role plugin, which release 3.0 does not include.*

| Preset | File patterns | Roles | For |
| --- | --- | --- | --- |
| `generic` (default) | none | `ACQUISITION`, `INFERENCE_SERVER`, `CAMERA_VIDEO`, `CONTAINER_RUNTIME`, `REMOTE_ACCESS`, `BROWSER`, `DESKTOP`, `SYSTEM` | any device |
| `ai-inference` | `*.gguf` | `LLM_RUNTIME`, `TEST_ALLOCATOR`, `WEBUI_BACKEND`, `BROWSER`, `AUTOMATION`, `REMOTE_ACCESS`, `CONTAINER_RUNTIME`, `PYTHON_CONTAINER` | local LLM stacks; the configuration under which page ownership was validated |
| `camera-video` | media and model files | camera and video roles, then `generic` | cameras, video pipelines |
| `containers` | none | more container runtimes, `CONTAINER_PROCESS`, then `generic` | edge gateways with containers |

### Step 4.1 Read a preset

**Command**

```sh
sed -n '/^\[\[role\]\]/,$p' plugins/jetson/presets/generic.toml | head -n 40
```

**You see**

![The role rules at the top of plugins/jetson/presets/generic.toml: an ACQUISITION rule with comm_prefix lemon and comm avml; a second ACQUISITION rule with comm insmod or modprobe and cmdline lime; INFERENCE_SERVER rules for llama-server, llama-cli, ollama, tritonserver, trtexec, and for Python processes whose command line names vllm, llama_cpp.server, nano_llm or tritonserver; a CAMERA_VIDEO rule for nvargus-daemon, gst-launch-1.0, nvgstcapture, v4l2-ctl and deepstream; CONTAINER_RUNTIME, REMOTE_ACCESS and BROWSER rules.](images/v2-06-preset-generic.png)

*Figure 12. Role rules of the `generic` preset.*

1. One rule: a role name and its conditions. `comm` (exact task name) and `comm_prefix` together form
   one condition, so either may match: this rule names the LEMON and AVML acquisition tools.
2. Two conditions: task name `insmod` or `modprobe` **and** a command line that contains `lime`.
   Every condition of a rule must match, so loading LiME counts as acquisition and other module
   loads do not.
3. Inference servers by task name.
4. Camera and video software, including `nvargus-daemon`, NVIDIA's camera daemon.

Rules are tried in file order; the first match wins. A process that no rule matches has no role.
Release 3.0 uses the file patterns and the threshold of a rule set; the role rules are checked when
the file is loaded, and no plugin of this release prints them.

### Step 4.2 The same image with two presets

**Command**

```sh
vol -s symbols -p plugins -f "$IMG" -r pretty jetson.pageowner --target-pid $PID --preset generic > "$OUT/pageowner-generic.txt"
vol -s symbols -p plugins -f "$IMG" -r pretty jetson.pageowner --target-pid $PID --preset ai-inference > "$OUT/pageowner-ai.txt"
diff "$OUT/pageowner-generic.txt" "$OUT/pageowner-ai.txt"
```

**What the validation runs showed** (no screenshot; numbers from
[validation.md](validation.md#24-what-changes-with-the-default-generic-preset-descriptive))

1. On the test-buffer and GPU-workload images the two presets give the same page list and the same
   summary: no model file is mapped there, and the pinned-buffer threshold is the same in both.
2. On the CPU-workload images the mapped model file (83,206 pages) is `FILE_MATCH` /
   `TARGET_FILE_MATCH` with `ai-inference` and ordinary `FILE` / `TARGET_OTHER_MAPPING` with
   `generic`; no other class, kind or count changes.

**What it means.** A rule set changes labels, not the memory that is read. It changes counts only
where a file pattern or the threshold applies (figure 11).

**What it does not prove.** A file pattern is a name match: a renamed model file is missed, and an
unrelated file with a matching name is included. The validated page-ownership numbers hold for
`--preset ai-inference`.

### Step 4.3 Write your own rules file

Name the software of your case, for example a drone flight computer. Save the file outside the
repository, for example as `/cases/case-01/drone.toml`:

```toml
schema = 1
name = "drone"
description = "PX4 companion computer with an ONNX detector"

[file_match]
suffix = [".onnx", ".engine"]          # detector weights mapped from the page cache
prefix = ["/var/lib/missions/"]        # mission files

[[role]]
role = "FLIGHT_CONTROL"
comm = ["px4", "mavlink-router"]

[[role]]
role = "DETECTOR"                      # a Python process whose command line names the detector
comm_prefix = ["python"]
cmdline = ["detect.py"]
```

Check the file before you use it (this needs no image and no Volatility; a mistake raises
`RulesError` with the reason):

```sh
python -c "import sys; sys.path.insert(0, 'plugins/jetson'); import rules; \
rs = rules.build_ruleset('generic', open('/cases/case-01/drone.toml', 'rb').read(), 'drone.toml'); \
print(rs.name, len(rs.file_match), 'file patterns', len(rs.roles), 'role rules')"
```

Then use it with `jetson.gpubuffers` or `jetson.pageowner`:

```sh
vol -s symbols -p plugins -f "$IMG" jetson.pageowner --target-pid $PID --rules /cases/case-01/drone.toml
```

A user file **extends** the preset (default `generic`): its thresholds replace the preset's, its
file patterns are added, and its roles are tried first. With `mode = "replace"` it stands alone.
Unknown keys, wrong types and bad regular expressions are errors, so a typo cannot silently change a
result. The full schema: [presets.md](presets.md). The validated page-ownership numbers hold for
`--preset ai-inference`; with another rule set, only the file-pattern classes can differ.

## 5. Processes and kernel modules

### Step 5.1 Process tree

**Command** (replace `llama-server` with the name of the process you are interested in)

```sh
vol -s symbols -p plugins -f "$IMG" -r pretty linux.pstree.PsTree > "$OUT/pstree.txt"
head -n 3 "$OUT/pstree.txt"
grep -B2 -A5 llama-server "$OUT/pstree.txt"
```

**You see** (GPU-workload image; the screenshot searched for the parent, `grep -A5 'tmux: server'`)

![Terminal: linux.pstree.PsTree on the GPU-workload image. Under "tmux: server" (PID 7311, PPID 1) there are two separate children: llama-server (PID 7496, PPID 7311) and sudo (PID 8389, PPID 7311). Only sudo 8389, sudo 8396, bash 8397 and lemon.nocoreuni 8412 form a chain, each the child of the previous one. Asterisks in the first column show the depth in the tree.](images/v2-09-pstree.png)

*Figure 13. Parent and child processes.*

1. The asterisks show the depth: one `*` is the root (`systemd`, PID 1); each additional `*` is one
   level deeper, so a child of the root has two.
2. `tmux: server` (PID 7311), a terminal multiplexer started by `systemd`. Programs started inside
   it keep running after the user logs out.
3. The target, `llama-server` (PID 7496), is a child of that tmux server.
4. `lemon.nocoreuni`: the acquisition tool (LEMON) process; the kernel cuts the name to 15
   characters. It is a separate branch of the same tmux server: sudo (8389) → sudo (8396) → bash
   (8397) → lemon.nocoreuni (8412).

**What it means.** The tree links a program to the session that started it. The acquisition tool is
expected; document it so that nobody mistakes it for suspect software.

**What it does not prove.** A parent link shows which process started another, not who typed the
command. `linux.psaux.PsAux` adds command lines, which can hold personal data. Status:
**runs-not-validated**.

### Step 5.2 Loaded kernel modules

**Command**

```sh
vol -s symbols -p plugins -f "$IMG" -r pretty linux.lsmod.Lsmod > "$OUT/lsmod.txt"
grep -E 'Module Name|nvgpu|nvmap' "$OUT/lsmod.txt" | cut -d'|' -f2-5
```

**You see** (GPU-workload image)

![Terminal: linux.lsmod.Lsmod on the GPU-workload image, columns Offset, Module Name, Code Size and Taints: nvgpu at 0xffffdf5f8f99fb40 with code size 0x5cd000 and taint OOT_MODULE, and nvmap at 0xffffdf5f8f322100 with code size 0x33000 and taint OOT_MODULE.](images/v2-10-lsmod.png)

*Figure 14. The two NVIDIA modules behind GPU memory (150 modules in total).*

1. **nvgpu** drives the Orin's integrated GPU; **nvmap** manages the buffers that the CPU, GPU,
   camera and display share.
2. **Code Size** in hexadecimal: `0x5cd000` is about 5.8 MiB, `0x33000` about 204 KiB.
3. **OOT_MODULE** ("out of tree"): built outside the kernel source tree, as these two NVIDIA
   drivers are. Expected here, and not by itself a sign of tampering.
4. **Offset**: the address of the module's structure in the kernel; step 9.4 uses it.

**What it means.** The GPU path was available. Step 6.3 checks the module list against three other
views.

**What it does not prove.** A loaded module was not necessarily in use, and `linux.lsmod` reads
only the module list, which a rootkit can unlink. Status: **runs-not-validated**.

## 6. Triage the kernel first

Before you rely on what processes and files show, check the kernel for signs of modification.
`jetson.integrity` runs twelve checks in one table (the two system-call tables count separately). Every examined item gets a status:

| Status | Meaning |
| --- | --- |
| **OK** | as expected: a code pointer lies in known code (kernel text, a listed module's text, a registered BPF program) |
| **INFO** | notable but explained, not suspicious by itself: an unused system-call slot, an allow-listed program, a feature compiled out, a task running during the capture. Every INFO category was listed before any image was analysed |
| **ALERT** | needs an analyst: a pointer outside known code, a module hidden from the list, a program on no allow-list |

![Diagram: what the checks read from the image (function pointers the kernel calls: the 64-bit and 32-bit system-call tables with 462 entries each, tty operations, /proc/net operations, netfilter hooks, tracepoint probes and keyboard notifiers; loaded code: kernel modules in four views and eBPF programs, maps, links and perf events with the owning process; running code: the kernel call stack of every task; tracing hooks: ftrace and kprobes, compiled out of this kernel) and how each item gets its status (pointer rule: a pointer into kernel text, module text or BPF code is OK, anything else ALERT; cross-view for modules; allow-list for eBPF; stack rule for call stacks).](images/fig2-integrity-checks.png)

*Figure 15. What the integrity checks read and how each item gets its status.*

### Step 6.1 One table for the whole kernel

**Command**

```sh
vol -s symbols -p plugins -f "$IMG" -r pretty jetson.integrity
vol -s symbols -p plugins -f "$IMG" -r pretty jetson.integrity --details > "$OUT/integrity-details.txt"
```

`--details` adds a child row for every INFO and ALERT item; `--all-items` adds OK items too;
`--no-stacks` skips the kernel stacks.

**You see** (GPU-workload image)

![Terminal: jetson.integrity on the GPU-workload image, one row per check with columns Check, Item, Address, Location, Status, Reason, OK, INFO and ALERT: syscalls.native 462 items INFO (315 OK, 147 INFO), syscalls.compat 462 items INFO (409, 53), modules 150 OK, bpf 23 items INFO (3 OK, 20 INFO), netfilter 32 OK, tracepoints 0 items, keyboard_notifiers 0 items, tty 156 OK, procnet_seq_ops 162 OK, ftrace 1 INFO, kprobes 1 INFO, kernel_stacks 588 items INFO (578 OK, 10 INFO). The ALERT column is 0 in every row.](images/v2-21-integrity.png)

*Figure 16. Kernel integrity triage: twelve checks, 0 ALERT.*

1. The twelve checks (the two system-call tables count separately): native and compat system-call
   tables, modules, eBPF, netfilter hooks, tracepoints, keyboard notifiers, tty operations,
   `/proc/net` operations, ftrace, kprobes and kernel stacks.
2. **Status**: the worst status of the check's items.
3. **ALERT** is 0 in every check.
4. eBPF: 3 OK and 20 INFO items, all explained in step 6.4.
5. ftrace and kprobes: INFO, "not compiled in". The plugin reads the image's own kernel
   configuration; there is nothing to check.
6. Kernel stacks: 10 of 588 tasks are INFO, because they were running during the capture or their
   chain was read inconsistently (step 6.5).

**What it means.** On this image no checked pointer or list was flagged, and every eBPF program is
explained. This does not prove the absence of tampering. The same checks raised no false alarm on
the six validation images, which had no known tampering.

**What it does not prove.** A result without ALERT does not show that the kernel was not tampered
with. The checks classify pointers; they do not compare kernel or module code bytes with the originals, so an
inline code patch is not detected. A rootkit can also hide from the views read here, or restore
pointers after use. Status of `jetson.integrity`: **partly validated**: no false alarms on six images with no known tampering; detection logic checked with synthetic controls on one image; no real implants tested. Synthetic controls exist for system
calls, modules, tty operations and eBPF (step 6.6); netfilter, tracepoints, keyboard notifiers,
`/proc/net` and kernel stacks have false-alarm tests only (on images with no known tampering); the
ftrace and kprobe walkers are untested because this kernel has neither.

### Step 6.2 System-call tables

**Command**

```sh
vol -s symbols -p plugins -f "$IMG" -r pretty jetson.syscalls > "$OUT/syscalls.txt"
cut -d'|' -f2,8 "$OUT/syscalls.txt" | grep -v -e Table -e Volatility | sort | uniq -c
vol -s symbols -p plugins -f "$IMG" -r pretty jetson.syscalls --flagged > "$OUT/syscalls-flagged.txt"
head -n 6 "$OUT/syscalls-flagged.txt" | cut -d'|' -f2,4-9
```

**You see** (GPU-workload image)

![Terminal: jetson.syscalls counts per table and status: compat 409 OK and 53 INFO, native 315 OK and 147 INFO. With --flagged, the first rows (native entries 18, 42, 244, 245) all point to handler 0xffffdf5ffe9a00c0, symbol __arm64_sys_ni_syscall, location kernel, status INFO, reason "not implemented (ni_syscall)".](images/v2-22-syscalls.png)

*Figure 17. Both AArch64 system-call tables, every entry classified.*

1. 462 entries in each table: the native 64-bit table and the 32-bit (AArch32 compat) table.
2. `--flagged` lists only entries that are not OK.
3. **Symbol** `__arm64_sys_ni_syscall`: the kernel's handler for a system-call number that is not
   implemented. These entries are INFO.
4. **Handler**: all of them point to the same address, the start of that one function.
5. **Reason**: why the entry is not OK.

**What it means.** Every entry points to the start of a system-call function in kernel text, or to
the "not implemented" handler. A hooked entry would point into a module, into data, or into the
middle of a function, and would be ALERT. The table sizes come from a kernel-version table, never
from reading past the end (the standard `linux.malware.check_syscall` reads three entries past the end
on AArch64 and does not check the compat table). Status: **partly validated**: no false alarms on six images with no known tampering; detection logic checked with synthetic controls on one image; no real implants tested.

### Step 6.3 Modules in four views

**Command**

```sh
vol -s symbols -p plugins -f "$IMG" -r pretty jetson.modules --build-id > "$OUT/modules.txt"
cut -d'|' -f7-10,12 "$OUT/modules.txt" | grep -v -e 'In list' -e Volatility | sort | uniq -c
grep -E 'Name|  nvmap |  nvgpu ' "$OUT/modules.txt" | cut -d'|' -f2,4,7-12
```

**You see** (GPU-workload image)

![Terminal: jetson.modules --build-id on the GPU-workload image. All 150 modules are True in the four views (In list, In sysfs, In mod_tree, In scan) and OK. Rows for nvmap (LIVE, Build-ID b44a5ecc61a8f9e46f245ab9a275c9e7460a725f, OK) and nvgpu (LIVE, Build-ID bee4bbf0bee9ffaf7b47abccc7a33eb53a651a4b, OK).](images/v2-23-modules.png)

*Figure 18. Every module is seen in all four views.*

1. `--build-id` reads each module's GNU Build-ID.
2. All 150 modules appear in every view and are OK.
3. The four views: the module list (what `linux.lsmod` reads), sysfs kobjects, the kernel's
   `mod_tree` and a scan of the module memory windows. A module unlinked from the list but present
   elsewhere is ALERT "possibly hidden".
4. **Build-ID**: identifies the exact build. Compare it with the `.ko` of the vendor package
   (`readelf -n file.ko`).

**What it means.** No module was flagged as hidden, and the Build-IDs let you check each module
against NVIDIA's signed packages. This does not prove that no module was hidden. `jetson.modules
--dump` writes each module as an AArch64 ELF file (step 9.4). Status: **partly validated**: no false alarms on six images with no known tampering; detection logic checked with synthetic controls on one image; no real implants tested (all 150 modules
agree in four views on six images; a synthetic unlinked module was reported as hidden).

### Step 6.4 eBPF programs and their owners

**Command**

```sh
vol -s symbols -p plugins -f "$IMG" -r pretty jetson.bpf > "$OUT/bpf.txt"
cut -d'|' -f2,3,5,6,10-12 "$OUT/bpf.txt"
```

**You see** (GPU-workload image)

![Terminal: jetson.bpf on the GPU-workload image, columns Kind, ID, Name, Type, Owners, Rule and Status. 17 programs named sd_devices, sd_fw_egress and sd_fw_ingress (cgroup device and cgroup skb types) owned by 1:systemd, rule BENIGN, status INFO. Two programs named read_kernel_mem (KPROBE and XDP types) owned by 8412:lemon.nocoreuni, rule ACQUISITION_ARTEFACT, INFO. Two maps and one link owned by 8412:lemon.nocoreuni, status OK. One perf_event (uprobe) read_kernel_mem owned by 8412:lemon.nocoreuni, ACQUISITION_ARTEFACT, INFO.](images/v2-24-bpf.png)

*Figure 19. Every eBPF program, map, link and perf event, with its owning process.*

1. **Owners**: the process that holds each object (PID:name). The 17 programs belong to `systemd`.
2. **Rule** `BENIGN`: systemd's device-access and firewall programs, on the allow-list.
3. **ACQUISITION_ARTEFACT**: the eBPF programs and the perf event of the LEMON acquisition tool,
   owned by its process (PID 8412). They are in the image because LEMON was used to take it.
4. Maps and links are listed, not judged: OK.

**What it means.** Every program is explained. If you captured with LEMON, expect its
`read_kernel_mem` programs; if you did not, they need an explanation. A program that matches no
allow-list rule would be ALERT. Status: **partly validated**: no false alarms on six images with no known tampering; detection logic checked with synthetic controls on one image; no real implants tested (a synthetic renamed program was detected).

**What it does not prove.** The allow-list matches by name and type, so a malicious program that
reuses an allow-listed name and type is INFO. Check the tags and owners.

### Step 6.5 Kernel call stacks

The `kernel_stacks` check of `jetson.integrity` unwinds the kernel stack of every task. Set `PID`
first (chapter 3; here `PID=7496`).

**Command**

```sh
vol -s symbols -p plugins -f "$IMG" -r pretty jetson.integrity --all-items > "$OUT/integrity-all.txt"
grep 'kernel_stacks' "$OUT/integrity-all.txt" | grep -F " $PID/"
grep 'kernel_stacks' "$OUT/integrity-details.txt"
```

The first `grep` pair lists the threads of the process (the `Item` column is `PID/TID COMM`); the
second lists the summary row and every INFO task from step 6.1.

**What the check does.** It follows the AArch64 frame-pointer chain of each task from
`thread.cpu_context`, strips the pointer-authentication bits of each return address, and requires
the chain to end at the task's final frame record. The `Location` column gives the top frames.
On the GPU-workload image the check covered 588 tasks: 578 OK and 10 INFO (figure 16).

**What it means.** A consistent chain shows where a sleeping thread waited in the kernel, and
every return address in it lies in known code. A return address outside known code in a consistent chain would be
ALERT. A task running during the capture, or a chain smeared by the capture, is INFO, never ALERT.

**What it does not prove.** Status: **plausibility-checked** (98–99 % of chains consistent on six
images, every return address in known code; no positive control). The standard
`linux.pscallstack.PsCallStack` fails on AArch64; use this check.

### Step 6.6 Test your set-up with a synthetic control

`tools/integrity_controls.py` checks that the detection works on **your** image. It places a
byte overlay between the image and Volatility that changes a few bytes (one system-call pointer, one
list link, one program name) as Volatility reads them. **The image file is opened read-only and is
never modified.**

**Command**

```sh
mkdir -p work/controls
python tools/integrity_controls.py define --image "$IMG" --manifest work/controls/manifest.json --p3-module at24
vol -s symbols -p plugins -r csv -f "$IMG" jetson.integrity --all-items > work/controls/plain.csv
python tools/integrity_controls.py run --manifest work/controls/manifest.json --control P1 -- \
    -s symbols -p plugins -r csv -f "$IMG" jetson.integrity --all-items > work/controls/p1.csv
python tools/integrity_controls.py compare --baseline work/controls/plain.csv --control P1=work/controls/p1.csv
```

Run it with the virtual environment active, so that `python` is the environment's Python (it needs
Volatility). `define` needs **all** of these in the image: the `nvgpu` module (P1), a tty driver
whose operations lie in the kernel image (P4), the acquisition tool's `read_kernel_mem` KPROBE
program (P5, present only in images taken with LEMON) and the module named by `--p3-module` (P3).
If one is missing, `define` stops with an error; it does not skip that control. For `--p3-module`
pick a small module from the list of step 5.2 that no other check refers to (not `nvgpu` or
`nvmap`); `at24` was used on the validation images. The manifest holds kernel addresses and
original bytes: keep it under `work/`.

`compare` prints JSON with one entry per control: `changed` (each item whose status, reason,
location or address differs from the plain run, with its values before and after),
`alerts_before` and `alerts_after` (ALERT counts per check) and `alert_delta` (the checks whose
ALERT count changed). For P1 on the validation image the expected delta is
`{"syscalls.native": 1}`.

**You see** (GPU-workload image; **SYNTHETIC** control, as the window title says)

![Terminal titled SYNTHETIC CONTROL: an echo line "SYNTHETIC positive control: byte overlay, the image is not modified (native syscall 61 -> nvgpu module text)". The define command lists six controls: P0 none, P1 native syscall 61 (getdents64), P2 compat syscall 217 (getdents64), P3 module at24 unlinked from the module list, P4 tty_operations.write of driver ttyUTC, P5 name of the read_kernel_mem KPROBE program. The run command with --control P1 passes Volatility arguments after "--"; jetson.integrity then shows syscalls.native with status ALERT, 314 OK, 147 INFO, 1 ALERT; every other check is unchanged with 0 ALERT.](images/v2-28-integrity-control-synthetic.png)

*Figure 20. A synthetic control: an ALERT on the one changed system-call pointer, and on no other
item.*

1. The label: this is a synthetic test, not evidence from the device.
2. `define` builds six controls from the image's own addresses: P0 changes nothing; P1–P5 change one
   item each.
3. `run --control P1` runs Volatility through the overlay; the arguments after `--` are ordinary
   `vol` arguments.
4. The native system-call table now has 1 ALERT: entry 61 points into the `nvgpu` module.
5. Every other check keeps 0 ALERT.

![Table of the six synthetic positive controls on the GPU-workload image (development): P0 nothing substituted, output byte-identical; P1 64-bit system call 61 points to the GPU driver module's code, ALERT "in module text (nvgpu)"; P2 32-bit system call 217 points to kernel data, ALERT "outside kernel text"; P3 module at24 unlinked from the module list, ALERT "in sysfs, mod_tree and scan, not in the list"; P4 the write pointer of one tty operations table points to init_task, ALERT on that slot; P5 the acquisition tool's eBPF program renamed, ALERT on the program and its perf event. Each PASS; the image's SHA-256 was the same before and after.](images/fig2-integrity-positive.png)

*Figure 21. All six synthetic controls on the validation image: each raised an ALERT on exactly the
changed item, and no other item raised an ALERT.*

**What it means.** The detection logic works on your image and your installation: the control raises
an ALERT on exactly the changed item, and no other item raises an ALERT.

**What it does not prove.** Synthetic controls show that the detection logic works. They are **not**
evidence that a real rootkit would be caught (see step 6.1).

## 7. GPU, camera and display buffers

On the Jetson the CPU, GPU, camera and display share the same RAM. Buffers that a driver shares with
a process are **dma-bufs**; on this Jetson they come from NVIDIA's nvmap driver. Pinned CUDA host
memory (`cudaMallocHost`, called `CUDA_Host` in llama.cpp) is one of them. Two plugins show them
from two sides:

| | `jetson.gpubuffers` | `jetson.dmabufs` |
| --- | --- | --- |
| Starts from | each process's memory regions | the kernel's own dma-buf list, as the kernel links it |
| Finds | buffers mapped by a process, their pages in RAM | every buffer on that list, including those that no process holds |
| Use for | "what did this process share with the GPU?" | "what buffers existed at all, and who held them?" |

### Step 7.1 GPU-shared regions of a process

**Command**

```sh
PID=7496                                  # replace with your process (step 4.2)
vol -s symbols -p plugins -f "$IMG" -r pretty jetson.gpubuffers --pid $PID > "$OUT/gpubuffers-$PID.txt"
cut -d'|' -f10 "$OUT/gpubuffers-$PID.txt" | grep -v -e Kind -e Volatility | sort | uniq -c
grep -E 'Kind|CUDA_HOST|DRIVER_DEVICE' "$OUT/gpubuffers-$PID.txt" | cut -d'|' -f4-6,10,11,13-15
```

Field 10 is the `Kind` column. The screenshot shows lines 20–34 of the example output (selected by
line number); the `grep` above selects the header, `CUDA_HOST` and `DRIVER_DEVICE` rows of your own
output.

**You see** (GPU-workload image)

![Terminal: jetson.gpubuffers --pid 7496 on the GPU-workload image. Counts by kind: 2 CUDA_HOST, 1 PFNMAP_IO, 58 DMABUF_SMALL, 5 DRIVER_DEVICE. Selected rows with columns Start, End, Size, Kind, Owner class, Present pages, In image and PFN runs: two CUDA_HOST regions of 485453824 and 39337984 bytes (owner class TARGET_CUDA_HOST) with 118519 and 1151 present pages in 9 and 11 PFN runs; four DRIVER_DEVICE regions (TARGET_DRIVER; 87564288, 65536, 3452928 and 24576 bytes with 1930, 0, 299 and 6 present pages); DMABUF_SMALL regions of 4 KiB to 5.2 MiB.](images/v2-11-gpubuffers.png)

*Figure 22. The GPU-shared regions of `llama-server`, named and counted.*

1. 66 GPU-related regions by **kind**. The 58 small dma-bufs and 2 `CUDA_HOST` regions are the 60
   dma-buf regions of this process.
2. The two `CUDA_HOST` regions: 485,453,824 bytes (118,519 pages) and 39,337,984 bytes.
3. **Present pages**: pages that the page tables map to RAM; **In image**: how many of them the
   image holds. The first region is complete, the second only partly present (1,151 of 9,604).
4. **DRIVER_DEVICE**: four of the five such regions are mappings of the CUDA driver library (it is
   installed in a folder named `nvgpu`); the fifth, not in the rows shown, is the 4 KiB nvgpu
   control-device mapping.
5. **PFN runs**: in how many separate pieces of physical RAM the present pages lie.

The columns `Owner class` and the kinds are explained in chapter 8. The full output also has `PID`,
`COMM`, `Perms`, `VmFlags`, `Path` (dma-bufs appear as `/dmabuf:`, as on the device),
`Pagemap visible`, `PFNs` and `File output`. Options: `--all-vmas` (every region), `--min-size N`,
`--pfn-list`, `--dump`, `--maxsize N`.

![Two bars for the address space of llama-server in the GPU-workload image: 5.37 GiB in 288 regions, mostly reserved and empty; 204,396 pages (798 MiB) actually in RAM, mostly the CUDA_Host buffer (467.5 MiB) and heap and anonymous memory (205.8 MiB), plus libraries and other files (113.1 MiB) and GPU driver buffers and library (11.9 MiB).](images/fig2-memstrip-gpu-dev.png)

*Figure 23. Address space against RAM for the same process. Counts are per region, so totals can
differ by a few pages from `jetson.pageowner`, which counts each physical page once.*

**What it means.** You know where the pinned GPU memory of the process is, how large it is, and how
much of it the image holds.

**What it does not prove.** GPU memory that is never mapped for the CPU (a model fully offloaded to
device memory) is in no page table and is not listed. A region's kind comes from its size and path,
not its content. Status: **validated**: region ranges and classes equal the device's
`/proc/<pid>/maps` on six images; pinned-buffer page counts equal the ground truth on the
test-buffer and GPU-workload images.

### Step 7.2 Every dma-buf in the kernel

**Command**

```sh
vol -s symbols -p plugins -f "$IMG" -r pretty jetson.dmabufs > "$OUT/dmabufs.txt"
head -n 8 "$OUT/dmabufs.txt" | cut -d'|' -f3,4,9-14
awk -F'|' 'NR>2 {print ($10+0 ? $11 : "(no process: device only)")}' "$OUT/dmabufs.txt" | sort | uniq -c | sort -rn
```

Fields 10 and 11 are `Processes` and `COMM`; the `awk` line counts the buffers per owner and labels
buffers without a process. `--owners` gives one row per process reference. `--pid`, `--pfn-list`
and `--dump` work as in `jetson.gpubuffers`; `--exporter NAME` (only in `jetson.dmabufs`) keeps the
buffers of one exporter.

**You see** (GPU-workload image)

![Terminal: jetson.dmabufs on the GPU-workload image, columns Exporter, Size, Devices, Processes, COMM, References, Page source and Pages. Every buffer has exporter nvmap_dmabuf and device 17000000.gpu. Two buffers of 39337984 and 485453824 bytes belong to llama-server (0 fd / 1 vma) with 9604 and 118519 pages. Four further buffers have 0 processes (0 fd / 0 vma). A count over all buffers: 150 with no process (device only), 60 llama-server, 18 gnome-shell, 11 Xorg, 2 shared by Xorg and gnome-shell.](images/v2-12-dmabufs.png)

*Figure 24. The kernel's dma-buf list: 241 buffers, 150 of them held by no process (Devices column
cropped to its text).*

1. **Exporter**: the driver that created the buffer. Only `nvmap_dmabuf` occurred on the
   validation images.
2. **Devices**: the devices attached to the buffer; `17000000.gpu` is the GPU.
3. The two pinned CUDA buffers of `llama-server`, each mapped once (`0 fd / 1 vma`). The smaller
   has 9,604 pages in the inventory, of which the process had only 1,151 mapped (step 7.1).
4. Buffers that no process holds (`0 fd / 0 vma`). Their reference counts and attachments suggest
   that a device or the kernel holds them; that attribution is an inference.
5. **Page source** and **Pages**: where the plugin found the buffer's pages (here the nvmap page
   array) and how many.
6. Owners of all 241 buffers: 150 held by no process (attributed to device or kernel-side holders
   by inference); 91 held by processes through 93 mappings: 60 by the language-model server, 18 by
   the desktop shell, 11 by the display server and 2 shared by the display server and the shell.

![dma-buf inventory per image from the kernel's own dma-buf list, all exported by nvmap: 240, 241 and 68 buffers on the development images (90, 91 and 31 held by a process; 150, 150 and 37 with no process, holder inferred) and 244, 245 and 72 on the hold-out images (owner split not reported). On the GPU-workload image 91 buffers are held by processes through 93 mappings (60 LLM server, 18 desktop shell, 11 display server, 2 shared), each mapping matching exactly one listed buffer, and 150 are kept alive kernel-side (inferred: file references of 2 or more, attached to the GPU). Four checks pass: list walk, one buffer per mapping, pinned-buffer pages within the buffer's own page list, and the target's mappings equal to the device's maps.](images/fig2-dmabufs.png)

*Figure 25. The dma-buf list and how it was checked. Buffers held by no process are attributed to
device or kernel-side holders (here the GPU) by inference.*

**What it means.** The list, read as the kernel links it, shows buffers that no process-based view
can see. On a camera
device, video frames can live in such buffers; on any device, they may hold screen content or model
data. `--dump` writes their bytes.

**What it does not prove.** Reference counts and owners come from different moments of a non-atomic
capture. Status: **validated for the nvmap exporter** (list integrity, one buffer per dma-buf
mapping, pinned-buffer pages within the buffer's pages, counts equal to the device's maps, six
images). No camera (V4L2), DRM-PRIME or dma-heap exporter was present on the validation images,
so those page sources ran on synthetic tests only.

### Step 7.3 Extract a pinned buffer

**Command**

```sh
mkdir -p "$OUT/dumps"
vol -s symbols -p plugins -r pretty -f "$IMG" -o "$OUT/dumps" jetson.gpubuffers --pid $PID --min-size 16777216 --dump > "$OUT/gpubuffers-dump-$PID.txt"
cut -d'|' -f2,3,6,10,13,17 "$OUT/gpubuffers-dump-$PID.txt"
ls -lgo "$OUT"/dumps/*.dmp
sha256sum "$OUT"/dumps/*CUDA_HOST.dmp | tee "$OUT/dumps/SHA256SUMS"
```

**You see** (test-buffer image, the validation test program, PID 7593)

![Terminal: jetson.gpubuffers --pid 7593 --min-size 16777216 --dump on the test-buffer image with -o work/test-buffer. Two regions of e04-hostalloc are written: CUDA_HOST, 485449728 bytes, 118518 present pages, file pid.7593.0x1021c4000-0x11f0ba000.CUDA_HOST.dmp; DRIVER_DEVICE, 87564288 bytes, 1914 present pages. ls shows the CUDA_HOST file at 485449728 bytes; sha256sum prints 56378149d62b29ca3e2d9734bf4a384b8f1cd2346c60b148a0d6bfa69546271f.](images/v2-13-gpubuffers-dump.png)

*Figure 26. Dumping the pinned buffer of the validation test program and hashing it.*

1. `-o` sets the folder for files. It is a Volatility option, so it goes before the plugin name.
2. `--min-size 16777216` keeps regions of 16 MiB or more; `--dump` writes them.
3. 485,449,728 bytes and 118,518 present pages: 485,449,728 / 4,096 = 118,518, so every page of the
   buffer is in the image.
4. **File output**: the name records the PID, the start and end address, and the kind.
5. The file size equals the region size. Pages that are not present are written as zeros: read a
   dump together with its `Present pages` count.
6. The SHA-256 of the dump. Record it with the hash of the image.

**What it means.** The dump is the buffer's content as the page tables mapped it, ready for a hex
editor or a parser. Volatility does not overwrite existing files (a new file gets a suffix such as
`-1`); use a new, empty folder for each run.

**What it does not prove.** A dump of a real application's buffer can hold model data, camera frames
or user data; handle it like the image (chapter 12). Status: **validated** for the test program's
buffer: every one of its 118,518 pages was byte-exact on both test-buffer images. The GPU-workload
buffers were located and counted, not byte-checked.

### Step 7.4 Check the dump in a hex editor

The validation test program writes a known pattern, so the dump can be checked visually. Open it
**read-only** in any hex editor (the screenshots use HxD on Windows, with the dump opened under a
shorter name; on Linux `xxd -l 32 <file>` and `xxd -s 0x1000 -l 32 <file>` show the same bytes).

**You see** (start of the dump, offset `0x0`)

![HxD with the dump opened read-only (status bar: Offset 0, Block 0-17, Length 18, Readonly). The first 24 bytes are selected: 45 30 34 47 54 50 47 00 (decoded "E04GTPG"), eight zero bytes, then eight more bytes (E1 FE 0F 1C A1 D0 04 5E). Data that looks random follows.](images/v2-14-hxd-page0.png)

*Figure 27. The first page of the dumped buffer (test pattern, no user data).*

1. **Readonly**: an accidental key press cannot change the file.
2. Bytes `0x00`–`0x07`: `E04GTPG`, the test program's page tag, and a zero byte.
3. Bytes `0x08`–`0x0F`: the page number as a 64-bit little-endian integer: 0.
4. Bytes `0x10`–`0x17`: eight more bytes, the same on every page.
5. From `0x18` on: data that differs from page to page.

**You see** (one page later, offset `0x1000`)

![HxD at offset 0x1000. The row at 0xFF0 holds the last bytes of page 0. At 0x1000 the same tag E04GTPG appears, followed by 01 00 00 00 00 00 00 00 and the same eight bytes E1 FE 0F 1C A1 D0 04 5E, then different data.](images/v2-15-hxd-page1.png)

*Figure 28. The second page starts exactly 4,096 bytes later.*

1. Offset `0x1000` = 4,096: the start of the second page.
2. The same page tag.
3. The page number is now 1.
4. The same eight bytes as on page 0.
5. Data different from page 0.
6. The last row of page 0 runs right up to the page boundary.

**What it means.** Every page sits where it belongs, in order, with no shifted or missing bytes.

**What it does not prove.** A faithful extraction says nothing about who wrote the data or whether it
is user content.

### Step 7.5 Display framebuffer

**Command** (needs Pillow; `--dump` would write the screen as a PNG)

```sh
vol -s symbols -p plugins -f "$IMG" -r pretty linux.graphics.fbdev.Fbdev
```

**You see** (GPU-workload image; listing only)

![Terminal: linux.graphics.fbdev.Fbdev on the GPU-workload image: one framebuffer, device fb0, ID nvidia-drmdrmfb, size 8294400, virtual resolution 1920x1080, 32 bits per pixel, state RUNNING, Filename Disabled.](images/v2-29-fbdev.png)

*Figure 29. One framebuffer: the screen of the device.*

1. Device `fb0`, from NVIDIA's display driver.
2. 1920 × 1080 pixels at 32 bits per pixel: 8,294,400 bytes.
3. **Filename** `Disabled`: no file was written, because `--dump` was not given.

**What it means.** With `--dump`, the plugin writes what the framebuffer held as a PNG image. **A
screen image is personal data**: open it only within the scope of your authorisation and store it
like the image. Without Pillow, this standard plugin prints no rows and logs "PIL (pillow) module is
required to use this plugin". Status:
**runs-not-validated** (the PNG export produced a valid file on the validation images; its content
was not opened).

## 8. Who owns each physical page

`jetson.pageowner` answers the reverse question: for every physical page of RAM, which process maps
it, at which address, in which kind of region. With `--target-pid`, every page gets one **owner
class** relative to that process:

| Owner class | Meaning |
| --- | --- |
| `TARGET_CUDA_HOST` | the target maps it in a pinned CUDA buffer |
| `TARGET_DRIVER` | in a small dma-buf or an NVIDIA driver mapping (including the CUDA driver library) |
| `TARGET_ANON` | in anonymous memory: heap, stack |
| `TARGET_FILE_MATCH` | in a file that the rule set names (for example a model file) |
| `TARGET_OTHER_MAPPING` | in any other mapping: libraries, other files, special regions |
| `OTHER_PROCESS` | only other processes map it |
| `PAGEMAP_INVISIBLE` | mapped only through direct device mappings (VM_PFNMAP), which the kernel's pagemap cannot see |
| `UNMAPPED` | in the image, but no process maps it: free memory, kernel memory, file cache that no process maps, driver pools |
| `OUTSIDE_IMAGE` | mapped by a process, but not RAM in the image (device memory) |

![Diagram in three steps: walk every process's page tables (target process given with --target-pid, Xorg, gnome-shell and every other user process); build a reverse map from each physical page to the processes and regions that map it; give each physical page one class: if the target maps it, the class of its region (TARGET_CUDA_HOST, TARGET_DRIVER, TARGET_ANON, TARGET_FILE_MATCH, TARGET_OTHER_MAPPING); else if another process maps it, OTHER_PROCESS; else if mapped only through VM_PFNMAP, PAGEMAP_INVISIBLE; else UNMAPPED. A mapped physical page outside the image is OUTSIDE_IMAGE. Result: one row per physical page and owner in pageowner.pfn.csv.](images/fig2-concept-pageowner.png)

*Figure 30. How `jetson.pageowner` gives every physical page an owner and a class. Pages A–E are
illustrative.*

### Step 8.1 Classify every page and write the page list

**Command**

```sh
mkdir -p "$OUT/pageowner"
vol -s symbols -p plugins -r pretty -f "$IMG" -o "$OUT/pageowner" jetson.pageowner --target-pid $PID --output-csv --preset ai-inference
head -n 5 "$OUT/pageowner/pageowner.pfn.csv"
```

`--preset ai-inference` is the validated configuration. With the default `generic` rule set (as in
the screenshot) the run is **not the validated configuration**; on this image both give the same
output, because only model-file pages differ between the two (step 4.2). Use `--rules FILE` to name
your workload's own files.

**You see** (GPU-workload image, target `llama-server`)

![Terminal: jetson.pageowner --target-pid 7496 --output-csv on the GPU-workload image. Summary with columns Scope, Owner, Outcome, Owner class, Pages, MiB and CSV: UNMAPPED 1544598 pages (6033.59 MiB); OTHER_PROCESS 230032 (898.56 MiB); PAGEMAP_INVISIBLE 1; OUTSIDE_IMAGE 1; TARGET_ANON 52721 (205.94 MiB); TARGET_CUDA_HOST 119670 (467.46 MiB); TARGET_DRIVER 3046 (11.9 MiB); TARGET_OTHER_MAPPING 28956 (113.11 MiB). Then the CSV header pfn,phys,in_image,pid,comm,vaddr,vma_start,vma_end,vm_flags,pagemap_visible,kind,owner_class,n_owners and four rows for PFN 97200 (physical 0x17bb0000, not in the image) mapped by Xorg, gnome-shell, mutter-x11-fram and llama-server as DRIVER_DEVICE with 4 owners.](images/v2-16-pageowner.png)

*Figure 31. Every physical page of the image counted by owner class, and the per-page CSV.*

1. `--target-pid` names the process of interest; `--output-csv` writes `pageowner.pfn.csv` to the
   `-o` folder.
2. Pages not owned by the target.
3. The target's pages by class: 119,670 in pinned buffers, 52,721 anonymous, 3,046 driver, 28,956
   libraries and other files.
4. **Pages**: apart from `OUTSIDE_IMAGE`, the rows add up to 1,979,024, every page of the image.
5. The CSV header: one row per physical page **and** owner, with the PFN in decimal (`pfn`), the
   physical address in hex (`phys`), whether the image holds the page (`in_image`), the owner's
   virtual address and region, the kind, the owner class and the number of owners (`n_owners`).
6. One physical page mapped by four processes and not visible to the kernel's pagemap
   (`pagemap_visible` 0). In the CSV, an outside-the-image page is recognised by `in_image` 0; its
   `owner_class` column holds the class of the owner's region (`TARGET_DRIVER` here). The summary
   counts this page as the single `OUTSIDE_IMAGE` page; [validation.md](validation.md) identifies
   it as the nvgpu control-device node.

**What it means.** More than three-quarters of this image (1,544,598 pages, 5.9 GiB) is mapped by
no process. The target's pages total 204,393 (step 4.2 counted 204,396 present pages per region;
see figure 23). Count any class from the CSV, for example the target's pinned-buffer pages:

```sh
grep ",$PID,.*,TARGET_CUDA_HOST," "$OUT/pageowner/pageowner.pfn.csv" | wc -l
```

![A map of all 1,979,024 pages of the GPU-workload image, one dot per 4 KiB page in physical order, 2,048 pages per row from 0 to about 7.5 GiB. Two solid orange bands near 4.6 and 4.9 GiB are the pinned buffer (TARGET_CUDA_HOST, 119,670 pages); blue bands nearby are the target's heap; grey scatter between 2.3 and 3.6 GiB and around 4.2 GiB are other processes; most of the map is light grey, UNMAPPED (1,544,598 pages).](images/fig2-ram-ownermap-gpu-dev.png)

*Figure 32. The page CSV drawn as a map of RAM: the pinned buffer forms solid bands.*

**What it does not prove.** `UNMAPPED` does not say whether a page is free, kernel memory, file cache
or a driver pool, and a freed page can still hold old data. Other processes' pages can change owner
during the capture. Swapped-out pages are not followed. Status: **validated** (checks V0–V3 on six
images, with `--preset ai-inference`; target classes: recall and precision 1.0 on stable pages, for
the classes present in each image).

> [!TIP]
> A **physical address** is not a **file offset** in the `.lime` file: the file has a 32-byte header
> before each RAM range. `python tools/lime.py "$IMG"` prints each range as
> `phys <start>-<end> payload@<file offset>`; for an address inside a range, file offset = payload
> offset + (physical address − range start).

Other modes (`--pfn` and `--phys-offset` accept decimal or hex with `0x`): no option (pages per kind,
no target), `--by-process` (pages per process and kind), `--pfn N …`, `--phys-offset A …`.

### Step 8.2 Who owns this physical address?

**Command** (here the address of the target's first pinned-buffer page, taken from the CSV)

```sh
PHYS=$(grep -m1 ",$PID,.*,TARGET_CUDA_HOST," "$OUT/pageowner/pageowner.pfn.csv" | cut -d, -f2)
echo "$PHYS"                     # on the GPU-workload image this gives 0x105f08000
vol -s symbols -p plugins -r pretty -f "$IMG" jetson.pageowner --phys-offset "$PHYS" > "$OUT/phys.txt"
cut -d'|' -f2,3,5-8,12,13,15 "$OUT/phys.txt"
```

**You see** (GPU-workload image; the screenshot shows the CSV row and the address typed directly)

![Terminal: grep finds the first TARGET_CUDA_HOST row of llama-server in the CSV: PFN 1072904, physical 0x105f08000, in image, virtual 0x11f0b7000 in the region 0x1021c4000 to 0x11f0bb000. jetson.pageowner --phys-offset 0x105f08000 returns one row: Query phys 0x105f08000, PFN 0x105f08, In image True, PID 7496, COMM llama-server, Virtual 0x11f0b7000, Path /dmabuf:, Kind CUDA_HOST, Owners 1.](images/v2-17-pageowner-phys.png)

*Figure 33. From a physical address back to the process, its virtual address and the buffer.*

1. A physical address from the CSV (`phys` column). The CSV gives the PFN in decimal: 1072904.
2. `--phys-offset` takes one or more physical addresses.
3. Physical page (PFN) `0x105f08`, printed in hex, is the same page as PFN 1072904. It is in the
   image and belongs to `llama-server` at virtual address `0x11f0b7000`, in a `CUDA_HOST` region,
   with one owner.
4. **Path** `/dmabuf:`: a dma-buf, named the way the device names it in `/proc/<pid>/maps`.

**What it means.** You can attribute a byte in RAM to a program and to a buffer inside it: the link
between "this data was in memory" and "this program held it".

## 9. Files in memory

The kernel keeps file contents it has read in the **page cache**. `jetson.files.Files` lists the files
processes held, and recovers their cached pages; the standard `linux.pagecache` plugins work too, with
this repository's AArch64 fix.

![How a cached file page is found and checked on AArch64: the file's page cache points to the struct page of each cached page; (struct page address minus vmemmap) divided by 64 gives the physical page; its 4 KiB are read from the image; the recovered file is written page by page as a sparse file with a per-page list. The vmemmap base is derived from the image in two ways that gave the same base on all six images. FR-0 to FR-2 were pre-specified on six images (hold-out with frozen code): 27,071 to 30,774 cached pages of packaged files per image identical to the signed NVIDIA packages, 0 mismatched; file pages point back to file and offset (1.0); 14 of 14 whole files hash-equal (pre-specified on development, descriptive on hold-out); standard InodePages dump of nvmap.ko 85 of 85 pages (development images only). Only pages of packaged files can be checked: about 7 percent of recovered pages on the test-buffer image.](images/fig2-filerecovery.png)

*Figure 34. How a cached file page is found and checked on AArch64.*

### Step 9.1 Run the self-check first

File recovery depends on the address of the kernel's page records (`vmemmap`). Check it on every new
image or kernel.

**Command**

```sh
vol -s symbols -p plugins -f "$IMG" -r pretty jetson.files.VmemmapCheck --pid $PID > "$OUT/vmemmap.txt"
cut -d'|' -f2-4,6-10,15 "$OUT/vmemmap.txt"
```

**You see** (GPU-workload image)

![Terminal: jetson.files.VmemmapCheck --pid 7496: PID 7496, COMM llama-server, vmemmap 0xfffffbfffe000000, From VMCOREINFO 0xfffffbfffe000000, From memstart_addr 0xfffffbfffe000000, Consistent yes, Scored 28236, Agree 28236, Agreement 1.000000.](images/v2-26-vmemmapcheck.png)

*Figure 35. Both ways of finding the page records agree, and every file page of the process points
back to its file.*

1. The base derived from the kernel's VMCOREINFO note and the base derived from `memstart_addr` are
   equal.
2. **Consistent**: yes.
3. 28,236 file pages of the process scored, 28,236 agree: each page's record names the right file
   and offset.
4. **Agreement** 1.000000.

**What it means.** Page-cache recovery can be trusted on this image. If the two bases disagree, or
agreement is low, do not rely on recovered files. Status: **validated** (six images).

### Step 9.2 Open, deleted and memory-only files

**Command**

```sh
vol -s symbols -p plugins -f "$IMG" jetson.files.Files --source open > "$OUT/files-open.txt"
grep -E '^Source|/usr/lib/aarch64-linux-gnu/nvidia/libnv' "$OUT/files-open.txt" | head -n 10 | cut -f2,5,7,10-14,16 | column -t -s $'\t'
cut -f7 "$OUT/files-open.txt" | grep -E '^(yes|no)$' | sort | uniq -c
grep -c 'memfd:' "$OUT/files-open.txt"
```

The `grep` for NVIDIA libraries only shortens the screenshot; field 7 is `Deleted`. (The
screenshot used `tail -n +5` to skip the header.)

**You see** (GPU-workload image)

![Terminal: jetson.files.Files --source open on the GPU-workload image. Nine NVIDIA camera and buffer libraries under /usr/lib/aarch64-linux-gnu/nvidia with columns FS, Size, Deleted, File pages, Cached, In image, Up to date, Coverage and Path; for example libnvargus_socketserver.so 595 file pages, 495 cached, coverage 0.832; libnvbuf_fdmap.so.1.0.0 33 of 33, coverage 1.000; libnvbufsurftransform.so.1.0.0 9764 file pages, 401 cached, coverage 0.041. Deleted column counts: 779 no, 13 yes. 12 memfd files.](images/v2-18-files-open.png)

*Figure 36. Files that processes held open or mapped, with how much of each is in memory.*

1. `--source open`: every regular file a process holds open or maps, including deleted files that are
   still open, memory-only files (`memfd`) and System V shared memory.
2. **File pages** and **Cached**: the file's size in pages and how many were in the page cache. The
   cropped columns **In image** and **Up to date** (how many cached pages the image holds and how
   many were current) gave the same numbers as Cached in these rows; the cropped `Size` column is
   the size in bytes.
3. **Coverage** = cached / file pages. 1.000: the whole file is in memory.
4. 13 of 792 files were deleted while still open.
5. 12 of them are memory-only files (`memfd`), which exist in no file system on disk.

**What it means.** Deleted-but-open and memory-only files exist only in RAM; this is often their
only copy. `--deleted-only`, `--tmpfs-only`, `--cached-only` and `--path-prefix P` filter the list;
`--source tree` walks the mount tree instead, `--source both` merges both.

**What it does not prove.** Status of `jetson.files.Files`: content recovery **validated** (six
images; step 9.3); listings **plausibility-checked** (they agree with standard
`linux.pagecache.RecoverFs --tmpfs-only`).

### Step 9.3 Recover a cached file

**Command** (standard plugin; the file path from step 9.2 or from `--source tree`)

```sh
mkdir -p "$OUT/inodepages"
vol -s symbols -p plugins -f "$IMG" -o "$OUT/inodepages" linux.pagecache.InodePages --dump --find /usr/lib/modules/6.8.12-1021-tegra/updates/drivers/video/tegra/nvmap/nvmap.ko > "$OUT/inodepages.txt"
tail -n 3 "$OUT/inodepages.txt" | cut -f2,4,5,7
ls -lgo "$OUT/inodepages/"
sha256sum "$OUT"/inodepages/*.dmp
readelf -n "$OUT"/inodepages/*.dmp | grep 'Build ID'
```

For many files at once, use `jetson.files.Files --source both --cached-only --dump` with `-o`: it
writes each file page by page to a sparse file of its real size, plus `files.manifest.csv` and
`files.pages.csv` (which pages are real and which are holes), without holding them in memory.

**You see** (GPU-workload image, the nvmap driver file)

![Terminal: linux.pagecache.InodePages --dump --find with the path of nvmap.ko on the GPU-workload image. The last three output rows (cut to PagePAddr, Index, DumpSafe and Output File) show pages 82, 83 and 84 at physical addresses 0x26a28b000, 0x26041f000 and 0x241874000, DumpSafe True, written to inode_0xffff000083a00a48.dmp. ls shows the dump at 344249 bytes; sha256sum prints bb361ddf085adf25aee0960f0c3357ad9ce1e745e792c993de931ea4533dce65; readelf shows Build ID b44a5ecc61a8f9e46f245ab9a275c9e7460a725f.](images/v2-19-inodepages-nvmap.png)

*Figure 37. A cached file recovered from memory: the nvmap driver module.*

1. `--find <path> --dump`: recover the cached pages of one file.
2. The last three of its 85 pages (index 82–84), each at its own physical address.
3. 344,249 bytes: the file's own size.
4. The SHA-256 of the recovered file: compare it with a reference copy.
5. **Build ID** `b44a5ecc…`: the same as `jetson.modules` reported for the loaded `nvmap` module
   (step 6.3), so the file on disk and the loaded module are the same build.

**What it means.** A file read from memory can be identified, hashed and compared. Status of standard
`linux.pagecache.InodePages`: **validated** on the development images, with the AArch64 fix (this
dump was byte-identical to NVIDIA's package on all 85 pages). The page recovery of
`jetson.files.Files` is **validated** on six images (development and hold-out, code frozen): the
`vmemmap` base agreed, every file page pointed back to its file and offset, and recovered pages of
packaged files were byte-identical to the signed packages (0 mismatches). Such pages are a small
share of what is recovered: about 7 % on the test-buffer image (27,071 of 368,187 recovered pages);
the other recovered pages are not independently verified. Whole-file hashes are descriptive.

**What it does not prove.** Pages that were not cached are holes (zeros), and a file written during
the capture can differ from its final state. A matching hash proves the content, not who used it.

### Step 9.4 Extract a loaded kernel module

**Command** (`--base` is the module address, field 2 of the module's row in the `linux.lsmod`
output of step 5.2)

```sh
BASE=$(awk -F'|' '$3 ~ /^ *nvmap *$/ {gsub(/ /, "", $2); print $2}' "$OUT/lsmod.txt")
echo "$BASE"                     # on the GPU-workload image: 0xffffdf5f8f322100
mkdir -p "$OUT/modextract"
vol -s symbols -p plugins -r pretty -f "$IMG" -o "$OUT/modextract" linux.module_extract.ModuleExtract --base "$BASE"
file "$OUT"/modextract/*.elf
readelf -h -n "$OUT"/modextract/*.elf | grep -E 'Class|Type:|Machine|Build ID'
```

`jetson.modules --build-id --dump --name nvmap` (with `-o`) uses the same extractor.

**You see** (GPU-workload image)

![Terminal: linux.module_extract.ModuleExtract --base 0xffffdf5f8f322100 writes kernel_module.nvmap.0xffffdf5f8f322100.elf, 540055 bytes. file reports "ELF 64-bit LSB relocatable, ARM aarch64", BuildID b44a5ecc61a8f9e46f245ab9a275c9e7460a725f. readelf shows Class ELF64, Type REL (Relocatable file), Machine AArch64, Build ID b44a5ecc61a8f9e46f245ab9a275c9e7460a725f.](images/v2-20-module-extract-nvmap.png)

*Figure 38. The loaded nvmap module written out as an AArch64 ELF file.*

1. `--base`: the module's address in the kernel.
2. A 540,055-byte ELF file.
3. **ARM aarch64**: with this repository's fix (standard Volatility labels every module x86-64).
4. A relocatable AArch64 file whose Build-ID equals the packaged module's.

![Three result cards: MX-1 AArch64 ELF file, 149 of 149 modules with a packaged .ko; MX-2 same Build-ID as the signed package, 149 of 149 on six images; MX-3 same section sizes: FAIL, by construction of the extractor, because the kernel keeps only section addresses. Illustration of why the section sizes differ: alignment padding, the gap to the next region, sections sized at load time on AArch64, and tables rebuilt by the extractor.](images/fig2-module-extract.png)

*Figure 39. What an extracted module is, and why its section sizes differ.*

**What it means.** You can analyse the code that was actually loaded, and identify its build.

**What it does not prove.** An extracted module is the loaded code with relocations applied and
reconstructed section sizes, not the original `.ko`; init sections were freed after loading. Status:
**partly validated** (ELF type and Build-ID equal the package; the section-size criterion fails by
construction).

## 10. How accurate is it

Each capability was checked in the way its output allows: against ground truth taken on the live
device, against reference bytes from NVIDIA's signed packages, against a validated plugin, or with
negative and synthetic positive controls.

![Evidence map. Validated: AArch64 layer, page ownership and GPU-shared buffers (ground-truth comparison); v2 rule sets (regression against v1, line by line on six images); file recovery with jetson.files (byte-exact against signed packages on six images, about 7 percent of recovered pages checkable); standard InodePages (85 of 85 pages, development images only); dma-buf inventory (cross-check with the validated buffer plugin). Partly validated: module extraction (Build-IDs equal, section sizes differ by construction); system calls, modules and eBPF (no false alarms on six images, synthetic controls on one image, no real implants tested); all integrity checks; process roles. Plausibility-checked: kernel call stacks. Experimental: text search. Runs not validated: other standard plugins. Footnote: for the new v2 plugins the hold-out is a replication; a clean result never proves absence of tampering.](images/fig2-validation-overview.png)

*Figure 40. How each capability was checked. Drawn for version 2.x: release 3.0 does not include
the process-role and text-search plugins, and its kernel call stacks are the `kernel_stacks` check
of `jetson.integrity`.*

The page-ownership **ground truth** was the kernel's own **pagemap** of the target process, read on
the device just before each image, and the pagemap of every process just after it. The criteria
were **pre-specified**. Bugs were fixed on the **development images**; then the code was frozen and
the **hold-out images** were analysed as a replication. The page-ownership hold-out ran with the
internal 1.x code; the 2.0.0 regression and the new plugins (integrity, files, dma-bufs) then ran on
the same six images, which for the new plugins were blind but not unseen. Only **stable pages** are
scored. The terms in bold, **recall**, **precision** and **scoring script** are defined in
[Appendix B](#appendix-b-glossary).

The page-ownership checks:

| Check | Plain meaning | Pass threshold |
| --- | --- | --- |
| VS | the AArch64 layer and symbols load, and the target process is found | all three |
| V0 | the scoring script reproduces the ground truth's own per-class counts (a check of the script, not the plugin) | exact equality |
| V1a | pinned-buffer pages: recall and precision | ≥ 0.99 each (test-buffer and GPU-workload images) |
| V1b | GPU driver pages: recall | ≥ 0.95 |
| V1c | agreement over all stable pages (most of them mapped by no process, so a weak test) | reported, no threshold |
| V2 | target pages at the same virtual address with the same physical page | ≥ 0.98 (≥ 0.99 for pinned-buffer pages) |
| V3 | target regions with the same range and class as the device's `/proc/<pid>/maps` | ≥ 0.99 |
| V4 | dump of the pinned buffer equals the known test pattern | 118,518 pages, 0 mismatches (test-buffer images) |

![Table of the pre-specified checks on six images: development (test buffer, GPU workload, CPU workload; bugs found and fixed on these) and hold-out (frozen code, images not seen before). VS PASS on all six; V0 MATCH on all six; V1a PASS on the four test-buffer and GPU-workload images (118,518, 119,670, 118,518, 119,652 pages), n/a on CPU workload; V1b PASS on all six; V2 PASS on all six (122,468 to 213,954 pages); V3 PASS on all six; V4 PASS on both test-buffer images (118,518 pages); V1c 99.50, 99.35 and 99.80 percent on development and 99.75, 99.63 and 98.87 percent on hold-out. Footnotes: code frozen before the hold-out, no fix made after it; v2 reproduces every number with the ai-inference rule set; the lower agreement on the CPU-workload hold-out image comes from one background process that grew between the capture of its page tables and the page map taken after the image.](images/fig2-holdout-summary.png)

*Figure 41. Every pre-specified page-ownership check passed on the development images and on the
hold-out images (a replication with frozen code).*

How to read it for casework:

- **Target process.** Every stable page of the target was found at the same virtual address with the
  same physical page (V2 = 1.0 on six images), and its class was right (recall and precision 1.0 on
  stable pages, for the classes present in each image). Every present page of the pinned buffer was
  recovered; the dump was byte-exact on the test-buffer images.
- **Everything else.** 98.87–99.80 % of all stable pages got the same owner class as the ground truth
  (V1c). This is a weak test, because most stable pages are mapped by no process; the target-class
  results are the informative ones. The differences are pages of other processes that changed during
  the capture (7–12 minutes for each of the six validation images).
- **Version 2.** With `--preset ai-inference`, 2.0.0 reproduces the validated output line by line on
  all six images. With `generic`, only model-file pages change class.
- **Integrity.** No false alarm on six images with no known tampering (every INFO item belongs to a
  category listed before any run); each synthetic control on one image raised an ALERT on exactly the
  changed item, and no other item raised an ALERT; no real implant was tested.
- **Files.** `jetson.files` content recovery is validated on six images (development and hold-out,
  code frozen): recovered pages of 201 packaged files were byte-identical to NVIDIA's signed packages.
  14 of 14 fully cached files of a reference list hashed equal (descriptive). Only part of what is
  recovered can be checked this way: about 7 % on the test-buffer image (27,071 of 368,187 recovered
  pages); the other recovered pages are not independently verified.

**Limits to state in a report:**

- One device type and one kernel build; six images from three workloads. The hold-out used the same
  device and workloads, so it tests replicate generalisation, not other devices or kernels. No capture
  with full GPU offload was validated.
- **The validation cannot be re-run outside the lab:** the images, the ground-truth snapshots and the
  comparison harnesses are not published (the images hold a person's data).
  [validation.md](validation.md) is the record of the runs; the unit tests use synthetic data only.
- The integrity checks were tested with **synthetic** positive controls only; they classify pointers
  and do not hash code.
- An image is not a snapshot of one instant; page tables, page contents and kernel lists were read at
  different moments.
- GPU memory never mapped for the CPU is invisible. Swapped-out pages are not followed.
- Most standard `linux.*` plugins were not validated.

## 11. Case study: an AI inference server

The profile is general; this chapter shows one investigation end to end on the GPU-workload image,
with the commands of the earlier chapters. Question: *what did the local language-model server hold
in memory, and can its results be trusted?*

| Step | Command | Result on the GPU-workload image |
| --- | --- | --- |
| 1. Image readable, right kernel | step 3.1, step 3.3 | banner matches; 300 processes |
| 2. Kernel checks | `jetson.integrity` (step 6.1) | 12 checks, nothing flagged (0 ALERT); LEMON's eBPF programs explained; not proof of no tampering |
| 3. Find the server | `linux.pslist.PsList` (step 3.3) | `llama-server`, PID 7496 |
| 4. Who started it | `linux.pstree.PsTree` (step 5.1) | a tmux session, the same one that later ran the acquisition |
| 5. GPU-shared memory | `jetson.gpubuffers --pid 7496` (step 7.1) | two pinned buffers, 119,670 pages (467 MiB) in RAM |
| 6. Buffers beyond the process | `jetson.dmabufs` (step 7.2) | 241 buffers; the server's two; 150 held by no process |
| 7. Every page of the server | `jetson.pageowner --target-pid 7496 --output-csv` (step 8.1) | 204,393 pages by class, in a CSV |
| 8. Files it used | `jetson.files.Files --source open` (step 9.2) | 792 open files, 13 deleted, 12 memory-only |

For a CPU-only server, add `--preset ai-inference` (or `--rules` with your model file suffix) so that
the mapped model file is counted as `TARGET_FILE_MATCH`; on the CPU-workload images that file held
83,206 pages. Report each result with its evidence status (chapter 0).

## 12. Handling outputs safely

Plugin outputs are evidence, and many contain personal data: command lines, environment variables,
buffer dumps (camera frames, model data), recovered files, framebuffer images, page lists and
process lists.

1. **Keep outputs out of the repository.** Write them to the git-ignored `work/` folder or, better,
   to case storage: `-o` for files, `>` for tables.
2. **One folder per case and run.** Volatility adds a suffix rather than overwrite, so an empty folder
   keeps runs apart.
3. **Hash what you rely on**: the image, every dump, every recovered file, and the CSVs you cite.
4. **Record versions**: Volatility 3 2.28.2, the repository commit (`git rev-parse HEAD`), the
   symbol table (`sha256sum symbols/linux/*.json.xz`) and any rules file you used.
5. **Open screen images and camera buffers only within your authorisation.**
6. **Never attach images or outputs to an issue or pull request**, even to report a bug
   ([SECURITY.md](../SECURITY.md), [CONTRIBUTING.md](../CONTRIBUTING.md)).

## 13. Troubleshooting

| Symptom | Likely cause | What to do |
| --- | --- | --- |
| "A translation layer requirement was not fulfilled" (figure 7) | `-p plugins` missing or wrong path | run from the repository folder, or give the full path to `plugins` |
| "A symbol table requirement was not fulfilled" although `-s symbols` is given | the image's kernel banner differs from the symbol table's | compare step 3.1 with chapter 0; one character is enough. Another kernel needs its own symbols: [symbol index](symbol-index.md), [build your own symbols](build-your-own-symbols.md) |
| Symbol errors after you added another symbol folder | two kernel symbol tables with the same banner on the symbol path | use `-s symbols` or `-s symbols-headers`, never both |
| The workstation runs out of memory, or a run is killed | an 8 GB image and several Volatility processes at once; standard `linux.pagecache.RecoverFs` builds its archive in memory | **run one `vol` at a time**; the Jetson plugins need 0.5–1.2 GB each; recover many files with `jetson.files.Files --dump`, which streams to disk |
| Several `vol` commands started together; one fails requirement validation | they share one cache folder | run them one after another, or re-run the failed one alone |
| No space left / cannot write the cache | Volatility's cache is in `~/.cache/volatility3` | point it elsewhere with `--cache-path /path/with/space`; if `/tmp` is full, set `TMPDIR` for pip and other tools |
| `BrokenPipeError` when piping into `head` | `head` closed the pipe early | write to a file first, then read it |
| Dump file names end in `-1`, `-2` | a file of the same name existed | use a new, empty `-o` folder |
| `linux.graphics.fbdev.Fbdev` prints no rows and logs "PIL (pillow) module is required" | Pillow is not installed | `pip install Pillow` (step 1.1) |
| A rules file is refused | unknown key, wrong type, bad pattern | read the error; check the file as in step 4.3 |
| Recovered files are zeros or partial | pages were not cached, or the struct-page base is wrong | run `jetson.files.VmemmapCheck` (step 9.1); read `files.pages.csv` |

**Run times** (validation workstation: 4 cores, 7.8 GiB RAM, image in the page cache): stacking 5–10 s
(about 1 minute on the first, cold run); standard plugins 7–10 s; `jetson.integrity` 12–15 s;
`jetson.syscalls`, `modules`, `bpf` 7–11 s; `jetson.gpubuffers --pid` about 10 s;
`jetson.dmabufs` 13–15 s; `jetson.files --source open` about 20 s;
`jetson.pageowner` 45–60 s. Runs are slower while
the image is still being read from disk.

## Appendix A. Command cheat sheet

```sh
# once per session (from the repository folder)
source .venv/bin/activate
IMG=/evidence/case-01/jetson.lime
OUT=work/case-01
mkdir -p "$OUT"/{dumps,dmabuf-dumps,pageowner,files,inodepages,modules}
v() { vol -s symbols -p plugins -f "$IMG" "$@"; }      # Volatility options, then the plugin
PID=7496                                                # your process (chapter 3)

# check the image
(cd /evidence/case-01 && sha256sum -c jetson.lime.sha256)
python tools/lime.py "$IMG"
vol -f "$IMG" banners.Banners | grep -F "Linux version 6.8.12-1021-tegra"

# kernel triage
v -r pretty jetson.integrity --details        > "$OUT/integrity.txt"     # partly validated
v -r pretty jetson.syscalls --flagged         > "$OUT/syscalls.txt"      # partly validated
v -r pretty jetson.modules --build-id         > "$OUT/modules.txt"       # partly validated
v -r pretty jetson.bpf                        > "$OUT/bpf.txt"           # partly validated

# processes and modules
v -r pretty linux.pstree.PsTree               > "$OUT/pstree.txt"
v -r pretty linux.lsmod.Lsmod                 > "$OUT/lsmod.txt"

# GPU, camera and display buffers
v -r pretty jetson.gpubuffers --pid $PID      > "$OUT/gpubuffers.txt"    # validated
v -r pretty jetson.dmabufs --owners           > "$OUT/dmabufs.txt"       # validated (nvmap)
v -o "$OUT/dumps" jetson.gpubuffers --pid $PID --min-size 16777216 --dump > "$OUT/dump.txt"
v -o "$OUT/dmabuf-dumps" jetson.dmabufs --pid $PID --dump > "$OUT/dmabuf-dump.txt"
v linux.graphics.fbdev.Fbdev                  # --dump writes the screen (personal data)

# physical pages (validated configuration: --preset ai-inference)
v -o "$OUT/pageowner" jetson.pageowner --target-pid $PID --output-csv --preset ai-inference > "$OUT/pageowner.txt"
PHYS=$(grep -m1 ",$PID,.*,TARGET_CUDA_HOST," "$OUT/pageowner/pageowner.pfn.csv" | cut -d, -f2)
v -r pretty jetson.pageowner --phys-offset "$PHYS"

# files in memory
v -r pretty jetson.files.VmemmapCheck --pid $PID                          # run first; validated
v jetson.files.Files --source open            > "$OUT/files-open.txt"
v -o "$OUT/files" jetson.files.Files --source both --cached-only --dump > "$OUT/files-dump.txt"
v -o "$OUT/inodepages" linux.pagecache.InodePages --find <path> --dump
v -o "$OUT/modules" jetson.modules --build-id --dump --name nvmap

# machine-readable output
v -r csv jetson.integrity --all-items > "$OUT/integrity.csv"
```

## Appendix B. Glossary

| Term | Meaning |
| --- | --- |
| AArch64 | the 64-bit Arm architecture of the Jetson's CPU; AArch32 is its 32-bit mode (the compat system-call table). Linux and kernel names spell it `arm64` |
| ALERT, INFO, OK | the status of an integrity item: needs an analyst; explained and not suspicious by itself; as expected (chapter 6) |
| Anonymous memory | memory not backed by a file (heap, stack); program data |
| AVML | a memory acquisition tool for Linux; named in the `ACQUISITION` role of the `generic` preset |
| Build-ID | an identifier that the compiler writes into an ELF file; equal Build-IDs mean the same build |
| CUDA_Host buffer, pinned memory | memory a CUDA program allocates with `cudaMallocHost`; it stays at fixed physical pages so the GPU can use it directly. On this Jetson it is an nvmap dma-buf; the plugins label it `CUDA_HOST` |
| Development image | an image on which the plugins were developed and bugs were fixed |
| dma-buf | the Linux mechanism for sharing a buffer between drivers and processes (GPU, camera, display); appears in `/proc/<pid>/maps` as `/dmabuf:` |
| eBPF | small programs loaded into the running kernel (by systemd, monitoring tools, acquisition tools, or attackers) |
| Evidence status | the label of a result: **validated**, **partly validated**, **plausibility-checked**, **runs-not-validated** or **experimental** (chapter 0) |
| Exporter | the driver that created a dma-buf (here `nvmap_dmabuf`) |
| fd | file descriptor: the number by which a process refers to an open file, socket or buffer |
| File-backed memory, page cache | file contents that the kernel keeps in RAM |
| Framebuffer | the memory that holds the image on the screen |
| ftrace, kprobes | kernel tracing facilities; compiled out of this kernel |
| GGUF | the model-file format of llama.cpp and Ollama (`*.gguf`) |
| Ground truth | reference data taken on the live device and compared with plugin output |
| Hold-out image | a replication image analysed with frozen code, to test without tuning to it (for v2 the six images were already known from the 1.x validation; they were blind only for the new plugins) |
| ISF, symbol table | a JSON file describing the kernel's structures and symbol addresses; Volatility picks it by the kernel banner |
| JetPack, L4T | NVIDIA's software stack for Jetson (JetPack) and the Linux distribution in it (Jetson Linux, L4T); here JetPack 7.2.1 / L4T R39.2.1 |
| Kernel banner | the `Linux version …` string compiled into the kernel; identifies the exact build |
| KASLR | kernel address randomisation at boot; the layer reads the shift from VMCOREINFO |
| Kind | the class of a memory region independent of any target; one of the eight values below |
| Kind `CUDA_HOST` | a dma-buf region of at least 16 MiB: a pinned CUDA buffer |
| Kind `DMABUF_SMALL` | a dma-buf region below 16 MiB: a small driver buffer |
| Kind `DRIVER_DEVICE` | a mapping whose path names nvgpu, nvhost or `/dev/nvmap` (NVIDIA device mappings and the CUDA driver library) |
| Kind `PFNMAP_IO` | another region mapped directly to device memory (VM_PFNMAP, VM_IO or VM_MIXEDMAP), for example `[vvar]` |
| Kind `ANON` | anonymous memory: heap, stack, `[anon:…]` |
| Kind `FILE_MATCH` | a mapped file that a rule-set file pattern names (for example a model file) |
| Kind `FILE` | any other mapped file (program, library, shared memory, memfd) |
| Kind `SPECIAL` | other kernel-provided regions such as `[vdso]` |
| LEMON | a memory acquisition tool that writes LiME format; it loads eBPF programs and appears in the image; used for the validation images |
| LiME | Linux Memory Extractor, a kernel module, and its image format (RAM ranges, each with a header) |
| memfd | a file that exists only in memory, created by a program; no copy on disk |
| Module (kernel) | code loaded into the running kernel, such as a driver (`nvgpu`, `nvmap`) |
| nvgpu, nvmap | NVIDIA's GPU driver and its memory manager for shared buffers on Jetson |
| OOT_MODULE | taint flag of a kernel module built outside the kernel source tree |
| Owner class | the class of a physical page relative to a target process (`TARGET_CUDA_HOST`, …, `OTHER_PROCESS`, `UNMAPPED`; chapter 8) |
| Page, physical page, PFN | a 4 KiB block of memory; a physical page is one in RAM; its PFN (page frame number) numbers it (physical address = PFN × 4096) |
| Page table, page-table walk | the CPU's map from virtual to physical pages, and reading it from the image |
| Pagemap | `/proc/<pid>/pagemap`: the kernel's per-process list of the physical page behind each virtual page, read on the live device for the ground truth |
| PID, PPID, COMM | process ID, parent process ID, process name (at most 15 characters) |
| Pre-specified | of a validation criterion: written down before any validation data were examined, and not changed afterwards |
| Present page | a virtual page that the page table maps to a physical page |
| Recall, precision | recall: the share of ground-truth pages of a class that the plugin put in that class; precision: the share of the plugin's pages of a class that the ground truth also has in it |
| Rule set, preset | a TOML file of process roles, file patterns and thresholds; presets are the built-in ones (chapter 4) |
| Scoring script ("harness") | the lab program that compared plugin output with the ground truth; not published |
| Sparse file | a file whose unwritten ranges take no disk space and read as zeros; recovered files are written this way, with holes where pages were not cached |
| Stable page | a page whose owner class was the same before and after the image; only stable pages are scored |
| Stacking | Volatility's automatic first step: it finds the memory layers and the symbol table for an image (here by reading the kernel's VMCOREINFO note) |
| Standard | part of Volatility 3 itself, not added by this repository |
| struct page, vmemmap | the kernel's record of each physical page, and the address of the array of these records |
| Swap | disk space to which the kernel moves pages out of RAM; swapped-out pages are not in the image |
| Synthetic control | a deliberate, test-only change (through a byte overlay) used to show that a check detects it; not evidence that real tampering would be caught |
| System-call table | the kernel's table of functions that programs call; a classic target for hooking |
| `TEST_ALLOCATOR` | the role that the `ai-inference` preset gives the validation test program `e04-hostalloc`; it matches nothing on other devices |
| tmpfs | a file system that lives only in RAM (for example `/dev/shm`, `/run`); its files have no copy on disk |
| TOML | the plain-text format of rule-set files (`key = value`, `[[role]]` tables) |
| Translation layer | the Volatility component that turns virtual addresses into physical ones (here `LinuxAArch64`) |
| UNMAPPED | a physical page in the image that no process maps (free, kernel, unmapped file cache, driver pool); figures call it "no process maps it" |
| VMA | virtual memory area: one region of a process's address space |
| VMCOREINFO | a note that the Linux kernel keeps in memory, with the addresses needed to read it |
| VM_PFNMAP | a region mapped directly to device memory; invisible to the kernel's pagemap, visible to the page-table walk |
