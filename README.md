# jetson-orin-volatility3

Memory forensics for the NVIDIA Jetson Orin Nano: a Volatility 3 profile (AArch64 translation
layer and stacker, fixes that let the standard `linux.*` plugins run on it, kernel symbol tables, and
plugins for page ownership, GPU and camera buffers, files and kernel integrity).

A Jetson is the computer inside many robots, drones, smart cameras and edge AI boxes. Standard
Volatility 3 cannot read its RAM images: it has no 64-bit Arm layer and NVIDIA publishes no kernel
symbols. This repository adds both, plus plugins for what an examiner of such a device needs.

| | |
| --- | --- |
| Device | Jetson Orin Nano, JetPack 7.2.1 / L4T R39.2.1, kernel `6.8.12-1021-tegra` |
| Image | LiME (written by LiME or LEMON) |
| Analysis PC | Linux or WSL2, Python 3.11 or later (tested with 3.14.4), Volatility 3 **2.28.2** |

The release also holds symbol tables for a second kernel, `5.15.199-tegra` (L4T R36.5.2), which is
partly validated on one image. The main tables match the kernel banner below exactly; another kernel
build needs its own
([build your own symbols](docs/build-your-own-symbols.md)):

```
Linux version 6.8.12-1021-tegra (buildbrain@74e043fc-6c96-4a54-a660-50b30a72108d-97k4-j97dd) (aarch64-none-linux-gnu-gcc (crosstool-NG 1.26.0) 13.2.0, GNU ld (crosstool-NG 1.26.0) 2.40) #1 SMP PREEMPT Thu Aug  6 21:56:04 PDT 2026 ()
```

## For the contest judges: start here

1. Set up from the release archive (Python 3.11 or later):

   ```sh
   unzip jetson-orin-volatility3-3.0.4.zip && cd jetson-orin-volatility3-3.0.4
   python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
   ```

2. Put the downloaded files (the four `contest-sample-1.lime.zst.*` parts, `contest-sample-1.SHA256SUMS` and `CONTEST-SAMPLE-1-records.tar`) into this folder, rebuild the memory sample and check it (this needs the `zstd` command, for example `sudo apt install zstd`):

   ```sh
   sha256sum -c --ignore-missing contest-sample-1.SHA256SUMS   # the parts and the record archive (the image line is checked below)
   cat contest-sample-1.lime.zst.* | zstd -d --long=31 -o sample.lime
   sha256sum sample.lime                   # 872025797f6983b07092753a3c21ebbfbeffe09ced65623630297c2283f6eacb
   tar -xf CONTEST-SAMPLE-1-records.tar    # the device records of the capture (folder CONTEST-SAMPLE-1)
   ```

3. Three first commands, with the result to expect on the sample:

   ```sh
   VOL=".venv/bin/vol -s symbols -p plugins -f sample.lime"
   $VOL banners.Banners        # the banner of kernel 6.8.12-1021-tegra, which matches symbols/
   $VOL linux.pslist.PsList    # 280 processes, among them the test program e04-hostalloc (PID 13907)
   $VOL jetson.integrity       # 12 check rows, ALERT 0 in every row (for example modules: 135 items, all OK)
   ```

4. Repeat every check of the report on the sample with one command, which prints a PASS/FAIL table
   ([docs/SAMPLE-VALIDATION.md](docs/SAMPLE-VALIDATION.md) explains each check):

   ```sh
   .venv/bin/python validation/check_sample.py --image sample.lime --records CONTEST-SAMPLE-1
   ```

5. Second sample, with a loaded test module. The download also holds `contest-sample-2` (parts, `contest-sample-2.SHA256SUMS`, `CONTEST-SAMPLE-2-records.tar`), taken on the same system after one test module was loaded ([tools/test-module](tools/test-module/README.md)). Rebuild it as in step 2 with its own files (`cat contest-sample-2.lime.zst.* | zstd -d --long=31 -o sample2.lime`; image SHA-256 `3b487e9d88b6288e7752d66e5df4bc4bba44cfca04f0cb3a48eaf0118a4fc92c`) and run:

   ```sh
   .venv/bin/python validation/check_sample.py --image sample2.lime --expect-alerts modules,netfilter,keyboard_notifiers   # PASS when exactly these three checks raise an ALERT
   .venv/bin/vol -s symbols -p plugins -f sample2.lime jetson.integrity --details   # the rows: three ALERT rows: modules 1 (136 items), netfilter 1 (7 items), keyboard_notifiers 1 (1 item)
   ```

   The expected rows were written before the capture ([tools/test-module/EXPECTED-ALERTS.md](tools/test-module/EXPECTED-ALERTS.md)). The ALERT addresses are 0xffffa828c15c5000 (netfilter hook) and 0xffffa828c15c5008 (keyboard notifier). Every other check has ALERT 0; the per-task counts of `kernel_stacks` differ from sample 1 (478 items against 486; the check gives one item per task, and the task count of sample 2 was not examined).

**Note on the samples.** Both images contain the SSH host private keys of the capture system. That system was installed on a USB stick for the captures of this entry and has a throw-away login, and the keys identify this installation only. When each image was started, the only network interface with a carrier and an address, apart from loopback, was the direct USB connection to the capture workstation (`logical/system-records.txt` in each record archive). The images are shared unchanged, and their hashes are those listed here.

## Install and run

```sh
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt     # in the unpacked release
VOL=".venv/bin/vol -s symbols -p plugins -f /path/to/image.lime"   # -s symbols, -p plugins are always needed
$VOL linux.pslist.PsList                 # standard plugins now work on the image
```

Write outputs to `work/`: they can hold personal data.

## What question, which command

| Question | Command |
| --- | --- |
| Which processes ran? | `$VOL linux.pslist.PsList`, `$VOL linux.pstree.PsTree` (standard plugins through the AArch64 layer) |
| Was the kernel tampered with (system calls, modules, eBPF, hooks)? | `$VOL jetson.integrity --details` |
| Which GPU and camera buffers existed, and who held them? | `$VOL jetson.dmabufs --owners`, `$VOL jetson.gpubuffers --pid <pid>` |
| Which process owns this physical page? | `$VOL jetson.pageowner --pfn <pfn>` |
| Which files were open, deleted or cached, and can they be recovered? | `$VOL -o work/run jetson.files.Files --source both --cached-only --dump` |

Every option and output column: [docs/plugins.md](docs/plugins.md). Worked examples, how far each
result can be trusted, and what the profile cannot do: [docs/status-and-limits.md](docs/status-and-limits.md).

## How it fits together

```mermaid
flowchart TD
    IMG[LiME image + symbols/] --> PLAT["Platform: aarch64.py (layer, stacker), linux_compat.py (standard-plugin fixes)"]
    PLAT --> STOCK["Standard linux.* plugins: pslist, pstree, lsmod, proc.Maps, ..."]
    PLAT --> MEM["Process memory: vmainfo.py, rules.py"]
    PLAT --> KER["Kernel reader: kcheck/"]
    MEM --> P1["gpubuffers, pageowner, dmabufs, files"]
    KER --> P2["integrity (incl. kernel stacks), syscalls, modules, bpf"]
```

| Path | What |
| --- | --- |
| `plugins/jetson/` | the profile: layer, standard-plugin fixes, `jetson.*` plugins, `kcheck/` (kernel checks), `presets/` (rule sets) |
| `symbols/` | kernel ISF and NVIDIA module ISFs, banner index |
| `tools/` | symbol and ISF builders, integrity positive controls, release export |
| `validation/` | scripts that compared plugin output with device ground truth, and the standard-plugin study tools ([docs/validation.md](docs/validation.md)) |
| `tests/` | unit and end-to-end tests on synthetic data: `.venv/bin/pip install pytest && .venv/bin/python -m pytest -q tests` |
| `docs/` | [step-by-step guide](docs/GUIDE.md), [plugins](docs/plugins.md), [rule sets](docs/presets.md), [status and limits](docs/status-and-limits.md), [validation](docs/validation.md), [report details](docs/report-details.md), symbols ([build](docs/build-your-own-symbols.md), [index](docs/symbol-index.md), [from image](docs/symbols-from-image.md), [from debug info](docs/symbols-from-debuginfo.md)), [upstream notes](docs/upstream-notes.md), [other profiles](docs/survey.md), `research/` (study notes) |

## License

Code: [Volatility Software License 1.0](LICENSE);
`tools/isf/jetson_types.c` and the symbol tables are GPL-2.0-derived ([NOTICE](NOTICE)).
Authors: the authors of the contest submission. [Contributing](CONTRIBUTING.md) · [Security and evidence
handling](SECURITY.md)
