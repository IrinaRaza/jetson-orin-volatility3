# Validation guide for the contest sample

## Introduction

This guide describes checks that a judge can repeat when the sample package includes its device records. The central comparison uses plugin output from the LiME image and records saved by the device before and after capture. The records bracket an acquisition that takes several minutes. They support tests of process identity, virtual memory areas, page attribution, open files and boot time. A separate known byte pattern tests recovery of the pinned buffer.

The documented validation of this release used six images from one Jetson Orin Nano with kernel `6.8.12-1021-tegra`. The outcome on the sample is in the tables below (a fresh run of `validation/check_sample.py` on 12 December 2026: 14 of 14 checks PASS in 21 minutes). The values in [validation.md](validation.md) describe the six-image study. [n1n2-results.md](research/n1n2-results.md) records the standard-plugin comparisons with device records. A sample with a different kernel banner needs corresponding symbols before any plugin result can be assessed.

Keep the image and its device records in their supplied evidence directory. Write plugin output and comparison JSON under `work/`. These outputs can contain process names, paths and recovered bytes. Record the actual commands and tool versions with the results. Run one Volatility process at a time when it uses the same cache path.

## Sample artefacts

The values come from the capture record and a fresh `stat` and `sha256sum` run on the files of the sample download (12 December 2026). The SHA-256 column describes the exact file used in the checks.

| Artefact | File name | Size | SHA-256 |
| --- | --- | --- | --- |
| LiME memory image | `sample.lime` | 8,106,148,096 | `872025797f6983b07092753a3c21ebbfbeffe09ced65623630297c2283f6eacb` |
| Checksum manifest | `contest-sample-1.SHA256SUMS` | 588 | the manifest lists the hashes of the parts, the image and the records archive; the file itself is not hashed |
| Pre-capture target metadata | `CONTEST-SAMPLE-1/logical/T2.meta` | 4,953 | `b8b91ae6635d529f1f044d21d115794625b7ce9c2f2c769db6b78adbb28b8c3c` |
| Pre-capture target maps | `CONTEST-SAMPLE-1/logical/T2.maps` | 15,045 | `47b8ebf3a75575597289607510697d2f836a5af638725060049d98b0dcd0165e` |
| Pre-capture target pagemap | `CONTEST-SAMPLE-1/pm/CONTEST-SAMPLE-1-P2A.pm` | 431,772 | `902b12335a392d03c310959e796cbd00636a93ae49921e96006c122f742ccb75` |
| Post-capture device record | `CONTEST-SAMPLE-1/pm/CONTEST-SAMPLE-1-P2B.pm` | 3,596,584 | `19be5fbeaed496d820e88cc988ff1c449a63277a59f0a83582593463fbc71c5b` |
| Capture timing record | `CONTEST-SAMPLE-1/T2/capture.json` | 886 | `b141f5f7475328d310f83b9ecd9263ae0663beb77bc17730f88c0bfa4c8c4575` |
| Pinned-buffer pattern specification | `validation/validate_hostalloc_dump.py` (function `expected_page`) | 3,580 | `1a8fcac0661f3955d81f0883f01631b01cf81621b9809e049ed6b90e7944c79d` |

The pre-capture pagemap is `pm/CONTEST-SAMPLE-1-P2A.pm`; its capture record is `pm/CONTEST-SAMPLE-1-P2A.pm.status.json`. If a listed record is absent, mark its check as record absent in the match table. Do not substitute the six-image study's digests for the contest sample.

Both images contain the SSH host private keys of the capture system. That system was installed on a USB stick for the captures of this entry and has a throw-away login, and the keys identify this installation only. When each image was started, the only network interface with a carrier and an address, apart from loopback, was the direct USB connection to the capture workstation (`logical/system-records.txt` in each record archive). The images are shared unchanged, and their hashes are those listed here.

## Ground truth

The pre-capture target record holds `/proc/13907/status`, the command line, the executable link and the target's open-file descriptors. It supplies process identity, parent and credentials, argument text and fd numbers. Compare stable fields directly. An fd or process may change during the capture, so use the recorded timestamps to interpret a difference.

The target's `/proc/13907/maps` and pagemap were saved before the image. The after-capture snapshot repeats the target's memory areas and pagemap. It also records the process list, each process's mapped areas, physical-page flags and page counts. The after snapshot provides a second observation of each target PFN. A target page with the same PFN and class on both sides is a stable comparison point. A page whose ownership changes between snapshots is unstable for this comparison. The documented page-attribution study used this bracket to score `jetson.pageowner` and `jetson.gpubuffers`.

The after record also gives the device clock, a process list and boot-time data. `validation/compare_device_records.py` reads the P2B stream, pre-capture metadata and capture timing record. It compares six standard plugin CSVs: `pslist`, `pstree`, `psaux`, `maps`, `boottime` and `lsof`. Its checks are N2a process list, N2b target fields, N2c mapped areas, N2d boot time and N2e target open files. The JSON report stores counts, pass values and detailed mismatches.

The test program filled a pinned host buffer with a known per-page byte pattern. The pattern definition is the function `expected_page` in `validation/validate_hostalloc_dump.py`: page i holds the 8-byte tag `E04GTPG\0`, the page index i, the seed and then xorshift64* output, so that every page names its own index and seed. Use it to compare every recovered page of that buffer by page index and bytes. The six-image validation record reports a byte-exact result for its test-buffer captures. On the sample, all 118,518 pages of the dump are byte-exact (0 mismatches).

## Running the checks

**One command.** `validation/check_sample.py` runs every check below in order and prints one PASS/FAIL table, with the pre-specified threshold of each check:

```sh
.venv/bin/python validation/check_sample.py --image sample.lime --records CONTEST-SAMPLE-1
```

It runs one Volatility process at a time and writes all outputs and JSON reports to a fresh folder `work/sample-check/run-<time>/`; a check that produces no result counts as FAIL. The steps below show what it runs, for a judge who wants to run them one by one.

Start with file integrity and the kernel banner. The commands below use the names of this sample: `sample.lime` for the rebuilt image, `CONTEST-SAMPLE-1` for the unpacked record folder and 13907 for the target process. The source for `compare_device_records.py` requires `--run-dir` and `--n1-dir`; `--out` selects the JSON destination. Its input directory must contain `pm/CONTEST-SAMPLE-1-P2B.pm`, `logical/T2.meta` and `T2/capture.json`.

```sh
sha256sum -c --ignore-missing contest-sample-1.SHA256SUMS
VOL=".venv/bin/vol -s symbols -p plugins -f sample.lime"
$VOL banners.Banners
$VOL jetson.files.VmemmapCheck --pid 13907
$VOL -o work/sample-pageowner jetson.pageowner --target-pid 13907 --preset ai-inference --output-csv
$VOL jetson.gpubuffers --all-vmas --pid 13907
$VOL jetson.dmabufs --pid 13907 --owners
```

The `ai-inference` preset reproduces the classification used in the documented page-attribution comparison. Read `pageowner.pfn.csv` against the pagemap records by PFN. Compare `gpubuffers --all-vmas` ranges and classes with both saved target maps. Check the pinned-buffer dump separately against the pattern specification. Record the PFN set, stable-page set and excluded pages with the match table.

For the standard-plugin check, write CSV output under the six subdirectories expected by the comparison script. The command forms below use Volatility's CSV renderer. The standard-plugin runner [n1_run_stock.sh](../validation/n1_run_stock.sh) is the source for the recorded study's exact invocation and directory layout.

```sh
mkdir -p work/n1n2/CONTEST-SAMPLE-1/{pslist,pstree,psaux,maps,boottime,lsof}
.venv/bin/vol -q -r csv -s symbols -p plugins -f sample.lime linux.pslist.PsList > work/n1n2/CONTEST-SAMPLE-1/pslist/stdout.csv
.venv/bin/vol -q -r csv -s symbols -p plugins -f sample.lime linux.pstree.PsTree > work/n1n2/CONTEST-SAMPLE-1/pstree/stdout.csv
.venv/bin/vol -q -r csv -s symbols -p plugins -f sample.lime linux.psaux.PsAux > work/n1n2/CONTEST-SAMPLE-1/psaux/stdout.csv
.venv/bin/vol -q -r csv -s symbols -p plugins -f sample.lime linux.proc.Maps > work/n1n2/CONTEST-SAMPLE-1/maps/stdout.csv
.venv/bin/vol -q -r csv -s symbols -p plugins -f sample.lime linux.boottime.Boottime > work/n1n2/CONTEST-SAMPLE-1/boottime/stdout.csv
.venv/bin/vol -q -r csv -s symbols -p plugins -f sample.lime linux.lsof.Lsof > work/n1n2/CONTEST-SAMPLE-1/lsof/stdout.csv
python3 validation/compare_device_records.py --run-dir CONTEST-SAMPLE-1 --n1-dir work/n1n2/CONTEST-SAMPLE-1 --out work/n1n2/CONTEST-SAMPLE-1/n2.json
```

Run the six commands sequentially. `CONTEST-SAMPLE-1` is the directory containing `pm/`, `logical/` and `T2/`; its final component must equal `CONTEST-SAMPLE-1`. The script derives the P2B filename from that component. Open `n2.json` and inspect the top-level `plugin_pass` and `skew` fields, then the N2 sections and `detail` when a check differs. The detailed JSON can contain names and paths.

**Second sample.** `validation/check_sample.py --image sample2.lime --expect-alerts modules,netfilter,keyboard_notifiers` runs the banner check and `jetson.integrity` on the sample with the loaded test module and passes when exactly these three checks raise an ALERT (modules 1 of 136 items, netfilter 1 of 7, keyboard_notifiers 1 of 1). It passed on 12 December 2026. The other checks of this guide need the target process of sample 1.

## Expected results

The values are those of the fresh run of 12 December 2026 (Volatility 3 2.28.2, Python 3.14.4, image on a local disk). The match table separates the test definition from its measured value. The six-image criteria in [validation.md](validation.md) and [n1n2-results.md](research/n1n2-results.md) give comparison thresholds and the context needed to interpret timing differences.

| Check | Match criterion | Sample result |
| --- | --- | --- |
| Image SHA-256 | Equal to the `contest-sample-1.SHA256SUMS` entry | equal (`sha256sum` of the rebuilt `sample.lime`) |
| Kernel banner | Matches the supplied ISF | `6.8.12-1021-tegra` found (PASS) |
| Target PID and command line | Device record and `pslist`/`psaux` agree | PID 13907 `e04-hostalloc`; parent, user and group, name and the 143-byte command line equal in `pslist`, `pstree` and `psaux` (PASS) |
| Stable target PFNs | Same PFN and class across the bracket | 1.0 of 122,500 stable pages with the same physical page as the device; 1.0 of the pinned pages (V2, PASS) |
| Target VMA ranges and classes | Device maps and `gpubuffers` agree | 158 of 158 target areas equal in range and class; the dma-buf count is equal (V3, PASS) |
| Pinned-buffer bytes | Each recovered page matches the pattern | 118,518 of 118,518 pages byte-exact, every page index present, 0 mismatches (PASS) |
| N2a process list | Script pass value and measured share | PASS; 270 of 271 device processes found (0.99631); names agree for all 270; the one device-only process (PID 16122) has a process number above every plugin process number |
| N2b target fields | Script pass values by standard plugin | PASS for `pslist`, `pstree` and `psaux` |
| N2c memory areas | Script pass value and measured fractions | PASS; 16,641 of 16,642 areas with the same start and end (0.99994), same permissions for all of them; 158 of 158 target areas equal; 93 path differences, all dma-buf mappings |
| N2d boot time | Script pass value and time difference | PASS; 0.000 s apart |
| N2e open files | Script pass value and matched fd set | PASS; 45 of 45 descriptors present on both sides; 6 of 6 regular files and 8 of 8 pipes equal |

An empty or partial plugin output needs its actual exit status in the record. Capture skew can explain process starts, exits and moving mappings. Report the numerator and denominator for each fraction. Mark each omitted device record as record absent.

## How the artefacts were made

Device: Jetson Orin Nano, kernel `6.8.12-1021-tegra` (banner above), JetPack 7.2.1 / L4T R39.2.1, a clean system on a USB stick with a throw-away login. Acquisition tool: LEMON (`lemon.nocoreuni.aarch64`, SHA-256 `52da287b76667b02fd0ea38b950bbf81784376ad930661fa499c45e767d624b4`), streamed over a local connection. Order of the records (device clock, UTC, 12 December 2026, from `collect.log`): 03:55:49 start; the test program `e04-hostalloc` (PID 13907) is running; 03:55:50.31 pre-capture pagemap `P2A`; 03:55:50.46 target records `T2` written; 03:55:50.48 LEMON start; 04:00:26.03 LEMON end, exit code 0; 04:00:29.19 post-capture pagemap `P2B`; 04:00:29.30 test program stopped. The image has 8,106,148,096 bytes and the SHA-256 above; the receiver verified it (`T2/capture.json`). The pinned buffer of 485,449,728 bytes (118,518 pages) was filled by the test program before `P2A`.

The capture record connects the image checksum with the before and after device snapshots: the buffer was filled before the pre-capture pagemap, and the target metadata was saved 0.157 seconds before the image started. The contest report lists the image size, the hash and the capture times of both samples in its appendix "Memory samples and data check", and its section "Worked examination of the two samples" shows the plugin output on both.
