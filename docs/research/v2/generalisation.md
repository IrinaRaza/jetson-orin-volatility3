# v2 generalisation: neutral classes and config-driven rules

Branch `v2/generalise` (from `v2/main` = `c2b68d9`, the validated v1 plus documentation
corrections). This change removes the study-specific names from the jetson plugins and moves the
workload-specific rules (model-file pattern, process roles, the pinned-buffer size threshold) into
TOML rule files. It must not change any result: the regression below is the evidence for that.

## Regression plan

Written 2026-10-12, before any v2 code was run on a memory image. The criteria are fixed now; if
one is changed after data, it is recorded as a dated deviation and the original stays here.

### Name mapping (old → new)

The only differences allowed between v1 and v2 output are these renames. The mapping is applied to
the v1 side, then the two sides are compared.

| Where | v1 | v2 |
| --- | --- | --- |
| target owner class | `LLAMA_CUDA_HOST` | `TARGET_CUDA_HOST` |
| target owner class | `LLAMA_DRIVER_UNASSIGNED` | `TARGET_DRIVER` |
| target owner class | `LLAMA_ANON_HEAP` | `TARGET_ANON` |
| target owner class | `LLAMA_FILE_GGUF` | `TARGET_FILE_MATCH` |
| target owner class | `LLAMA_OTHER_MAPPING` | `TARGET_OTHER_MAPPING` |
| target owner class (reserved; the VMA rule never assigns it) | `LLAMA_CUDA0_CPU_VISIBLE` | `TARGET_GPU_CPU_VISIBLE` |
| page with no user mapping, in plugin output (lookups, text-search attribution, no-target summary column) | `NOT_IN_ANY_PAGEMAP` | `UNMAPPED` |
| VMA kind | `FILE_GGUF` | `FILE_MATCH` |
| column (pageowner, gpubuffers, textscan) | `E04 class` | `Owner class` |
| column (processes) | `FILE_GGUF pages` | `FILE_MATCH pages` |
| `pageowner.pfn.csv` field | `e04_class` | `owner_class` |
| harness report key | `same_range_and_e04_class` | `same_range_and_owner_class` |
| harness report schema | `jetson-volatility-validate-pageowner-v1` | `…-v2` |

Unchanged: `OTHER_PROCESS`, `UNMAPPED`, `PAGEMAP_INVISIBLE`, `OUTSIDE_IMAGE`, every other kind,
every process role under the `ai-inference` preset. The validation harness keeps the ground-truth
term `NOT_IN_ANY_PAGEMAP` for its rows and its "no owner" column, because that is the name of the
ground-truth category it reproduces.

### Images

| Run code | Name used in this document |
| --- | --- |
| D-1 | test-buffer image (development) |
| B-1 | GPU-workload image (development) |
| A-1 | CPU-workload image (development) |
| D-2 | test-buffer image (hold-out) |
| B-2 | GPU-workload image (hold-out) |
| A-2 | CPU-workload image (hold-out) |

### v1 side

The v1 outputs already on disk (lab `work/`, read-only): development `work/<RUN>/final/`, hold-out
`work/holdout/<RUN>/`. The hold-out outputs were made with the frozen code (tag
`holdout-freeze-20261012`) and the committed ISF; the development outputs with the same plugin code
and the ISF before the symbol-type repair (which changes no symbol a jetson plugin reads). Where a
needed v1 output does not exist, or a development comparison differs, the frozen code is run from a
read-only worktree of the tag with the committed ISF, and both comparisons are reported.

### Criteria (v2 with `--preset ai-inference`, per image)

| ID | Output | Pass if |
| --- | --- | --- |
| R1 | `jetson.pageowner --output-csv --target-pid <target>`: `pageowner.pfn.csv` | identical to v1 line by line after the mapping (same rows, same order) |
| R2 | same run, default summary table | identical rows after the mapping |
| R3 | `jetson.gpubuffers --all-vmas --pid <target>` and `jetson.gpubuffers --pid <target>` (CSV renderer) | identical rows after the mapping |
| R4 | `jetson.processes --all` | identical rows after the mapping (roles: identity) |
| R5 | test-buffer images only: `jetson.gpubuffers --pid <target> --min-size 16777216 --dump` | CSV identical after the mapping; every dump file has the v1 SHA-256; the pinned-buffer check (V4) gives the v1 numbers |
| R6 | validation harness on the v2 CSV | V0–V3 equal the v1 `validation.json` after the mapping (every key and number; only the schema string differs) |
| R7 | test-buffer image (development) only: `jetson.textscan` with a non-restricted pattern file (a public library string) and `--target-pid`, frozen v1 code against v2 | identical rows after the mapping |

An image passes if every applicable criterion passes. Any difference is a FAIL; it is reported with
its count and investigated, never relabelled. The harness must also read a v1 CSV (old names
mapped on input) and give the same report as from the v2 CSV.

### Descriptive: `generic` preset (no threshold)

On every image, v2 with `--preset generic` (the default): `pageowner --output-csv --target-pid`,
its summary table, `processes --all` and `gpubuffers --all-vmas --pid`, compared with the
`ai-inference` run. Expected: no `TARGET_FILE_MATCH`/`FILE_MATCH` (no file pattern), so the
model-file pages of the CPU-workload images become `TARGET_OTHER_MAPPING`/`FILE`; all other
classes and kinds unchanged; process roles differ (generic role names, more services named).
Differences are counted per field and reported.

Also recorded: wall time and peak memory of each v2 run, next to the v1 times.

## Design

### Names

The plugins now speak of a **target** (the process given with `--target-pid`) instead of the
inference server of the page-attribution study. Owner classes: `TARGET_CUDA_HOST`, `TARGET_DRIVER`,
`TARGET_ANON`, `TARGET_FILE_MATCH`, `TARGET_OTHER_MAPPING` (and the reserved
`TARGET_GPU_CPU_VISIBLE`, which the VMA rule never assigns; it is kept so that the validation
report has the same rows as before). Pages no process maps are `UNMAPPED` everywhere in plugin
output; v1 printed `NOT_IN_ANY_PAGEMAP` in three places (PFN lookups, text-search attribution, and
the owner-class column of the summary without `--target-pid`). The VMA kind for a workload file
is `FILE_MATCH`. Output column `Owner class`, CSV field `owner_class`. Plugin code, help text and
output contain no study code names (a unit test checks the plugin modules).

### Rule sets

What depends on the platform stays in code (`plugins/jetson/rules.py`): vm_flags, the
`/dmabuf` and NVIDIA device-path tests, VM_PFNMAP visibility, and the order of the class rule.
What depends on the workload is a **rule set** read from TOML (`tomllib`, Python ≥ 3.11):

| Section | Content | Default |
| --- | --- | --- |
| `[thresholds]` `cuda_host_min_bytes` | dma-buf VMAs at least this big are `CUDA_HOST` / `TARGET_CUDA_HOST` | 16,777,216 (16 MiB, as v1) |
| `[file_match]` `suffix` / `prefix` / `glob` / `regex` | patterns on the VMA path as `/proc/<pid>/maps` prints it → `FILE_MATCH` / `TARGET_FILE_MATCH`. Anonymous memory and `[bracketed]` names never match; dma-buf and driver mappings are classified first | none |
| `[[role]]` | process role for `jetson.processes`: `role` plus any of `comm`, `comm_prefix`, `exe` (glob on `mm->exe_file`), `cmdline` (substring of argv; read only for this test, never printed), `mount_ns` (`host`/`foreign`), `ancestor_comm`. All given conditions must match; the first matching rule wins | – |

The schema is documented as comments at the top of `plugins/jetson/presets/generic.toml`; each
preset repeats a short header. Unknown keys, wrong types, empty patterns, bad regular expressions,
roles without a condition, and `extends` cycles are errors (`rules.RulesError`), so a typo cannot
silently change a classification.

Built-in presets (`plugins/jetson/presets/`):

| Preset | File match | Roles |
| --- | --- | --- |
| `generic` (default) | none | `INFERENCE_SERVER` (llama.cpp, Ollama, Triton, trtexec; Python servers by argv), `CAMERA_VIDEO` (nvargus-daemon, gst-launch, nvgstcapture, v4l2-ctl, deepstream*), `CONTAINER_RUNTIME` (dockerd, containerd, containerd-shim, runc, podman, …), `REMOTE_ACCESS` (sshd, tailscaled, VNC/RDP, deskflow), `BROWSER`, `DESKTOP` (Xorg, gnome-shell, gsd-*, …), `ACQUISITION` (lemon*, avml, insmod/modprobe with `lime` in argv), `SYSTEM` (systemd*, nv* services, dbus, NetworkManager, …) |
| `ai-inference` | suffix `.gguf` | exactly the v1 roles: `LLM_RUNTIME`, `TEST_ALLOCATOR`, `WEBUI_BACKEND`, `BROWSER`, `AUTOMATION`, `REMOTE_ACCESS`, `CONTAINER_RUNTIME`, `PYTHON_CONTAINER` (v1 order and conditions) |
| `camera-video` | extends `generic`; media and model files (`.mp4`, `.mkv`, `.h264`, `.engine`, `.onnx`, …) | `CAMERA_SERVICE`, `VIDEO_PIPELINE` (incl. Python pipelines by argv), `MEDIA_TOOL`, then generic |
| `containers` | extends `generic` | `CONTAINER_RUNTIME` (more runtimes), `CONTAINER_PROCESS` = any descendant of containerd-shim or conmon, then generic |

Options on `jetson.processes`, `jetson.gpubuffers`, `jetson.pageowner` and `jetson.textscan`:
`--preset NAME` (choice; default `generic`) and `--rules FILE` (a user TOML file). A user file
**extends** the preset by default: thresholds it gives replace the preset's, its file patterns
are added, and its role rules are tried before the preset's. With `mode = "replace"` it ignores
the preset. A user file cannot use `extends` (the base is chosen with `--preset`). The rule set in
use is logged at info level (`-v`).

Example user file:

```toml
name = "lab"
[file_match]
suffix = [".onnx", ".engine"]
[[role]]
role = "MY_SERVICE"
comm = ["my-daemon"]
```

### Other changes

* `jetson.processes`: PID 1's mount namespace and the ancestor chain are read from the unfiltered
  task list. In v1, `--pid` without PID 1 left the host namespace unknown and every process was
  shown as `host`; this is fixed (no effect on the runs below, which use no `--pid`).
* Plugin API versions are 2.0.0 (renamed method `ReverseMap.owner_class`, new `ruleset` argument of
  `PageOwner.build_reverse_map`, renamed class names). Plugins that require `PageOwner` 1.x must
  require 2.0.0.
* `jetson.textscan` stays EXPERIMENTAL (class docstring and help).
* Not changed here (other owners): `linux_compat.py` (one comment still cites the study's run
  code), `aarch64.py`, `docs/plugins.md` and `README.md` (they still describe the v1 names and need
  the same update when the branches are merged).

### Validation harness (lab-only)

`tests/validate_pageowner.py` reports in the v2 names. The explicit mapping `V1_TO_V2` is applied
on input to the study's `analysis.json` keys and to a v1 `pageowner.pfn.csv` (`e04_class` column),
so the harness reads both CSV versions. The ground-truth class of a VMA is computed with the
`ai-inference` preset, which a unit test checks against the study's own rule function
(`test_rules.py`, parity test with the study's library, run with the system Python). The schema
string is `jetson-volatility-validate-pageowner-v2`; `map_v1_report()` converts a v1 report.
`tests/validate_regression.py` (lab-only) applies the plugin-output mapping to v1 outputs and
compares them with v2 outputs line by line (counts only).
`tests/validate_hostalloc_dump.py` needed no change (it reads dump bytes; the `CUDA_HOST` kind is
unchanged).

## Results (2026-10-13)

Code: branch `v2/generalise` at `3a9992e` (plugins and harness from `6da3166`, comparator) for the
runs before the second host incident, `69713fe` for the rest; `69713fe` changes documentation
only, so every run used the same plugin and harness code. Volatility 3 2.28.2, Python 3.14, committed DWARF ISF
(SHA-256 `23caf6c5…0eae`). Each v2 run used its own Volatility cache; one Volatility process at a
time. Outputs: `work/regress/<RUN>/` (git-ignored). Counts only below.

### Regression (`--preset ai-inference` against v1): PASS on all six images

| Image | R1 `pageowner.pfn.csv` lines equal | R2 summary | R3 gpubuffers all-VMAs / default | R4 processes | R5 dump | R6 harness | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| test-buffer (development) | 554,088 / 554,088 | 12 / 12 | 160 / 160; 67 / 67 | 125 / 125 | CSV 4 / 4; 2 / 2 dump files SHA-256-identical (573,014,016 B); V4 equal | equal | **PASS** |
| GPU-workload (development) | 626,324 / 626,324 | 12 / 12 | 290 / 290; 68 / 68 | 125 / 125 | n/a | equal | **PASS** |
| CPU-workload (development) | 652,099 / 652,099 | 12 / 12 | 225 / 225; 8 / 8 | 125 / 125 | n/a | equal | **PASS** |
| test-buffer (hold-out) | 557,641 / 557,641 | 12 / 12 | 160 / 160; 67 / 67 | 125 / 125 | CSV 4 / 4; 2 / 2 dump files identical; V4 equal | equal | **PASS** |
| GPU-workload (hold-out) | 631,340 / 631,340 | 12 / 12 | 292 / 292; 68 / 68 | 125 / 125 | n/a | equal | **PASS** |
| CPU-workload (hold-out) | 648,006 / 648,006 | 12 / 12 | 224 / 224; 8 / 8 | 126 / 126 | n/a | equal | **PASS** |

Line counts include headers. "Equal" for R6: every key and number of the v1 `validation.json`,
after the mapping, equals the v2 report (only the schema string differs, by design). The harness
also gives the identical report when it reads the **v1** CSV (old names mapped on input) on all
six images. R7 (text search, test-buffer development image, one public library string, frozen
v1 code against v2): 21 / 21 lines equal after the mapping; 18 v1 lines carried a renamed name
(16 hits on unmapped pages, `NOT_IN_ANY_PAGEMAP` → `UNMAPPED`): **PASS**.

The v1 side was the existing v1 output on disk for R1–R6 on all six images; no comparison differed,
so the frozen code had to be re-run only for R7 (which had no v1 output).

The harness numbers reproduced exactly (v2 names; V1 R/P = recall / precision of the stable rows):

| Image | V0 | V1a `TARGET_CUDA_HOST` R / P (pages) | V1b `TARGET_DRIVER` R (pages) | V1c | V2 | V3 | V4 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| test-buffer (development) | MATCH | 1.0 / 1.0 (118,518) | 1.0 (3,030) | 0.995027 | 1.0 (122,468) | 158/158; dmabuf 59 = 59 | 118,518 exact, all indices, 0 mismatch |
| GPU-workload (development) | MATCH | 1.0 / 1.0 (119,670) | 1.0 (3,046) | 0.993517 | 1.0 (185,962) | 288/288; 60 = 60 | – |
| CPU-workload (development) | MATCH | – | 1.0 (1,461) | 0.997953 | 1.0 (213,954) | 223/223; 0 = 0 | – |
| test-buffer (hold-out) | MATCH | 1.0 / 1.0 (118,518) | 1.0 (3,030) | 0.997451 | 1.0 (122,489) | 158/158; 59 = 59 | 118,518 exact, all indices, 0 mismatch |
| GPU-workload (hold-out) | MATCH | 1.0 / 1.0 (119,652) | 1.0 (3,046) | 0.996255 | 1.0 (184,871) | 290/290; 60 = 60 | – |
| CPU-workload (hold-out) | MATCH | – | 1.0 (1,461) | 0.988694 | 1.0 (205,764) | 222/222; 0 = 0 | – |

`TARGET_FILE_MATCH` on the CPU-workload images: 83,206 pages, recall and precision 1.0 (both).

### `generic` preset (default) against `ai-inference` (descriptive)

| Image | `pageowner.pfn.csv` rows changed | Summary | VMAs changed (target) | Process columns |
| --- | --- | --- | --- | --- |
| test-buffer (dev, hold-out) | 0 | unchanged | 0 | unchanged |
| GPU-workload (dev, hold-out) | 0 | unchanged | 0 | unchanged |
| CPU-workload (development) | 83,206 rows `FILE_MATCH/TARGET_FILE_MATCH` → `FILE/TARGET_OTHER_MAPPING`; no other column differs | `TARGET_FILE_MATCH` 83,206 → 0; `TARGET_OTHER_MAPPING` 28,889 → 112,095 | 1 (the model file) | the inference server's 83,206 `FILE_MATCH pages` move to `FILE pages` |
| CPU-workload (hold-out) | 83,206 rows, same change | 83,206 → 0; 28,886 → 112,092 | 1 | same |

This is exactly the expected difference: with no file pattern the model-file pages are ordinary
file pages; every other class, kind and count is unchanged. Against the ground truth (harness
with the `generic` CSV) the CPU-workload images then show `TARGET_FILE_MATCH` recall 0 and stable
agreement 0.955702 (development) and 0.946275 (hold-out) instead of 0.997953 and 0.988694; all
other images are unchanged. The validated numbers therefore hold for `--preset ai-inference`; with
`generic`, model files must be named with `--rules` to be separated.

Process roles (`jetson.processes --all`, 125–126 processes per image; same on all six images
except where noted):

| ai-inference → generic | Processes |
| --- | --- |
| `-` → `SYSTEM` | 41 (42 on the CPU-workload hold-out image) |
| `-` → `DESKTOP` | 46 |
| `-` → `REMOTE_ACCESS` | 3 (the Tailscale daemon and two Deskflow processes) |
| `-` → `ACQUISITION` | 1 (the LEMON acquisition process) |
| `-` → `CAMERA_VIDEO` | 1 (the Argus camera daemon) |
| `LLM_RUNTIME` → `INFERENCE_SERVER` | 1 (GPU and CPU images) |
| `TEST_ALLOCATOR` → `-` | 1 (test-buffer images: the test program is study-specific) |
| unchanged | `REMOTE_ACCESS` 5 (sshd), `CONTAINER_RUNTIME` 2 |

With `generic`, 21–22 processes per image keep no role (shell, sudo, tmux, sleep, a host Python
process, sandbox and session helpers, printing, power-profile and DHCP daemons), against 113–114
with `ai-inference`.

### Run time and memory (v2, warm, staged local image copy)

| Plugin | v2 (six images) | v1 (validation-results.md) |
| --- | --- | --- |
| `jetson.processes --all` | 41–46 s (first cold run 1 min 28 s), 1.15–1.18 GB | 58 s – 3 min 14 s, 1.12–1.19 GB |
| `jetson.pageowner --output-csv --target-pid` | 45–60 s, 1.20–1.23 GB | 48 s – 1 min 01 s, 1.20–1.23 GB |
| `jetson.gpubuffers --all-vmas` / default | 8–13 s, 0.72–0.74 GB | 10–11 s, 0.73–0.75 GB |
| `jetson.gpubuffers --dump` (test-buffer) | 11–30 s, 1.19 GB | 13–27 s, 1.19 GB |
| `jetson.textscan` (one pattern, test-buffer dev.) | 48 s | 54 s (frozen v1, same session) |

The rule set adds no measurable cost. (The `generic` page-owner run on the test-buffer development
image took 2 min 33 s because it read the image over the old evidence path during a host
problem; the same run on the other five images took 45–49 s.)

### Deviations and incidents (recorded, none changes a criterion)

* The host restarted twice during the runs (~23:40 and a whole-VM out-of-memory freeze at 03:28
  caused by parallel Volatility jobs of several workers). Interrupted steps were re-run from the
  start; completed steps were kept (each had exit status 0 and a complete output). Affected: the
  `generic` page-owner and VMA runs of the test-buffer development image, the `generic` VMA run of
  the GPU-workload development image. After the first restart the runs read verified local
  copies of the images (SHA-256 equal to `receiver.json`) and every Volatility process ran through
  the host-wide memory-capped serialiser; no job hit the memory cap.
* An incomplete local copy of the test-buffer hold-out image (interrupted by the first restart) was
  deleted unused.
* R7 first attempt: the frozen v1 run stopped before reading the image because its `--cache-path`
  directory had not been created (run-script error); kept under `work/regress/textscan/attempt0/`
  and repeated together with the v2 run.
* The steps on the GPU-workload development image before the second incident ran with an
  uncommitted change to this document in the worktree (code at `3a9992e`); the run log records
  `dirty=1`.
