# Rule sets (presets) and how to write your own

`jetson.gpubuffers` and `jetson.pageowner` classify memory mappings. What depends on the **platform** is fixed in code
(`plugins/jetson/rules.py`): vm_flags, the dma-buf and NVIDIA device-path tests, VM_PFNMAP
visibility and the order of the class rule. What depends on the **workload** comes from a rule
set written in TOML:

* the size from which a dma-buf mapping counts as a pinned CUDA host buffer;
* file patterns that mark a mapped file as the workload's own data (model weights, video files,
  maps of a robot, …);
* process roles (by task name, executable, command line, mount namespace or ancestor). The loader
  checks them like every other rule; no plugin of this release prints them.

Select a built-in rule set with `--preset NAME` and add your own file with `--rules FILE`:

```sh
vol -s symbols -p plugins -f <image> jetson.gpubuffers --pid <pid> --preset camera-video
vol -s symbols -p plugins -f <image> jetson.gpubuffers --pid <pid> --rules my-rules.toml    # on top of generic
vol -s symbols -p plugins -f <image> jetson.pageowner --target-pid <pid> --preset ai-inference --rules extra.toml
```

The rule set in use is logged at info level (`vol -v …`). A rules file is checked when it is
loaded: unknown keys, wrong types, empty patterns, bad regular expressions, roles without a
condition and `extends` cycles are errors, so a typo cannot silently change a classification.

## Built-in presets (`plugins/jetson/presets/`)

| Preset | File match | Roles |
| --- | --- | --- |
| `generic` (default) | none | `ACQUISITION` (LEMON, AVML, LiME being loaded), `INFERENCE_SERVER` (llama.cpp, Ollama, Triton, trtexec; Python servers by command line), `CAMERA_VIDEO` (nvargus-daemon, GStreamer, nvgstcapture, v4l2-ctl, DeepStream), `CONTAINER_RUNTIME`, `REMOTE_ACCESS` (sshd, Tailscale, VNC/RDP, Deskflow), `BROWSER`, `DESKTOP`, `SYSTEM` (systemd, NVIDIA services, D-Bus, NetworkManager, …) |
| `ai-inference` | suffix `.gguf` | `LLM_RUNTIME`, `TEST_ALLOCATOR`, `WEBUI_BACKEND`, `BROWSER`, `AUTOMATION`, `REMOTE_ACCESS`, `CONTAINER_RUNTIME`, `PYTHON_CONTAINER`; does not extend `generic`, so other processes have role `-` |
| `camera-video` | extends `generic`; media and model files (`.mp4`, `.mkv`, `.mov`, `.avi`, `.h264`, `.h265`, `.engine`, `.plan`, `.onnx`, `.etlt`, `.caffemodel`, `.uff`, …) | `CAMERA_SERVICE`, `VIDEO_PIPELINE` (including Python pipelines by command line), `MEDIA_TOOL`, then the `generic` roles |
| `containers` | extends `generic` | more `CONTAINER_RUNTIME`s (Docker, containerd, Podman, k3s, CRI-O, …), `CONTAINER_PROCESS` for every descendant of `containerd-shim` or `conmon`, then the `generic` roles |

**`ai-inference` is the validated configuration.** The page-ownership validation
([validation.md](validation.md)) was run with exactly these rules; with `generic`, model files
are ordinary `FILE` pages unless you name them with `--rules`, and everything else is unchanged.
Its `TEST_ALLOCATOR` role matches the process name `e04-hostalloc`: that is the actual name of
the test program used in the validation (it held the pinned CUDA buffer of the test-buffer
images). It will not match anything on other devices; it is kept so that the preset reproduces
the validated output exactly.

The thresholds of every preset are the same: a dma-buf mapping of at least 16 MiB
(`cuda_host_min_bytes = 16777216`) is a pinned CUDA host buffer (`cudaMallocHost` memory is
nvmap-backed and maps as one large `/dmabuf:` VMA on L4T).

## Writing a rules file

A user file **extends** the preset chosen with `--preset` (default `generic`):

* thresholds it gives replace the preset's;
* its file patterns are added to the preset's;
* its role rules are tried **before** the preset's (the first matching rule wins).

With `mode = "replace"` the file ignores the preset and stands alone (built-in defaults for any
threshold it does not give). A user file cannot use `extends`; choose the base with `--preset`.

Example for a drone flight computer:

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

[[role]]
role = "UPLINK"
exe = ["/opt/uplink/bin/*"]
```

Check a file before using it on an image (the loader needs no image and no Volatility):

```sh
python3 -c "import sys; sys.path.insert(0, 'plugins/jetson'); import rules; \
rs = rules.build_ruleset('generic', open('my-rules.toml', 'rb').read(), 'my-rules.toml'); \
print(rs.name, len(rs.file_match), 'file patterns', len(rs.roles), 'role rules')"
# generic+drone 3 file patterns 13 role rules   (a mistake raises rules.RulesError with the reason)
```

## Schema (version 1)

Every key is optional; unknown keys are errors. The same text is in the comments at the top of
`plugins/jetson/presets/generic.toml`.

| Key | Type | Meaning |
| --- | --- | --- |
| `schema` | integer | format version; must be `1` |
| `name` | string | shown in logs; a user file's name is appended to the preset's (`generic+drone`) |
| `description` | string | free text |
| `extends` | string | built-in presets only: start from another preset |
| `mode` | `"extend"` (default) or `"replace"` | user files only |
| `[thresholds]` `cuda_host_min_bytes` | positive integer (bytes) | a dma-buf VMA at least this big is kind `CUDA_HOST`, owner class `TARGET_CUDA_HOST`; smaller dma-bufs are `DMABUF_SMALL` / `TARGET_DRIVER`. Default 16,777,216 |
| `[file_match]` `suffix`, `prefix`, `glob`, `regex` | string or list of strings | patterns on the VMA path as `/proc/<pid>/maps` prints it; any pattern may match. A matching file mapping is kind `FILE_MATCH`, owner class `TARGET_FILE_MATCH`. `glob` is case-sensitive fnmatch (`*` also crosses `/`); `regex` is Python `re.search`. Anonymous memory and `[bracketed]` names never match; dma-buf and NVIDIA driver mappings are classified first |
| `[[role]]` `role` | `UPPER_CASE` string | the role name |
| `[[role]]` `comm` | list | exact task name (15 characters at most: the kernel truncates longer names) |
| `[[role]]` `comm_prefix` | list | task name prefix; `comm` and `comm_prefix` together form one condition (either may match) |
| `[[role]]` `exe` | list | fnmatch globs on the executable path (`mm->exe_file`) |
| `[[role]]` `cmdline` | list | substrings of the raw argv bytes; argv is read only for this test and never printed |
| `[[role]]` `mount_ns` | `"host"` or `"foreign"` | mount namespace relative to PID 1 (a container, a snap or a service with private mounts is `foreign`) |
| `[[role]]` `ancestor_comm` | list | exact task name of any ancestor (parent, grandparent, …) |

A role rule applies when **every** condition it gives matches, and needs at least one condition.
Rules are tried in file order (user file first, then the preset); the first match wins. Processes
no rule matches have no role.

## What the rule set changes in the output

| Plugin | Affected output |
| --- | --- |
| `jetson.gpubuffers` | `Kind` and `Owner class` of each VMA (threshold, file patterns) |
| `jetson.pageowner` | kinds, owner classes and the per-class page counts; the CSV `kind` and `owner_class` fields |

The kinds and owner classes themselves are described in
[plugins.md](plugins.md#rule-sets-kinds-and-owner-classes).
