# Symbol index (`symbols/banners.json`) and adding another L4T kernel

Volatility 3 picks a Linux ISF by matching the kernel banner found in the image
(`Linux version 6.8.12-1021-tegra (buildbrain@…) …`) against the banners of the ISF files it knows.
`symbols/banners.json` lists the banner of every ISF in `symbols/`, with its path and SHA-256. It
uses the identifier-list format that Volatility reads with `--remote-isf-url` (version 1), the same
idea as the banner lists of the community x86 symbol collections, so a hosted copy of `symbols/`
can serve as a remote symbol source.

This repository ships symbol tables for two kernels: `6.8.12-1021-tegra` (L4T R39.2.1), the only one
validated, and `5.15.199-tegra` (L4T R36.5.2). The plugins are developed on 6.8; `jetson.dmabufs` and
`jetson.integrity` carry changes for 5.15, scored on one R36.5.2 image.

| ISF | Banner | Use |
| --- | --- | --- |
| `linux/jetson-orin-6.8.12-1021-tegra-dwarf.json.xz` | `Linux version 6.8.12-1021-tegra (buildbrain@…)` | kernel types and symbols (default) |
| `linux/jetson-orin-6.8.12-1021-tegra-nvmap-dwarf.json.xz` | none (types only) | nvmap types, loaded by name (`jetson.dmabufs`) |
| `linux/jetson-orin-6.8.12-1021-tegra-nvgpu-dwarf.json.xz` | none (types only) | nvgpu types, loaded by name |
| `linux/jetson-orin-5.15.199-tegra-dwarf.json.xz` | `Linux version 5.15.199-tegra (buildbrain@…)` | kernel types and symbols for L4T R36.5.2 |
| `linux/jetson-orin-5.15.199-tegra-nvmap-dwarf.json.xz` | none (types only) | nvmap types for R36.5.2 (`jetson.dmabufs` picks the file by the image's kernel release) |
| `linux/jetson-orin-5.15.199-tegra-nvgpu-dwarf.json.xz` | none (types only) | nvgpu types for R36.5.2 |

The alternative header ISF in `symbols-headers/` has the same banner and is not indexed (use one
symbol directory or the other, never both).

## Format

```json
{
  "version": 1,
  "linux": { "<base64 banner>": ["linux/jetson-orin-6.8.12-1021-tegra-dwarf.json.xz"] },
  "schema": "jetson-volatility-banner-index-1",
  "isf": [ { "path": "...", "sha256": "...", "size": 0, "format": "6.2.0",
             "producer": {"name": "dwarf2json", "version": "0.9.0"},
             "os": "linux", "banner": "Linux version ..." } ]
}
```

`version` and `linux` are what Volatility reads; it ignores the other keys. In the committed file
the location is a full URL (next section). `isf` has one entry per
ISF file (type-only ISFs carry `types_only` with the source module instead of `banner`). The SHA-256
is that of the compressed file as committed, so a downloaded copy can be checked with `sha256sum`.

## Generating and checking

Volatility cannot resolve relative locations, so the committed `symbols/banners.json` is generated
with the URL of the `symbols/` tree of a tagged release on GitHub. In the release
archive `<GH_OWNER>` stands for the account that hosts the repository, and the URL resolves once the
tag `v3.0.1` is published there. Without that tag, use the local tables with `-s symbols`, as the
README shows. The tables are the same in releases 3.0.1, 3.0.2 and 3.0.3, and the index keeps the
tag `v3.0.1`.

```sh
BASE=https://raw.githubusercontent.com/<GH_OWNER>/jetson-orin-volatility3/v3.0.1/symbols/
python3 tools/isf/banner_index.py --base-url $BASE            # writes symbols/banners.json
python3 tools/isf/banner_index.py --base-url $BASE --check    # exit 1 if out of date (tests/test_banner_index.py)
```

With it, Volatility can fetch the kernel ISF of a matching image without a local symbol
directory (the URL resolves once the `v3.0.1` tag is published):

```sh
vol --remote-isf-url https://raw.githubusercontent.com/<GH_OWNER>/jetson-orin-volatility3/v3.0.1/symbols/banners.json \
    -p plugins -f <image> jetson.modules
```

For your own copy of the tree, or offline, generate an index with your own base URL:

```sh
python3 tools/isf/banner_index.py --base-url https://<host>/<path>/symbols/ --out work/banners.json
python3 tools/isf/banner_index.py --base-url file://$PWD/symbols/ --out work/banners-local.json
vol --remote-isf-url file://$PWD/work/banners-local.json -p plugins -f <image> jetson.modules
python3 tools/isf/banner_index.py --out work/banners-relative.json   # no --base-url: locations relative to symbols/
```

The `file://` route was tested on a validation image with an empty `-s` directory and a fresh
cache: Volatility resolved the kernel ISF through the index and `jetson.modules` listed all 150
modules. The GitHub URL route has not been tested (the release tag did not exist when this was
written). The type-only nvmap/nvgpu ISFs are found by file name in a local symbol directory, so
`jetson.dmabufs` still needs `-s symbols`.

## Adding another L4T kernel

A new kernel needs its own ISF; the banner must match the image byte for byte (build user, host,
compiler string, timestamp).

1. **Find the banner and check what the kernel offers.** Read the banner from the image (any
   `strings` search for `Linux version`) and check whether the kernel has BTF
   (`CONFIG_DEBUG_INFO_BTF`) and VMCOREINFO. The method for this kernel is in
   [symbols-from-image.md](symbols-from-image.md) §1–2.
2. **Build the ISF.** Two routes, both documented end to end for 6.8.12-1021-tegra:
   * DWARF route (preferred; full types): rebuild the kernel from NVIDIA's public sources with the
     device's configuration and the banner's build values, then run dwarf2json —
     [symbols-from-debuginfo.md](symbols-from-debuginfo.md) and `tools/dwarf/build-dwarf-isf.sh`
     (set `PKGVER`, the `KBUILD_BUILD_*` values and the source release for the new kernel; steps
     `env fetch config vmlinux oot nvgpu isf`). The `oot` and `nvgpu` steps give the nvmap and
     nvgpu type ISFs.
   * Image route (no build): kallsyms recovered from the image (`tools/kallsyms_extract.py`) plus
     types compiled from the headers package (`tools/isf/build_isf.sh`, `tools/isf/jetson_types.c`)
     — [symbols-from-image.md](symbols-from-image.md).
   Then the post-processing each guide describes (`tools/isf/fix_symbol_types.py` on the DWARF
   route, `tools/isf/finalize_isf.py` on the image route), and
   `.venv/bin/python tools/isf/check_isf.py <image>` (process and module lists through the new ISF).
3. **Check the parts that depend on the kernel version.**
   * `jetson.files.VmemmapCheck --pid <pid>`: both struct-page base derivations must agree (later
     kernels moved `VMEMMAP_START`; VMCOREINFO is used when present).
   * The integrity suite sizes the system-call tables and the kernel stack from a table keyed by
     kernel version in `plugins/jetson/kcheck/status.py` (6.8 only). Add an entry
     (`nr_syscalls`, `nr_compat_syscalls`, `thread_size`) or the syscall check reports nothing
     for that table.
   * Run the test suite and the plugins on an image of that kernel; a new kernel is not validated
     until the validations in [validation.md](validation.md) have been repeated for it.
4. **Index it.** Put the ISF under `symbols/linux/` and re-run `tools/isf/banner_index.py` with your
   base URL. Several kernels can share one `symbols/` tree; each banner gets its own entry.

Only kernels that passed step 3 belong in a released `symbols/` tree. Keep others in a separate
directory (and a separate index) until they do.
