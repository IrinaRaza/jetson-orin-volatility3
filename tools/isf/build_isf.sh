#!/usr/bin/env bash
# Build the Volatility 3 ISF for Linux 6.8.12-1021-tegra (Jetson Orin Nano, L4T R39.2.1).
#
# Inputs (all under work/, never committed):
#   HDR      extracted nvidia-l4t-kernel-headers 6.8.12-tegra-39.2.1-20260806224157 tree (.../3rdparty/canonical/linux-noble)
#   INTERNAL kernel/kernel-noble tree from NVIDIA public_sources.tbz2 (R39.2.1) kernel_src.tbz2, for the
#            internal headers fs/mount.h, kernel/printk/printk_ringbuffer.h, mm/slab.h, kernel/module/internal.h
#   CC       Arm GNU Toolchain 13.2.rel1 aarch64-none-linux-gnu-gcc (kernel was built with crosstool-NG 13.2.0)
#   D2J      dwarf2json v0.9.0 (linux-amd64 release binary)
#   SYSMAP   System.map recovered from the memory image by tools/kallsyms_extract.py (link-time addresses)
# Output: symbols-headers/linux/jetson-orin-6.8.12-1021-tegra.json.xz (alternative ISF; the default is the DWARF ISF in symbols/linux/)
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
W=$ROOT/work
HDR=${HDR:-$W/pkgs/x-nvidia-l4t-kernel-headers/usr/src/linux-headers-6.8.12-1021-tegra-ubuntu24.04_aarch64/3rdparty/canonical/linux-noble}
INTERNAL=${INTERNAL:-$W/src/kernel/kernel-noble}
CC=${CC:-$W/toolchain/arm-gnu-toolchain-13.2.Rel1-x86_64-aarch64-none-linux-gnu/bin/aarch64-none-linux-gnu-gcc}
D2J=${D2J:-$W/toolchain/dwarf2json-linux-amd64}
SYSMAP=${SYSMAP:-$W/System.map}
BANNER_FILE=${BANNER_FILE:-$W/linux_banner.bin}
OUT=${OUT:-$ROOT/symbols-headers/linux/jetson-orin-6.8.12-1021-tegra.json.xz}
PY=${PY:-$ROOT/.venv/bin/python}

GCCINC=$("$CC" -print-file-name=include)
"$CC" -c -o "$W/jetson_types.o" "$ROOT/tools/isf/jetson_types.c" \
  -nostdinc -isystem "$GCCINC" \
  -I"$HDR/arch/arm64/include" -I"$HDR/arch/arm64/include/generated" \
  -I"$HDR/include" -I"$HDR/include/generated" \
  -I"$HDR/arch/arm64/include/uapi" -I"$HDR/arch/arm64/include/generated/uapi" \
  -I"$HDR/include/uapi" -I"$HDR/include/generated/uapi" \
  -I"$INTERNAL" \
  -include "$HDR/include/linux/compiler-version.h" \
  -include "$HDR/include/linux/kconfig.h" \
  -include "$HDR/include/linux/compiler_types.h" \
  -DJETSON_INTERNAL_HEADERS -D__KERNEL__ -DMODULE -DKBUILD_BASENAME='"jetson_types"' -DKBUILD_MODNAME='"jetson_types"' \
  -D__KBUILD_MODNAME=kmod_jetson_types \
  -mlittle-endian -mabi=lp64 -mgeneral-regs-only -mbranch-protection=pac-ret \
  -std=gnu11 -fno-strict-aliasing -fno-common -fshort-wchar -fno-PIE -fno-asynchronous-unwind-tables \
  -O2 -g -gdwarf-5 -fno-eliminate-unused-debug-types -fno-var-tracking \
  -Wno-error -w

"$D2J" linux --elf-types "$W/jetson_types.o" --system-map "$SYSMAP" > "$W/isf-raw.json"
"$PY" "$ROOT/tools/isf/finalize_isf.py" "$W/isf-raw.json" "$BANNER_FILE" "$OUT" "$W/jetson_types.o"
sha256sum "$OUT"

# Schema check with a Python that has jsonschema (the .venv has none; Volatility then skips validation)
VPY=${VALIDATE_PY:-$W/v2e/bin/python}
SCHEMA=$("$PY" -c 'import volatility3, os; print(os.path.join(os.path.dirname(volatility3.__file__), "schemas", "schema-6.2.0.json"))')
if [ -x "$VPY" ] && "$VPY" -c 'import jsonschema' 2>/dev/null; then
  "$VPY" -c 'import json, lzma, sys, jsonschema; jsonschema.validate(json.load(lzma.open(sys.argv[1])), json.load(open(sys.argv[2]))); print("jsonschema", sys.argv[2].rsplit("/", 1)[-1], "valid")' "$OUT" "$SCHEMA"
else
  echo "jsonschema not available: set VALIDATE_PY to a Python with jsonschema to validate" >&2
fi
