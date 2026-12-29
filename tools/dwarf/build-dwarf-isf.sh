#!/bin/bash
# DWARF route to the Volatility 3 ISF for 6.8.12-1021-tegra (see docs/symbols-from-debuginfo.md).
# No root and no device access. Everything large lives under $K (outside the repository).
#
# Steps (run one at a time or all):  env | fetch | config | vmlinux | oot | nvgpu | isf
set -euo pipefail

REPO=$(cd "$(dirname "$0")/../.." && pwd)
K=${K:-$HOME/.cache/jetson-kbuild}
H=$K/hostroot
L4T=$K/src/Linux_for_Tegra/source
SRC=$L4T/kernel/kernel-noble
O=$K/out-vmlinux
NVREPO=https://repo.download.nvidia.com/jetson/som
PKGVER=6.8.12-tegra-39.2.1-20260806224157

setenv() {
  export TMPDIR=$HOME/.cache                      # large temporary files; /tmp may be a small tmpfs
  export PATH=$H/usr/bin:$K/x-tools/aarch64-none-linux-gnu/bin:$K/go/bin:$PATH
  export M4=$H/usr/bin/m4 BISON_PKGDATADIR=$H/usr/share/bison
  export HOSTCFLAGS="-I$H/usr/include -I$H/usr/include/x86_64-linux-gnu"
  export HOSTLDFLAGS="-L$H/usr/lib/x86_64-linux-gnu"
  export ARCH=arm64 CROSS_COMPILE=aarch64-none-linux-gnu-
  # Reproduce the device banner exactly (values read from the banner itself).
  export KBUILD_BUILD_USER=buildbrain
  export KBUILD_BUILD_HOST=74e043fc-6c96-4a54-a660-50b30a72108d-97k4-j97dd
  export KBUILD_BUILD_VERSION=1
  export KBUILD_BUILD_TIMESTAMP="Thu Aug  6 21:56:04 PDT 2026"
  export LOCALVERSION=-1021-tegra
}

fetch() {
  mkdir -p "$K"/{dl,pkgs,hostdebs}
  cd "$K/pkgs"
  for f in Release Release.gpg; do curl -sfo "$f-som" "$NVREPO/dists/r39.2/$f"; done
  curl -sfo Packages-som.gz "$NVREPO/dists/r39.2/main/binary-arm64/Packages.gz"
  curl -sfo jetson-ota-public.asc https://repo.download.nvidia.com/jetson/jetson-ota-public.asc
  gpg --no-default-keyring --keyring ./nv.kbx --import jetson-ota-public.asc
  gpg --no-default-keyring --keyring ./nv.kbx --verify Release-som.gpg Release-som
  for p in nvidia-l4t-kernel nvidia-l4t-kernel-headers nvidia-l4t-kernel-oot-modules nvidia-l4t-kernel-nvgpu; do
    curl -sfO "$NVREPO/pool/main/n/$p/${p}_${PKGVER}_arm64.deb"
    mkdir -p "x/$p"; dpkg-deb -x "${p}_${PKGVER}_arm64.deb" "x/$p"
  done
  # check each .deb sha256 against the SHA256 field of Packages-som.gz (itself listed in the signed Release)
  cd "$K/dl"
  curl -sfLO https://developer.download.nvidia.com/embedded/L4T/r39_Release_v2.1/sources/public_sources.tbz2
  echo "8346f0371649a92c42293b2d4a7bf3d69e4dd1de23009e1463ea910994a81371  public_sources.tbz2" | sha256sum -c
  curl -sfLO https://developer.nvidia.com/downloads/embedded/L4T/r38_Release_v2.0/release/x-tools.tbz2
  tar -xjf x-tools.tbz2 -C "$K"                    # -> $K/x-tools/aarch64-none-linux-gnu
  mkdir -p "$K/src"; tar -xjf public_sources.tbz2 -C "$K/src"
  cd "$L4T"; for t in kernel_src kernel_oot_modules_src kernel_nvgpu_src; do tar -xjf $t.tbz2; done
  # host tools without root: flex, bison, m4, libssl-dev (unpacked, not installed)
  cd "$K/hostdebs"; apt-get download flex bison m4 libssl-dev libfl2
  for d in *.deb; do dpkg-deb -x "$d" "$H"; done
  for l in libssl libcrypto; do ln -sf "/usr/lib/x86_64-linux-gnu/$(readlink "$H/usr/lib/x86_64-linux-gnu/$l.so")" "$H/usr/lib/x86_64-linux-gnu/$l.so"; done
  # Go and dwarf2json v0.9.0
  # (download go<ver>.linux-amd64.tar.gz from go.dev/dl, check its sha256, untar into $K)
  git clone https://github.com/volatilityfoundation/dwarf2json.git "$K/dwarf2json"
  (cd "$K/dwarf2json" && git checkout v0.9.0 && go build)
}

config() {
  # The build config is the IKCONFIG embedded in the package Image (identical to the config recovered from RAM).
  local cfg=$K/pkgs/image-ikconfig.config
  bash "$SRC/scripts/extract-ikconfig" "$K/pkgs/x/nvidia-l4t-kernel/boot/Image" > "$cfg"
  mkdir -p "$O"; cp "$cfg" "$O/.config"
  "$SRC/scripts/config" --file "$O/.config" -d DEBUG_INFO_REDUCED   # full DWARF; no layout effect
  make -C "$SRC" O="$O" olddefconfig
  diff <(grep -v '^#' "$cfg" | sort) <(grep -v '^#' "$O/.config" | sort) || true   # expect only DEBUG_INFO_REDUCED
}

vmlinux() { make -C "$SRC" O="$O" -j"$(nproc)" vmlinux; }

oot() {
  local CT=$L4T/out/nvidia-conftest
  cp "$K/pkgs/x/nvidia-l4t-kernel-headers/usr/src/linux-headers-6.8.12-1021-tegra-ubuntu24.04_aarch64/3rdparty/canonical/linux-noble/Module.symvers" "$O/"
  make -C "$SRC" O="$O" modules_prepare
  mkdir -p "$CT/nvidia"; cp -a "$L4T/nvidia-oot/scripts/conftest/"* "$CT/nvidia/"
  make -j"$(nproc)" ARCH=arm64 src="$CT/nvidia" obj="$CT/nvidia" CC="${CROSS_COMPILE}gcc" LD="${CROSS_COMPILE}ld" \
    NV_KERNEL_SOURCES="$SRC" NV_KERNEL_OUTPUT="$O" -f "$CT/nvidia/Makefile"
  make -j"$(nproc)" -C "$O" M="$L4T/hwpm/drivers/tegra/hwpm" CONFIG_TEGRA_OOT_MODULE=m \
    srctree.hwpm="$L4T/hwpm" srctree.nvconftest="$CT" modules
  make -j"$(nproc)" -C "$O" M="$L4T/nvidia-oot" CONFIG_TEGRA_OOT_MODULE=m \
    srctree.nvidia-oot="$L4T/nvidia-oot" srctree.hwpm="$L4T/hwpm" srctree.nvconftest="$CT" \
    kernel_name=noble system_type=l4t KBUILD_EXTRA_SYMBOLS="$L4T/hwpm/drivers/tegra/hwpm/Module.symvers" modules
}

nvgpu() {
  make -j"$(nproc)" -C "$O" M="$L4T/nvgpu/drivers/gpu/nvgpu" CONFIG_TEGRA_OOT_MODULE=m \
    srctree.nvidia="$L4T/nvidia-oot" srctree.nvidia-oot="$L4T/nvidia-oot" srctree.nvconftest="$L4T/out/nvidia-conftest" \
    KBUILD_EXTRA_SYMBOLS="$L4T/nvidia-oot/Module.symvers" modules
}

isf() {
  local A=$K/artifacts; mkdir -p "$A"
  # Banner as read from device memory images and from the package Image.
  printf '%s' 'Linux version 6.8.12-1021-tegra (buildbrain@74e043fc-6c96-4a54-a660-50b30a72108d-97k4-j97dd) (aarch64-none-linux-gnu-gcc (crosstool-NG 1.26.0) 13.2.0, GNU ld (crosstool-NG 1.26.0) 2.40) #1 SMP PREEMPT Thu Aug  6 21:56:04 PDT 2026 ()' \
    > "$A/device-banner.txt"
  # Types from the DWARF vmlinux, addresses from the System.map recovered from the device kernel.
  "$K/dwarf2json/dwarf2json" linux --elf "$O/vmlinux" --system-map "$REPO/work/System.map" > "$A/isf-raw.json"
  python3 "$REPO/tools/isf_restrict_to_map.py" --isf "$A/isf-raw.json" --system-map "$REPO/work/System.map" \
    --expect-banner-file "$A/device-banner.txt" \
    --out "$REPO/symbols/linux/jetson-orin-6.8.12-1021-tegra-dwarf.json.xz"
  # Module type tables (types only; no banner, so Volatility's banner matching ignores them).
  for m in nvmap:nvidia-oot/drivers/video/tegra/nvmap/nvmap.ko nvgpu:nvgpu/drivers/gpu/nvgpu/nvgpu.ko; do
    local name=${m%%:*} ko=$L4T/${m#*:}
    [ -f "$ko" ] || continue
    "$K/dwarf2json/dwarf2json" linux --elf-types "$ko" \
      | xz -9 > "$REPO/symbols/linux/jetson-orin-6.8.12-1021-tegra-$name-dwarf.json.xz"
  done
}

setenv
for step in "${@:-config vmlinux oot nvgpu isf}"; do
  for s in $step; do [ "$s" = env ] || "$s"; done
done
