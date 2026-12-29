"""AArch64 (ARMv8-A, 4 KiB granule) translation layer and Linux stacker.

Volatility 3 2.28.2 ships only Intel translation layers, so a Jetson Orin Nano (Cortex-A78AE,
Linux 6.8.12-1021-tegra) image cannot be stacked by the stock automagic.  This module provides:

* :class:`LinuxAArch64` - a linearly-mapped translation layer for the Linux arm64 page-table
  format with a 4 KiB granule and 39- or 48-bit virtual addresses.  The address space is the full
  64-bit range: ``[0, 2**va_bits)`` is translated with the TTBR0 table (``page_map_offset``) and
  ``[2**64 - 2**va_bits, 2**64)`` with the TTBR1 table (``page_map_offset_kernel``).  The kernel
  layer sets both options to ``swapper_pg_dir``; equality means "no user half".  A process layer
  built by ``task_struct.add_process_layer()`` copies the configuration and replaces
  ``page_map_offset`` with the process ``mm->pgd``, which enables the user half while keeping
  kernel translation.
* :meth:`LinuxAArch64.leaf_mappings` - a fast page-table walker that yields every present leaf
  (page or block) in a virtual range; ``jetson.pageowner`` builds its PFN reverse map with it.
* :class:`LinuxAArch64Stacker` - stacks the layer on a physical (LiME) layer.  It prefers the
  kernel's VMCOREINFO note (``NUMBER(kimage_voffset)``, ``SYMBOL(swapper_pg_dir)``,
  ``KERNELOFFSET``, ``NUMBER(VA_BITS)``) and falls back to the ISF plus a physical search for
  ``init_task``.  Every candidate is verified by translating ``init_task`` and reading its comm.

Linux "present but not hardware-valid" entries are honoured as the kernel's ``pte_present`` does:
``PTE_PROT_NONE`` (bit 58) and ``PMD_PRESENT_INVALID`` (bit 59).  Swap entries are not present.
"""

import collections
import functools
import logging
import struct
from typing import Iterator, List, Optional, Tuple

from volatility3.framework import constants, exceptions, interfaces
from volatility3.framework.automagic import symbol_cache
from volatility3.framework.configuration import requirements
from volatility3.framework.layers import intel, linear, scanners
from volatility3.framework.objects import utility
from volatility3.framework.symbols import linux

vollog = logging.getLogger(__name__)

PLUGIN_CATEGORY = "jetson"


class LinuxAArch64(linear.LinearlyMappedLayer):
    """Linux arm64 translation layer (4 KiB granule, 39/48-bit VA, TTBR0 + TTBR1)."""

    _direct_metadata = collections.ChainMap(
        {"architecture": "AArch64"},
        {"mapped": True},
        interfaces.layers.TranslationLayerInterface._direct_metadata,
    )

    _page_size_in_bits = 12
    _entries_per_table = 512
    # Descriptor format, named as in the Intel layers: the stock kallsyms reader
    # (symbols/linux/kallsyms.py) takes the endianness from layer._entry_format[0].
    _entry_format = "<Q"
    _table_format = struct.Struct("<512Q")
    _level_shift = {0: 39, 1: 30, 2: 21, 3: 12}

    # Descriptor bits (ARM ARM D8.3; Linux arch/arm64/include/asm/pgtable-hwdef.h, pgtable-prot.h)
    _DESC_VALID = 1 << 0
    _DESC_TABLE_OR_PAGE = 1 << 1
    _OA_MASK = 0x0000_FFFF_FFFF_F000  # output address bits [47:12]
    _PTE_PROT_NONE = 1 << 58  # Linux software bit, only when !PTE_VALID
    _PMD_PRESENT_INVALID = 1 << 59  # Linux software bit, only when !PMD_SECT_VALID
    _PTE_RDONLY = 1 << 7
    _PTE_USER = 1 << 6
    _PTE_AF = 1 << 10
    _PTE_DBM = 1 << 51
    _PTE_DIRTY_SW = 1 << 55

    _TABLE, _BLOCK, _PAGE, _INVALID = range(4)

    def __init__(
        self,
        context: interfaces.context.ContextInterface,
        config_path: str,
        name: str,
        metadata: Optional[dict] = None,
    ) -> None:
        super().__init__(context=context, config_path=config_path, name=name, metadata=metadata)
        self._base_layer = self.config["memory_layer"]
        self._va_bits = int(self.config.get("va_bits", None) or 48)
        if not 25 <= self._va_bits <= 48:
            raise exceptions.LayerException(self.name, f"Unsupported VA_BITS {self._va_bits} (4 KiB granule)")
        self._ttbr0 = self.config["page_map_offset"]
        kernel_table = self.config.get("page_map_offset_kernel", None)
        self._ttbr1 = kernel_table
        # Kernel layer: both tables are swapper_pg_dir -> the user half is not mapped.
        self._user_enabled = kernel_table is None or kernel_table != self._ttbr0
        self._kernel_enabled = kernel_table is not None
        self._half_size = 1 << self._va_bits
        self._kernel_base = (1 << 64) - self._half_size
        if self._va_bits > 39:
            self._start_level = 0
        elif self._va_bits > 30:
            self._start_level = 1
        else:
            self._start_level = 2
        self._top_entries = 1 << (self._va_bits - self._level_shift[self._start_level])

    # ------------------------------------------------------------------ geometry
    @property
    def page_shift(self) -> int:
        return self._page_size_in_bits

    @property
    def page_size(self) -> int:
        return 1 << self._page_size_in_bits

    @property
    def page_mask(self) -> int:
        return ~(self.page_size - 1) & ((1 << 64) - 1)

    @property
    def bits_per_register(self) -> int:
        return 64

    @property
    def va_bits(self) -> int:
        return self._va_bits

    @property
    def minimum_address(self) -> int:
        return 0

    @property
    def maximum_address(self) -> int:
        return (1 << 64) - 1

    def canonicalize(self, addr: int) -> int:
        return addr & ((1 << 64) - 1)

    def decanonicalize(self, addr: int) -> int:
        return addr & ((1 << 64) - 1)

    @property
    def dependencies(self) -> List[str]:
        return [self._base_layer]

    @property
    def user_table(self) -> Optional[int]:
        """Physical address of the TTBR0 table, or None for a kernel-only layer."""
        return self._ttbr0 if self._user_enabled else None

    @property
    def kernel_table(self) -> Optional[int]:
        return self._ttbr1 if self._kernel_enabled else None

    # ------------------------------------------------------------------ table access
    @functools.lru_cache(maxsize=4096)
    def _read_table(self, table_address: int) -> Optional[Tuple[int, ...]]:
        try:
            data = self._context.layers.read(self._base_layer, table_address, self.page_size)
        except exceptions.InvalidAddressException:
            return None
        return self._table_format.unpack(data)

    def _descriptor_kind(self, entry: int, level: int) -> int:
        if entry & self._DESC_VALID:
            if level < 3:
                if entry & self._DESC_TABLE_OR_PAGE:
                    return self._TABLE
                return self._BLOCK if level in (1, 2) else self._INVALID
            return self._PAGE if entry & self._DESC_TABLE_OR_PAGE else self._INVALID
        # Linux "present" entries that are not hardware-valid (pte_present / pmd_present)
        if level == 3:
            if entry & self._PTE_PROT_NONE and entry & self._DESC_TABLE_OR_PAGE:
                return self._PAGE
        elif level in (1, 2):
            if entry & (self._PTE_PROT_NONE | self._PMD_PRESENT_INVALID) and not entry & self._DESC_TABLE_OR_PAGE:
                return self._BLOCK
        return self._INVALID

    def _root_for(self, address: int) -> Tuple[int, int]:
        """(table, offset within the half) for an address, or PagedInvalidAddressException."""
        if address < self._half_size:
            if not self._user_enabled:
                raise exceptions.PagedInvalidAddressException(
                    self.name, address, self._va_bits, 0, "User half not mapped in this layer"
                )
            return self._ttbr0, address
        if address >= self._kernel_base:
            if not self._kernel_enabled:
                raise exceptions.PagedInvalidAddressException(
                    self.name, address, self._va_bits, 0, "Kernel half not mapped in this layer"
                )
            return self._ttbr1, address - self._kernel_base
        raise exceptions.PagedInvalidAddressException(
            self.name, address, self._va_bits, 0, "Address in the non-canonical hole"
        )

    def _index(self, offset: int, level: int) -> int:
        shift = self._level_shift[level]
        if level == self._start_level:
            return (offset >> shift) & (self._top_entries - 1)
        return (offset >> shift) & (self._entries_per_table - 1)

    @functools.lru_cache(maxsize=1025)
    def _translate_entry(self, page_address: int) -> Tuple[int, int]:
        """Returns (leaf entry, leaf shift) for a page-aligned virtual address."""
        table, offset = self._root_for(page_address)
        level = self._start_level
        while True:
            entries = self._read_table(table)
            shift = self._level_shift[level]
            if entries is None:
                raise exceptions.PagedInvalidAddressException(
                    self.name, page_address, shift + 9 if level > self._start_level else self._va_bits,
                    table, f"Level {level} table at {table:#x} not readable",
                )
            entry = entries[self._index(offset, level)]
            kind = self._descriptor_kind(entry, level)
            if kind == self._TABLE:
                table = entry & self._OA_MASK
                level += 1
                continue
            if kind in (self._PAGE, self._BLOCK):
                return entry, shift
            raise exceptions.PagedInvalidAddressException(
                self.name, page_address, shift, entry, f"Invalid level {level} descriptor {entry:#x}"
            )

    def _translate(self, offset: int) -> Tuple[int, int, str]:
        entry, shift = self._translate_entry(offset & self.page_mask)
        size = 1 << shift
        physical = (entry & self._OA_MASK & ~(size - 1)) | (offset & (size - 1))
        return physical, size, self._base_layer

    def translate_entry(self, offset: int) -> Tuple[int, int]:
        """Public helper: (raw leaf descriptor, leaf size in bytes) for a virtual address."""
        entry, shift = self._translate_entry(offset & self.page_mask)
        return entry, 1 << shift

    # ------------------------------------------------------------------ mapping
    def _skip_target(self, offset: int, invalid_bits: int) -> int:
        """Next address worth trying after a fault at ``offset`` covering ``invalid_bits``."""
        if self._half_size <= offset < self._kernel_base:
            return self._kernel_base
        nxt = ((offset >> invalid_bits) + 1) << invalid_bits
        if self._half_size <= nxt < self._kernel_base:
            return self._kernel_base
        return nxt

    def mapping(
        self, offset: int, length: int, ignore_errors: bool = False
    ) -> Iterator[Tuple[int, int, int, int, str]]:
        """Sorted (offset, sublength, mapped_offset, mapped_length, layer) runs, merged when contiguous."""
        stash = None
        for chunk in self._mapping(offset, length, ignore_errors):
            if stash is not None and stash[0] + stash[1] == chunk[0] and stash[2] + stash[3] == chunk[2] and stash[4] == chunk[4]:
                stash = (stash[0], stash[1] + chunk[1], stash[2], stash[3] + chunk[3], stash[4])
                continue
            if stash is not None:
                yield stash
            stash = chunk
        if stash is not None:
            yield stash

    def _mapping(
        self, offset: int, length: int, ignore_errors: bool = False
    ) -> Iterator[Tuple[int, int, int, int, str]]:
        if length == 0:
            try:
                mapped, _, layer_name = self._translate(offset)
                if not self._context.layers[layer_name].is_valid(mapped):
                    raise exceptions.InvalidAddressException(layer_name, mapped)
            except exceptions.InvalidAddressException:
                if not ignore_errors:
                    raise
                return
            yield offset, 0, mapped, 0, layer_name
            return
        end = offset + length
        while offset < end:
            try:
                mapped, size, layer_name = self._translate(offset)
                chunk = min(size - (offset % size), end - offset)
                base = self._context.layers[layer_name]
                if not base.is_valid(mapped, chunk):
                    # A block may be only partly inside the image: fall back to one page.
                    chunk = min(self.page_size - (offset % self.page_size), end - offset)
                    if not base.is_valid(mapped, chunk):
                        raise exceptions.PagedInvalidAddressException(
                            layer_name, mapped, self._page_size_in_bits, 0, "Physical page outside the image"
                        )
            except exceptions.PagedInvalidAddressException as excp:
                if not ignore_errors:
                    raise
                offset = min(self._skip_target(offset, excp.invalid_bits), end)
                continue
            yield offset, chunk, mapped, chunk, layer_name
            offset += chunk

    def is_valid(self, offset: int, length: int = 1) -> bool:
        try:
            covered = 0
            for _, sublength, _, _, _ in self.mapping(offset, length):
                covered += sublength
            return covered == length
        except exceptions.InvalidAddressException:
            return False

    def is_dirty(self, offset: int) -> bool:
        """Linux arm64 pte_dirty: software dirty bit, or DBM set with the hardware RDONLY bit clear."""
        entry, _ = self._translate_entry(offset & self.page_mask)
        return bool(entry & self._PTE_DIRTY_SW or (entry & self._PTE_DBM and not entry & self._PTE_RDONLY))

    # ------------------------------------------------------------------ walker
    def leaf_mappings(self, start: int, end: int) -> Iterator[Tuple[int, int, int, int]]:
        """Yields (vaddr, paddr, size, entry) for every present leaf overlapping [start, end).

        ``vaddr``/``paddr`` are the leaf's own base (a 2 MiB or 1 GiB block may start before
        ``start``); callers clip.  Tables that cannot be read are skipped silently.
        """
        halves = []
        if self._user_enabled and start < self._half_size:
            halves.append((self._ttbr0, 0, start, min(end, self._half_size)))
        if self._kernel_enabled and end > self._kernel_base:
            halves.append(
                (self._ttbr1, self._kernel_base, max(start, self._kernel_base) - self._kernel_base,
                 min(end, 1 << 64) - self._kernel_base)
            )
        for table, base, lo, hi in halves:
            if lo < hi:
                yield from self._walk(table, self._start_level, base, 0, lo, hi)

    def _walk(self, table: int, level: int, base: int, prefix: int, lo: int, hi: int) -> Iterator[Tuple[int, int, int, int]]:
        entries = self._read_table(table)
        if entries is None:
            return
        shift = self._level_shift[level]
        count = self._top_entries if level == self._start_level else self._entries_per_table
        first = max(0, (lo - prefix) >> shift)
        last = min(count - 1, (hi - 1 - prefix) >> shift)
        span = 1 << shift
        for index in range(first, last + 1):
            entry = entries[index]
            if not entry:
                continue
            kind = self._descriptor_kind(entry, level)
            vaddr = prefix + (index << shift)
            if kind == self._TABLE and level < 3:
                yield from self._walk(entry & self._OA_MASK, level + 1, base, vaddr, max(lo, vaddr), min(hi, vaddr + span))
            elif kind in (self._PAGE, self._BLOCK):
                yield base + vaddr, entry & self._OA_MASK & ~(span - 1), span, entry

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.TranslationLayerRequirement(name="memory_layer", optional=False),
            requirements.IntRequirement(
                name="page_map_offset", optional=False,
                description="Physical address of the TTBR0 (user) table; equal to page_map_offset_kernel for the kernel layer",
            ),
            requirements.IntRequirement(
                name="page_map_offset_kernel", optional=True,
                description="Physical address of the TTBR1 (kernel) table, swapper_pg_dir",
            ),
            requirements.IntRequirement(name="va_bits", optional=True, default=48, description="CONFIG_ARM64_VA_BITS"),
            requirements.IntRequirement(name="kernel_virtual_offset", optional=True),
            requirements.StringRequirement(name="kernel_banner", optional=True),
        ]


class LinuxAArch64Stacker(interfaces.automagic.StackerLayerInterface):
    """Stacks :class:`LinuxAArch64` on a physical layer holding an arm64 Linux image."""

    # Before the Intel Linux stackers (34/35).  Runs for the "jetson" and "linux" plugin categories
    # (stock linux.* plugins accept the layer through jetson.linux_compat); excluded for windows
    # and mac.  On an x86 Linux image it finds no arm64 VMCOREINFO and no arm64 ISF and returns
    # None, at the cost of one extra VMCOREINFO/banner scan when this plugin directory is loaded.
    stack_order = 30
    exclusion_list = ["windows", "mac"]

    @classmethod
    def stack(
        cls,
        context: interfaces.context.ContextInterface,
        layer_name: str,
        progress_callback: constants.ProgressCallback = None,
    ) -> Optional[interfaces.layers.DataLayerInterface]:
        layer = context.layers[layer_name]
        if isinstance(layer, (LinuxAArch64, intel.Intel)):
            return None
        banners = symbol_cache.load_cache_manager().get_identifier_dictionary(operating_system="linux")
        if not banners:
            vollog.info("No Linux banners found - check --symbol-dirs (jetson-volatility/symbols)")
            return None

        for _, info in linux.VMCoreInfo.search_vmcoreinfo_elf_note(context, layer_name, progress_callback):
            params = cls.params_from_vmcoreinfo(info)
            if params is None:
                continue
            release = info.get("OSRELEASE")
            prefix = f"Linux version {release} (".encode() if release else b"Linux version "
            candidates = [b for b in banners if b and b.startswith(prefix)]
            for banner in cls._found_banners(context, layer_name, candidates, progress_callback):
                new_layer = cls._try_build(context, layer_name, banner, banners[banner], *params)
                if new_layer is not None:
                    return new_layer
            vollog.info("VMCOREINFO found but no matching ISF banner verified")

        # Fallback: ISF + physical search for init_task
        for banner in cls._found_banners(context, layer_name, [b for b in banners if b], progress_callback):
            new_layer = cls._fallback_from_init_task(context, layer_name, banner, banners[banner], progress_callback)
            if new_layer is not None:
                return new_layer
        return None

    @staticmethod
    def params_from_vmcoreinfo(info: dict) -> Optional[Tuple[int, int, int]]:
        """(dtb, aslr_shift, va_bits) from an arm64 VMCOREINFO table, or None if it is not arm64."""
        kimage_voffset = info.get("NUMBER(kimage_voffset)")
        swapper = info.get("SYMBOL(swapper_pg_dir)")
        if kimage_voffset is None or swapper is None:
            return None
        aslr = info.get("KERNELOFFSET", 0) or 0
        va_bits = info.get("NUMBER(VA_BITS)") or 48
        t1sz = info.get("NUMBER(TCR_EL1_T1SZ)")
        if t1sz:
            va_bits = 64 - t1sz
        dtb = (swapper - kimage_voffset) & ((1 << 64) - 1)
        return dtb, aslr, va_bits

    @staticmethod
    def _found_banners(context, layer_name, candidates, progress_callback):
        if not candidates:
            return
        if len(candidates) == 1:
            scanner = scanners.BytesScanner(candidates[0])
        else:
            scanner = scanners.MultiStringScanner(candidates)
        seen = set()
        for match in context.layers[layer_name].scan(context=context, scanner=scanner, progress_callback=progress_callback):
            banner = match[1] if isinstance(match, tuple) else candidates[0]
            if banner not in seen:
                seen.add(banner)
                yield banner

    @classmethod
    def _load_table(cls, context, isf_url: str) -> str:
        table_name = context.symbol_space.free_table_name("JetsonAArch64Stacker")
        table = linux.LinuxKernelIntermedSymbols(context, "temporary." + table_name, name=table_name, isf_url=isf_url)
        context.symbol_space.append(table)
        return table_name

    @classmethod
    def _make_layer(cls, context, layer_name, dtb, aslr, va_bits, banner) -> LinuxAArch64:
        join = interfaces.configuration.path_join
        new_name = context.layers.free_layer_name("AArch64Layer")
        config_path = join("JetsonAArch64", new_name)
        context.config[join(config_path, "memory_layer")] = layer_name
        context.config[join(config_path, "page_map_offset")] = dtb
        context.config[join(config_path, "page_map_offset_kernel")] = dtb
        context.config[join(config_path, "va_bits")] = va_bits
        context.config[join(config_path, "kernel_virtual_offset")] = aslr
        context.config[join(config_path, "kernel_banner")] = str(banner, "latin-1")
        return LinuxAArch64(context, config_path=config_path, name=new_name, metadata={"os": "Linux"})

    @classmethod
    def verify(cls, context, layer: LinuxAArch64, table_name: str, aslr: int) -> bool:
        """True when init_task translates and reads as pid 0 'swapper'."""
        context.layers.add_layer(layer)
        try:
            module = context.module(table_name, layer.name, aslr)
            init_task = module.object_from_symbol("init_task")
            comm = utility.array_to_string(init_task.comm)
            return int(init_task.pid) == 0 and comm.startswith("swapper")
        except (exceptions.InvalidAddressException, exceptions.SymbolError, KeyError, AttributeError) as excp:
            vollog.debug(f"AArch64 verification failed: {excp}")
            return False
        finally:
            context.layers.del_layer(layer.name)

    @classmethod
    def _try_build(cls, context, layer_name, banner, isf_url, dtb, aslr, va_bits) -> Optional[LinuxAArch64]:
        table_name = cls._load_table(context, isf_url)
        new_layer = cls._make_layer(context, layer_name, dtb, aslr, va_bits, banner)
        if cls.verify(context, new_layer, table_name, aslr):
            vollog.info(f"AArch64 layer: dtb={dtb:#x} kaslr={aslr:#x} va_bits={va_bits} (VMCOREINFO)")
            return new_layer
        return None

    @classmethod
    def _fallback_from_init_task(cls, context, layer_name, banner, isf_url, progress_callback) -> Optional[LinuxAArch64]:
        table_name = cls._load_table(context, isf_url)
        table = context.symbol_space[table_name]
        if "kimage_voffset" not in table.symbols or "swapper_pg_dir" not in table.symbols:
            return None  # not an arm64 ISF
        v_init_task = table.get_symbol("init_task").address
        v_swapper = table.get_symbol("swapper_pg_dir").address
        v_kimage_voffset = table.get_symbol("kimage_voffset").address
        task_type = table.get_type("task_struct")
        comm_off = task_type.relative_child_offset("comm")
        pid_off = task_type.relative_child_offset("pid")
        phys = context.layers[layer_name]
        signature = rb"swapper(\/0|\x00\x00)\x00\x00\x00\x00\x00\x00"
        for hit in phys.scan(context=context, scanner=scanners.RegExScanner(signature), progress_callback=progress_callback):
            p_init_task = hit - comm_off
            try:
                if struct.unpack("<i", phys.read(p_init_task + pid_off, 4))[0] != 0:
                    continue
                kimage_voffset = struct.unpack("<Q", phys.read(p_init_task + (v_kimage_voffset - v_init_task), 8))[0]
            except exceptions.InvalidAddressException:
                continue
            aslr = (p_init_task + kimage_voffset - v_init_task) & ((1 << 64) - 1)
            if aslr & 0xFFF:
                continue
            dtb = p_init_task + (v_swapper - v_init_task)
            for va_bits in (48, 39):
                new_layer = cls._make_layer(context, layer_name, dtb, aslr, va_bits, banner)
                if cls.verify(context, new_layer, table_name, aslr):
                    vollog.info(f"AArch64 layer: dtb={dtb:#x} kaslr={aslr:#x} va_bits={va_bits} (init_task search)")
                    return new_layer
        return None


def _intel_stackers():
    from volatility3.framework.automagic import linux as linux_magic
    from volatility3.framework.automagic import mac as mac_magic
    from volatility3.framework.automagic import windows as windows_magic

    return (
        linux_magic.LinuxIntelStacker,
        linux_magic.LinuxIntelVMCOREINFOStacker,
        mac_magic.MacIntelStacker,
        windows_magic.WindowsIntelStacker,
    )


def _exclude_intel_stackers_for_jetson_plugins() -> None:
    """Keep the Intel-only stackers away from AArch64 layers.

    After this module's stacker has built the AArch64 layer, the stacking loop offers the new layer
    to every remaining stacker.  The Intel stackers only refuse to stack on *Intel* layers, so they
    would scan the 64-bit kernel address space for banners and stack a bogus Intel layer on top.

    * For the "jetson" plugin category they are excluded outright (their exclusion lists).
    * For every category (stock ``linux.*`` plugins included), their ``stack`` returns None when
      the layer offered is a :class:`LinuxAArch64` layer.  On any other layer they run unchanged,
      so x86 images keep the stock behaviour.
    """
    for stacker in _intel_stackers():
        if PLUGIN_CATEGORY not in stacker.exclusion_list:
            stacker.exclusion_list = list(stacker.exclusion_list) + [PLUGIN_CATEGORY]
        current = stacker.__dict__["stack"]
        function = current.__func__ if isinstance(current, classmethod) else current
        if getattr(function, "_jetson_aarch64_guard", False):
            continue

        def guarded(cls, context, layer_name, progress_callback=None, _stack=function):
            if isinstance(context.layers[layer_name], LinuxAArch64):
                return None
            return _stack(cls, context, layer_name, progress_callback)

        guarded._jetson_aarch64_guard = True
        guarded.__wrapped__ = function
        guarded.__doc__ = function.__doc__
        stacker.stack = classmethod(guarded)


_exclude_intel_stackers_for_jetson_plugins()
