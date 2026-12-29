"""Let the stock ``linux.*`` plugins run on Jetson (AArch64) images.

Volatility 3 2.28.2's Linux plugins declare their kernel requirement as
``ModuleRequirement(name="kernel", architectures=["Intel32", "Intel64"])``.  The
``TranslationLayerRequirement`` under it then refuses any layer whose ``architecture`` metadata is
not Intel, so ``linux.pslist.PsList`` cannot use :class:`jetson.aarch64.LinuxAArch64` although its
logic (``task_struct`` lists, the maple tree, dentry paths) is architecture-independent.

When the jetson plugin directory is loaded (``vol -p <repo>/plugins ...``), this module:

1. imports the stock ``volatility3.plugins.linux`` modules (vol imports them anyway), and
2. wraps ``get_requirements`` of every stock Linux plugin class that defines it, appending
   ``"AArch64"`` to each translation-layer requirement that lists an Intel architecture.

It also guards ``vm_area_struct.is_valid()`` against an unreadable inode (:func:`_guard_vma_is_valid`),
a stock crash that aborts ``linux.proc.Maps`` on these images, and adds two arm64 fixes to stock
helpers (both act only when the kernel layer is :class:`jetson.aarch64.LinuxAArch64`):

* ``page.to_paddr()`` (used by ``linux.pagecache.InodePages`` / ``RecoverFs``) supports only Intel
  layers; :func:`_enable_aarch64_page_to_paddr` adds the arm64 ``struct page`` -> physical address
  conversion, with the ``vmemmap`` base read from the image (:func:`vmemmap_info`);
* ``ModuleExtract.extract_module()`` (``linux.module_extract``) always writes ``e_machine`` x86-64;
  :func:`_enable_aarch64_module_extract` writes EM_AARCH64 (0xB7) for modules of an arm64 kernel.

Otherwise nothing changes: the
plugin code, its version and its other requirements are the stock ones,
Intel images still satisfy the same requirements, and plugins outside ``volatility3.plugins.linux``
(windows, mac) are not touched.  Plugins whose logic is x86-only are left Intel-only
(:data:`INTEL_ONLY`).  The stacker side (letting the AArch64 stacker run for the ``linux``
category and keeping the Intel stackers off an AArch64 layer) is in :mod:`jetson.aarch64`.

Which stock plugins were run on Jetson images, and with what result, is recorded in
``docs/plugins.md`` ("Stock linux plugins").  A plugin that accepts the layer is not thereby
validated; only the listed ones were checked.
"""

import dataclasses
import logging
import re
import struct
from typing import Dict, Iterable, List, Optional

from volatility3 import framework
from volatility3.framework import exceptions, interfaces
from volatility3.framework.configuration import requirements
from volatility3.plugins.jetson import aarch64  # noqa: F401  (stacker + Intel-stacker guard)

vollog = logging.getLogger(__name__)

ARCHITECTURE = "AArch64"
INTEL_ARCHITECTURES = ("Intel32", "Intel64")
STOCK_LINUX_PREFIX = "volatility3.plugins.linux."
#: stock Linux plugins whose logic is x86-specific; their requirements are not widened
INTEL_ONLY = (
    "volatility3.plugins.linux.check_idt",  # interrupt descriptor table (x86)
    "volatility3.plugins.linux.malware.check_idt",
)
_MARK = "_jetson_aarch64_widened"


def widen(requirement: interfaces.configuration.RequirementInterface) -> int:
    """Append AArch64 to every Intel-only translation-layer requirement under ``requirement``.

    Returns the number of requirements changed.
    """
    changed = 0
    if isinstance(requirement, requirements.TranslationLayerRequirement):
        archs = list(requirement.architectures or [])
        if archs and ARCHITECTURE not in archs and any(a in INTEL_ARCHITECTURES for a in archs):
            requirement.architectures = archs + [ARCHITECTURE]
            changed += 1
    for sub in requirement.requirements.values():
        changed += widen(sub)
    return changed


def _wrap(plugin_class) -> bool:
    original = plugin_class.__dict__["get_requirements"]
    function = original.__func__ if isinstance(original, classmethod) else original

    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        reqs = function(cls)
        for req in reqs:
            widen(req)
        return reqs

    get_requirements.__doc__ = function.__doc__
    get_requirements.__wrapped__ = function
    setattr(get_requirements, _MARK, True)
    plugin_class.get_requirements = classmethod(get_requirements)
    return True


def stock_linux_plugins() -> Iterable[type]:
    for cls in framework.class_subclasses(interfaces.plugins.PluginInterface):
        module = cls.__module__
        if module.startswith(STOCK_LINUX_PREFIX) and not module.startswith(INTEL_ONLY):
            yield cls


def enable_stock_linux_plugins() -> List[str]:
    """Widen the stock Linux plugins' requirements to accept the AArch64 layer (idempotent)."""
    import volatility3.plugins.linux as linux_plugins

    framework.import_files(linux_plugins, True)
    patched = []
    for cls in stock_linux_plugins():
        current = cls.__dict__.get("get_requirements")
        if current is None:
            continue  # inherits get_requirements; the base class is wrapped instead
        func = current.__func__ if isinstance(current, classmethod) else current
        if getattr(func, _MARK, False):
            continue
        # only plugins that actually restrict the architecture to Intel
        try:
            if not any(widen(r) for r in func(cls)):
                continue
        except Exception as excp:  # a plugin whose requirements cannot be built is left as is
            vollog.debug(f"{cls.__module__}.{cls.__name__}: requirements not inspected ({excp})")
            continue
        _wrap(cls)
        patched.append(f"{cls.__module__}.{cls.__name__}")
    vollog.log(5, f"AArch64 accepted by {len(patched)} stock Linux plugins")
    return patched


def _guard_vma_is_valid() -> bool:
    """Stop ``vm_area_struct.is_valid()`` from raising on a file VMA whose inode is unreadable.

    Stock 2.28.2 does ``inode = self.vm_file.get_inode()`` and then ``inode.i_size``, but
    ``get_inode()`` returns None when the inode pointer does not validate.  The AttributeError
    escapes ``mm_struct.get_vma_iter()`` and aborts the plugin: on the test-buffer validation image, ``linux.proc.Maps``
    stops at the first such process (``deskflow-core``).  With this guard, such a VMA keeps the
    stock geometry checks and skips only the file-size test, which needs the inode.  Every other
    path through ``is_valid()`` is unchanged, including the stock rejection of a VMA mapped past
    end-of-file (see docs/plugins.md).
    """
    from volatility3.framework.symbols.linux import extensions

    cls = extensions.vm_area_struct
    original = cls.__dict__["is_valid"]
    if getattr(original, _MARK, False):
        return False

    def is_valid(self) -> bool:
        try:
            return original(self)
        except AttributeError:
            try:
                if self.vm_file and self.vm_file.get_inode() is None:
                    start, end = int(self.vm_start), int(self.vm_end)
                    layer = self._context.layers[self.vol.layer_name]
                    return start < end and (end - start) % layer.page_size == 0
            except exceptions.InvalidAddressException:
                return False
            raise

    is_valid.__doc__ = original.__doc__
    is_valid.__wrapped__ = original
    setattr(is_valid, _MARK, True)
    cls.is_valid = is_valid
    return True


# ---------------------------------------------------------------------------------- page -> paddr
PAGE_SHIFT = 12
EM_X86_64 = 0x3E
EM_AARCH64 = 0xB7


def is_aarch64_layer(layer) -> bool:
    return isinstance(layer, aarch64.LinuxAArch64) or layer.metadata.get("architecture") == "AArch64"


def parse_vmcoreinfo(text: str) -> Dict[str, int]:
    """KEY=value lines of a VMCOREINFO text, values as int (hex for SYMBOL/NUMBER(0x..)/KERNELOFFSET)."""
    out = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if not sep:
            continue
        value = value.strip()
        try:
            if value.lower().startswith("0x"):
                out[key] = int(value, 16)
            elif key.startswith("SYMBOL(") or key in ("KERNELOFFSET",):
                out[key] = int(value, 16)
            elif re.fullmatch(r"-?\d+", value):
                out[key] = int(value, 10)
        except ValueError:
            continue
    return out


def vmcoreinfo_from_memory(context, kernel) -> Dict[str, int]:
    """The kernel's own VMCOREINFO text (``vmcoreinfo_data``/``vmcoreinfo_size``), parsed; {} if absent."""
    try:
        if not (kernel.has_symbol("vmcoreinfo_data") and kernel.has_symbol("vmcoreinfo_size")):
            return {}
        data = int(kernel.object_from_symbol("vmcoreinfo_data"))
        size = int(kernel.object_from_symbol("vmcoreinfo_size"))
        if not data or not 0 < size <= 4096:
            return {}
        raw = context.layers[kernel.layer_name].read(data, size, pad=True)
    except exceptions.InvalidAddressException:
        return {}
    return parse_vmcoreinfo(raw.split(b"\x00", 1)[0].decode("ascii", "replace"))


def order_base_2(n: int) -> int:
    return (n - 1).bit_length() if n > 1 else 0


@dataclasses.dataclass(frozen=True)
class VmemmapInfo:
    """Where the ``struct page`` array is, and how it was derived."""

    vmemmap: int  # virtual address of the struct page for PFN 0
    page_size: int  # sizeof(struct page)
    source: str  # "vmcoreinfo" or "memstart_addr"
    from_vmcoreinfo: Optional[int]
    from_memstart: Optional[int]

    @property
    def consistent(self) -> bool:
        return None in (self.from_vmcoreinfo, self.from_memstart) or self.from_vmcoreinfo == self.from_memstart

    def page_to_pfn(self, page_vaddr: int) -> int:
        return (page_vaddr - self.vmemmap) // self.page_size

    def pfn_to_page(self, pfn: int) -> int:
        return self.vmemmap + pfn * self.page_size


def vmemmap_from_memstart(memstart_addr: int, va_bits: int, struct_page_size: int) -> int:
    """arm64 Linux 6.8 ``vmemmap`` (arch/arm64/include/asm/memory.h, pgtable.h).

    VMEMMAP_SHIFT = PAGE_SHIFT - STRUCT_PAGE_MAX_SHIFT, STRUCT_PAGE_MAX_SHIFT = order_base_2(sizeof(struct page));
    VMEMMAP_START = -(1 << (VA_BITS - VMEMMAP_SHIFT));
    vmemmap = (struct page *)VMEMMAP_START - (memstart_addr >> PAGE_SHIFT).
    Later kernels moved VMEMMAP_START; VMCOREINFO's NUMBER(VMEMMAP_START) is preferred when present.
    """
    shift = PAGE_SHIFT - order_base_2(struct_page_size)
    start = (1 << 64) - (1 << (va_bits - shift))
    return (start - (memstart_addr >> PAGE_SHIFT) * struct_page_size) & ((1 << 64) - 1)


def vmemmap_info(context, kernel) -> VmemmapInfo:
    """The arm64 ``vmemmap`` base from the image, cached on the kernel layer.

    (a) VMCOREINFO in kernel memory: NUMBER(VMEMMAP_START) - (NUMBER(PHYS_OFFSET) >> 12) * sizeof(page);
    (b) the ``memstart_addr`` variable, the layer's VA_BITS and the 6.8 VMEMMAP_START definition.
    (a) is used when present; (b) otherwise.  Both are kept so a disagreement can be reported.
    """
    layer = context.layers[kernel.layer_name]
    cached = getattr(layer, "_jetson_vmemmap", None)
    if cached is not None:
        return cached
    page_size = kernel.get_type("page").size
    from_vmci = from_mem = None
    info = vmcoreinfo_from_memory(context, kernel)
    if "NUMBER(VMEMMAP_START)" in info and "NUMBER(PHYS_OFFSET)" in info:
        from_vmci = (info["NUMBER(VMEMMAP_START)"] - (info["NUMBER(PHYS_OFFSET)"] >> PAGE_SHIFT) * page_size) & (
            (1 << 64) - 1
        )
    try:
        if kernel.has_symbol("memstart_addr"):
            memstart = int(kernel.object_from_symbol("memstart_addr")) & ((1 << 64) - 1)
            va_bits = getattr(layer, "va_bits", None) or info.get("NUMBER(VA_BITS)") or 48
            from_mem = vmemmap_from_memstart(memstart, va_bits, page_size)
    except exceptions.InvalidAddressException:
        pass
    if from_vmci is not None:
        result = VmemmapInfo(from_vmci, page_size, "vmcoreinfo", from_vmci, from_mem)
    elif from_mem is not None:
        result = VmemmapInfo(from_mem, page_size, "memstart_addr", None, from_mem)
    else:
        raise exceptions.VolatilityException("arm64 vmemmap: neither VMCOREINFO nor memstart_addr is readable")
    if not result.consistent:
        vollog.warning(
            f"arm64 vmemmap: VMCOREINFO gives {from_vmci:#x}, memstart_addr gives {from_mem:#x}; using VMCOREINFO"
        )
    layer._jetson_vmemmap = result
    return result


def _enable_aarch64_page_to_paddr() -> bool:
    """Make the stock ``page.to_paddr()`` work on the AArch64 layer (idempotent; Intel unchanged)."""
    from volatility3.framework.symbols import linux as linux_symbols
    from volatility3.framework.symbols.linux import extensions

    cls = extensions.page
    original = cls.__dict__["to_paddr"]
    if getattr(original, _MARK, False):
        return False

    def to_paddr(self) -> int:
        vmlinux = linux_symbols.LinuxUtilities.get_module_from_volobj_type(self._context, self)
        layer = vmlinux.context.layers[vmlinux.layer_name]
        if not is_aarch64_layer(layer):
            return original(self)
        info = vmemmap_info(self._context, vmlinux)
        offset = self.vol.offset - info.vmemmap
        if offset < 0 or offset % info.page_size:
            return -1
        return (offset // info.page_size) << PAGE_SHIFT

    to_paddr.__doc__ = original.__doc__
    to_paddr.__wrapped__ = original
    setattr(to_paddr, _MARK, True)
    cls.to_paddr = to_paddr
    return True


# ---------------------------------------------------------------------------------- module extract
def set_elf_machine(elf: bytes, machine: int, expected: int = EM_X86_64) -> bytes:
    """Return ``elf`` with e_machine set to ``machine`` if it is a little-endian ELF whose e_machine is ``expected``."""
    if not elf or len(elf) < 20 or elf[:4] != b"\x7fELF" or elf[5] != 1:
        return elf
    if struct.unpack_from("<H", elf, 18)[0] != expected:
        return elf
    return elf[:18] + struct.pack("<H", machine) + elf[20:]


def _enable_aarch64_module_extract() -> bool:
    """Stock ModuleExtract writes EM_X86_64; write EM_AARCH64 when the kernel layer is AArch64 (idempotent)."""
    from volatility3.framework.symbols.linux.utilities import modules as linux_modules

    cls = linux_modules.ModuleExtract
    current = cls.__dict__["extract_module"]
    function = current.__func__ if isinstance(current, classmethod) else current
    if getattr(function, _MARK, False):
        return False

    def extract_module(klass, context, vmlinux_name, module):
        data = function(klass, context, vmlinux_name, module)
        try:
            layer = context.layers[context.modules[vmlinux_name].layer_name]
        except (KeyError, AttributeError):
            return data
        if data and is_aarch64_layer(layer):
            return set_elf_machine(data, EM_AARCH64)
        return data

    extract_module.__doc__ = function.__doc__
    extract_module.__wrapped__ = function
    setattr(extract_module, _MARK, True)
    cls.extract_module = classmethod(extract_module)
    return True


# ---------------------------------------------------------------------------------- qstr name
NAME_MAX = 255


def _bound_qstr_name() -> bool:
    """Bound ``qstr.name_as_str()`` to NAME_MAX bytes (idempotent; not arm64-specific).

    Stock 2.28.2 reads ``qstr.len + 1`` bytes whatever ``len`` is.  A dentry whose ``d_name.len``
    is garbage (stale or smeared memory) makes it allocate gigabytes: on the GPU-workload image an
    open-file path walk through such a dentry exhausted the host's memory (2026-10-13).  A Linux
    file name is at most NAME_MAX (255) bytes; a longer length now gives "" (the stock value for an
    unreadable name, which the stock path builders treat as smear).
    """
    from volatility3.framework.symbols.linux import extensions

    cls = extensions.qstr
    original = cls.__dict__["name_as_str"]
    if getattr(original, _MARK, False):
        return False

    def name_as_str(self) -> str:
        try:
            if self.has_member("len") and int(self.len) > NAME_MAX:
                vollog.debug(f"qstr at {self.vol.offset:#x}: name length {int(self.len)} > {NAME_MAX}, not read")
                return ""
        except exceptions.InvalidAddressException:
            return ""
        return original(self)

    name_as_str.__doc__ = original.__doc__
    name_as_str.__wrapped__ = original
    setattr(name_as_str, _MARK, True)
    cls.name_as_str = name_as_str
    return True


PATCHED = enable_stock_linux_plugins()
_guard_vma_is_valid()
_bound_qstr_name()
_enable_aarch64_page_to_paddr()
_enable_aarch64_module_extract()
