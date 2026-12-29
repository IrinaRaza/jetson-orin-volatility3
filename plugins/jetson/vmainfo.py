"""Volatility-side helpers: user tasks, process layers, /proc/<pid>/maps-style VMA descriptions.

The path of a VMA is rebuilt the way ``fs/proc/task_mmu.c`` prints it, because the owner-class
rule (:func:`rules.owner_class`) and the file-match patterns of a rule set work on that text:

* dma-buf files print as ``/dmabuf:<name>`` (``dmabuffs_dname``); the class rule relies on this prefix,
* other files print their path (``" (deleted)"`` kept as a suffix, as the kernel does),
* anonymous VMAs print ``[heap]``, ``[stack]``, ``[anon:<name>]`` or nothing,
* special mappings (``[vdso]``, ``[vvar]``) print the ``vm_special_mapping`` name.
"""

import dataclasses
import functools
import logging
from typing import Callable, Iterator, List, Optional, Tuple

from volatility3.framework import constants, exceptions, interfaces
from volatility3.framework.configuration import requirements
from volatility3.framework.layers import resources
from volatility3.framework.objects import utility
from volatility3.framework.symbols import linux
from volatility3.plugins.jetson import rules
from volatility3.plugins.linux import pslist

vollog = logging.getLogger(__name__)

PAGE = rules.PAGE_SIZE


@dataclasses.dataclass(frozen=True)
class VmaInfo:
    """One VMA, described independently of Volatility objects (safe to keep after a walk).

    ``kind`` and ``owner_class`` follow ``ruleset`` (default: the ``generic`` preset).
    """

    start: int
    end: int
    flags: int
    pgoff: int
    path: str
    ruleset: Optional[rules.RuleSet] = dataclasses.field(default=None, compare=False, repr=False)

    @property
    def size(self) -> int:
        return self.end - self.start

    @functools.cached_property
    def kind(self) -> str:
        return rules.vma_kind(self.path, self.size, self.flags, self.ruleset)

    @functools.cached_property
    def owner_class(self) -> str:
        return rules.owner_class(self.path, self.size, self.ruleset)

    @property
    def pagemap_visible(self) -> bool:
        return rules.pagemap_visible(self.flags)

    @property
    def perms(self) -> str:
        return rules.maps_perms(self.flags)


@dataclasses.dataclass(frozen=True)
class TaskInfo:
    pid: int
    ppid: int
    comm: str
    mm: int


# ------------------------------------------------------------------ rule sets
def ruleset_requirements() -> List[interfaces.configuration.RequirementInterface]:
    """``--preset`` and ``--rules``, shared by every jetson plugin that classifies."""
    return [
        requirements.ChoiceRequirement(
            name="preset", choices=rules.list_presets(), optional=True, default=rules.DEFAULT_PRESET,
            description="Built-in rule set: " + ", ".join(rules.list_presets())
            + f" (default {rules.DEFAULT_PRESET}; see plugins/jetson/presets/)",
        ),
        requirements.URIRequirement(
            name="rules", optional=True,
            description="TOML rules file layered on top of --preset (file-match patterns, process roles, thresholds)",
        ),
    ]


def ruleset_from_config(config) -> rules.RuleSet:
    """The rule set selected by ``--preset`` / ``--rules`` (raises rules.RulesError if invalid)."""
    url = config.get("rules", None)
    data = None
    if url:
        with resources.ResourceAccessor().open(url, "rb") as handle:
            data = handle.read()
    ruleset = rules.build_ruleset(config.get("preset", None), data, url or "<rules>")
    vollog.info(f"Rule set: {ruleset.name} (cuda_host_min_bytes={ruleset.cuda_host_min_bytes}, "
                f"{len(ruleset.file_match)} file patterns, {len(ruleset.roles)} role rules)")
    return ruleset


# ------------------------------------------------------------------ tasks and layers
def user_tasks(
    context: interfaces.context.ContextInterface,
    kernel_module_name: str,
    filter_func: Callable[[interfaces.objects.ObjectInterface], bool] = lambda _: False,
) -> Iterator[interfaces.objects.ObjectInterface]:
    """Thread-group leaders that own a user address space, one per mm_struct."""
    seen = set()
    for task in pslist.PsList.list_tasks(context, kernel_module_name, filter_func=filter_func):
        try:
            mm = task.mm
            if not mm or not mm.is_readable():
                continue
            key = int(mm)
        except exceptions.InvalidAddressException:
            continue
        if key in seen:
            continue
        seen.add(key)
        yield task


def task_info(task) -> TaskInfo:
    try:
        ppid = task.get_parent_pid()
    except exceptions.InvalidAddressException:
        ppid = -1
    return TaskInfo(int(task.tgid), int(ppid), utility.array_to_string(task.comm), int(task.mm))


def exe_path(context: interfaces.context.ContextInterface, task) -> Optional[str]:
    """Path of the task's executable (``mm->exe_file``), or None when it cannot be read."""
    try:
        mm = task.mm
        if not mm.has_member("exe_file") or not mm.exe_file:
            return None
        return linux.LinuxUtilities.path_for_file(context, task, mm.exe_file) or None
    except (exceptions.InvalidAddressException, AttributeError):
        return None


def process_layer(context: interfaces.context.ContextInterface, task):
    """The task's AArch64 process layer, or None."""
    try:
        name = task.add_process_layer()
    except (exceptions.InvalidAddressException, TypeError) as excp:
        vollog.debug(f"pid {task.pid}: no process layer ({excp})")
        return None
    if not name:
        return None
    layer = context.layers[name]
    if not hasattr(layer, "leaf_mappings"):
        vollog.warning("Process layer is not a jetson AArch64 layer; is the image arm64?")
        return None
    return layer


def present_pages(proc_layer, start: int, end: int) -> Iterator[Tuple[int, int, int]]:
    """(vaddr, pfn, leaf entry) for every present 4 KiB page of [start, end), blocks expanded."""
    for vaddr, paddr, size, entry in proc_layer.leaf_mappings(start, end):
        if size == PAGE:
            yield vaddr, paddr >> rules.PAGE_SHIFT, entry
            continue
        lo, hi = max(vaddr, start), min(vaddr + size, end)
        for va in range(lo, hi, PAGE):
            yield va, (paddr + (va - vaddr)) >> rules.PAGE_SHIFT, entry


# ------------------------------------------------------------------ VMA description
def vm_flags(vma) -> int:
    """vm_area_struct.vm_flags (a const union member with __vm_flags since Linux 6.3)."""
    for name in ("vm_flags", "__vm_flags"):
        if vma.has_member(name):
            return int(vma.member(name))
    raise AttributeError("vm_area_struct has no vm_flags")


def _symbol_names(kernel, address: int) -> List[str]:
    try:
        return [s.split(constants.BANG)[-1] for s in kernel.get_symbols_by_absolute_location(address)]
    except (exceptions.SymbolError, AttributeError):
        return []


def _dmabuf_name(kernel, filp) -> str:
    """dma_buf.name (may be empty), read from file->private_data when the type is known."""
    try:
        if not kernel.has_type("dma_buf"):
            return ""
        private = filp.private_data
        if not private:
            return ""
        dmabuf = kernel.object(object_type="dma_buf", offset=int(private), absolute=True)
        if not dmabuf.name:
            return ""
        return utility.pointer_to_string(dmabuf.name, 32)
    except (exceptions.InvalidAddressException, exceptions.SymbolError, AttributeError):
        return ""


def is_dmabuf_file(kernel, filp) -> bool:
    """dma-buf file: f_op == dma_buf_fops, or dentry d_dname == dmabuffs_dname, or dentry name 'dmabuf'."""
    try:
        if kernel.has_symbol("dma_buf_fops") and int(filp.f_op) == kernel.get_absolute_symbol_address("dma_buf_fops"):
            return True
        dentry = filp.get_dentry()
        d_op = dentry.d_op
        if d_op and d_op.has_member("d_dname") and d_op.d_dname:
            if "dmabuffs_dname" in _symbol_names(kernel, int(d_op.d_dname)):
                return True
        return dentry.d_name.name_as_str() == "dmabuf"
    except (exceptions.InvalidAddressException, exceptions.SymbolError, AttributeError):
        return False


def _anon_name(vma) -> Optional[str]:
    try:
        if vma.has_member("anon_name") and vma.anon_name:
            anon = vma.anon_name.dereference()
            return utility.array_to_string(anon.name, count=256)
    except (exceptions.InvalidAddressException, AttributeError):
        pass
    return None


def _ops_name(kernel, vma) -> Optional[str]:
    """vm_ops->name(vma) for VMAs that have one, as show_map_vma prints it; None otherwise.

    Only special mappings ([vdso], [vvar], ...) can be named from memory: their name callback
    returns ((struct vm_special_mapping *)vm_private_data)->name.  Other named ops give
    '[special]'.
    """
    try:
        ops = vma.vm_ops.dereference()
        if not (ops.has_member("name") and ops.name):
            return None
        names = _symbol_names(kernel, int(vma.vm_ops))
        if any(n in ("special_mapping_vmops", "legacy_special_mapping_vmops") for n in names) and vma.vm_private_data:
            sm = kernel.object(object_type="vm_special_mapping", offset=int(vma.vm_private_data), absolute=True)
            name = utility.pointer_to_string(sm.name, 32)
            if name:
                return name
    except (exceptions.InvalidAddressException, exceptions.SymbolError, AttributeError):
        pass
    return "[special]"


def maps_path(context, kernel, task, vma) -> str:
    """The path column /proc/<pid>/maps would print for this VMA (Linux 6.8 show_map_vma order)."""
    try:
        filp = vma.vm_file
        if filp:
            f = filp.dereference()
            if is_dmabuf_file(kernel, f):
                return "/dmabuf:" + _dmabuf_name(kernel, f)
            path = linux.LinuxUtilities.path_for_file(context, task, filp) or "[unreadable file]"
            path = path.strip()
            if "dmabuffs_dname" in path:
                return "/dmabuf:"
            if path.startswith(linux.LinuxUtilities.smear):
                return "[smeared file]"
            return path
        if vma.vm_ops:
            name = _ops_name(kernel, vma)
            if name is not None:
                return name
        mm = task.mm
        start, end = int(vma.vm_start), int(vma.vm_end)
        if start < mm.brk and end > mm.start_brk:  # vma_is_initial_heap
            return "[heap]"
        if start <= mm.start_stack <= end:  # vma_is_initial_stack
            return "[stack]"
        name = _anon_name(vma)
        if name is not None:
            return f"[anon:{name}]"
        return ""
    except exceptions.InvalidAddressException:
        return "[unreadable vma]"


#: highest user address for a 48-bit (or smaller) VA layer
USER_TOP = 1 << 48


def iter_vmas(mm) -> Iterator[interfaces.objects.ObjectInterface]:
    """Every VMA of an mm_struct (maple tree since 6.1, else the mmap list).

    The stock ``mm_struct.get_vma_iter()`` drops a VMA when ``vm_area_struct.is_valid()`` is False,
    and that test rejects any file-backed VMA whose ``vm_pgoff << PAGE_SHIFT`` exceeds the file's
    ``i_size``, and raises AttributeError (aborting the whole list) when the file's inode does not
    validate.  Mapping past end-of-file is legal: on a development image of the page-attribution
    study, the inference server has such a VMA (1.27 MiB at file offset 678,150,144 B of a
    607,792,080 B file) that /proc/<pid>/maps lists, and on another the inode case hid all 193 VMAs
    of one process.  This iterator therefore uses the unfiltered
    ``_do_get_vma_iter()`` and :func:`plausible_vma`.
    """
    if hasattr(mm, "_do_get_vma_iter"):
        yield from mm._do_get_vma_iter()
    else:  # older framework versions
        yield from mm.get_vma_iter()


def plausible_vma(start: int, end: int) -> bool:
    """Geometry check that replaces ``is_valid()``: page-aligned, non-empty, inside the user half."""
    return 0 <= start < end <= USER_TOP and not (start | end) & (PAGE - 1)


def describe_vmas(context, kernel, task, ruleset: Optional[rules.RuleSet] = None) -> List[VmaInfo]:
    """All readable VMAs of a task, ascending, as :class:`VmaInfo` classified with ``ruleset``."""
    out = []
    try:
        iterator = list(iter_vmas(task.mm))
    except (exceptions.InvalidAddressException, AttributeError) as excp:
        vollog.debug(f"pid {task.pid}: VMA list unreadable ({excp})")
        return out
    seen = set()
    for vma in iterator:
        try:
            start, end = int(vma.vm_start), int(vma.vm_end)
            if not plausible_vma(start, end) or (start, end) in seen:
                vollog.debug(f"pid {task.pid}: skipping implausible VMA at {vma.vol.offset:#x}")
                continue
            seen.add((start, end))
            flags = vm_flags(vma)
            pgoff = int(vma.vm_pgoff)
        except (exceptions.InvalidAddressException, AttributeError):
            continue
        out.append(VmaInfo(start, end, flags, pgoff, maps_path(context, kernel, task, vma), ruleset))
    out.sort(key=lambda v: v.start)
    return out


# ------------------------------------------------------------------ physical extent
def physical_regions(layer) -> List[Tuple[int, int]]:
    """Sorted (start, length) runs that exist in the physical (e.g. LiME) layer."""
    if hasattr(layer, "mapping"):
        regions = []
        try:
            for offset, length, _, _, _ in layer.mapping(
                layer.minimum_address, layer.maximum_address - layer.minimum_address + 1, ignore_errors=True
            ):
                if regions and regions[-1][0] + regions[-1][1] == offset:
                    regions[-1] = (regions[-1][0], regions[-1][1] + length)
                else:
                    regions.append((offset, length))
            return regions
        except exceptions.InvalidAddressException:
            pass
    return [(layer.minimum_address, layer.maximum_address - layer.minimum_address + 1)]


class PhysicalExtent:
    """PFN membership test against the image's physical regions."""

    def __init__(self, regions: List[Tuple[int, int]]):
        self.regions = sorted(regions)
        self._starts = [s >> rules.PAGE_SHIFT for s, _ in self.regions]
        self._ends = [(s + n) >> rules.PAGE_SHIFT for s, n in self.regions]

    @property
    def max_pfn(self) -> int:
        return self._ends[-1] if self._ends else 0

    @property
    def page_count(self) -> int:
        return sum(e - s for s, e in zip(self._starts, self._ends))

    def contains(self, pfn: int) -> bool:
        import bisect

        i = bisect.bisect_right(self._starts, pfn) - 1
        return i >= 0 and pfn < self._ends[i]
