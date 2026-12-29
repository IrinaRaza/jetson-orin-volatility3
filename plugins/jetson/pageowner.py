"""jetson.pageowner.PageOwner - physical page (PFN) -> owner reverse map for arm64 Jetson images.

Every user process's page tables are walked with the AArch64 layer (``leaf_mappings``) over each
VMA, giving PFN -> (pid, comm, VMA, virtual address).  The classes follow the page-attribution
study, so the output can be compared with a pagemap ground truth (docs/validation.md):

* per-VMA plugin kind (rules.KINDS): CUDA_HOST, DMABUF_SMALL, DRIVER_DEVICE, PFNMAP_IO, ANON,
  FILE_MATCH, FILE, SPECIAL;
* per-VMA owner class (rules.owner_class): TARGET_CUDA_HOST, TARGET_DRIVER, TARGET_ANON,
  TARGET_FILE_MATCH, TARGET_OTHER_MAPPING;
* target-centric owner class with --target-pid (rules.target_centric_class): the target's
  class, OTHER_PROCESS, or PAGEMAP_INVISIBLE (only VM_PFNMAP owners);
* PFNs in the image that no user page table maps are UNMAPPED (free, kernel, unmapped page cache,
  driver pools); mapped PFNs the image does not contain are OUTSIDE_IMAGE.

The rule set (``--preset`` / ``--rules``) sets the CUDA host threshold and the file-match patterns.
Unlike /proc/<pid>/pagemap, the walk also sees VM_PFNMAP VMAs (e.g. the nvgpu control node).
"""

import array
import collections
import csv
import io
import logging
from typing import Dict, Iterable, Iterator, List, Optional, Tuple

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints
from volatility3.plugins.jetson import rules, vmainfo
from volatility3.plugins.linux import pslist

vollog = logging.getLogger(__name__)

PAGE_SHIFT = rules.PAGE_SHIFT

CSV_COLUMNS = (
    "pfn", "phys", "in_image", "pid", "comm", "vaddr", "vma_start", "vma_end",
    "vm_flags", "pagemap_visible", "kind", "owner_class", "n_owners",
)


class ReverseMap:
    """PFN -> owners.  Dense arrays for PFNs below ``max_pfn``, dicts above (MMIO etc.).

    Each owner is (vma_id, vaddr); ``vmas[vma_id]`` is (TaskInfo, VmaInfo).  At most
    ``max_owners`` owners are kept per PFN (the shared zero page can have thousands); the true
    number is still counted.  Owners whose PID is in ``keep_pids`` (the target) are always
    kept, so the cap can never hide the target: on the Jetson images a shared-library page has
    ~100 owners (one per process), far above the cap.
    """

    def __init__(self, max_pfn: int, max_owners: int = 64, keep_pids: Iterable[int] = ()):
        self.max_pfn = max_pfn
        self.max_owners = max_owners
        self.keep_pids = frozenset(keep_pids)
        self._keep_vmas = set()
        self.vmas: List[Tuple[vmainfo.TaskInfo, vmainfo.VmaInfo]] = []
        self._first = array.array("i", [-1]) * max_pfn
        self._first_va = array.array("Q", [0]) * max_pfn
        self._high: Dict[int, Tuple[int, int]] = {}
        self._extra: Dict[int, List[Tuple[int, int]]] = {}
        self._count: Dict[int, int] = {}
        self.owned_pfns = 0

    def add_vma(self, task: vmainfo.TaskInfo, vma: vmainfo.VmaInfo) -> int:
        self.vmas.append((task, vma))
        if task.pid in self.keep_pids:
            self._keep_vmas.add(len(self.vmas) - 1)
        return len(self.vmas) - 1

    def add(self, pfn: int, vma_id: int, vaddr: int) -> None:
        if pfn < self.max_pfn:
            if self._first[pfn] < 0:
                self._first[pfn] = vma_id
                self._first_va[pfn] = vaddr
                self.owned_pfns += 1
                return
        elif pfn not in self._high:
            self._high[pfn] = (vma_id, vaddr)
            self.owned_pfns += 1
            return
        n = self._count.get(pfn, 1) + 1
        self._count[pfn] = n
        extra = self._extra.setdefault(pfn, [])
        if len(extra) < self.max_owners - 1 or vma_id in self._keep_vmas:
            extra.append((vma_id, vaddr))

    def owners(self, pfn: int) -> List[Tuple[int, int]]:
        if pfn < self.max_pfn:
            first = self._first[pfn]
            if first < 0:
                return []
            head = [(first, self._first_va[pfn])]
        else:
            if pfn not in self._high:
                return []
            head = [self._high[pfn]]
        return head + self._extra.get(pfn, [])

    def n_owners(self, pfn: int) -> int:
        if not self.owners(pfn):
            return 0
        return self._count.get(pfn, 1)

    def pfns(self) -> Iterator[int]:
        first = self._first
        for pfn in range(self.max_pfn):
            if first[pfn] >= 0:
                yield pfn
        yield from sorted(self._high)

    # -------------------------------------------------------------- classification
    def owner_rows(self, pfn: int) -> List[Tuple[vmainfo.TaskInfo, vmainfo.VmaInfo, int]]:
        return [(self.vmas[v][0], self.vmas[v][1], va) for v, va in self.owners(pfn)]

    def primary_kind(self, pfn: int) -> Optional[str]:
        rows = self.owner_rows(pfn)
        if not rows:
            return None
        return min((vma.kind for _, vma, _ in rows), key=lambda k: rules.KIND_PRIORITY[k])

    def owner_class(self, pfn: int, target_pid: Optional[int]) -> str:
        """Target-centric owner class of a PFN (UNMAPPED when no process maps it)."""
        return rules.target_centric_class(
            ((t.pid, vma.owner_class, va, vma.pagemap_visible) for t, vma, va in self.owner_rows(pfn)), target_pid
        )


class PageOwner(interfaces.plugins.PluginInterface):
    """Maps physical pages (PFNs) to their owning process/VMA/class by walking every page table."""

    _required_framework_version = (2, 11, 0)
    _version = (2, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(name="kernel", description="Linux kernel", architectures=["AArch64"]),
            requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(4, 0, 0)),
            requirements.IntRequirement(
                name="target_pid", optional=True,
                description="Target process: classify PFNs target-centrically (target class / OTHER_PROCESS / UNMAPPED)",
            ),
            requirements.ListRequirement(
                name="pfn", element_type=int, optional=True, description="Report the owners of these PFNs"
            ),
            requirements.ListRequirement(
                name="phys_offset", element_type=int, optional=True,
                description="Report the owners of the pages holding these physical addresses",
            ),
            requirements.BooleanRequirement(
                name="by_process", optional=True, default=False, description="Summary per process and class"
            ),
            requirements.BooleanRequirement(
                name="output_csv", optional=True, default=False,
                description="Write pageowner.pfn.csv (one row per PFN and owner) to the output directory",
            ),
            *vmainfo.ruleset_requirements(),
        ]

    # -------------------------------------------------------------- reusable API (versioned)
    @classmethod
    def physical_extent(cls, context, kernel) -> vmainfo.PhysicalExtent:
        layer = context.layers[kernel.layer_name]
        physical = context.layers[layer.config["memory_layer"]]
        return vmainfo.PhysicalExtent(vmainfo.physical_regions(physical))

    @classmethod
    def build_reverse_map(
        cls,
        context: interfaces.context.ContextInterface,
        kernel_module_name: str,
        progress_callback=None,
        max_owners: int = 64,
        keep_pids: Iterable[int] = (),
        ruleset: Optional[rules.RuleSet] = None,
    ) -> Tuple[ReverseMap, vmainfo.PhysicalExtent]:
        """Walk every user address space once and return (ReverseMap, PhysicalExtent).

        Owners in ``keep_pids`` are kept beyond ``max_owners`` (pass the target PID).  VMAs are
        classified with ``ruleset`` (default: the ``generic`` preset).
        """
        kernel = context.modules[kernel_module_name]
        extent = cls.physical_extent(context, kernel)
        rmap = ReverseMap(extent.max_pfn, max_owners=max_owners, keep_pids=keep_pids)
        tasks = list(vmainfo.user_tasks(context, kernel_module_name))
        for n, task in enumerate(tasks):
            if progress_callback:
                progress_callback(100.0 * n / max(len(tasks), 1), "Walking page tables")
            try:
                info = vmainfo.task_info(task)
            except exceptions.InvalidAddressException:
                continue
            layer = vmainfo.process_layer(context, task)
            if layer is None:
                continue
            for vma in vmainfo.describe_vmas(context, kernel, task, ruleset):
                vma_id = rmap.add_vma(info, vma)
                for vaddr, pfn, _ in vmainfo.present_pages(layer, vma.start, vma.end):
                    rmap.add(pfn, vma_id, vaddr)
        return rmap, extent

    @classmethod
    def class_counts(
        cls, rmap: ReverseMap, extent: vmainfo.PhysicalExtent, target_pid: Optional[int]
    ) -> Dict[Tuple[str, str], int]:
        """(scope, class) -> pages.  scope: 'target'/'other' with a target, else 'process'; 'none' for UNMAPPED."""
        counts: Dict[Tuple[str, str], int] = collections.Counter()
        owned_in_image = 0
        for pfn in rmap.pfns():
            inside = extent.contains(pfn)
            owned_in_image += inside
            if not inside:
                counts[("process", rules.OUTSIDE_IMAGE)] += 1
                continue
            if target_pid is None:
                counts[("process", rmap.primary_kind(pfn))] += 1
            else:
                cls_ = rmap.owner_class(pfn, target_pid)
                scope = "target" if cls_ in rules.TARGET_CLASSES else "other"
                counts[(scope, cls_)] += 1
        counts[("none", rules.UNMAPPED)] = extent.page_count - owned_in_image
        return counts

    # -------------------------------------------------------------- output
    def _write_csv(self, rmap: ReverseMap, extent: vmainfo.PhysicalExtent) -> str:
        with self.open("pageowner.pfn.csv") as handle:
            buffer = io.StringIO()
            writer = csv.writer(buffer, lineterminator="\n")
            writer.writerow(CSV_COLUMNS)
            for pfn in rmap.pfns():
                inside = int(extent.contains(pfn))
                n = rmap.n_owners(pfn)
                for task, vma, vaddr in rmap.owner_rows(pfn):
                    writer.writerow((
                        pfn, hex(pfn << PAGE_SHIFT), inside, task.pid, task.comm, hex(vaddr),
                        hex(vma.start), hex(vma.end), hex(vma.flags), int(vma.pagemap_visible),
                        vma.kind, vma.owner_class, n,
                    ))
                if buffer.tell() > (1 << 20):
                    handle.write(buffer.getvalue().encode("utf-8"))
                    buffer.seek(0)
                    buffer.truncate()
            handle.write(buffer.getvalue().encode("utf-8"))
            return handle.preferred_filename

    def _lookup_rows(self, rmap, extent, queries: Iterable[Tuple[str, int]], target_pid):
        for label, pfn in queries:
            inside = extent.contains(pfn)
            rows = rmap.owner_rows(pfn)
            owner = rmap.owner_class(pfn, target_pid) if target_pid is not None else renderers.NotApplicableValue()
            if not rows:
                yield 0, (
                    label, format_hints.Hex(pfn), format_hints.Hex(pfn << PAGE_SHIFT), inside,
                    renderers.NotApplicableValue(), "no owner (free/kernel/unmapped)" if inside else "outside image",
                    renderers.NotApplicableValue(), renderers.NotApplicableValue(), renderers.NotApplicableValue(),
                    "", "", rules.UNMAPPED if inside else rules.OUTSIDE_IMAGE, owner, 0,
                )
                continue
            for depth, (task, vma, vaddr) in enumerate(rows):
                yield (0 if depth == 0 else 1), (
                    label, format_hints.Hex(pfn), format_hints.Hex(pfn << PAGE_SHIFT), inside,
                    task.pid, task.comm, format_hints.Hex(vaddr), format_hints.Hex(vma.start),
                    format_hints.Hex(vma.end), rules.vm_flags_mnemonics(vma.flags), vma.path, vma.kind, owner,
                    rmap.n_owners(pfn),
                )

    def _generator(self):
        target_pid = self.config.get("target_pid", None)
        rmap, extent = self.build_reverse_map(
            self.context, self.config["kernel"], self._progress_callback,
            keep_pids=() if target_pid is None else (target_pid,),
            ruleset=vmainfo.ruleset_from_config(self.config),
        )
        csv_name = self._write_csv(rmap, extent) if self.config.get("output_csv", False) else None
        if csv_name:
            vollog.info(f"PFN owner CSV written: {csv_name}")

        queries = [(f"pfn {p:#x}", p) for p in (self.config.get("pfn", None) or [])]
        queries += [(f"phys {a:#x}", a >> PAGE_SHIFT) for a in (self.config.get("phys_offset", None) or [])]
        if queries:
            yield from self._lookup_rows(rmap, extent, queries, target_pid)
            return

        if self.config.get("by_process", False):
            per: Dict[Tuple[int, str, str], int] = collections.Counter()
            for pfn in rmap.pfns():
                for task, vma, _ in rmap.owner_rows(pfn):
                    per[(task.pid, task.comm, vma.kind)] += 1
            for (pid, comm, kind), pages in sorted(per.items()):
                yield 0, ("process", f"{pid}:{comm}", kind, _kind_to_owner_class(kind), pages, round(pages * 4096 / 2**20, 2), csv_name or "")
            return

        for (scope, cls_), pages in sorted(self.class_counts(rmap, extent, target_pid).items()):
            owner = cls_ if target_pid is not None else _kind_to_owner_class(cls_)
            yield 0, (scope, "", cls_, owner, pages, round(pages * 4096 / 2**20, 2), csv_name or "")

    def run(self):
        if self.config.get("pfn", None) or self.config.get("phys_offset", None):
            columns = [
                ("Query", str), ("PFN", format_hints.Hex), ("Physical", format_hints.Hex), ("In image", bool),
                ("PID", int), ("COMM", str), ("Virtual", format_hints.Hex), ("VMA start", format_hints.Hex),
                ("VMA end", format_hints.Hex), ("VmFlags", str), ("Path", str), ("Kind", str),
                ("Owner class", str), ("Owners", int),
            ]
        else:
            columns = [
                ("Scope", str), ("Owner", str), ("Outcome", str), ("Owner class", str), ("Pages", int),
                ("MiB", float), ("CSV", str),
            ]
        return renderers.TreeGrid(columns, self._generator())


def _kind_to_owner_class(kind: str) -> str:
    """Closest target owner class for a process-level kind (summary column only)."""
    return rules.KIND_TO_OWNER_CLASS.get(kind, "")
