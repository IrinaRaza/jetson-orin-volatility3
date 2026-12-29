"""jetson.gpubuffers.GpuBuffers - GPU-driver buffers mapped into user processes.

The page-attribution study showed that on this Jetson (L4T R39.2.1, CUDA 13.2) a pinned host
buffer (``cudaMallocHost``, e.g. an inference runtime's ``CUDA_Host`` buffer) is backed by nvmap
and appears in /proc/<pid>/maps as large ``/dmabuf:`` VMAs: dma-bufs of at least
``cuda_host_min_bytes`` (rule set threshold, default 16 MiB) are kind CUDA_HOST, owner class
TARGET_CUDA_HOST; a bare 485,449,728 B ``cudaMallocHost`` buffer was 118,518 pages.  Smaller
dma-buf VMAs and the NVIDIA device nodes (nvgpu, nvhost, nvmap) are driver mappings
(TARGET_DRIVER); the nvgpu control node carries VM_PFNMAP and is invisible to pagemap.
GPU-only (device) memory that is not CPU-mapped cannot be listed here.

For every such VMA this plugin reports its geometry, flags, class, the number of present pages
(page-table walk) and their PFNs, and can write the PFN list or the buffer bytes to the output
directory.  Dumps can contain model weights or user data: write them under work/ (git-ignored).
"""

import io
import logging
from typing import List

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints
from volatility3.plugins.jetson import pageowner, rules, vmainfo
from volatility3.plugins.linux import pslist

vollog = logging.getLogger(__name__)


class GpuBuffers(interfaces.plugins.PluginInterface):
    """Lists dma-buf / nvmap / nvgpu / VM_PFNMAP mappings of each process with their physical frames."""

    _required_framework_version = (2, 11, 0)
    _version = (2, 0, 0)

    MAXSIZE_DEFAULT = 1 << 30
    CHUNK = 8 << 20

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(name="kernel", description="Linux kernel", architectures=["AArch64"]),
            requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(4, 0, 0)),
            requirements.VersionRequirement(name="pageowner", component=pageowner.PageOwner, version=(2, 0, 0)),
            requirements.ListRequirement(
                name="pid", element_type=int, optional=True, description="Filter on specific process IDs"
            ),
            requirements.BooleanRequirement(
                name="all_vmas", optional=True, default=False,
                description="List every VMA (with its class), not only GPU-driver mappings",
            ),
            requirements.IntRequirement(
                name="min_size", optional=True, default=0, description="Skip VMAs smaller than this many bytes"
            ),
            requirements.BooleanRequirement(
                name="pfn_list", optional=True, default=False,
                description="Write vaddr,pfn,in_image for every present page of each listed VMA (CSV)",
            ),
            requirements.BooleanRequirement(
                name="dump", optional=True, default=False,
                description="Write the bytes of each listed VMA (absent pages zero-filled)",
            ),
            requirements.IntRequirement(
                name="maxsize", optional=True, default=cls.MAXSIZE_DEFAULT,
                description="Largest VMA (bytes) written by --dump",
            ),
            *vmainfo.ruleset_requirements(),
        ]

    @classmethod
    def buffer_pages(cls, proc_layer, vma: vmainfo.VmaInfo):
        """[(vaddr, pfn)] of the present pages of a VMA."""
        return [(va, pfn) for va, pfn, _ in vmainfo.present_pages(proc_layer, vma.start, vma.end)]

    def _write_pfns(self, pid: int, vma: vmainfo.VmaInfo, pages, extent) -> str:
        name = f"pid.{pid}.{vma.start:#x}-{vma.end:#x}.{vma.kind}.pfns.csv"
        with self.open(name) as handle:
            out = io.StringIO()
            out.write("vaddr,pfn,in_image\n")
            for va, pfn in pages:
                out.write(f"{va:#x},{pfn:#x},{int(extent.contains(pfn))}\n")
            handle.write(out.getvalue().encode("utf-8"))
            return handle.preferred_filename

    def _dump(self, pid: int, vma: vmainfo.VmaInfo, proc_layer) -> str:
        if vma.size > self.config.get("maxsize", self.MAXSIZE_DEFAULT):
            return f"Skipped: larger than maxsize ({vma.size} B)"
        name = f"pid.{pid}.{vma.start:#x}-{vma.end:#x}.{vma.kind}.dmp"
        try:
            with self.open(name) as handle:
                offset = vma.start
                while offset < vma.end:
                    length = min(self.CHUNK, vma.end - offset)
                    handle.write(proc_layer.read(offset, length, pad=True))
                    offset += length
                return handle.preferred_filename
        except exceptions.InvalidAddressException as excp:
            return f"Error: {excp}"

    def _generator(self):
        kernel = self.context.modules[self.config["kernel"]]
        extent = pageowner.PageOwner.physical_extent(self.context, kernel)
        filter_func = pslist.PsList.create_pid_filter(self.config.get("pid", None))
        min_size = self.config.get("min_size", 0) or 0
        all_vmas = self.config.get("all_vmas", False)
        ruleset = vmainfo.ruleset_from_config(self.config)
        for task in vmainfo.user_tasks(self.context, self.config["kernel"], filter_func):
            try:
                info = vmainfo.task_info(task)
            except exceptions.InvalidAddressException:
                continue
            proc_layer = vmainfo.process_layer(self.context, task)
            if proc_layer is None:
                continue
            for vma in vmainfo.describe_vmas(self.context, kernel, task, ruleset):
                if vma.size < min_size:
                    continue
                if not all_vmas and not rules.is_gpu_vma(vma.path, vma.flags):
                    continue
                pages = self.buffer_pages(proc_layer, vma)
                runs = rules.pfn_runs(pfn for _, pfn in pages)
                in_image = sum(1 for _, pfn in pages if extent.contains(pfn))
                outputs = []
                if self.config.get("pfn_list", False) and pages:
                    outputs.append(self._write_pfns(info.pid, vma, pages, extent))
                if self.config.get("dump", False):
                    outputs.append(self._dump(info.pid, vma, proc_layer))
                yield 0, (
                    info.pid,
                    info.comm,
                    format_hints.Hex(vma.start),
                    format_hints.Hex(vma.end),
                    vma.size,
                    vma.perms,
                    rules.vm_flags_mnemonics(vma.flags),
                    vma.path or renderers.NotAvailableValue(),
                    vma.kind,
                    vma.owner_class,
                    "yes" if vma.pagemap_visible else "no (VM_PFNMAP)",
                    len(pages),
                    in_image,
                    len(runs),
                    rules.format_runs(runs),
                    "; ".join(outputs) if outputs else "Disabled",
                )

    def run(self):
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("COMM", str),
                ("Start", format_hints.Hex),
                ("End", format_hints.Hex),
                ("Size", int),
                ("Perms", str),
                ("VmFlags", str),
                ("Path", str),
                ("Kind", str),
                ("Owner class", str),
                ("Pagemap visible", str),
                ("Present pages", int),
                ("In image", int),
                ("PFN runs", int),
                ("PFNs", str),
                ("File output", str),
            ],
            self._generator(),
        )
