"""jetson.dmabufs.DmaBufs - inventory of every dma-buf in the kernel (GPU, camera, video, display buffers).

Every buffer that a driver exports as a dma-buf is on the kernel's export list ``db_list``
(``drivers/dma-buf/dma-buf.c``; the list that ``/sys/kernel/debug/dma_buf/bufinfo`` prints).  For
each ``struct dma_buf`` the plugin reports what bufinfo shows (size, exporter name ``exp_name``,
buffer name, file reference count, inode number, attached devices) and what bufinfo cannot:

* **owners**: the processes that hold the buffer's ``struct file`` in a file descriptor or map it
  in a VMA (matched by file address over every process's fd table and VMA list);
* **pages**: the buffer's physical pages where the exporter makes them findable, and how many of
  them are in the image:

  - ``nvmap`` (exporter ``nvmap_dmabuf``; L4T's CUDA/NvMedia/camera allocator): ``dma_buf.priv`` is
    ``struct nvmap_handle_info``; its handle has either a page array (``pgalloc.pages``, each
    pointer tagged in its 2 low bits) or a carve-out block (``carveout->base``, contiguous);
    types come from the nvmap module ISF in ``symbols/linux``;
  - other exporters: the scatter lists cached in the buffer's attachments (``attach->sgt``);
  - otherwise the pages mapped by owner VMAs (page-table walk), which may be a subset.

``jetson.gpubuffers`` sees a dma-buf only where a process maps it; this inventory also lists
buffers that are only attached to devices (display, camera, codec) or only held by fd.

``--dump`` writes each listed buffer's bytes (known pages; unknown or absent pages zero-filled) to
the output directory.  Buffers can hold model weights, camera frames or screen content: write them
under ``work/`` (git-ignored).
"""

import collections
import dataclasses
import logging
import struct
from typing import Dict, Iterator, List, Optional, Tuple

from volatility3.framework import constants, exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.framework.renderers import format_hints
from volatility3.framework.symbols import intermed
from volatility3.plugins.jetson import files, linux_compat, vmainfo
from volatility3.plugins.linux import pslist

vollog = logging.getLogger(__name__)

PAGE_SIZE = 4096
PAGE_SHIFT = 12
NVMAP_ISF = "jetson-orin-6.8.12-1021-tegra-nvmap-dwarf"   # default; the running release selects jetson-orin-<release>-nvmap-dwarf


def nvmap_isf_name(kernel) -> str:
    """nvmap types ISF for the image's kernel release (init_uts_ns), else the 6.8 default (5.15 patch)."""
    try:
        rel = kernel.object_from_symbol("init_uts_ns").name.release.cast("string", max_length=65, errors="replace")
        rel = str(rel).strip("\x00").strip()
        if rel and all(c.isalnum() or c in ".-_" for c in rel):
            return f"jetson-orin-{rel}-nvmap-dwarf"
    except Exception:  # noqa: BLE001 - any read failure keeps the default
        pass
    return NVMAP_ISF
NVMAP_EXPORTER = "nvmap_dmabuf"
MAX_BUFFERS = 1 << 20
MAX_ATTACHMENTS = 4096
SG_CHAIN, SG_END = 0x1, 0x2


@dataclasses.dataclass
class DmaBuf:
    address: int
    size: int = 0
    exp_name: str = ""
    name: str = ""
    file: int = 0
    file_count: int = -1
    inode: int = -1
    back_pointer_ok: bool = False
    priv: int = 0
    attachments: List[Tuple[int, str, int]] = dataclasses.field(default_factory=list)  # (attach, device, sgt)
    errors: List[str] = dataclasses.field(default_factory=list)

    @property
    def size_ok(self) -> bool:
        return self.size > 0 and self.size % PAGE_SIZE == 0


@dataclasses.dataclass
class BufferPages:
    source: str  # nvmap-pages, nvmap-carveout, sgt, vma, none
    pfns: List[int]
    detail: str = ""


def read_cstring(layer, address: int, limit: int = 128) -> str:
    if not address:
        return ""
    try:
        raw = layer.read(address, limit, pad=True)
    except exceptions.InvalidAddressException:
        return "[unreadable]"
    return raw.split(b"\x00", 1)[0].decode("utf-8", "replace")


class DmaBufs(interfaces.plugins.PluginInterface):
    """Lists every dma-buf (db_list): exporter, size, attached devices, owning processes, pages in the image."""

    _required_framework_version = (2, 11, 0)
    _version = (1, 0, 0)

    MAXSIZE_DEFAULT = 1 << 30

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(name="kernel", description="Linux kernel", architectures=["AArch64"]),
            requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(4, 0, 0)),
            requirements.ListRequirement(
                name="pid", element_type=int, optional=True, description="Only buffers held or mapped by these PIDs"
            ),
            requirements.ListRequirement(
                name="exporter", element_type=str, optional=True, description="Only these exporter names (exp_name)"
            ),
            requirements.BooleanRequirement(
                name="owners", optional=True, default=False,
                description="One row per (buffer, owner reference) instead of one row per buffer",
            ),
            requirements.BooleanRequirement(
                name="pfn_list", optional=True, default=False, description="Write each buffer's known PFNs (CSV)"
            ),
            requirements.BooleanRequirement(
                name="dump", optional=True, default=False,
                description="Write each listed buffer's bytes (unknown/absent pages zero-filled)",
            ),
            requirements.IntRequirement(
                name="maxsize", optional=True, default=cls.MAXSIZE_DEFAULT, description="Largest buffer written by --dump"
            ),
        ]

    # ---------------------------------------------------------------- list walk
    @classmethod
    def walk_db_list(cls, context, kernel) -> Tuple[List[DmaBuf], Dict[str, int]]:
        """Every dma_buf on db_list.head, plus walk statistics (terminated, loops, unreadable)."""
        layer = context.layers[kernel.layer_name]
        stats = {"terminated": 0, "unreadable": 0, "loop": 0}
        if not kernel.has_symbol("db_list"):
            raise exceptions.SymbolError("db_list", kernel.symbol_table_name, "db_list is not in the ISF")
        dma_buf = kernel.get_type("dma_buf")
        node_off = dma_buf.relative_child_offset("list_node")
        head = kernel.get_absolute_symbol_address("db_list") + kernel.get_type("dma_buf_list").relative_child_offset("head")
        out, seen = [], set()
        try:
            entry = struct.unpack("<Q", layer.read(head, 8))[0]
        except exceptions.InvalidAddressException:
            stats["unreadable"] += 1
            return out, stats
        while entry != head:
            if entry in seen or len(seen) >= MAX_BUFFERS:
                stats["loop"] += 1
                break
            seen.add(entry)
            address = entry - node_off
            out.append(cls.describe(context, kernel, address))
            try:
                entry = struct.unpack("<Q", layer.read(entry, 8))[0]
            except exceptions.InvalidAddressException:
                stats["unreadable"] += 1
                break
        else:
            stats["terminated"] = 1
        return out, stats

    @classmethod
    def describe(cls, context, kernel, address: int) -> DmaBuf:
        layer = context.layers[kernel.layer_name]
        buf = DmaBuf(address)
        try:
            obj = kernel.object("dma_buf", offset=address, absolute=True)
            buf.size = int(obj.size)
            buf.exp_name = read_cstring(layer, int(obj.exp_name))
            buf.name = read_cstring(layer, int(obj.name)) if obj.name else ""
            buf.priv = int(obj.priv)
            buf.file = int(obj.file)
        except exceptions.InvalidAddressException as excp:
            buf.errors.append(f"dma_buf unreadable ({excp})")
            return buf
        if buf.file:
            try:
                filp = kernel.object("file", offset=buf.file, absolute=True)
                buf.back_pointer_ok = int(filp.private_data) == address
                buf.file_count = int(filp.f_count.counter)
                if filp.f_inode:
                    buf.inode = int(filp.f_inode.dereference().i_ino)
            except (exceptions.InvalidAddressException, AttributeError) as excp:
                buf.errors.append(f"file unreadable ({excp})")
        attach_type = kernel.get_type("dma_buf_attachment")
        attach_node = attach_type.relative_child_offset("node")
        try:
            head = int(obj.attachments.vol.offset)
            entry = int(obj.attachments.next)
            seen = set()
            while entry != head and entry not in seen and len(seen) < MAX_ATTACHMENTS:
                seen.add(entry)
                attach = kernel.object("dma_buf_attachment", offset=entry - attach_node, absolute=True)
                buf.attachments.append((attach.vol.offset, cls.device_name(context, kernel, int(attach.dev)), int(attach.sgt)))
                entry = int(attach.node.next)
        except exceptions.InvalidAddressException as excp:
            buf.errors.append(f"attachment list unreadable ({excp})")
        return buf

    @staticmethod
    def device_name(context, kernel, dev_address: int) -> str:
        """dev_name(): device->init_name if set, else device->kobj.name."""
        if not dev_address:
            return "[no device]"
        layer = context.layers[kernel.layer_name]
        try:
            dev = kernel.object("device", offset=dev_address, absolute=True)
            name = read_cstring(layer, int(dev.init_name)) if dev.init_name else ""
            if not name and dev.kobj.name:
                name = read_cstring(layer, int(dev.kobj.name))
            return name or "[unnamed]"
        except exceptions.InvalidAddressException:
            return "[unreadable]"

    # ---------------------------------------------------------------- pages
    def _nvmap_table(self, kernel=None) -> Optional[str]:
        if hasattr(self, "_nvmap_table_name"):
            return self._nvmap_table_name
        isf = nvmap_isf_name(kernel) if kernel is not None else NVMAP_ISF
        try:
            self._nvmap_table_name = intermed.IntermediateSymbolTable.create(
                self.context, self.config_path, "linux", isf
            )
        except (exceptions.VolatilityException, ValueError, FileNotFoundError) as excp:
            vollog.warning(f"nvmap ISF {isf} not found ({excp}); nvmap buffer pages not resolved")
            self._nvmap_table_name = None
        return self._nvmap_table_name

    def nvmap_pages(self, kernel, buf: DmaBuf, vmemmap) -> Optional[BufferPages]:
        table = self._nvmap_table(kernel)
        if table is None or not buf.priv:
            return None
        layer = self.context.layers[kernel.layer_name]
        try:
            info = self.context.object(table + constants.BANG + "nvmap_handle_info", kernel.layer_name, buf.priv)
            if not info.handle:
                return BufferPages("none", [], "nvmap: no handle")
            handle = info.handle.dereference()
            size = int(handle.size)
            if not bool(handle.alloc):
                return BufferPages("none", [], "nvmap: handle not allocated")
            count = (size + PAGE_SIZE - 1) // PAGE_SIZE
            if bool(handle.heap_pgalloc):
                array = int(handle.pgalloc.pages)
                if not array or count > (1 << 24):
                    return BufferPages("none", [], "nvmap: no page array")
                raw = layer.read(array, 8 * count, pad=True)
                pfns = []
                for pointer in struct.unpack(f"<{count}Q", raw):
                    pfn = vmemmap.page_to_pfn(pointer & ~3) if pointer else None
                    if pfn is not None and pfn >= 0:
                        pfns.append(pfn)
                contig = " contig" if bool(handle.pgalloc.contig) else ""
                return BufferPages("nvmap-pages", pfns, f"heap_type {int(handle.heap_type):#x}{contig}")
            block = handle.carveout
            if not block:
                return BufferPages("none", [], "nvmap: no carveout block")
            base = int(block.dereference().base)
            return BufferPages("nvmap-carveout", [(base >> PAGE_SHIFT) + i for i in range(count)],
                               f"heap_type {int(handle.heap_type):#x}")
        except (exceptions.InvalidAddressException, AttributeError, exceptions.SymbolError) as excp:
            return BufferPages("none", [], f"nvmap: unreadable ({type(excp).__name__})")

    def sgt_pages(self, kernel, buf: DmaBuf, vmemmap) -> Optional[BufferPages]:
        layer = self.context.layers[kernel.layer_name]
        sg_type = kernel.get_type("scatterlist")
        sg_size = sg_type.size
        link_off = sg_type.relative_child_offset("page_link")
        off_off = sg_type.relative_child_offset("offset")
        len_off = sg_type.relative_child_offset("length")
        for _, _, sgt in buf.attachments:
            if not sgt:
                continue
            try:
                table = kernel.object("sg_table", offset=sgt, absolute=True)
                sg = int(table.sgl)
                nents = int(table.orig_nents)
                pfns = []
                for _ in range(min(nents, 1 << 20)):
                    raw = layer.read(sg, sg_size)
                    link = struct.unpack_from("<Q", raw, link_off)[0]
                    if link & SG_CHAIN:
                        sg = link & ~3
                        raw = layer.read(sg, sg_size)
                        link = struct.unpack_from("<Q", raw, link_off)[0]
                    offset = struct.unpack_from("<I", raw, off_off)[0]
                    length = struct.unpack_from("<I", raw, len_off)[0]
                    first = vmemmap.page_to_pfn(link & ~3)
                    start = first + (offset >> PAGE_SHIFT)
                    pfns.extend(range(start, start + ((offset % PAGE_SIZE) + length + PAGE_SIZE - 1) // PAGE_SIZE))
                    if link & SG_END:
                        break
                    sg += sg_size
                return BufferPages("sgt", pfns)
            except exceptions.InvalidAddressException:
                continue
        return None

    def vma_pages(self, buf: DmaBuf, refs: List[files.OpenRef]) -> BufferPages:
        pfns = []
        seen_ranges = set()
        for ref in refs:
            if not ref.how.startswith("vma ") or ref.task is None:
                continue
            start, end = (int(x, 16) for x in ref.how[4:].split("-"))
            if (ref.pid, start) in seen_ranges:
                continue
            seen_ranges.add((ref.pid, start))
            layer = vmainfo.process_layer(self.context, ref.task)
            if layer is None:
                continue
            pfns.extend(pfn for _, pfn, _ in vmainfo.present_pages(layer, start, end))
        return BufferPages("vma" if pfns else "none", sorted(set(pfns)))

    def buffer_pages(self, kernel, buf, refs, vmemmap) -> BufferPages:
        if buf.exp_name == NVMAP_EXPORTER:
            got = self.nvmap_pages(kernel, buf, vmemmap)
            if got is not None and got.source != "none":
                return got
        got = self.sgt_pages(kernel, buf, vmemmap)
        if got is not None:
            return got
        return self.vma_pages(buf, refs)

    # ---------------------------------------------------------------- output
    def _dump(self, buf: DmaBuf, pages: BufferPages) -> str:
        if buf.size > self.config.get("maxsize", self.MAXSIZE_DEFAULT):
            return f"Skipped: larger than maxsize ({buf.size} B)"
        if pages.source not in ("nvmap-pages", "nvmap-carveout", "sgt"):
            return "Skipped: page order unknown"
        physical = self.context.layers[self.context.layers[self.context.modules[self.config["kernel"]].layer_name].config["memory_layer"]]
        name = f"dmabuf.{buf.address:#x}.{files.sanitize(buf.exp_name, 24)}.dmp"
        with self.open(name) as handle:
            for i, pfn in enumerate(pages.pfns[: buf.size // PAGE_SIZE]):
                handle.write(physical.read(pfn << PAGE_SHIFT, PAGE_SIZE, pad=True))
            handle.truncate(buf.size)
            return handle.preferred_filename

    def _write_pfns(self, buf: DmaBuf, pages: BufferPages, extent) -> str:
        name = f"dmabuf.{buf.address:#x}.pfns.csv"
        with self.open(name) as handle:
            lines = ["page,pfn,in_image"] + [f"{i},{pfn:#x},{int(extent.contains(pfn))}" for i, pfn in enumerate(pages.pfns)]
            handle.write(("\n".join(lines) + "\n").encode("ascii"))
            return handle.preferred_filename

    def _generator(self):
        kernel = self.context.modules[self.config["kernel"]]
        vmemmap = linux_compat.vmemmap_info(self.context, kernel)
        physical_name = self.context.layers[kernel.layer_name].config["memory_layer"]
        extent = vmainfo.PhysicalExtent(vmainfo.physical_regions(self.context.layers[physical_name]))
        buffers, stats = self.walk_db_list(self.context, kernel)
        vollog.info(f"db_list: {len(buffers)} buffers, walk {stats}")
        table = files.open_file_table(self.context, self.config["kernel"])
        pids = set(self.config.get("pid") or [])
        exporters = set(self.config.get("exporter") or [])
        for buf in buffers:
            refs = table.get(buf.file, []) if buf.file else []
            if pids and not pids & {r.pid for r in refs}:
                continue
            if exporters and buf.exp_name not in exporters:
                continue
            pages = self.buffer_pages(kernel, buf, refs, vmemmap)
            in_image = sum(1 for pfn in pages.pfns if extent.contains(pfn))
            outputs = []
            if self.config.get("pfn_list") and pages.pfns:
                outputs.append(self._write_pfns(buf, pages, extent))
            if self.config.get("dump"):
                outputs.append(self._dump(buf, pages))
            owner_pids = sorted({r.pid for r in refs})
            fds = sum(1 for r in refs if r.how.startswith("fd "))
            vmas = sum(1 for r in refs if r.how.startswith("vma "))
            devices = ",".join(sorted({d for _, d, _ in buf.attachments}))
            common = (
                format_hints.Hex(buf.address),
                buf.exp_name or renderers.NotAvailableValue(),
                buf.size,
                buf.name,
                buf.inode,
                buf.file_count,
                len(buf.attachments),
                devices,
            )
            tail = (
                pages.source,
                len(pages.pfns),
                in_image,
                "ok" if buf.back_pointer_ok and buf.size_ok and not buf.errors else "; ".join(
                    buf.errors + ([] if buf.back_pointer_ok else ["file->private_data mismatch"]) + ([] if buf.size_ok else ["size"])
                ),
                "; ".join(outputs) if outputs else "Disabled",
            )
            if self.config.get("owners"):
                for ref in refs or [files.OpenRef(-1, "", "")]:
                    yield 0, common + (ref.pid, ref.comm, ref.how) + tail
            else:
                comms = collections.Counter(r.comm for r in refs)
                yield 0, common + (
                    len(owner_pids),
                    ",".join(f"{c}" for c, _ in comms.most_common(4)),
                    f"{fds} fd / {vmas} vma",
                ) + tail

    def run(self):
        owners = self.config.get("owners")
        return renderers.TreeGrid(
            [
                ("Address", format_hints.Hex),
                ("Exporter", str),
                ("Size", int),
                ("Name", str),
                ("Inode", int),
                ("File refs", int),
                ("Attachments", int),
                ("Devices", str),
                ("PID" if owners else "Processes", int),
                ("COMM", str),
                ("Reference" if owners else "References", str),
                ("Page source", str),
                ("Pages", int),
                ("In image", int),
                ("Check", str),
                ("File output", str),
            ],
            self._generator(),
        )
