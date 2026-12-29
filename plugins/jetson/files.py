"""jetson.files.Files - cached files with page-cache coverage, open/deleted/tmpfs files, streaming recovery.

The stock ``linux.pagecache`` plugins list the files under the mount tree and recover them
(``InodePages``, ``RecoverFs``) once :mod:`jetson.linux_compat` supplies the arm64 struct-page
conversion.  This plugin adds what they lack for a Jetson examination:

* **open and mapped files**: every file a process holds in a file descriptor or maps in a VMA,
  including files that were deleted while open (``i_nlink == 0``) and memfd/shmem objects, which
  are not reachable from the mount tree;
* **coverage**: cached pages found by walking the page-cache XArray of each inode, how many are
  in the image and up to date, and the number of *shadow* entries (pages that were cached and then
  evicted; their content is gone);
* **streaming recovery**: ``--dump`` writes each listed file to its own sparse output file, page by
  page (no in-memory archive, unlike ``RecoverFs``), plus ``files.manifest.csv`` and
  ``files.pages.csv`` (page index, PFN, flags) so every recovered page can be checked.

The XArray walk follows Linux 6.8 ``include/linux/xarray.h``: internal entries are child nodes,
sibling entries (multi-index folios) and retry/zero entries are skipped, value entries are
workingset shadows.  A folio of order *n* covers ``2**n`` file pages starting at ``folio->index``.
A page is reported only if its folio's ``mapping`` is the inode's ``address_space``.

Recovered files can hold personal data: write them under ``work/`` (git-ignored).
"""

import collections
import csv
import dataclasses
import io
import logging
import struct
from typing import Dict, Iterable, Iterator, List, Optional, Set, Tuple

from volatility3.framework import constants, exceptions, interfaces, objects, renderers
from volatility3.framework.objects import utility
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints
from volatility3.framework.symbols import linux
from volatility3.plugins.jetson import linux_compat, vmainfo
from volatility3.plugins.linux import pagecache, pslist

vollog = logging.getLogger(__name__)

PAGE_SIZE = 4096
PAGE_SHIFT = 12
XA_CHUNK_SHIFT = 6
XA_CHUNK_SIZE = 1 << XA_CHUNK_SHIFT
#: xa_mk_sibling(XA_CHUNK_SIZE - 1): internal entries below this are sibling entries
XA_SIBLING_LIMIT = ((XA_CHUNK_SIZE - 1) << 2) | 2
XA_RETRY_ENTRY = (256 << 2) | 2
XA_ZERO_ENTRY = (257 << 2) | 2
MAX_NODES = 1 << 20
#: largest page-cache folio order on arm64 with 4 KiB pages in 6.8 (MAX_PAGECACHE_ORDER = PMD_ORDER)
MAX_FOLIO_ORDER = 9

#: superblock types whose files exist only in memory
MEMORY_FS = ("tmpfs", "ramfs", "devtmpfs", "hugetlbfs")


# ------------------------------------------------------------------------------------ xarray
def xa_is_internal(entry: int) -> bool:
    return entry & 3 == 2


def xa_is_node(entry: int) -> bool:
    return xa_is_internal(entry) and entry > 4096


def xa_is_value(entry: int) -> bool:
    return bool(entry & 1)


def xa_is_sibling(entry: int) -> bool:
    return xa_is_internal(entry) and entry < XA_SIBLING_LIMIT


@dataclasses.dataclass
class XaStats:
    nodes: int = 0
    shadows: int = 0
    errors: int = 0


def walk_xarray(read_node, head: int, stats: Optional[XaStats] = None) -> Iterator[Tuple[int, int, int]]:
    """Yields (index, entry, shift) for every pointer entry of an XArray.

    ``read_node(addr)`` returns ``(shift, [64 slot values])`` for an ``xa_node`` or None if
    unreadable.  ``shift`` is the level shift at which the entry was found (an entry found at a
    node with shift > 0 covers ``1 << shift`` indices).  Value entries are counted in
    ``stats.shadows``; sibling, retry and zero entries are skipped.
    """
    stats = stats if stats is not None else XaStats()
    if not head:
        return
    if not xa_is_node(head):
        if xa_is_value(head):
            stats.shadows += 1
        elif not xa_is_internal(head):
            yield 0, head, 0
        return
    stack = [(head - 2, 0, None)]
    seen: Set[int] = set()
    while stack:
        node, base, parent_shift = stack.pop()
        if node in seen or len(seen) >= MAX_NODES:
            stats.errors += 1
            continue
        seen.add(node)
        got = read_node(node)
        if got is None:
            stats.errors += 1
            continue
        shift, slots = got
        if shift % XA_CHUNK_SHIFT or shift > 60 or (parent_shift is not None and shift != parent_shift - XA_CHUNK_SHIFT):
            stats.errors += 1
            continue
        stats.nodes += 1
        children = []
        for offset, entry in enumerate(slots):
            if not entry:
                continue
            index = base + (offset << shift)
            if xa_is_value(entry):
                stats.shadows += 1
            elif xa_is_internal(entry):
                if xa_is_node(entry) and shift > 0:
                    children.append((entry - 2, index, shift))
                # sibling / retry / zero entries, or an internal entry at the leaf level: skip
            else:
                yield index, entry, shift
        stack.extend(reversed(children))


# ------------------------------------------------------------------------------------ pages
@dataclasses.dataclass(frozen=True)
class CachedPage:
    index: int  # file page index
    pfn: int
    uptodate: bool
    dirty: bool
    in_image: bool


@dataclasses.dataclass
class FileCache:
    pages: List[CachedPage]
    shadows: int = 0
    foreign: int = 0  # entries whose folio->mapping is not this address_space
    errors: int = 0

    @property
    def cached(self) -> int:
        return len(self.pages)


class PageCacheReader:
    """Reads page-cache XArrays and struct pages with raw reads on the kernel layer."""

    def __init__(self, context: interfaces.context.ContextInterface, kernel):
        self.context = context
        self.kernel = kernel
        self.layer = context.layers[kernel.layer_name]
        self.physical_name = self.layer.config.get("memory_layer", kernel.layer_name)
        self.physical = context.layers[self.physical_name]
        self.vmemmap = linux_compat.vmemmap_info(context, kernel)
        node = kernel.get_type("xa_node")
        self._slots_off = node.relative_child_offset("slots")
        self._shift_off = node.relative_child_offset("shift")
        page_type = kernel.get_type("page")
        self._mapping_off = page_type.relative_child_offset("mapping")
        self._index_off = page_type.relative_child_offset("index")
        self._page_size = self.vmemmap.page_size
        try:
            flags = kernel.get_enumeration("pageflags").choices
        except exceptions.SymbolError:
            flags = {}
        self.PG_uptodate = 1 << flags.get("PG_uptodate", 3)
        self.PG_dirty = 1 << flags.get("PG_dirty", 4)
        self.PG_head = 1 << flags.get("PG_head", 6)
        self._regions = vmainfo.PhysicalExtent(vmainfo.physical_regions(self.physical))

    def read_node(self, node: int):
        try:
            shift = self.layer.read(node + self._shift_off, 1)[0]
            raw = self.layer.read(node + self._slots_off, 8 * XA_CHUNK_SIZE)
        except exceptions.InvalidAddressException:
            return None
        return shift, struct.unpack(f"<{XA_CHUNK_SIZE}Q", raw)

    def read_struct_page(self, page: int) -> Optional[Tuple[int, int, int, int, int]]:
        """(flags, compound_head, mapping, index, flags of the next struct page) or None."""
        try:
            raw = self.layer.read(page, 2 * self._page_size)
        except exceptions.InvalidAddressException:
            return None
        flags, compound = struct.unpack_from("<QQ", raw, 0)
        mapping = struct.unpack_from("<Q", raw, self._mapping_off)[0]
        index = struct.unpack_from("<Q", raw, self._index_off)[0]
        next_flags = struct.unpack_from("<Q", raw, self._page_size)[0]
        return flags, compound, mapping, index, next_flags

    def folio_order(self, flags: int, next_flags: int) -> int:
        """folio_order(): 0 unless PG_head, then folio->_flags_1 & 0xff (6.8)."""
        if flags & self.PG_head:
            return next_flags & 0xFF
        return 0

    def page_pfn(self, page: int) -> Optional[int]:
        offset = page - self.vmemmap.vmemmap
        if offset < 0 or offset % self._page_size:
            return None
        return offset // self._page_size

    def in_image(self, pfn: int) -> bool:
        return self._regions.contains(pfn)

    def read_pfn(self, pfn: int) -> bytes:
        return self.physical.read(pfn << PAGE_SHIFT, PAGE_SIZE, pad=True)

    def address_space_pages(self, mapping_addr: int, xa_head: int, max_index: Optional[int] = None) -> FileCache:
        stats = XaStats()
        result = FileCache([])
        seen = set()
        for slot_index, entry, shift in walk_xarray(self.read_node, xa_head, stats):
            page = self.read_struct_page(entry)
            pfn = self.page_pfn(entry)
            if page is None or pfn is None:
                result.errors += 1
                continue
            flags, compound, mapping, index, next_flags = page
            if compound & 1 or mapping != mapping_addr:
                result.foreign += 1
                continue
            order = self.folio_order(flags, next_flags)
            if order > MAX_FOLIO_ORDER:
                result.errors += 1
                continue
            if index != slot_index:
                vollog.debug(f"folio at {entry:#x}: index {index} != slot {slot_index}")
            uptodate = bool(flags & self.PG_uptodate)
            dirty = bool(flags & self.PG_dirty)
            for j in range(1 << order):
                file_index = index + j
                if file_index in seen or (max_index is not None and file_index >= max_index):
                    continue
                seen.add(file_index)
                result.pages.append(CachedPage(file_index, pfn + j, uptodate, dirty, self.in_image(pfn + j)))
        result.pages.sort(key=lambda p: p.index)
        result.shadows = stats.shadows
        result.errors += stats.errors
        return result

    def inode_pages(self, inode) -> FileCache:
        """Cached pages of an inode's own page cache (inode->i_mapping), limited to i_size."""
        try:
            mapping = inode.i_mapping
            if not mapping or not mapping.is_readable():
                return FileCache([])
            space = mapping.dereference()
            xa_head = int(space.i_pages.xa_head)
            size = int(inode.i_size)
        except exceptions.InvalidAddressException:
            return FileCache([], errors=1)
        max_index = (size + PAGE_SIZE - 1) // PAGE_SIZE
        return self.address_space_pages(int(mapping), xa_head, max_index)


# ------------------------------------------------------------------------------------ open files
@dataclasses.dataclass
class OpenRef:
    pid: int
    comm: str
    how: str  # "fd <n>" or "vma <start>-<end>"
    task: object = dataclasses.field(default=None, repr=False, compare=False)


def iter_fd_files(context, kernel_module_name: str, task) -> Iterator[Tuple[int, int]]:
    """(fd, struct file address) for each open fd of a task (no path resolution)."""
    kernel = context.modules[kernel_module_name]
    try:
        files = task.files
        if not files:
            return
        fdt = files.fdt
        # fdt->fd (struct file **) is the address of the descriptor array. Stock get_fds() dereferences it
        # and yields slot 0, which is not the array.
        array = int(fdt.fd)
        max_fds = int(fdt.max_fds)
        if not array or max_fds > 500000:
            return
        raw = context.layers[kernel.layer_name].read(array, 8 * max_fds, pad=True)
    except exceptions.InvalidAddressException:
        return
    for fd, address in enumerate(struct.unpack(f"<{len(raw) // 8}Q", raw)):
        if address:
            yield fd, address


def open_file_table(context, kernel_module_name: str, vmas: bool = True) -> Dict[int, List[OpenRef]]:
    """struct file address -> [OpenRef] over every thread-group leader's fds (and VMAs)."""
    table: Dict[int, List[OpenRef]] = collections.defaultdict(list)
    seen_files_structs = set()
    for task in pslist.PsList.list_tasks(context, kernel_module_name):
        try:
            pid = int(task.tgid)
            comm = objects.utility.array_to_string(task.comm)
            files_ptr = int(task.files) if task.files else 0
        except exceptions.InvalidAddressException:
            continue
        if files_ptr and files_ptr not in seen_files_structs:
            seen_files_structs.add(files_ptr)
            for fd, address in iter_fd_files(context, kernel_module_name, task):
                table[address].append(OpenRef(pid, comm, f"fd {fd}", task))
        if not vmas:
            continue
        try:
            mm = task.mm
            if not mm or not mm.is_readable() or int(task.pid) != pid:
                continue
            for vma in vmainfo.iter_vmas(mm):
                try:
                    vm_file = int(vma.vm_file)
                    if vm_file:
                        table[vm_file].append(OpenRef(pid, comm, f"vma {int(vma.vm_start):#x}-{int(vma.vm_end):#x}", task))
                except exceptions.InvalidAddressException:
                    continue
        except (exceptions.InvalidAddressException, AttributeError):
            continue
    return table


MAX_PATH_STEPS = 1024


def consistent_file(filp, inode, inode_address: int) -> bool:
    """file->f_mapping == inode->i_mapping and i_mapping->host == inode (rejects stale or smeared references)."""
    try:
        mapping = int(inode.i_mapping)
        return bool(mapping) and int(filp.f_mapping) == mapping and int(inode.i_mapping.dereference().host) == inode_address
    except (exceptions.InvalidAddressException, AttributeError):
        return False
NAME_MAX = 255


def dentry_name(dentry) -> str:
    """d_name as text, reading at most NAME_MAX bytes.

    Stock ``qstr.name_as_str()`` reads ``d_name.len + 1`` bytes whatever the length; on the
    GPU-workload image one dentry of an open file has a garbage length, and the stock read
    allocated gigabytes (this is what drove a jetson.files run to the host memory limit).
    """
    qstr = dentry.d_name
    try:
        length = int(qstr.len)
    except (AttributeError, exceptions.InvalidAddressException):
        length = NAME_MAX
    if not qstr.name:
        return ""
    if length > NAME_MAX:
        return "[bad name length]"
    raw = dentry._context.layers[dentry.vol.layer_name].read(int(qstr.name), length, pad=True)
    return raw.split(b"\x00", 1)[0].decode("utf-8", "replace")


def bounded_path(task, filp) -> str:
    """The file's path relative to the task's root, as stock ``LinuxUtilities.do_get_path`` builds it,
    but with a step limit and cycle detection.

    The stock function has no bound: on the GPU-workload image one open file's dentry/mount chain
    never reached the task's root, and the stock loop grew its path list until the 6 GiB job cap
    killed the process.  Here the walk stops after ``MAX_PATH_STEPS`` steps or at a repeated
    (dentry, mount) pair and the path is marked ``[path loop]``.
    """
    rdentry = task.fs.get_root_dentry()
    rmnt = task.fs.get_root_mnt()
    dentry = filp.get_dentry()
    vfsmnt = filp.get_vfsmnt()
    if not (rdentry and rdentry.is_readable() and rmnt and rmnt.is_readable()):
        return ""
    if isinstance(vfsmnt, objects.Pointer) and not (vfsmnt and vfsmnt.is_readable()):
        return ""
    inode = dentry.d_inode
    parts: List[str] = []
    seen = set()
    looped = False
    while dentry and dentry.is_readable() and (dentry != rdentry or not vfsmnt.is_equal(rmnt)):
        key = (int(dentry.vol.offset), int(vfsmnt.vol.offset))
        if key in seen or len(seen) >= MAX_PATH_STEPS:
            looped = True
            break
        seen.add(key)
        mnt_root = vfsmnt.get_mnt_root()
        if dentry == mnt_root or dentry.is_root():
            if dentry != mnt_root:
                # a pseudo dentry (memfd, shmem file): its own parent, not a mount root; the
                # kernel's d_path prints "/<name>", e.g. "/memfd:<name> (deleted)"
                parts.append(dentry_name(dentry).strip("/"))
                break
            if not vfsmnt.has_parent():
                break
            dentry = vfsmnt.get_dentry_parent()
            vfsmnt = vfsmnt.get_vfsmnt_parent()
            continue
        parts.append(dentry_name(dentry).strip("/"))
        dentry = dentry.d_parent
    path = "/" + "/".join(reversed(parts))
    if looped:
        return "[path loop] " + path[-256:]
    try:
        if inode and inode.is_readable() and int(inode.i_nlink) == 0:
            path += " (deleted)"
    except exceptions.InvalidAddressException:
        pass
    return path


# ------------------------------------------------------------------------------------ plugin
@dataclasses.dataclass
class FileItem:
    source: str
    inode: interfaces.objects.ObjectInterface
    path: str
    fs_type: str
    owners: List[OpenRef] = dataclasses.field(default_factory=list)


class CsvStream:
    """csv.writer-like rows written straight to a binary output handle (nothing kept in memory)."""

    def __init__(self, handle):
        self.handle = handle

    def writerow(self, row) -> None:
        buffer = io.StringIO()
        csv.writer(buffer).writerow(row)
        self.handle.write(buffer.getvalue().encode("utf-8"))


def sanitize(name: str, limit: int = 60) -> str:
    keep = "".join(c if c.isalnum() or c in "._-" else "_" for c in name)
    return keep[-limit:] or "file"


class Files(interfaces.plugins.PluginInterface):
    """Files in the page cache (mount tree, open fds, mappings): coverage, deleted/tmpfs state, streaming recovery."""

    _required_framework_version = (2, 11, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(name="kernel", description="Linux kernel", architectures=["AArch64"]),
            requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(4, 0, 0)),
            requirements.VersionRequirement(name="pagecache", component=pagecache.Files, version=(1, 1, 0)),
            requirements.ChoiceRequirement(
                name="source", choices=["open", "tree", "both"], default="open", optional=True,
                description="open: files held in fds or mapped by processes (incl. deleted, memfd); "
                "tree: inodes under the mount tree (as linux.pagecache.Files); both",
            ),
            requirements.BooleanRequirement(
                name="tmpfs_only", default=False, optional=True, description="Only files on tmpfs/ramfs/devtmpfs/hugetlbfs"
            ),
            requirements.BooleanRequirement(
                name="deleted_only", default=False, optional=True, description="Only files whose link count is 0"
            ),
            requirements.BooleanRequirement(
                name="cached_only", default=False, optional=True, description="Only files with at least one cached page"
            ),
            requirements.ListRequirement(
                name="path_prefix", element_type=str, optional=True, description="Only paths starting with one of these"
            ),
            requirements.BooleanRequirement(
                name="dump", default=False, optional=True,
                description="Write each listed regular file's cached pages to a sparse file, plus files.manifest.csv and files.pages.csv",
            ),
        ]

    # -------------------------------------------------------------- collection
    def _tree_items(self) -> Iterator[FileItem]:
        for inode_in in pagecache.Files.get_inodes(self.context, self.config["kernel"], follow_symlinks=False):
            try:
                if not inode_in.inode.is_reg:
                    continue
                fs_type = inode_in.superblock.get_type() or "?"
            except exceptions.InvalidAddressException:
                continue
            yield FileItem("tree", inode_in.inode, inode_in.path, fs_type)

    def _open_items(self, table: Dict[int, List[OpenRef]]) -> Iterator[FileItem]:
        kernel = self.context.modules[self.config["kernel"]]
        self._inconsistent = 0
        by_inode: Dict[int, FileItem] = {}
        for file_address, refs in table.items():
            try:
                filp = kernel.object("file", offset=file_address, absolute=True)
                inode_ptr = filp.f_inode
                if not inode_ptr or not inode_ptr.is_readable():
                    continue
                inode = inode_ptr.dereference()
                if not inode.is_reg:
                    continue
                key = int(inode_ptr)
                if not consistent_file(filp, inode, key):
                    self._inconsistent += 1
                    continue
                if key not in by_inode:
                    task = refs[0].task if refs else None
                    try:
                        sb = inode.i_sb.dereference()
                        fs_type = sb.get_type() or "?"
                    except exceptions.InvalidAddressException:
                        fs_type = "?"
                    path = self._file_path(filp, task)
                    by_inode[key] = FileItem("open", inode, path, fs_type)
                by_inode[key].owners.extend(refs)
            except (exceptions.InvalidAddressException, AttributeError):
                continue
        if self._inconsistent:
            vollog.info(f"{self._inconsistent} open file references skipped: file/inode/address_space do not point at each other")
        yield from sorted(by_inode.values(), key=lambda item: item.path)

    def _file_path(self, filp, task) -> str:
        path = ""
        if task is not None:
            try:
                path = bounded_path(task, filp)
            except (exceptions.InvalidAddressException, AttributeError):
                path = ""
        if not path:
            try:
                path = "[" + dentry_name(filp.get_dentry()) + "]"
            except (exceptions.InvalidAddressException, AttributeError):
                path = "[unreadable path]"
        return path.strip()

    def _selected(self, item: FileItem, nlink: int) -> bool:
        if self.config.get("tmpfs_only") and item.fs_type not in MEMORY_FS:
            return False
        if self.config.get("deleted_only") and nlink != 0:
            return False
        prefixes = self.config.get("path_prefix") or []
        if prefixes and not any(item.path.startswith(p) for p in prefixes):
            return False
        return True

    # -------------------------------------------------------------- dump
    def _dump(self, reader: PageCacheReader, item: FileItem, size: int, cache: FileCache, pages_out) -> str:
        name = f"file.{item.inode.vol.offset:x}.{sanitize(item.path.rsplit('/', 1)[-1])}.dat"
        try:
            with self.open(name) as handle:
                handle.truncate(size)
                for page in cache.pages:
                    offset = page.index * PAGE_SIZE
                    if offset >= size:
                        continue
                    data = reader.read_pfn(page.pfn) if page.in_image else b"\x00" * PAGE_SIZE
                    handle.seek(offset)
                    handle.write(data[: min(PAGE_SIZE, size - offset)])
                    pages_out.writerow([handle.preferred_filename, f"{item.inode.vol.offset:#x}", page.index,
                                        f"{page.pfn:#x}", int(page.in_image), int(page.uptodate), int(page.dirty)])
                return handle.preferred_filename
        except OSError as excp:
            return f"Error: {excp}"

    def _generator(self):
        kernel = self.context.modules[self.config["kernel"]]
        reader = PageCacheReader(self.context, kernel)
        vollog.info(
            f"vmemmap {reader.vmemmap.vmemmap:#x} ({reader.vmemmap.source}; VMCOREINFO "
            f"{reader.vmemmap.from_vmcoreinfo}, memstart_addr {reader.vmemmap.from_memstart})"
        )
        source = self.config.get("source", "open")
        items: Iterable[FileItem] = []
        seen_inodes: Set[int] = set()
        table = {}
        if source in ("open", "both"):
            table = open_file_table(self.context, self.config["kernel"])
        dump = self.config.get("dump", False)
        # CSVs are streamed to their files (no in-memory buffer): a file can have ~10^5 cached pages.
        manifest_handle = self.open("files.manifest.csv") if dump else None
        pages_handle = self.open("files.pages.csv") if dump else None
        manifest = CsvStream(manifest_handle) if dump else None
        pages_out = CsvStream(pages_handle) if dump else None
        if dump:
            manifest.writerow(["output", "inode_addr", "inode_num", "fs_type", "size", "nlink", "cached", "uptodate", "path"])
            pages_out.writerow(["output", "inode_addr", "index", "pfn", "in_image", "uptodate", "dirty"])

        def sources():
            if source in ("open", "both"):
                yield from self._open_items(table)
            if source in ("tree", "both"):
                yield from self._tree_items()

        for item in sources():
            key = item.inode.vol.offset
            if key in seen_inodes:
                continue
            seen_inodes.add(key)
            try:
                size = int(item.inode.i_size)
                nlink = int(item.inode.i_nlink)
                ino = int(item.inode.i_ino)
            except exceptions.InvalidAddressException:
                continue
            if not self._selected(item, nlink):
                continue
            cache = reader.inode_pages(item.inode)
            if self.config.get("cached_only") and not cache.cached:
                continue
            file_pages = (size + PAGE_SIZE - 1) // PAGE_SIZE
            in_image = sum(1 for p in cache.pages if p.in_image)
            uptodate = sum(1 for p in cache.pages if p.uptodate and p.in_image)
            output = "Disabled"
            if dump and cache.cached:
                output = self._dump(reader, item, size, cache, pages_out)
                manifest.writerow([output, f"{key:#x}", ino, item.fs_type, size, nlink, cache.cached, uptodate, item.path])
            pids = sorted({ref.pid for ref in item.owners})
            yield 0, (
                item.source,
                item.fs_type,
                format_hints.Hex(key),
                ino,
                size,
                nlink,
                "yes" if nlink == 0 else "no",
                len(pids),
                ",".join(str(p) for p in pids[:8]) + ("…" if len(pids) > 8 else "") if pids else "",
                file_pages,
                cache.cached,
                in_image,
                uptodate,
                f"{(uptodate / file_pages) if file_pages else 0.0:.3f}",
                cache.shadows,
                item.path,
                output,
            )
        if dump:
            manifest_handle.close()
            pages_handle.close()

    def run(self):
        return renderers.TreeGrid(
            [
                ("Source", str),
                ("FS", str),
                ("Inode", format_hints.Hex),
                ("Ino", int),
                ("Size", int),
                ("Nlink", int),
                ("Deleted", str),
                ("Processes", int),
                ("PIDs", str),
                ("File pages", int),
                ("Cached", int),
                ("In image", int),
                ("Up to date", int),
                ("Coverage", str),
                ("Shadows", int),
                ("Path", str),
                ("File output", str),
            ],
            self._generator(),
        )


class VmemmapCheck(interfaces.plugins.PluginInterface):
    """Checks the arm64 struct-page base (vmemmap) against page tables: file pages of a process must point back to their file."""

    _required_framework_version = (2, 11, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(name="kernel", description="Linux kernel", architectures=["AArch64"]),
            requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(4, 0, 0)),
            requirements.ListRequirement(name="pid", element_type=int, optional=False, description="Processes whose file pages are checked"),
        ]

    def _generator(self):
        kernel = self.context.modules[self.config["kernel"]]
        reader = PageCacheReader(self.context, kernel)
        info = reader.vmemmap
        fmt = lambda v: f"{v:#x}" if v is not None else "n/a"  # noqa: E731
        PAGE_MAPPING_ANON = 1
        filter_func = pslist.PsList.create_pid_filter(self.config.get("pid"))
        for task in vmainfo.user_tasks(self.context, self.config["kernel"], filter_func):
            layer = vmainfo.process_layer(self.context, task)
            if layer is None:
                continue
            counts = collections.Counter()
            for vma in vmainfo.iter_vmas(task.mm):
                try:
                    if not vma.vm_file:
                        continue
                    flags = vmainfo.vm_flags(vma)
                    if flags & (0x400 | 0x4000 | 0x10000000):  # VM_PFNMAP | VM_IO | VM_MIXEDMAP
                        continue
                    filp = vma.vm_file.dereference()
                    if vmainfo.is_dmabuf_file(kernel, filp) or not filp.f_inode.dereference().is_reg:
                        continue
                    f_mapping = int(filp.f_mapping)
                    start, end, pgoff = int(vma.vm_start), int(vma.vm_end), int(vma.vm_pgoff)
                except (exceptions.InvalidAddressException, AttributeError):
                    continue
                for va, pfn, _ in vmainfo.present_pages(layer, start, end):
                    page = info.pfn_to_page(pfn)
                    raw = reader.read_struct_page(page)
                    if raw is None:
                        counts["unreadable"] += 1
                        continue
                    flags_, compound, mapping, index, _ = raw
                    head = page
                    if compound & 1:
                        head = compound - 1
                        raw = reader.read_struct_page(head)
                        if raw is None:
                            counts["unreadable"] += 1
                            continue
                        _, _, mapping, index, _ = raw
                    if mapping & PAGE_MAPPING_ANON:
                        counts["anon (CoW)"] += 1
                        continue
                    expected = pgoff + ((va - start) >> PAGE_SHIFT)
                    got = index + (page - head) // info.page_size
                    counts["scored"] += 1
                    if mapping == f_mapping and got == expected:
                        counts["agree"] += 1
                    elif mapping != f_mapping:
                        counts["mapping differs"] += 1
                    else:
                        counts["index differs"] += 1
            scored = counts["scored"]
            yield 0, (
                int(task.pid),
                utility.array_to_string(task.comm),
                fmt(info.vmemmap),
                info.source,
                fmt(info.from_vmcoreinfo),
                fmt(info.from_memstart),
                "yes" if info.consistent else "NO",
                scored,
                counts["agree"],
                counts["mapping differs"],
                counts["index differs"],
                counts["anon (CoW)"],
                counts["unreadable"],
                f"{(counts['agree'] / scored) if scored else 0:.6f}",
            )

    def run(self):
        return renderers.TreeGrid(
            [
                ("PID", int), ("COMM", str), ("vmemmap", str), ("Source", str), ("From VMCOREINFO", str),
                ("From memstart_addr", str), ("Consistent", str), ("Scored", int), ("Agree", int),
                ("Mapping differs", int), ("Index differs", int), ("Anon (CoW)", int), ("Unreadable", int),
                ("Agreement", str),
            ],
            self._generator(),
        )
