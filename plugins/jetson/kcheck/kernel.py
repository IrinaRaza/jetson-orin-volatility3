"""Readers for the arm64 integrity checks (Linux 6.8, AArch64 layer).

Each reader walks one kernel structure with raw reads at offsets taken from the ISF types and
returns plain Python values; the status of each item is decided in :mod:`.status`.  Nothing here
reuses the stock helpers that are wrong on arm64 (module ELF ``e_machine``, module address
boundaries, ``module_lookup_by_address`` symbol lookup); stock code is used only for the IDR
walk, the task list and section enumeration, which are architecture-independent.
"""

import bisect
import functools
import gzip
import logging
import re
import struct
from typing import Callable, Dict, Iterator, List, Optional, Sequence, Set, Tuple

from volatility3.framework import constants, exceptions, interfaces
from volatility3.framework.objects import utility
from volatility3.plugins.jetson.kcheck import status as st

vollog = logging.getLogger(__name__)

_U64 = struct.Struct("<Q")
_U32 = struct.Struct("<I")
_I32 = struct.Struct("<i")
_U16 = struct.Struct("<H")
_ELF64_SYM = struct.Struct("<IBBHQQ")
STT_FUNC = 2

INET_HOOKS = ("PRE_ROUTING", "LOCAL_IN", "FORWARD", "LOCAL_OUT", "POST_ROUTING")
ARP_HOOKS = ("IN", "OUT", "FORWARD")
NF_FAMILIES = (("hooks_ipv4", "IPV4", INET_HOOKS), ("hooks_ipv6", "IPV6", INET_HOOKS),
               ("hooks_arp", "ARP", ARP_HOOKS), ("hooks_bridge", "BRIDGE", INET_HOOKS))
LDISC_NON_FUNCTION = ("name", "num", "owner", "flags")   # "flags": int member of 5.15 tty_ldisc_ops (5.15 patch)
MAX_LIST = 65536


class Kernel:
    """Raw access to one kernel module (symbols, types, reads) plus derived maps."""

    def __init__(self, context: interfaces.context.ContextInterface, kernel_module_name: str) -> None:
        self.context = context
        self.module = context.modules[kernel_module_name]
        self.name = kernel_module_name
        self.layer = context.layers[self.module.layer_name]
        self.offset = self.module.offset
        self.va_bits = int(getattr(self.layer, "va_bits", 48))
        self.table_name = self.module.symbol_table_name
        self.table = context.symbol_space[self.table_name]
        self._mod_syms: Dict[int, Optional["ModuleSymbols"]] = {}

    # ------------------------------------------------------------------ symbols and types
    def has(self, name: str) -> bool:
        return self.module.has_symbol(name)

    def sym(self, name: str) -> Optional[int]:
        """Runtime (KASLR-shifted) address of a kernel symbol, or None."""
        if not self.module.has_symbol(name):
            return None
        return self.module.get_symbol(name).address + self.offset

    def has_type(self, name: str) -> bool:
        return self.module.has_type(name)

    @functools.lru_cache(maxsize=None)
    def off(self, type_name: str, member: str) -> int:
        return self.module.get_type(type_name).relative_child_offset(member)

    @functools.lru_cache(maxsize=None)
    def size(self, type_name: str) -> int:
        return self.module.get_type(type_name).size

    def members(self, type_name: str) -> Dict[str, int]:
        return {n: o for n, (o, _) in self.module.get_type(type_name).vol.members.items()}

    def has_member(self, type_name: str, member: str) -> bool:
        return self.module.get_type(type_name).has_member(member)

    # ------------------------------------------------------------------ reads
    def read(self, address: int, length: int) -> Optional[bytes]:
        try:
            return self.layer.read(address, length)
        except exceptions.InvalidAddressException:
            return None

    def u64(self, address: int) -> Optional[int]:
        data = self.read(address, 8)
        return None if data is None else _U64.unpack(data)[0]

    def u32(self, address: int) -> Optional[int]:
        data = self.read(address, 4)
        return None if data is None else _U32.unpack(data)[0]

    def i32(self, address: int) -> Optional[int]:
        data = self.read(address, 4)
        return None if data is None else _I32.unpack(data)[0]

    def u16(self, address: int) -> Optional[int]:
        data = self.read(address, 2)
        return None if data is None else _U16.unpack(data)[0]

    def u64s(self, address: int, count: int) -> Optional[Tuple[int, ...]]:
        data = self.read(address, 8 * count)
        return None if data is None else struct.unpack(f"<{count}Q", data)

    def cstring(self, address: int, limit: int = 128) -> Optional[str]:
        if not address:
            return None
        data = self.read(address, limit)
        if data is None:
            # the string may end before a page boundary that is not mapped
            room = 0x1000 - (address & 0xFFF)
            data = self.read(address, min(room, limit))
            if data is None:
                return None
        return data.split(b"\0", 1)[0].decode("utf-8", "replace")

    def list_entries(self, head: int, max_items: int = MAX_LIST) -> List[int]:
        """Addresses of the ``list_head`` nodes of a circular list (head excluded)."""
        out, seen = [], {head}
        node = self.u64(head)
        while node is not None and node not in seen and len(out) < max_items:
            seen.add(node)
            out.append(node)
            node = self.u64(node)
        return out

    # ------------------------------------------------------------------ release / config
    @functools.cached_property
    def release(self) -> str:
        uts = self.sym("init_uts_ns")
        if uts is None:
            return ""
        base = uts + self.off("uts_namespace", "name") + self.off("new_utsname", "release")
        return self.cstring(base, 65) or ""

    @functools.cached_property
    def constants(self) -> Optional[Dict[str, int]]:
        return st.kernel_constants(self.release)

    @functools.cached_property
    def config(self) -> Optional[Dict[str, str]]:
        """The image's own kernel configuration (CONFIG_IKCONFIG), or None."""
        start, end = self.sym("kernel_config_data"), self.sym("kernel_config_data_end")
        if start is None or end is None or not 0 < end - start < (4 << 20):
            return None
        data = self.read(start, end - start)
        if data is None:
            return None
        try:
            text = gzip.decompress(data).decode("utf-8", "replace")
        except (OSError, EOFError):
            return None
        config = {}
        for line in text.splitlines():
            m = re.match(r"(CONFIG_\w+)=(.*)", line)
            if m:
                config[m.group(1)] = m.group(2)
            else:
                m = re.match(r"# (CONFIG_\w+) is not set", line)
                if m:
                    config[m.group(1)] = "n"
        return config

    def config_enabled(self, option: str) -> Optional[bool]:
        if self.config is None:
            return None
        return self.config.get(option, "n") in ("y", "m")

    # ------------------------------------------------------------------ kernel text
    @functools.cached_property
    def text(self) -> Tuple[int, int]:
        return self.sym("_stext"), self.sym("_etext")

    @functools.cached_property
    def _symbol_index(self) -> Tuple[List[int], List[List[str]]]:
        """Sorted runtime addresses of the symbols inside kernel text, with their names."""
        lo, hi = self.text
        by_address: Dict[int, List[str]] = {}
        for name in self.table.symbols:
            try:
                address = self.table.get_symbol(name).address + self.offset
            except exceptions.SymbolError:
                continue
            if lo <= address < hi:
                by_address.setdefault(address, []).append(name)
        addresses = sorted(by_address)
        # prefer function names over section markers (__sched_text_start, _stext ...) for display
        marker = lambda n: n.endswith(("_start", "_end", "_text")) or n.startswith("_s")  # noqa: E731
        return addresses, [sorted(by_address[a], key=lambda n: (marker(n), n)) for a in addresses]

    def symbols_at(self, address: int) -> List[str]:
        addresses, names = self._symbol_index
        i = bisect.bisect_left(addresses, address)
        if i < len(addresses) and addresses[i] == address:
            return names[i]
        return []

    def nearest_symbol(self, address: int) -> Optional[Tuple[str, int]]:
        addresses, names = self._symbol_index
        i = bisect.bisect_right(addresses, address) - 1
        if i < 0:
            return None
        return names[i][0], address - addresses[i]

    def next_symbol_after(self, isf_symbol: str) -> Optional[int]:
        """Runtime address of the first ISF symbol strictly after ``isf_symbol`` (any section)."""
        base = self.sym(isf_symbol)
        if base is None:
            return None
        best = None
        for name in self.table.symbols:
            try:
                address = self.table.get_symbol(name).address + self.offset
            except exceptions.SymbolError:
                continue
            if address > base and (best is None or address < best):
                best = address
        return best

    # ------------------------------------------------------------------ module windows
    @functools.cached_property
    def module_windows(self) -> List[Tuple[int, int]]:
        """arm64 6.8 module allocation windows: ``module_direct_base`` (128 MiB) and
        ``module_plt_base`` (2 GiB); falls back to ``mod_tree.addr_min/max``."""
        windows = []
        # 5.15 (R36): module_alloc_base; module_alloc() uses [base, base + 128 MiB), then with module PLTs
        # [base, base + 2 GiB). The 2 GiB window covers both.
        for name, size in (("module_direct_base", 128 << 20), ("module_plt_base", 2 << 30), ("module_alloc_base", 2 << 30)):
            address = self.sym(name)
            base = self.u64(address) if address is not None else None
            if base:
                windows.append((base, base + size))
        if not windows and self.has("mod_tree"):
            root = self.sym("mod_tree")
            lo = self.u64(root + self.off("mod_tree_root", "addr_min"))
            hi = self.u64(root + self.off("mod_tree_root", "addr_max"))
            if lo and hi and hi > lo:
                windows.append((lo, hi))
        return windows

    # ------------------------------------------------------------------ modules
    def read_module(self, address: int) -> Optional[st.ModuleRecord]:
        raw = self.read(address, self.size("module"))
        if raw is None:
            return None
        name_off = self.off("module", "name")
        name_len = self.module.get_type("module").vol.members["name"][1].vol.count
        state = _I32.unpack_from(raw, self.off("module", "state"))[0]
        mem = []
        if self.has_member("module", "mem"):
            mem_off = self.off("module", "mem")
            mm_size = self.size("module_memory")
            base_off, size_off = self.off("module_memory", "base"), self.off("module_memory", "size")
            count = self.module.get_type("module").vol.members["mem"][1].vol.count
            for i in range(count):
                o = mem_off + i * mm_size
                mem.append((_U64.unpack_from(raw, o + base_off)[0], _U32.unpack_from(raw, o + size_off)[0]))
        elif self.has_member("module", "core_layout"):
            # 5.15: struct module_layout {base, size, text_size, ro_size, ro_after_init_size, mtn}; one block laid out
            # text | rodata | ro_after_init | data. Mapped to the 6.4+ MOD_* order (TEXT, DATA, RODATA,
            # RO_AFTER_INIT, INIT_TEXT, INIT_DATA, INIT_RODATA).
            def layout(member):
                o = self.off("module", member)
                base = _U64.unpack_from(raw, o + self.off("module_layout", "base"))[0]
                size, text, ro, roai = (_U32.unpack_from(raw, o + self.off("module_layout", f))[0]
                                        for f in ("size", "text_size", "ro_size", "ro_after_init_size"))
                if not (text <= ro <= roai <= size):
                    return None
                return base, size, text, ro, roai
            core, init = layout("core_layout"), layout("init_layout")
            if core is not None:
                b, size, text, ro, roai = core
                mem = [(b, text), (b + roai, size - roai), (b + text, ro - text), (b + ro, roai - ro)]
                if init is not None:
                    ib, isize, itext, iro, iroai = init
                    mem += [(ib, itext), (ib + iroai, isize - iroai), (ib + itext, iro - itext)]
        self_ref_off = self.off("module", "mkobj") + self.off("module_kobject", "mod")
        return st.ModuleRecord(
            address=address,
            raw_name=raw[name_off:name_off + name_len],
            state=state,
            mem=mem,
            self_ref=_U64.unpack_from(raw, self_ref_off)[0],
        )

    def list_modules(self) -> List[int]:
        head = self.sym("modules")
        list_off = self.off("module", "list")
        return [node - list_off for node in self.list_entries(head, 4096)]

    def sysfs_modules(self) -> List[int]:
        kset_ptr = self.sym("module_kset")
        kset = self.u64(kset_ptr) if kset_ptr is not None else None
        if not kset:
            return []
        entry_off = self.off("kobject", "entry")
        kobj_off = self.off("module_kobject", "kobj")
        mod_off = self.off("module_kobject", "mod")
        out = []
        for node in self.list_entries(kset + self.off("kset", "list"), 8192):
            mk = node - entry_off - kobj_off
            mod = self.u64(mk + mod_off)
            if mod:  # built-in "modules" (parameters only) have mod == NULL
                out.append(mod)
        return out

    def mod_tree_modules(self) -> List[int]:
        """Modules referenced from the latch tree of module memory (both copies)."""
        root = self.sym("mod_tree")
        if root is None:
            return []
        tree_off = self.off("mod_tree_root", "root") + self.off("latch_tree_root", "tree")
        rb_size = self.size("rb_node")
        holder = "module_memory" if self.has_type("module_memory") else "module_layout"   # 5.15: mtn in module_layout
        node_in_mm = self.off(holder, "mtn") + self.off("mod_tree_node", "node")
        mod_in_mm = self.off(holder, "mtn") + self.off("mod_tree_node", "mod")
        right, left = self.off("rb_node", "rb_right"), self.off("rb_node", "rb_left")
        found: Set[int] = set()
        for idx in (0, 1):
            top = self.u64(root + tree_off + 8 * idx)
            stack, seen = [top] if top else [], set()
            while stack and len(seen) < MAX_LIST:
                node = stack.pop()
                if not node or node in seen:
                    continue
                seen.add(node)
                mm = node - node_in_mm - idx * rb_size
                mod = self.u64(mm + mod_in_mm)
                if mod:
                    found.add(mod)
                stack.extend(x for x in (self.u64(node + right), self.u64(node + left)) if x)
        return sorted(found)

    def scan_modules(self, strict: bool = True) -> List[int]:
        """``struct module`` candidates in the module windows.

        Admission (structural, kept by a module that has been unlinked from the list and from
        sysfs): ``mkobj.mod`` points back to the structure and ``mkobj.kobj.kset`` is the kernel's
        ``module_kset``.  Everything else about the record is judged later by the triage.
        """
        self_ref_off = self.off("module", "mkobj") + self.off("module_kobject", "mod")
        kset_off = self.off("module", "mkobj") + self.off("module_kobject", "kobj") + self.off("kobject", "kset")
        kset_ptr = self.sym("module_kset")
        module_kset = self.u64(kset_ptr) if kset_ptr is not None and strict else None
        base_layer = self.context.layers[self.layer.config["memory_layer"]]
        found = set()
        for lo, hi in self.module_windows:
            highs = {(lo >> 32) + i for i in range(((hi - 1) >> 32) - (lo >> 32) + 1)}
            needles = [_U32.pack(h & 0xFFFFFFFF) for h in highs]
            for vaddr, paddr, size, _ in self.layer.leaf_mappings(lo, hi):
                v0, p0 = max(vaddr, lo), paddr + max(vaddr, lo) - vaddr
                length = min(vaddr + size, hi) - v0
                try:
                    data = base_layer.read(p0, length, pad=True)
                except exceptions.InvalidAddressException:
                    continue
                for needle in needles:
                    pos = data.find(needle, 4)
                    while pos != -1:
                        if pos % 8 == 4:
                            q = _U64.unpack_from(data, pos - 4)[0]
                            if q == v0 + pos - 4 - self_ref_off and (
                                    module_kset is None or self.u64(q + kset_off) == module_kset):
                                found.add(q)
                        pos = data.find(needle, pos + 1)
        return sorted(found)

    def module_views(self, scan: bool = True, strict: bool = True) -> Dict[int, st.ModuleRecord]:
        views = {"list": self.list_modules(), "sysfs": self.sysfs_modules(), "mod_tree": self.mod_tree_modules()}
        if scan:
            views["scan"] = self.scan_modules(strict)
        records: Dict[int, st.ModuleRecord] = {}
        for view, addresses in views.items():
            for address in addresses:
                if address not in records:
                    record = self.read_module(address)
                    if record is None:
                        record = st.ModuleRecord(address, b"", -1, [], None)
                    records[address] = record
                records[address].views.add(view)
        return records

    @functools.cached_property
    def listed_modules(self) -> List[st.ModuleRecord]:
        out = []
        for address in self.list_modules():
            record = self.read_module(address)
            if record is not None:
                record.views.add("list")
                out.append(record)
        return out

    # ------------------------------------------------------------------ module symbols
    def module_symbols(self, record: st.ModuleRecord) -> Optional["ModuleSymbols"]:
        if record.address not in self._mod_syms:
            self._mod_syms[record.address] = ModuleSymbols.read(self, record)
        return self._mod_syms[record.address]

    # ------------------------------------------------------------------ BPF images
    def bpf_ksyms(self) -> List[Tuple[int, int, str]]:
        head = self.sym("bpf_kallsyms")
        if head is None:
            return []
        lnode = self.off("bpf_ksym", "lnode")
        start, end, name = (self.off("bpf_ksym", m) for m in ("start", "end", "name"))
        out = []
        for node in self.list_entries(head, 65536):
            ksym = node - lnode
            s, e = self.u64(ksym + start), self.u64(ksym + end)
            if s and e and e > s:
                out.append((s, e, self.cstring(ksym + name, 128) or "?"))
        return out

    # ------------------------------------------------------------------ known code
    @functools.cached_property
    def known(self) -> st.KnownCode:
        modules = [(r.text[0], r.text[1], r.name) for r in self.listed_modules if r.mem]
        return st.KnownCode(self.text, modules, self.bpf_ksyms())

    def describe(self, address: int) -> str:
        """Human-readable location of a code address: ``kernel!sym+0x..``, ``module!sym`` ..."""
        region = self.known.classify(address)
        if region is None:
            return "unknown"
        if region.kind == "kernel":
            near = self.nearest_symbol(address)
            if near is None:
                return "kernel"
            return f"kernel!{near[0]}" + (f"+{near[1]:#x}" if near[1] else "")
        if region.kind == "module":
            record = next((r for r in self.listed_modules if r.text[0] == region.start), None)
            syms = self.module_symbols(record) if record is not None else None
            near = syms.nearest(address) if syms else None
            if near is None:
                return f"{region.name}+{address - region.start:#x}"
            return f"{region.name}!{near[0]}" + (f"+{near[1]:#x}" if near[1] else "")
        return f"bpf!{region.name}"

    # ------------------------------------------------------------------ tasks
    def tasks(self, include_threads: bool = True) -> Iterator[interfaces.objects.ObjectInterface]:
        from volatility3.plugins.linux import pslist

        yield from pslist.PsList.list_tasks(self.context, self.name, include_threads=include_threads)


class ModuleSymbols:
    """Function symbols of one module from its in-memory kallsyms (``mod->kallsyms``)."""

    def __init__(self, kernel: Kernel, entries: List[Tuple[int, int, int]], strtab: int) -> None:
        self._kernel = kernel
        self._addresses = [a for a, _, _ in entries]
        self._name_offsets = [n for _, n, _ in entries]
        self._sizes = [z for _, _, z in entries]
        self._strtab = strtab
        self._names: Dict[int, str] = {}
        self.by_name: Optional[Dict[str, int]] = None

    @classmethod
    def read(cls, kernel: Kernel, record: st.ModuleRecord, functions_only: bool = True) -> Optional["ModuleSymbols"]:
        ks = kernel.u64(record.address + kernel.off("module", "kallsyms"))
        if not ks:
            return None
        symtab = kernel.u64(ks + kernel.off("mod_kallsyms", "symtab"))
        num = kernel.u32(ks + kernel.off("mod_kallsyms", "num_symtab"))
        strtab = kernel.u64(ks + kernel.off("mod_kallsyms", "strtab"))
        if not symtab or not strtab or not num or num > 200000:
            return None
        data = kernel.read(symtab, num * _ELF64_SYM.size)
        if data is None:
            return None
        entries = []
        for i in range(num):
            st_name, st_info, _, _, value, size = _ELF64_SYM.unpack_from(data, i * _ELF64_SYM.size)
            if not value or (functions_only and st_info & 0xF != STT_FUNC):
                continue
            entries.append((value, st_name, size))
        entries.sort()
        return cls(kernel, entries, strtab)

    def name(self, index: int) -> str:
        if index not in self._names:
            self._names[index] = self._kernel.cstring(self._strtab + self._name_offsets[index], 128) or "?"
        return self._names[index]

    def nearest(self, address: int) -> Optional[Tuple[str, int]]:
        """The function symbol whose [value, value + st_size) holds ``address``, else None.

        A module's in-memory kallsyms can keep only its global symbols (static functions are
        dropped), so the closest preceding symbol is not used unless its size covers the address.
        """
        i = bisect.bisect_right(self._addresses, address) - 1
        if i < 0 or address >= self._addresses[i] + self._sizes[i]:
            return None
        return self.name(i), address - self._addresses[i]

    def lookup(self, wanted: str) -> Optional[int]:
        for i, address in enumerate(self._addresses):
            if self.name(i) == wanted:
                return address
        return None


# ====================================================================== syscall tables
TABLES = (
    ("native", "sys_call_table", "nr_syscalls", st.NATIVE_PREFIXES),
    ("compat", "compat_sys_call_table", "nr_compat_syscalls", st.COMPAT_PREFIXES),
)


def table_entries(kernel: Kernel, symbol: str, constant: str) -> Tuple[Optional[int], int, str]:
    """(table address, entry count, how the count was obtained) for a syscall table."""
    address = kernel.sym(symbol)
    if address is None:
        return None, 0, "symbol absent"
    count = kernel.module.get_symbol(symbol).type.vol.get("count", 0) if kernel.module.get_symbol(symbol).type else 0
    source = "ISF array type"
    if not count:
        consts = kernel.constants
        if consts is None:
            return address, 0, f"size unknown for kernel {kernel.release}"
        count = consts[constant]
        source = f"kernel {kernel.release} source constant"
    next_symbol = kernel.next_symbol_after(symbol)
    if not st.table_size_check(address, count, next_symbol):
        return address, count, source + "; next-symbol check FAILED"
    return address, count, source + "; next-symbol check passed"


def check_syscalls(kernel: Kernel) -> Iterator[Tuple[str, int, int, int, st.SyscallVerdict, str]]:
    """(table, index, table address, handler, verdict, size note) for every entry of both tables."""
    for label, symbol, constant, prefixes in TABLES:
        address, count, note = table_entries(kernel, symbol, constant)
        if address is None or not count:
            continue
        values = kernel.u64s(address, count)
        if values is None:
            values = tuple(kernel.u64(address + 8 * i) or 0 for i in range(count))
        for index, handler in enumerate(values):
            verdict = st.classify_syscall(handler, kernel.known, kernel.symbols_at, prefixes)
            yield label, index, address, handler, verdict, note


# ====================================================================== callback checks
def _code_finding(kernel: Kernel, check: str, item: str, address: int, ok_status: str = st.OK,
                  ok_reason: str = "") -> st.Finding:
    if kernel.known.is_known(address):
        return st.Finding(check, item, address, kernel.describe(address), ok_status, ok_reason)
    return st.Finding(check, item, address, "unknown", st.ALERT, "not in known code")


def check_netfilter(kernel: Kernel) -> Iterator[st.Finding]:
    """Every hook function of every net namespace (IPv4, IPv6, ARP, bridge; netdev in/egress)."""
    check = "netfilter"
    if not kernel.has("net_namespace_list"):
        return
    net_list = kernel.off("net", "list")
    nf_off = kernel.off("net", "nf")
    inum_off = kernel.off("net", "ns") + kernel.off("ns_common", "inum")
    hooks_off = kernel.off("nf_hook_entries", "hooks")
    entry_size = kernel.size("nf_hook_entry")
    hook_fn = kernel.off("nf_hook_entry", "hook")

    def entries(item_prefix: str, pointer: Optional[int]) -> Iterator[st.Finding]:
        if not pointer:
            return
        num = kernel.u16(pointer + kernel.off("nf_hook_entries", "num_hook_entries"))
        if num is None or num > 1024:
            yield st.Finding(check, item_prefix, pointer, "-", st.INFO, "hook entries unreadable")
            return
        for i in range(num):
            fn = kernel.u64(pointer + hooks_off + i * entry_size + hook_fn)
            if fn is None:
                yield st.Finding(check, f"{item_prefix} [{i}]", None, "-", st.INFO, "entry unreadable")
            elif fn:
                yield _code_finding(kernel, check, f"{item_prefix} [{i}]", fn)

    dev_list = kernel.off("net_device", "dev_list")
    dev_name = kernel.off("net_device", "name")
    netdev_hooks = [m for m in ("nf_hooks_ingress", "nf_hooks_egress") if kernel.has_member("net_device", m)]
    for node in kernel.list_entries(kernel.sym("net_namespace_list"), 4096):
        net = node - net_list
        inum = kernel.u32(net + inum_off)
        for member, proto, hooks in NF_FAMILIES:
            if not kernel.has_member("netns_nf", member):
                continue
            base = net + nf_off + kernel.off("netns_nf", member)
            pointers = kernel.u64s(base, len(hooks)) or ()
            for hook_name, pointer in zip(hooks, pointers):
                yield from entries(f"ns {inum} {proto} {hook_name}", pointer)
        for dnode in kernel.list_entries(net + kernel.off("net", "dev_base_head"), 4096):
            dev = dnode - dev_list
            name = (kernel.read(dev + dev_name, 16) or b"?").split(b"\0", 1)[0].decode("ascii", "replace")
            for member in netdev_hooks:
                yield from entries(f"ns {inum} NETDEV {name} {member[9:].upper()}",
                                   kernel.u64(dev + kernel.off("net_device", member)))


def _tracepoint_probes(kernel: Kernel, check: str, tracepoint: int, owner: str) -> Iterator[st.Finding]:
    funcs = kernel.u64(tracepoint + kernel.off("tracepoint", "funcs"))
    if not funcs:
        return
    name = kernel.cstring(kernel.u64(tracepoint + kernel.off("tracepoint", "name")) or 0, 128) or "?"
    size = kernel.size("tracepoint_func")
    for i in range(256):
        fn = kernel.u64(funcs + i * size)
        if not fn:
            break
        yield _code_finding(kernel, check, f"{owner}:{name} probe {i}", fn, st.INFO, "probe attached, in known code")


def _prel32_targets(kernel: Kernel, start: int, count: int) -> List[int]:
    data = kernel.read(start, 4 * count)
    if data is None:
        return []
    return [(start + 4 * i + _I32.unpack_from(data, 4 * i)[0]) & ((1 << 64) - 1) for i in range(count)]


def check_tracepoints(kernel: Kernel) -> Iterator[st.Finding]:
    """Probes attached to core and module tracepoints."""
    check = "tracepoints"
    start, stop = kernel.sym("__start___tracepoints_ptrs"), kernel.sym("__stop___tracepoints_ptrs")
    if start is None or stop is None:
        return
    # 6.8 arm64 has CONFIG_HAVE_ARCH_PREL32_RELOCATIONS: entries are 32-bit relative offsets
    for tp in _prel32_targets(kernel, start, (stop - start) // 4):
        yield from _tracepoint_probes(kernel, check, tp, "kernel")
    for record in kernel.listed_modules:
        num = kernel.u32(record.address + kernel.off("module", "num_tracepoints"))
        ptrs = kernel.u64(record.address + kernel.off("module", "tracepoints_ptrs"))
        if num and ptrs and num < 100000:
            for tp in _prel32_targets(kernel, ptrs, num):
                yield from _tracepoint_probes(kernel, check, tp, record.name)


def _notifier_chain(kernel: Kernel, check: str, head_symbol: str) -> Iterator[st.Finding]:
    head = kernel.sym(head_symbol)
    if head is None:
        return
    block = kernel.u64(head + kernel.off("atomic_notifier_head", "head"))
    call, nxt = kernel.off("notifier_block", "notifier_call"), kernel.off("notifier_block", "next")
    seen = set()
    while block and block not in seen and len(seen) < 1024:
        seen.add(block)
        fn = kernel.u64(block + call)
        if fn:
            yield _code_finding(kernel, check, f"{head_symbol} block {len(seen) - 1}", fn)
        block = kernel.u64(block + nxt)


def check_keyboard_notifiers(kernel: Kernel) -> Iterator[st.Finding]:
    yield from _notifier_chain(kernel, "keyboard_notifiers", "keyboard_notifier_list")


def _ops_slots(kernel: Kernel, check: str, ops: int, type_name: str, label: str,
               exclude: Sequence[str] = ()) -> Iterator[st.Finding]:
    members = {n: o for n, o in kernel.members(type_name).items() if n not in exclude}
    data = kernel.read(ops, kernel.size(type_name))
    if data is None:
        yield st.Finding(check, f"{label}", ops, "-", st.INFO, "operations structure unreadable")
        return
    for member, offset in sorted(members.items(), key=lambda x: x[1]):
        fn = _U64.unpack_from(data, offset)[0]
        if fn:
            yield _code_finding(kernel, check, f"{label}.{member}", fn)


def check_tty(kernel: Kernel) -> Iterator[st.Finding]:
    """tty_operations of every tty driver and tty_ldisc_ops of every registered/used line
    discipline; a structure shared by several drivers is checked once (unique slots)."""
    check = "tty"
    if not kernel.has("tty_drivers"):
        return
    drivers_off = kernel.off("tty_driver", "tty_drivers")
    ops_users: Dict[int, List[str]] = {}
    ldisc_ops: Dict[int, Set[str]] = {}
    for node in kernel.list_entries(kernel.sym("tty_drivers"), 4096):
        drv = node - drivers_off
        name = kernel.cstring(kernel.u64(drv + kernel.off("tty_driver", "name")) or 0, 64) or "?"
        ops = kernel.u64(drv + kernel.off("tty_driver", "ops"))
        if ops:
            ops_users.setdefault(ops, []).append(name)
        ttys = kernel.u64(drv + kernel.off("tty_driver", "ttys"))
        num = kernel.u32(drv + kernel.off("tty_driver", "num")) or 0
        if ttys and 0 < num <= 4096:
            for tty in kernel.u64s(ttys, num) or ():
                if not tty:
                    continue
                ldisc = kernel.u64(tty + kernel.off("tty_struct", "ldisc"))
                lops = kernel.u64(ldisc + kernel.off("tty_ldisc", "ops")) if ldisc else None
                if lops:
                    tname = (kernel.read(tty + kernel.off("tty_struct", "name"), 64) or b"?").split(b"\0")[0]
                    ldisc_ops.setdefault(lops, set()).add(tname.decode("ascii", "replace"))
    ldiscs = kernel.sym("tty_ldiscs")
    if ldiscs is not None:
        count = kernel.module.get_symbol("tty_ldiscs").type.vol.get("count", 0) or 0
        for lops in kernel.u64s(ldiscs, count) or ():
            if lops:
                ldisc_ops.setdefault(lops, set())
    for ops, names in sorted(ops_users.items()):
        yield from _ops_slots(kernel, check, ops, "tty_operations", f"tty_operations[{','.join(sorted(names))}]")
    for lops, ttys in sorted(ldisc_ops.items()):
        lname = kernel.cstring(kernel.u64(lops + kernel.off("tty_ldisc_ops", "name")) or 0, 32) or "?"
        yield from _ops_slots(kernel, check, lops, "tty_ldisc_ops", f"tty_ldisc_ops[{lname}]", LDISC_NON_FUNCTION)


def _pde_children(kernel: Kernel, pde: int) -> List[int]:
    top = kernel.u64(pde + kernel.off("proc_dir_entry", "subdir"))
    node_off = kernel.off("proc_dir_entry", "subdir_node")
    right, left = kernel.off("rb_node", "rb_right"), kernel.off("rb_node", "rb_left")
    out, stack, seen = [], [top] if top else [], set()
    while stack and len(seen) < 4096:
        node = stack.pop()
        if not node or node in seen:
            continue
        seen.add(node)
        out.append(node - node_off)
        stack.extend(x for x in (kernel.u64(node + right), kernel.u64(node + left)) if x)
    return out


def check_procnet(kernel: Kernel) -> Iterator[st.Finding]:
    """seq_operations (and single_show) behind every /proc/net entry of every net namespace."""
    check = "procnet_seq_ops"
    if not kernel.has("net_namespace_list") or not kernel.has_member("net", "proc_net"):
        return
    seq_proc_ops = {kernel.sym(s) for s in ("proc_net_seq_ops", "proc_seq_ops")} - {None}
    single_proc_ops = {kernel.sym(s) for s in ("proc_net_single_ops", "proc_single_ops")} - {None}
    union0 = kernel.off("proc_dir_entry", "proc_ops")  # anonymous unions are flattened by the ISF
    union1 = kernel.off("proc_dir_entry", "seq_ops")
    name_off = kernel.off("proc_dir_entry", "name")
    done: Set[Tuple[str, int]] = set()
    for node in kernel.list_entries(kernel.sym("net_namespace_list"), 4096):
        net = node - kernel.off("net", "list")
        root = kernel.u64(net + kernel.off("net", "proc_net"))
        if not root:
            continue
        queue = [(root, "/proc/net")]
        while queue:
            pde, path = queue.pop()
            for child in _pde_children(kernel, pde):
                name = kernel.cstring(kernel.u64(child + name_off) or 0, 64) or "?"
                child_path = f"{path}/{name}"
                proc_ops = kernel.u64(child + union0)
                target = kernel.u64(child + union1)
                if kernel.u64(child + kernel.off("proc_dir_entry", "subdir")) and child_path.count("/") < 6:
                    queue.append((child, child_path))
                if not target:
                    continue
                if proc_ops in seq_proc_ops and ("seq", target) not in done:
                    done.add(("seq", target))
                    yield from _ops_slots(kernel, check, target, "seq_operations", f"{child_path} seq_ops")
                elif proc_ops in single_proc_ops and ("single", target) not in done:
                    done.add(("single", target))
                    yield _code_finding(kernel, check, f"{child_path} single_show", target)


def check_ftrace_kprobes(kernel: Kernel) -> Iterator[st.Finding]:
    """ftrace ops and kprobes: "not compiled in" from the image's config, else walk them."""
    for check, option, symbol in (("ftrace", "CONFIG_FUNCTION_TRACER", "ftrace_ops_list"),
                                  ("kprobes", "CONFIG_KPROBES", "kprobe_table")):
        enabled = kernel.config_enabled(option)
        if enabled is False:
            yield st.Finding(check, option, None, "-", st.INFO, "not compiled in (kernel config in the image)")
            continue
        if not kernel.has(symbol):
            yield st.Finding(check, option, None, "-", st.INFO, f"not compiled in ({symbol} absent)")
            continue
        if check == "ftrace":
            yield from _walk_ftrace(kernel)
        else:
            yield from _walk_kprobes(kernel)


def _walk_ftrace(kernel: Kernel) -> Iterator[st.Finding]:
    if not kernel.has_type("ftrace_ops"):
        yield st.Finding("ftrace", "ftrace_ops_list", None, "-", st.INFO, "ftrace_ops type absent from the ISF")
        return
    end = kernel.sym("ftrace_list_end")
    ops = kernel.u64(kernel.sym("ftrace_ops_list"))
    seen = set()
    while ops and ops != end and ops not in seen and len(seen) < 4096:
        seen.add(ops)
        fn = kernel.u64(ops + kernel.off("ftrace_ops", "func"))
        if fn:
            yield _code_finding(kernel, "ftrace", f"ftrace_ops {len(seen) - 1}", fn)
        ops = kernel.u64(ops + kernel.off("ftrace_ops", "next"))


def _walk_kprobes(kernel: Kernel) -> Iterator[st.Finding]:
    table = kernel.sym("kprobe_table")
    count = kernel.module.get_symbol("kprobe_table").type.vol.get("count", 64) or 64
    hlist = kernel.off("kprobe", "hlist")
    for i, first in enumerate(kernel.u64s(table, count) or ()):
        node, seen = first, set()
        while node and node not in seen and len(seen) < 4096:
            seen.add(node)
            kp = node - hlist
            for member in ("pre_handler", "post_handler"):
                fn = kernel.u64(kp + kernel.off("kprobe", member))
                if fn:
                    yield _code_finding(kernel, "kprobes", f"kprobe_table[{i}] {member}", fn)
            node = kernel.u64(node)


# ====================================================================== eBPF
def _enum_name(kernel: Kernel, enum: str, value: int) -> str:
    try:
        choices = kernel.module.get_enumeration(enum).choices
    except exceptions.SymbolError:
        return str(value)
    for name, v in choices.items():
        if v == value and not name.startswith("__"):
            return name
    return str(value)


def _idr_entries(kernel: Kernel, symbol: str) -> List[int]:
    if not kernel.has(symbol):
        return []
    try:
        return [int(x) for x in kernel.module.object_from_symbol(symbol).get_entries()]
    except exceptions.InvalidAddressException:
        return []


def fd_owners(kernel: Kernel) -> Dict[Tuple[str, int], List[Tuple[int, str, int]]]:
    """{(kind, private_data): [(pid, comm, fd)]} for bpf prog/map/link and perf event files."""
    fops = {}
    for kind, symbol in (("prog", "bpf_prog_fops"), ("map", "bpf_map_fops"), ("link", "bpf_link_fops"),
                         ("perf", "perf_fops")):
        address = kernel.sym(symbol)
        if address is not None:
            fops[address] = kind
    owners: Dict[Tuple[str, int], List[Tuple[int, str, int]]] = {}
    f_op, private = kernel.off("file", "f_op"), kernel.off("file", "private_data")
    for task in kernel.tasks(include_threads=False):
        try:
            files = int(task.files)
            pid = int(task.pid)
            comm = utility.array_to_string(task.comm)
        except exceptions.InvalidAddressException:
            continue
        if not files:
            continue
        fdt = kernel.u64(files + kernel.off("files_struct", "fdt"))
        if not fdt:
            continue
        max_fds = kernel.u32(fdt + kernel.off("fdtable", "max_fds")) or 0
        fd_array = kernel.u64(fdt + kernel.off("fdtable", "fd"))
        if not fd_array or not 0 < max_fds <= 1 << 20:
            continue
        files_list = kernel.u64s(fd_array, max_fds)
        if files_list is None:
            continue
        for fd, filp in enumerate(files_list):
            if not filp:
                continue
            kind = fops.get(kernel.u64(filp + f_op))
            if kind:
                data = kernel.u64(filp + private)
                if data:
                    owners.setdefault((kind, data), []).append((pid, comm, fd))
    return owners


def bpf_objects(kernel: Kernel) -> Iterator[Dict]:
    """Programs, maps, links and perf events carrying a program, with owners and status."""
    owners = fd_owners(kernel)

    def owner_text(kind: str, address: int) -> str:
        found = owners.get((kind, address), [])
        return ";".join(sorted({f"{pid}:{comm}" for pid, comm, _ in found})) or "-"

    programs = {}
    aux_off = kernel.off("bpf_prog", "aux")
    for prog in _idr_entries(kernel, "prog_idr"):
        aux = kernel.u64(prog + aux_off)
        if not aux:
            continue
        name = (kernel.read(aux + kernel.off("bpf_prog_aux", "name"), 16) or b"").split(b"\0", 1)[0].decode("ascii", "replace")
        ptype = _enum_name(kernel, "bpf_prog_type", kernel.u32(prog + kernel.off("bpf_prog", "type")) or 0)
        atype_value = kernel.u32(prog + kernel.off("bpf_prog", "expected_attach_type")) or 0
        # 0 is both BPF_CGROUP_INET_INGRESS and "not given at load time": report it as unknown
        atype = _enum_name(kernel, "bpf_attach_type", atype_value) if atype_value else "-"
        attach_fn = kernel.cstring(kernel.u64(aux + kernel.off("bpf_prog_aux", "attach_func_name")) or 0, 128)
        tag = (kernel.read(prog + kernel.off("bpf_prog", "tag"), 8) or b"").hex()
        status, rule, reason = st.bpf_program_status(name, ptype)
        programs[prog] = {"name": name, "type": ptype, "status": status, "rule": rule, "reason": reason}
        yield {
            "kind": "program", "id": kernel.u32(aux + kernel.off("bpf_prog_aux", "id")) or 0, "address": prog,
            "name": name, "type": ptype, "attach": attach_fn or atype, "tag": tag,
            "code": kernel.u64(prog + kernel.off("bpf_prog", "bpf_func")) or 0,
            "owners": owner_text("prog", prog), "rule": rule, "status": status, "reason": reason,
        }
    for bmap in _idr_entries(kernel, "map_idr"):
        name = (kernel.read(bmap + kernel.off("bpf_map", "name"), 16) or b"").split(b"\0", 1)[0].decode("ascii", "replace")
        mtype = _enum_name(kernel, "bpf_map_type", kernel.u32(bmap + kernel.off("bpf_map", "map_type")) or 0)
        yield {
            "kind": "map", "id": kernel.u32(bmap + kernel.off("bpf_map", "id")) or 0, "address": bmap,
            "name": name, "type": mtype, "attach": "-", "tag": "-", "code": 0,
            "owners": owner_text("map", bmap), "rule": "-", "status": st.OK, "reason": "listed",
        }
    for link in _idr_entries(kernel, "link_idr"):
        prog = kernel.u64(link + kernel.off("bpf_link", "prog")) or 0
        ltype = _enum_name(kernel, "bpf_link_type", kernel.u32(link + kernel.off("bpf_link", "type")) or 0)
        yield {
            "kind": "link", "id": kernel.u32(link + kernel.off("bpf_link", "id")) or 0, "address": link,
            "name": programs.get(prog, {}).get("name", "-"), "type": ltype, "attach": "-", "tag": "-", "code": 0,
            "owners": owner_text("link", link), "rule": "-", "status": st.OK, "reason": "listed",
        }
    # perf events: from every task's owner list, and from perf fds
    events: Dict[int, Set[str]] = {}
    owner_entry = kernel.off("perf_event", "owner_entry")
    for task in kernel.tasks(include_threads=True):
        try:
            head = task.perf_event_list.vol.offset
            label = f"{int(task.tgid)}:{utility.array_to_string(task.comm)}"
        except exceptions.InvalidAddressException:
            continue
        for node in kernel.list_entries(head, 4096):
            events.setdefault(node - owner_entry, set()).add(label)
    for (kind, event), found in owners.items():
        if kind == "perf":
            events.setdefault(event, set()).update(f"{pid}:{comm}" for pid, comm, _ in found)
    for event, labels in sorted(events.items()):
        prog = kernel.u64(event + kernel.off("perf_event", "prog")) or 0
        pmu = kernel.u64(event + kernel.off("perf_event", "pmu"))
        pmu_name = kernel.cstring(kernel.u64(pmu + kernel.off("pmu", "name")) or 0, 64) if pmu else None
        if prog:
            info = programs.get(prog)
            if info is None:
                aux = kernel.u64(prog + aux_off) or 0
                name = (kernel.read(aux + kernel.off("bpf_prog_aux", "name"), 16) or b"").split(b"\0", 1)[0].decode("ascii", "replace") if aux else ""
                ptype = _enum_name(kernel, "bpf_prog_type", kernel.u32(prog + kernel.off("bpf_prog", "type")) or 0)
                status, rule, reason = st.bpf_program_status(name, ptype)
                info = {"name": name, "type": ptype, "status": status, "rule": rule, "reason": reason + " (program not in prog_idr)"}
            status, rule, reason = info["status"], info["rule"], f"carries program {info['name']}: {info['reason']}"
        else:
            status, rule, reason, info = st.OK, "-", "no program", {"name": "-", "type": "-"}
        yield {
            "kind": "perf_event", "id": 0, "address": event, "name": info["name"], "type": pmu_name or "?",
            "attach": "-", "tag": "-", "code": prog, "owners": ";".join(sorted(labels)) or "-",
            "rule": rule, "status": status, "reason": reason,
        }


def check_bpf(kernel: Kernel) -> Iterator[st.Finding]:
    for obj in bpf_objects(kernel):
        item = f"{obj['kind']} {obj['name']}" + (f" id {obj['id']}" if obj["id"] else "") + f" ({obj['type']})"
        if obj["owners"] != "-":
            item += f" owners {obj['owners']}"
        reason = obj["reason"] if obj["rule"] == "-" else f"{obj['rule']}: {obj['reason']}"
        yield st.Finding("bpf", item, obj["address"], obj["attach"], obj["status"], reason)


# ====================================================================== kernel stacks
def unwind_task(kernel: Kernel, task, thread_size: int) -> Tuple[bool, Optional[st.Unwind]]:
    """(running at capture, unwind result or None) for one task."""
    running = bool(int(task.on_cpu)) if task.has_member("on_cpu") else False
    stack = int(task.stack)
    if not stack:
        return running, None
    data = kernel.read(stack, thread_size)
    if data is None:
        return running, None
    ctx = task.thread.cpu_context
    regs = stack + thread_size - kernel.size("pt_regs")
    final_fp = regs + kernel.off("pt_regs", "stackframe")

    def read_record(fp: int) -> Optional[Tuple[int, int]]:
        o = fp - stack
        if 0 <= o <= thread_size - 16:
            return struct.unpack_from("<QQ", data, o)
        return None

    return running, st.unwind(read_record, int(ctx.fp), int(ctx.pc), (stack, stack + thread_size), final_fp, kernel.va_bits)


def stack_findings(kernel: Kernel, with_frames: bool = False) -> Iterator[Tuple[object, st.Finding, Optional[st.Unwind]]]:
    thread_size = (kernel.constants or {}).get("thread_size", 16384)
    for task in kernel.tasks(include_threads=True):
        try:
            pid, tid = int(task.tgid), int(task.pid)
            comm = utility.array_to_string(task.comm)
            running, unwound = unwind_task(kernel, task, thread_size)
        except exceptions.InvalidAddressException:
            continue
        status, reason = st.stack_status(unwound, running, kernel.known)
        top = "-"
        if unwound is not None and unwound.frames:
            near = [kernel.describe(a) for a in unwound.frames[:3]] if with_frames or status != st.OK else []
            top = " < ".join(near) if near else "-"
        yield task, st.Finding("kernel_stacks", f"{pid}/{tid} {comm}", None, top, status, reason), unwound


# ====================================================================== all checks
CHECKS: Tuple[Tuple[str, Callable[[Kernel], Iterator[st.Finding]]], ...] = (
    ("netfilter", check_netfilter),
    ("tracepoints", check_tracepoints),
    ("keyboard_notifiers", check_keyboard_notifiers),
    ("tty", check_tty),
    ("procnet_seq_ops", check_procnet),
    ("ftrace_kprobes", check_ftrace_kprobes),
)
