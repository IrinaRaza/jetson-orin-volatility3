"""Status rules of the integrity checks (pure Python; no Volatility objects).

Every examined item gets one status:

* ``OK`` - consistent with an unmodified kernel;
* ``INFO`` - notable but explained (allow-listed, a stale record, a check that cannot apply);
* ``ALERT`` - needs an analyst.

"Known code" is kernel text ``[_stext, _etext)``, the core text (``MOD_TEXT``) of a module seen in
the module list, and a BPF JIT image or trampoline registered in ``bpf_kallsyms``.  The rules
below are the ones fixed in the validation plan before any run (``docs/validation.md``, section 3).
"""

import bisect
import collections
import dataclasses
import string
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

OK, INFO, ALERT = "OK", "INFO", "ALERT"
STATUSES = (OK, INFO, ALERT)
SEVERITY = {OK: 0, INFO: 1, ALERT: 2}

# --------------------------------------------------------------------------- kernel constants
#: Constants that the ISF does not carry, keyed by kernel version (major.minor).  Source: the
#: kernel tree of that version.  ``nr_syscalls``: ``__NR_syscalls`` (include/uapi/asm-generic/
#: unistd.h); ``nr_compat_syscalls``: ``__NR_compat_syscalls`` (arch/arm64/include/asm/unistd.h);
#: ``thread_size``: arm64 ``THREAD_SIZE`` for a 4 KiB granule without KASAN (MIN_THREAD_SHIFT 14).
KERNEL_CONSTANTS = {
    "6.8": {"nr_syscalls": 462, "nr_compat_syscalls": 462, "thread_size": 16384},
    # 5.15 (Jetson Linux R36): __NR_syscalls 449 (last: process_mrelease 448); arm64 __NR_compat_syscalls 449;
    # THREAD_SIZE 16 KiB (the R36 ISF: init_stack = 2048 x 8 bytes).
    "5.15": {"nr_syscalls": 449, "nr_compat_syscalls": 449, "thread_size": 16384},
}


def kernel_constants(release: str) -> Optional[Dict[str, int]]:
    """Constants for a kernel release string such as ``6.8.12-1021-tegra`` (None if unknown)."""
    parts = release.split(".")
    if len(parts) < 2:
        return None
    minor = "".join(c for c in parts[1] if c.isdigit())
    return KERNEL_CONSTANTS.get(f"{parts[0]}.{minor}")


# --------------------------------------------------------------------------- findings
@dataclasses.dataclass(frozen=True)
class Finding:
    """One examined item of one check."""

    check: str
    item: str
    address: Optional[int]
    location: str
    status: str
    reason: str


def worst(statuses: Iterable[str]) -> str:
    result = OK
    for status in statuses:
        if SEVERITY[status] > SEVERITY[result]:
            result = status
    return result


def count(findings: Iterable[Finding]) -> Dict[str, collections.Counter]:
    """{check: Counter(status)} in first-seen check order."""
    out: Dict[str, collections.Counter] = {}
    for f in findings:
        out.setdefault(f.check, collections.Counter())[f.status] += 1
    return out


# --------------------------------------------------------------------------- known code
@dataclasses.dataclass(frozen=True)
class Region:
    start: int
    end: int
    kind: str  # "kernel", "module", "bpf"
    name: str


class KnownCode:
    """Kernel text, listed-module core text and registered BPF images; address classification."""

    def __init__(
        self,
        kernel_text: Tuple[int, int],
        modules: Iterable[Tuple[int, int, str]] = (),
        bpf: Iterable[Tuple[int, int, str]] = (),
    ) -> None:
        self.kernel = Region(kernel_text[0], kernel_text[1], "kernel", "kernel")
        regions = [Region(s, e, "module", n) for s, e, n in modules if e > s]
        regions += [Region(s, e, "bpf", n) for s, e, n in bpf if e > s]
        self._regions = sorted(regions, key=lambda r: (r.start, r.end))
        self._starts = [r.start for r in self._regions]

    @property
    def regions(self) -> List[Region]:
        return [self.kernel] + list(self._regions)

    def classify(self, address: int) -> Optional[Region]:
        if self.kernel.start <= address < self.kernel.end:
            return self.kernel
        index = bisect.bisect_right(self._starts, address) - 1
        # regions can nest (a BPF image is never inside a module, but be safe): look back a little
        for i in range(index, max(index - 4, -1), -1):
            region = self._regions[i]
            if region.start <= address < region.end:
                return region
        return None

    def is_known(self, address: int) -> bool:
        return self.classify(address) is not None


def strip_pac(address: int, va_bits: int = 48) -> int:
    """Remove a pointer-authentication code from a return address.

    Kernel addresses (bit 55 set) get bits [63, va_bits] set, as the kernel's
    ``ptrauth_strip_kernel_insn_pac`` does; user addresses get them cleared.
    """
    mask = ((1 << 64) - 1) ^ ((1 << va_bits) - 1)
    if address & (1 << 55):
        return (address | mask) & ((1 << 64) - 1)
    return address & ~mask & ((1 << 64) - 1)


# --------------------------------------------------------------------------- system calls
NATIVE_PREFIXES = ("__arm64_sys_",)
COMPAT_PREFIXES = ("__arm64_compat_sys_", "__arm64_sys_")
NI_SYSCALL = "__arm64_sys_ni_syscall"


@dataclasses.dataclass(frozen=True)
class SyscallVerdict:
    status: str
    location: str
    symbol: str
    reason: str


def classify_syscall(
    handler: int,
    known: KnownCode,
    symbols_at: Callable[[int], Sequence[str]],
    prefixes: Sequence[str],
) -> SyscallVerdict:
    """Status of one syscall-table entry (plan section 2, rows "native/compat syscalls")."""
    region = known.classify(handler)
    if region is None:
        return SyscallVerdict(ALERT, "unknown", "-", "outside kernel text")
    if region.kind == "module":
        return SyscallVerdict(ALERT, f"module {region.name}", "-", f"in module text ({region.name})")
    if region.kind == "bpf":
        return SyscallVerdict(ALERT, f"bpf {region.name}", "-", f"in BPF image ({region.name})")
    names = list(symbols_at(handler))
    if not names:
        return SyscallVerdict(ALERT, "kernel", "-", "not the start of a symbol")
    if NI_SYSCALL in names:
        return SyscallVerdict(INFO, "kernel", NI_SYSCALL, "not implemented (ni_syscall)")
    for name in names:
        if name.startswith(tuple(prefixes)):
            return SyscallVerdict(OK, "kernel", name, "")
    return SyscallVerdict(ALERT, "kernel", names[0], f"unexpected symbol name ({names[0]})")


def table_size_check(table_address: int, entries: int, next_symbol_address: Optional[int], pointer_size: int = 8) -> bool:
    """True when the next ISF symbol after the table leaves room for ``entries`` pointers."""
    if next_symbol_address is None:
        return False
    return next_symbol_address - table_address >= entries * pointer_size


# --------------------------------------------------------------------------- modules
MODULE_STATES = {0: "LIVE", 1: "COMING", 2: "GOING", 3: "UNFORMED"}
MOD_MEM_NAMES = ("MOD_TEXT", "MOD_DATA", "MOD_RODATA", "MOD_RO_AFTER_INIT", "MOD_INIT_TEXT", "MOD_INIT_DATA", "MOD_INIT_RODATA")
MODULE_MAX_MEM_SIZE = 64 << 20  # per memory type; the largest Jetson module (nvgpu) is far below
MODULE_MIN_CORE_SIZE = 4096
VIEWS = ("list", "sysfs", "mod_tree", "scan")
_PRINTABLE = set(string.ascii_letters + string.digits + "_-.")


@dataclasses.dataclass
class ModuleRecord:
    """A ``struct module`` seen in one or more views."""

    address: int
    raw_name: bytes
    state: int
    mem: List[Tuple[int, int]]  # (base, size) per mod_mem_type
    self_ref: Optional[int]  # mkobj.mod
    views: Set[str] = dataclasses.field(default_factory=set)

    @property
    def name(self) -> str:
        raw = self.raw_name.split(b"\0", 1)[0]
        return raw.decode("ascii", "replace")

    @property
    def text(self) -> Tuple[int, int]:
        base, size = self.mem[0] if self.mem else (0, 0)
        return base, base + size


def module_sanity_failures(record: ModuleRecord, windows: Sequence[Tuple[int, int]]) -> List[str]:
    """Reasons why a record does not look like a loaded module (empty list: plausible)."""
    failures = []
    raw = record.raw_name
    if b"\0" not in raw:
        failures.append("name not terminated")
    name = raw.split(b"\0", 1)[0]
    if not name:
        failures.append("empty name")
    elif not all(chr(c) in _PRINTABLE for c in name):
        failures.append("unprintable name")
    if record.state not in MODULE_STATES:
        failures.append(f"invalid state {record.state}")
    if record.self_ref is not None and record.self_ref != record.address:
        failures.append("mkobj.mod does not point back")
    if not record.mem:
        failures.append("no memory layout")
        return failures
    text_size = record.mem[0][1]
    core = sum(size for _, size in record.mem[:4])
    if not 0 < text_size <= MODULE_MAX_MEM_SIZE:
        failures.append("implausible text size")
    if core < MODULE_MIN_CORE_SIZE or any(size > MODULE_MAX_MEM_SIZE for _, size in record.mem):
        failures.append("implausible sizes")
    for (base, size), mem_name in zip(record.mem, MOD_MEM_NAMES):
        if size and not any(lo <= base and base + size <= hi for lo, hi in windows):
            failures.append(f"{mem_name} outside the module window")
            break
    return failures


def module_status(record: ModuleRecord, failures: Sequence[str]) -> Tuple[str, str]:
    """(status, reason) of a module record from its views and sanity failures (plan section 2)."""
    views = record.views
    seen = ", ".join(v for v in VIEWS if v in views)
    if "list" in views:
        state = MODULE_STATES.get(record.state, str(record.state))
        if state != "LIVE":
            return INFO, f"in list, state {state}"
        missing = [v for v in ("sysfs", "mod_tree") if v not in views]
        if missing:
            return ALERT, f"LIVE module in list but missing from {', '.join(missing)}"
        if failures:
            return INFO, "in all views; " + "; ".join(failures)
        return OK, ""
    if not failures:
        return ALERT, f"possibly hidden: in {seen}; not in list"
    if views <= {"scan"}:
        return INFO, "stale/freed record: " + "; ".join(failures)
    return ALERT, f"not in list; in {seen}; " + "; ".join(failures)


# --------------------------------------------------------------------------- eBPF
BENIGN, ACQUISITION_ARTEFACT = "BENIGN", "ACQUISITION_ARTEFACT"


@dataclasses.dataclass(frozen=True)
class BpfRule:
    category: str
    name: str
    types: Tuple[str, ...]
    note: str


#: Allow-list fixed in the validation plan (section 2).  Matching is on the program name
#: (``bpf_prog_aux.name``) and type; the rule is reported with every matching item.
BPF_ALLOW_LIST = (
    BpfRule(BENIGN, "sd_devices", ("BPF_PROG_TYPE_CGROUP_DEVICE",), "systemd device cgroup program"),
    BpfRule(BENIGN, "sd_fw_egress", ("BPF_PROG_TYPE_CGROUP_SKB",), "systemd firewall program"),
    BpfRule(BENIGN, "sd_fw_ingress", ("BPF_PROG_TYPE_CGROUP_SKB",), "systemd firewall program"),
    BpfRule(
        ACQUISITION_ARTEFACT, "read_kernel_mem", ("BPF_PROG_TYPE_KPROBE", "BPF_PROG_TYPE_XDP"),
        "acquisition artefact (LEMON memory acquisition tool)",
    ),
)


def bpf_rule(name: Optional[str], prog_type: Optional[str]) -> Optional[BpfRule]:
    for rule in BPF_ALLOW_LIST:
        if name == rule.name and prog_type in rule.types:
            return rule
    return None


def bpf_program_status(name: Optional[str], prog_type: Optional[str]) -> Tuple[str, str, str]:
    """(status, rule category or '-', reason) of an eBPF program."""
    rule = bpf_rule(name, prog_type)
    if rule is None:
        return ALERT, "-", "matches no allow-list rule"
    return INFO, rule.category, rule.note


# --------------------------------------------------------------------------- frame chains
@dataclasses.dataclass
class Unwind:
    frames: List[int]  # return addresses, PAC-stripped; frames[0] is cpu_context.pc
    consistent: bool
    reason: str


def unwind(
    read_record: Callable[[int], Optional[Tuple[int, int]]],
    fp: int,
    pc: int,
    stack: Tuple[int, int],
    final_fp: int,
    va_bits: int = 48,
    max_frames: int = 128,
) -> Unwind:
    """Walk an arm64 frame-record chain ([fp] = caller fp, [fp + 8] = return address).

    The chain is *consistent* when every frame pointer lies inside the task stack, is 8-byte
    aligned, strictly increases, and the chain ends exactly at the task's final frame record
    (``task_pt_regs(task)->stackframe``).  Anything else is reported as inconsistent.
    """
    lo, hi = stack
    frames = [strip_pac(pc, va_bits)]
    previous = None
    while True:
        if fp == final_fp:
            return Unwind(frames, True, "")
        if fp == 0:
            return Unwind(frames, False, "chain ends before the final frame record")
        if not lo <= fp <= hi - 16:
            return Unwind(frames, False, "frame pointer outside the task stack")
        if fp & 7:
            return Unwind(frames, False, "misaligned frame pointer")
        if previous is not None and fp <= previous:
            return Unwind(frames, False, "frame pointers not increasing")
        if len(frames) >= max_frames:
            return Unwind(frames, False, "too many frames")
        record = read_record(fp)
        if record is None:
            return Unwind(frames, False, "frame record unreadable")
        previous = fp
        fp, lr = record
        frames.append(strip_pac(lr, va_bits))


def stack_status(unwound: Optional[Unwind], running: bool, known: KnownCode) -> Tuple[str, str]:
    """(status, reason) of one task's kernel stack (plan section 2, row "kernel stacks")."""
    if running:
        return INFO, "on a CPU at capture"
    if unwound is None:
        return INFO, "stack not readable"
    if not unwound.consistent:
        return INFO, f"chain inconsistent: {unwound.reason}"
    for index, address in enumerate(unwound.frames):
        if not known.is_known(address):
            return ALERT, f"frame {index}: return address outside known code"
    return OK, ""
