"""Pure-Python rules shared by the Jetson plugins and the validation harness.

This module has no Volatility imports so that the classification rules can be unit-tested
and reused by a validation harness without symbols or memory images.

What is fixed here (platform and kernel facts):

* Linux 6.8 ``include/linux/mm.h`` vm_flags values and ``fs/proc/task_mmu.c`` smaps mnemonics.
* dma-buf VMAs (``/dmabuf:`` in /proc/<pid>/maps) and the NVIDIA device mappings (nvgpu, nvhost,
  nvmap) of the L4T kernel.
* ``/proc/<pid>/pagemap`` skips ``VM_PFNMAP`` VMAs, so pages in such VMAs are invisible to a
  pagemap-based ground truth, while a page-table walk of a memory image can still see them.

What is configurable (workload facts), through a rule set loaded from TOML
(:func:`build_ruleset`; built-in presets in ``presets/``):

* the size from which a dma-buf VMA counts as a pinned CUDA host buffer (default 16 MiB),
* file-match patterns that mark a file mapping as the workload's own data (kind ``FILE_MATCH``,
  owner class ``TARGET_FILE_MATCH``), e.g. model files,
* process role rules (comm / exe / cmdline / mount namespace / ancestor); they are parsed and
  validated with the rule set, and no plugin of this release reads them.

The owner-class rule (:func:`owner_class`) is the VMA -> class rule of the page-attribution study,
generalised: with the ``ai-inference`` preset it is identical to the study's frozen rule, so plugin
output can be compared with that study's pagemap ground truth class by class.

No marker, prompt, response or other restricted value is ever handled here; the text-pattern
helpers at the end of this module only hash a pattern (:func:`pattern_tag`), never echo it, and no
plugin of this release calls them.
"""

import dataclasses
import fnmatch
import functools
import hashlib
import pathlib
import re
import tomllib
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

PAGE_SHIFT = 12  # 4 KiB pages (Jetson L4T arm64 kernel)
PAGE_SIZE = 1 << PAGE_SHIFT

#: default pinned-buffer threshold: dma-buf VMAs >= 16 MiB are CUDA host (cudaMallocHost) buffers
#: (finding of the page-attribution study; overridable as ``thresholds.cuda_host_min_bytes``)
DEFAULT_CUDA_HOST_MIN_BYTES = 16 << 20

# --------------------------------------------------------------------------- vm_flags (Linux 6.8)
VM_READ = 0x00000001
VM_WRITE = 0x00000002
VM_EXEC = 0x00000004
VM_SHARED = 0x00000008
VM_MAYREAD = 0x00000010
VM_MAYWRITE = 0x00000020
VM_MAYEXEC = 0x00000040
VM_MAYSHARE = 0x00000080
VM_GROWSDOWN = 0x00000100
VM_UFFD_MISSING = 0x00000200
VM_PFNMAP = 0x00000400
VM_UFFD_WP = 0x00001000
VM_LOCKED = 0x00002000
VM_IO = 0x00004000
VM_SEQ_READ = 0x00008000
VM_RAND_READ = 0x00010000
VM_DONTCOPY = 0x00020000
VM_DONTEXPAND = 0x00040000
VM_LOCKONFAULT = 0x00080000
VM_ACCOUNT = 0x00100000
VM_NORESERVE = 0x00200000
VM_HUGETLB = 0x00400000
VM_SYNC = 0x00800000
VM_ARCH_1 = 0x01000000
VM_WIPEONFORK = 0x02000000
VM_DONTDUMP = 0x04000000
VM_SOFTDIRTY = 0x08000000
VM_MIXEDMAP = 0x10000000
VM_HUGEPAGE = 0x20000000
VM_NOHUGEPAGE = 0x40000000
VM_MERGEABLE = 0x80000000

# smaps "VmFlags" mnemonics, in fs/proc/task_mmu.c order (arch bits omitted)
VM_FLAG_MNEMONICS: Sequence[Tuple[int, str]] = (
    (VM_READ, "rd"),
    (VM_WRITE, "wr"),
    (VM_EXEC, "ex"),
    (VM_SHARED, "sh"),
    (VM_MAYREAD, "mr"),
    (VM_MAYWRITE, "mw"),
    (VM_MAYEXEC, "me"),
    (VM_MAYSHARE, "ms"),
    (VM_GROWSDOWN, "gd"),
    (VM_PFNMAP, "pf"),
    (VM_LOCKED, "lo"),
    (VM_IO, "io"),
    (VM_SEQ_READ, "sr"),
    (VM_RAND_READ, "rr"),
    (VM_DONTCOPY, "dc"),
    (VM_DONTEXPAND, "de"),
    (VM_LOCKONFAULT, "lf"),
    (VM_ACCOUNT, "ac"),
    (VM_NORESERVE, "nr"),
    (VM_HUGETLB, "ht"),
    (VM_SYNC, "sf"),
    (VM_ARCH_1, "ar"),
    (VM_WIPEONFORK, "wf"),
    (VM_DONTDUMP, "dd"),
    (VM_SOFTDIRTY, "sd"),
    (VM_MIXEDMAP, "mm"),
    (VM_HUGEPAGE, "hg"),
    (VM_NOHUGEPAGE, "nh"),
    (VM_MERGEABLE, "mg"),
    (VM_UFFD_MISSING, "um"),
    (VM_UFFD_WP, "uw"),
)


def vm_flags_mnemonics(flags: int) -> str:
    """smaps-style VmFlags string, e.g. ``"rd wr mr mw me ac"``."""
    return " ".join(name for bit, name in VM_FLAG_MNEMONICS if flags & bit)


def maps_perms(flags: int) -> str:
    """/proc/<pid>/maps permission column (``show_map_vma``: 's' follows VM_MAYSHARE)."""
    return (
        ("r" if flags & VM_READ else "-")
        + ("w" if flags & VM_WRITE else "-")
        + ("x" if flags & VM_EXEC else "-")
        + ("s" if flags & VM_MAYSHARE else "p")
    )


def pagemap_visible(flags: int) -> bool:
    """False when /proc/<pid>/pagemap reports nothing for the VMA.

    ``pagemap_read`` walks with ``walk_page_range``; ``walk_page_test`` skips ``VM_PFNMAP`` VMAs
    (they are reported as holes), so a pagemap-based ground truth never contains their PFNs.
    """
    return not (flags & VM_PFNMAP)


# --------------------------------------------------------------------------- rule sets
PRESET_DIR = pathlib.Path(__file__).resolve().with_name("presets")
DEFAULT_PRESET = "generic"
SCHEMA_VERSION = 1
FILE_MATCH_TYPES = ("suffix", "prefix", "glob", "regex")
ROLE_CONDITIONS = ("comm", "comm_prefix", "exe", "cmdline", "mount_ns", "ancestor_comm")
_TOP_KEYS = {"schema", "name", "description", "extends", "mode", "thresholds", "file_match", "role"}
_THRESHOLD_KEYS = {"cuda_host_min_bytes"}
_ROLE_NAME = re.compile(r"^[A-Z][A-Z0-9_]*$")


class RulesError(ValueError):
    """A rules file or preset is invalid (unknown key, wrong type, bad pattern, unknown preset)."""


@dataclasses.dataclass(frozen=True)
class FileMatch:
    """One file-match pattern, tested against the VMA path as /proc/<pid>/maps prints it."""

    type: str  # one of FILE_MATCH_TYPES
    value: str

    def matches(self, path: str) -> bool:
        if self.type == "suffix":
            return path.endswith(self.value)
        if self.type == "prefix":
            return path.startswith(self.value)
        if self.type == "glob":
            return fnmatch.fnmatchcase(path, self.value)
        return _regex(self.value).search(path) is not None


@functools.lru_cache(maxsize=256)
def _regex(pattern: str):
    return re.compile(pattern)


@dataclasses.dataclass(frozen=True)
class RoleRule:
    """``role`` applies when every condition given matches (conditions left empty are ignored).

    * ``comm`` (exact) and ``comm_prefix`` together form one condition: either may match.  comm is
      the kernel's 15-character task name (``TASK_COMM_LEN`` - 1), so long names are truncated.
    * ``exe``: fnmatch globs on the executable path (``mm->exe_file``); any may match.
    * ``cmdline``: substrings of the raw argv bytes (NUL-separated); any may match.  argv is read
      only to test this condition and is never printed.
    * ``mount_ns``: ``"host"`` or ``"foreign"`` relative to PID 1's mount namespace.
    * ``ancestor_comm``: comm of any ancestor (parent, grandparent, ...) by exact name.
    """

    role: str
    comm: Tuple[str, ...] = ()
    comm_prefix: Tuple[str, ...] = ()
    exe: Tuple[str, ...] = ()
    cmdline: Tuple[bytes, ...] = ()
    mount_ns: Optional[str] = None
    ancestor_comm: Tuple[str, ...] = ()

    def comm_matches(self, comm: str) -> bool:
        if not (self.comm or self.comm_prefix):
            return True
        return comm in self.comm or any(comm.startswith(p) for p in self.comm_prefix)

    def matches(
        self,
        comm: str,
        argv: bytes = b"",
        mount_ns: Optional[str] = None,
        exe: Optional[str] = None,
        ancestors: Sequence[str] = (),
    ) -> bool:
        if not self.comm_matches(comm):
            return False
        if self.exe and not (exe and any(fnmatch.fnmatchcase(exe, g) for g in self.exe)):
            return False
        if self.cmdline and not any(h in argv for h in self.cmdline):
            return False
        if self.mount_ns is not None and mount_ns != self.mount_ns:
            return False
        if self.ancestor_comm and not any(a in self.ancestor_comm for a in ancestors):
            return False
        return True


@dataclasses.dataclass(frozen=True)
class RuleSet:
    """The configurable part of the classification (see the presets for the TOML schema)."""

    name: str = DEFAULT_PRESET
    cuda_host_min_bytes: int = DEFAULT_CUDA_HOST_MIN_BYTES
    file_match: Tuple[FileMatch, ...] = ()
    roles: Tuple[RoleRule, ...] = ()
    description: str = ""

    def is_file_match(self, path: str) -> bool:
        """True for a file path that matches a pattern.

        Empty paths (anonymous memory) and bracketed kernel names (``[heap]``, ``[anon:...]``,
        ``[vdso]``, ...) are never file matches, whatever the pattern.
        """
        if not self.file_match or not path or path.startswith("["):
            return False
        return any(m.matches(path) for m in self.file_match)

    def needs_cmdline(self, comm: str) -> bool:
        """Whether a role rule could need argv for this comm (argv is read only then)."""
        return any(r.cmdline and r.comm_matches(comm) for r in self.roles)

    def needs_exe(self, comm: str) -> bool:
        return any(r.exe and r.comm_matches(comm) for r in self.roles)

    @property
    def needs_ancestors(self) -> bool:
        return any(r.ancestor_comm for r in self.roles)

    def role_for(
        self,
        comm: str,
        argv: bytes = b"",
        mount_ns: Optional[str] = None,
        exe: Optional[str] = None,
        ancestors: Sequence[str] = (),
    ) -> Optional[str]:
        """Role of the first matching rule (file order), or None."""
        for rule in self.roles:
            if rule.matches(comm, argv, mount_ns, exe, ancestors):
                return rule.role
        return None


def _strings(value: Any, where: str) -> Tuple[str, ...]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise RulesError(f"{where}: expected a string or a list of non-empty strings")
    return tuple(value)


def _parse_file_match(table: Any, where: str) -> Tuple[FileMatch, ...]:
    if not isinstance(table, dict):
        raise RulesError(f"{where}: [file_match] must be a table")
    out: List[FileMatch] = []
    for key, value in table.items():
        if key not in FILE_MATCH_TYPES:
            raise RulesError(f"{where}: unknown file_match key {key!r} (allowed: {', '.join(FILE_MATCH_TYPES)})")
        for v in _strings(value, f"{where}: file_match.{key}"):
            if key == "regex":
                try:
                    re.compile(v)
                except re.error as excp:
                    raise RulesError(f"{where}: file_match.regex {v!r}: {excp}") from None
            out.append(FileMatch(key, v))
    return tuple(out)


def _parse_role(entry: Any, where: str) -> RoleRule:
    if not isinstance(entry, dict):
        raise RulesError(f"{where}: each [[role]] must be a table")
    unknown = set(entry) - {"role", *ROLE_CONDITIONS}
    if unknown:
        raise RulesError(f"{where}: unknown role key(s) {sorted(unknown)} (allowed: role, {', '.join(ROLE_CONDITIONS)})")
    role = entry.get("role")
    if not isinstance(role, str) or not _ROLE_NAME.match(role):
        raise RulesError(f"{where}: role must be an UPPER_CASE name, got {role!r}")
    if not any(k in entry for k in ROLE_CONDITIONS):
        raise RulesError(f"{where}: role {role} has no condition")
    mount_ns = entry.get("mount_ns")
    if mount_ns not in (None, "host", "foreign"):
        raise RulesError(f"{where}: role {role}: mount_ns must be 'host' or 'foreign'")
    return RoleRule(
        role=role,
        comm=_strings(entry.get("comm", []), f"{where}: {role}.comm"),
        comm_prefix=_strings(entry.get("comm_prefix", []), f"{where}: {role}.comm_prefix"),
        exe=_strings(entry.get("exe", []), f"{where}: {role}.exe"),
        cmdline=tuple(s.encode("utf-8") for s in _strings(entry.get("cmdline", []), f"{where}: {role}.cmdline")),
        mount_ns=mount_ns,
        ancestor_comm=_strings(entry.get("ancestor_comm", []), f"{where}: {role}.ancestor_comm"),
    )


def parse_rules(data, source: str = "<rules>") -> Dict[str, Any]:
    """Parse and validate one TOML rules document (bytes or str) into a plain dict.

    Keys of the result: name, description, extends, mode, thresholds (dict), file_match (tuple),
    roles (tuple).  Raises :class:`RulesError` on any unknown key, wrong type or bad pattern.
    """
    if isinstance(data, bytes):
        data = data.decode("utf-8-sig")
    try:
        doc = tomllib.loads(data)
    except tomllib.TOMLDecodeError as excp:
        raise RulesError(f"{source}: not valid TOML ({excp})") from None
    unknown = set(doc) - _TOP_KEYS
    if unknown:
        raise RulesError(f"{source}: unknown top-level key(s) {sorted(unknown)}")
    if doc.get("schema", SCHEMA_VERSION) != SCHEMA_VERSION:
        raise RulesError(f"{source}: schema {doc.get('schema')!r} is not supported (expected {SCHEMA_VERSION})")
    mode = doc.get("mode", "extend")
    if mode not in ("extend", "replace"):
        raise RulesError(f"{source}: mode must be 'extend' or 'replace'")
    thresholds = doc.get("thresholds", {})
    if not isinstance(thresholds, dict) or set(thresholds) - _THRESHOLD_KEYS:
        raise RulesError(f"{source}: [thresholds] allows only {sorted(_THRESHOLD_KEYS)}")
    for key, value in thresholds.items():
        if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
            raise RulesError(f"{source}: thresholds.{key} must be a positive integer (bytes)")
    roles = doc.get("role", [])
    if not isinstance(roles, list):
        raise RulesError(f"{source}: role must be an array of tables ([[role]])")
    extends = doc.get("extends")
    if extends is not None and not isinstance(extends, str):
        raise RulesError(f"{source}: extends must be a preset name")
    return {
        "name": doc.get("name", source),
        "description": doc.get("description", ""),
        "extends": extends,
        "mode": mode,
        "thresholds": dict(thresholds),
        "file_match": _parse_file_match(doc.get("file_match", {}), source),
        "roles": tuple(_parse_role(r, source) for r in roles),
    }


def _dedupe(items: Iterable) -> tuple:
    seen, out = set(), []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return tuple(out)


def _layer(base: RuleSet, doc: Dict[str, Any], name: str) -> RuleSet:
    """Apply a parsed document on top of ``base``.

    ``extend``: thresholds given override; file patterns are added; the document's roles come
    first (first match wins, so they take precedence).  ``replace``: the document alone, with
    built-in defaults for missing thresholds.
    """
    if doc["mode"] == "replace":
        base = RuleSet(name="")
    return RuleSet(
        name=name,
        cuda_host_min_bytes=doc["thresholds"].get("cuda_host_min_bytes", base.cuda_host_min_bytes),
        file_match=_dedupe(base.file_match + doc["file_match"]),
        roles=doc["roles"] + base.roles,
        description=doc["description"] or base.description,
    )


def list_presets() -> List[str]:
    """Names of the built-in presets (``presets/<name>.toml``)."""
    return sorted(p.stem for p in PRESET_DIR.glob("*.toml"))


@functools.lru_cache(maxsize=None)
def load_preset(name: str, _chain: Tuple[str, ...] = ()) -> RuleSet:
    """A built-in preset, with its ``extends`` chain resolved."""
    if name in _chain:
        raise RulesError(f"preset {name!r}: extends cycle {' -> '.join(_chain + (name,))}")
    path = PRESET_DIR / f"{name}.toml"
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", name) or not path.is_file():
        raise RulesError(f"unknown preset {name!r} (available: {', '.join(list_presets())})")
    doc = parse_rules(path.read_bytes(), f"preset {name}")
    if doc["mode"] != "extend":
        raise RulesError(f"preset {name}: presets cannot use mode = 'replace'")
    base = load_preset(doc["extends"], _chain + (name,)) if doc["extends"] else RuleSet(name="")
    return _layer(base, doc, name)


def build_ruleset(preset: Optional[str] = None, user_rules=None, user_source: str = "<rules>") -> RuleSet:
    """The rule set a plugin uses: ``preset`` (default ``generic``), then the user's rules file on top.

    ``user_rules`` is the content (bytes or str) of a ``--rules`` file.  A user file cannot use
    ``extends`` (choose its base with ``--preset``); with ``mode = "replace"`` it ignores the preset.
    """
    base = load_preset(preset or DEFAULT_PRESET)
    if user_rules is None:
        return base
    doc = parse_rules(user_rules, user_source)
    if doc["extends"] is not None:
        raise RulesError(f"{user_source}: 'extends' is for built-in presets; select the base with --preset")
    name = doc["name"] if doc["mode"] == "replace" else f"{base.name}+{doc['name']}"
    return _layer(base, doc, name)


def resolve(ruleset: Optional[RuleSet]) -> RuleSet:
    """``ruleset`` or the default preset."""
    return ruleset if ruleset is not None else load_preset(DEFAULT_PRESET)


# --------------------------------------------------------------------------- VMA classes
#: Owner classes of a page mapped by the target process (``--target-pid``).  The order is that of
#: the page-attribution study's target classes.
TARGET_CUDA_HOST = "TARGET_CUDA_HOST"  # dma-buf VMA >= cuda_host_min_bytes (pinned host buffer)
TARGET_GPU_CPU_VISIBLE = "TARGET_GPU_CPU_VISIBLE"  # reserved: never assigned by the VMA rule
TARGET_DRIVER = "TARGET_DRIVER"  # smaller dma-buf, nvgpu / nvhost / nvmap device or driver mapping
TARGET_ANON = "TARGET_ANON"  # anonymous: "", [heap], [stack], [anon:...]
TARGET_FILE_MATCH = "TARGET_FILE_MATCH"  # file mapping matching a file_match pattern
TARGET_OTHER_MAPPING = "TARGET_OTHER_MAPPING"  # every other mapping (files, [vdso], ...)
TARGET_CLASSES = (
    TARGET_CUDA_HOST,
    TARGET_GPU_CPU_VISIBLE,
    TARGET_DRIVER,
    TARGET_ANON,
    TARGET_FILE_MATCH,
    TARGET_OTHER_MAPPING,
)
DRIVER_CLASSES = (TARGET_CUDA_HOST, TARGET_GPU_CPU_VISIBLE, TARGET_DRIVER)
OTHER_PROCESS = "OTHER_PROCESS"
#: plugin-only outcome: mapped, but only through VM_PFNMAP VMAs that pagemap cannot report
PAGEMAP_INVISIBLE = "PAGEMAP_INVISIBLE"
#: page-level outcomes for PFNs without a user mapping
UNMAPPED = "UNMAPPED"  # in the image, no user page table maps it (free, kernel, unmapped page cache, nvmap pool)
OUTSIDE_IMAGE = "OUTSIDE_IMAGE"  # mapped PFN that the image does not contain (MMIO, carve-outs)


def is_anon_path(path: str) -> bool:
    return path in ("", "[heap]", "[stack]") or path.startswith("[anon")


def owner_class(path: str, size: int, ruleset: Optional[RuleSet] = None) -> str:
    """VMA -> owner class (the page-attribution study's rule, with the configurable parts).

    With the ``ai-inference`` preset this is the study's frozen rule exactly.  Only the
    ``/dmabuf`` prefix counts here (``anon_inode:dmabuf`` does not), as in the study.

    Args:
        path: the VMA path exactly as /proc/<pid>/maps prints it ("" for anonymous)
        size: vm_end - vm_start in bytes
        ruleset: threshold and file patterns (default: the ``generic`` preset)
    """
    rs = resolve(ruleset)
    p = path
    if p.startswith("/dmabuf"):
        return TARGET_CUDA_HOST if size >= rs.cuda_host_min_bytes else TARGET_DRIVER
    if is_driver_path(p):
        return TARGET_DRIVER
    if rs.is_file_match(p):
        return TARGET_FILE_MATCH
    if is_anon_path(p):
        return TARGET_ANON
    return TARGET_OTHER_MAPPING


# Plugin-level kinds (process independent).  Order = precedence when one PFN has several owners.
KIND_CUDA_HOST = "CUDA_HOST"  # dma-buf VMA >= cuda_host_min_bytes (cudaMallocHost pinned buffer)
KIND_DMABUF_SMALL = "DMABUF_SMALL"  # dma-buf VMA below the threshold (owner class TARGET_DRIVER)
KIND_DRIVER = "DRIVER_DEVICE"  # /dev/nvmap, /dev/nvgpu*, nvhost device mappings
KIND_PFNMAP = "PFNMAP_IO"  # other VM_PFNMAP / VM_IO / VM_MIXEDMAP mappings
KIND_ANON = "ANON"  # anonymous private memory: heap, stack, [anon:...], unnamed
KIND_FILE_MATCH = "FILE_MATCH"  # file mapping matching a file_match pattern (e.g. model weights)
KIND_FILE = "FILE"  # other file-backed mapping (page cache, shmem, memfd)
KIND_SPECIAL = "SPECIAL"  # [vdso], [vvar], other special mappings
KINDS = (
    KIND_CUDA_HOST,
    KIND_DMABUF_SMALL,
    KIND_DRIVER,
    KIND_PFNMAP,
    KIND_ANON,
    KIND_FILE_MATCH,
    KIND_FILE,
    KIND_SPECIAL,
)
KIND_PRIORITY = {k: i for i, k in enumerate(KINDS)}
#: kinds reported by jetson.gpubuffers
GPU_KINDS = (KIND_CUDA_HOST, KIND_DMABUF_SMALL, KIND_DRIVER, KIND_PFNMAP)


def is_dmabuf_path(path: str) -> bool:
    return path.startswith("/dmabuf") or path.startswith("anon_inode:dmabuf")


def is_driver_path(path: str) -> bool:
    """NVIDIA device test of the page-attribution study (nvgpu / nvhost / nvmap)."""
    return path.startswith("/dev/nvgpu") or "nvgpu" in path or "nvhost" in path or path.startswith("/dev/nvmap")


def vma_kind(path: str, size: int, flags: int, ruleset: Optional[RuleSet] = None) -> str:
    """Generic plugin class of a VMA (independent of which process owns it)."""
    rs = resolve(ruleset)
    if is_dmabuf_path(path):
        return KIND_CUDA_HOST if size >= rs.cuda_host_min_bytes else KIND_DMABUF_SMALL
    if is_driver_path(path):
        return KIND_DRIVER
    if flags & (VM_PFNMAP | VM_IO | VM_MIXEDMAP):
        return KIND_PFNMAP
    if rs.is_file_match(path):
        return KIND_FILE_MATCH
    if is_anon_path(path):
        return KIND_ANON
    if path.startswith("["):
        return KIND_SPECIAL
    return KIND_FILE


#: closest target owner class of a kind (summary column when no target is given)
KIND_TO_OWNER_CLASS = {
    KIND_CUDA_HOST: TARGET_CUDA_HOST,
    KIND_DMABUF_SMALL: TARGET_DRIVER,
    KIND_DRIVER: TARGET_DRIVER,
    KIND_PFNMAP: "(pagemap-invisible if VM_PFNMAP)",
    KIND_ANON: TARGET_ANON,
    KIND_FILE_MATCH: TARGET_FILE_MATCH,
    KIND_FILE: TARGET_OTHER_MAPPING,
    KIND_SPECIAL: TARGET_OTHER_MAPPING,
    UNMAPPED: UNMAPPED,
    OUTSIDE_IMAGE: OUTSIDE_IMAGE,
}


def is_gpu_vma(path: str, flags: int) -> bool:
    """VMAs reported by jetson.gpubuffers: dma-buf, NVIDIA device nodes, or PFNMAP/IO/MIXEDMAP."""
    return is_dmabuf_path(path) or is_driver_path(path) or bool(flags & (VM_PFNMAP | VM_IO | VM_MIXEDMAP))


def target_centric_class(
    owners: Iterable[Tuple[int, str, int, bool]], target_pid: Optional[int]
) -> str:
    """Target-centric owner class of one PFN.

    Mirrors the page-attribution study's per-PFN owner for a single snapshot: the target's own
    class if the target maps the PFN, else OTHER_PROCESS if any other process maps it, else
    UNMAPPED.  Owners that pagemap cannot see (VM_PFNMAP) are ignored, because a pagemap ground
    truth could not see them either; if only such owners exist the result is PAGEMAP_INVISIBLE.
    When the target maps the PFN in several VMAs, the study keeps the last one in stream order
    (ascending address), so the owner with the highest virtual address wins here.

    Args:
        owners: (pid, owner_class, vaddr, pagemap_visible) per mapping of the PFN
        target_pid: the target PID (None -> no target, every owner is OTHER_PROCESS)
    """
    best_target: Optional[Tuple[int, str]] = None
    other = False
    invisible = False
    for pid, cls, vaddr, visible in owners:
        if not visible:
            invisible = True
            continue
        if target_pid is not None and pid == target_pid:
            if best_target is None or vaddr >= best_target[0]:
                best_target = (vaddr, cls)
        else:
            other = True
    if best_target is not None:
        return best_target[1]
    if other:
        return OTHER_PROCESS
    if invisible:
        return PAGEMAP_INVISIBLE
    return UNMAPPED


# --------------------------------------------------------------------------- PFN runs
def pfn_runs(pfns: Iterable[int]) -> List[Tuple[int, int]]:
    """Compress PFNs into sorted (first_pfn, count) runs of consecutive frames."""
    runs: List[Tuple[int, int]] = []
    for pfn in sorted(set(pfns)):
        if runs and runs[-1][0] + runs[-1][1] == pfn:
            runs[-1] = (runs[-1][0], runs[-1][1] + 1)
        else:
            runs.append((pfn, 1))
    return runs


def format_runs(runs: Sequence[Tuple[int, int]], limit: int = 4) -> str:
    """``0x100000+512,0x100400+1,...`` (at most ``limit`` runs, then ``(+N runs)``)."""
    parts = [f"{start:#x}+{count}" for start, count in runs[:limit]]
    if len(runs) > limit:
        parts.append(f"(+{len(runs) - limit} runs)")
    return ",".join(parts)


# --------------------------------------------------------------------------- text patterns
MIN_PATTERN_BYTES = 4
ENCODINGS = ("utf-8", "utf-16le")


def parse_pattern_file(data: bytes) -> List[str]:
    """Patterns from a UTF-8 file: one per line, line ends (\\n or \\r\\n) stripped, empty lines ignored.

    There is no comment syntax: every non-empty line is a pattern.  Duplicates are removed
    (first occurrence keeps its position, so pattern numbers are stable line order).
    """
    text = data.decode("utf-8-sig")
    seen = set()
    out: List[str] = []
    for line in text.split("\n"):
        if line.endswith("\r"):
            line = line[:-1]
        if not line or line in seen:
            continue
        seen.add(line)
        out.append(line)
    return out


def pattern_tag(pattern: str) -> str:
    """Non-reversible short identifier for output: first 12 hex digits of SHA-256(UTF-8)."""
    return "sha256:" + hashlib.sha256(pattern.encode("utf-8")).hexdigest()[:12]


def pattern_needles(patterns: Sequence[str]) -> Dict[bytes, List[Tuple[int, str]]]:
    """Byte needles for every pattern in UTF-8 and UTF-16LE.

    Returns needle -> [(pattern_number (1-based), encoding)].  Raises ValueError for a pattern
    shorter than MIN_PATTERN_BYTES in UTF-8 (too unspecific; would flood the output).
    """
    needles: Dict[bytes, List[Tuple[int, str]]] = {}
    for number, pattern in enumerate(patterns, start=1):
        if len(pattern.encode("utf-8")) < MIN_PATTERN_BYTES:
            raise ValueError(f"pattern #{number} is shorter than {MIN_PATTERN_BYTES} bytes")
        for enc in ENCODINGS:
            needles.setdefault(pattern.encode(enc), []).append((number, enc))
    return needles
