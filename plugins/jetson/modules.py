"""jetson.modules.Modules - kernel modules in four views, with triage of records seen only by a scan.

Views: the module list (``modules``), sysfs (``module_kset`` kobjects), the module-memory latch
tree (``mod_tree``) and a scan of the arm64 module windows (``module_direct_base``,
``module_plt_base``) for a ``struct module`` whose ``mkobj.mod`` points back to it.  Every record
is checked for a printable name, a valid state, plausible sizes and memory inside a module window;
:func:`jetson.kcheck.status.module_status` turns views + checks into OK / INFO / ALERT.

``--dump`` writes an ELF for listed modules through the stock section-based extractor, with the
ELF header corrected to ``EM_AARCH64`` (stock writes ``EM_X86_64``).  The GNU Build-ID is read
from the module's ``.note.gnu.build-id`` section.
"""

import logging
from typing import List, Optional

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints
from volatility3.plugins.jetson.kcheck import kernel as kk
from volatility3.plugins.jetson.kcheck import status as st

vollog = logging.getLogger(__name__)

EM_AARCH64 = 0xB7
NT_GNU_BUILD_ID = 3


def set_elf_machine(elf: bytes, machine: int = EM_AARCH64) -> bytes:
    """Return ``elf`` with e_machine (offset 18, little-endian u16) set to ``machine``."""
    if len(elf) < 20 or elf[:4] != b"\x7fELF":
        raise ValueError("not an ELF image")
    return elf[:18] + machine.to_bytes(2, "little") + elf[20:]


def parse_build_id(note: bytes) -> Optional[str]:
    """Build-ID from an ELF note (namesz, descsz, type, "GNU\\0", desc)."""
    if len(note) < 16:
        return None
    namesz, descsz, ntype = (int.from_bytes(note[i:i + 4], "little") for i in (0, 4, 8))
    name_end = 12 + ((namesz + 3) & ~3)
    if ntype != NT_GNU_BUILD_ID or note[12:12 + namesz].rstrip(b"\0") != b"GNU" or not 0 < descsz <= 64:
        return None
    desc = note[name_end:name_end + descsz]
    return desc.hex() if len(desc) == descsz else None


class Modules(interfaces.plugins.PluginInterface):
    """Kernel modules cross-view (list, sysfs, mod_tree, scan) with triage of unlisted records."""

    _required_framework_version = (2, 11, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(name="kernel", description="Linux kernel", architectures=["AArch64"]),
            requirements.BooleanRequirement(name="no_scan", default=False, optional=True,
                                            description="Skip the module-window scan"),
            requirements.BooleanRequirement(name="loose_scan", default=False, optional=True,
                                            description="Scan admission by self-reference only (no module_kset test)"),
            requirements.BooleanRequirement(name="build_id", default=False, optional=True,
                                            description="Read the GNU Build-ID of listed modules"),
            requirements.BooleanRequirement(name="dump", default=False, optional=True,
                                            description="Write an arm64 ELF of each listed module (-o directory)"),
            requirements.ListRequirement(name="name", element_type=str, optional=True,
                                         description="Only these module names (for --dump / output)"),
        ]

    def _build_id(self, kernel: kk.Kernel, address: int) -> Optional[str]:
        try:
            module = kernel.module.object("module", offset=address, absolute=True)
            for section in module.get_sections():
                if section.get_name() == ".note.gnu.build-id":
                    note = kernel.read(int(section.address), 64)
                    return parse_build_id(note) if note else None
        except (exceptions.InvalidAddressException, AttributeError):
            return None
        return None

    def _dump(self, kernel: kk.Kernel, address: int, name: str) -> str:
        from volatility3.framework.symbols.linux.utilities import modules as stock_modules

        try:
            module = kernel.module.object("module", offset=address, absolute=True)
            elf = stock_modules.ModuleExtract.extract_module(self.context, self.config["kernel"], module)
        except exceptions.InvalidAddressException:
            elf = None
        if not elf:
            return "extraction failed"
        filename = f"{name}.{address:#x}.ko"
        with self.open(filename) as handle:
            handle.write(set_elf_machine(elf))
        return filename

    def _generator(self):
        kernel = kk.Kernel(self.context, self.config["kernel"])
        names = set(self.config.get("name", None) or [])
        records = kernel.module_views(scan=not self.config.get("no_scan", False),
                                     strict=not self.config.get("loose_scan", False))
        for address in sorted(records):
            record = records[address]
            if names and record.name not in names:
                continue
            failures = st.module_sanity_failures(record, kernel.module_windows)
            status, reason = st.module_status(record, failures)
            build_id = self._build_id(kernel, address) if self.config.get("build_id") and "list" in record.views else None
            output = self._dump(kernel, address, record.name) if self.config.get("dump") and "list" in record.views else "-"
            base, end = record.text
            yield 0, (
                record.name if not failures or "list" in record.views else (record.name or "?"),
                format_hints.Hex(address),
                st.MODULE_STATES.get(record.state, str(record.state)),
                format_hints.Hex(base), end - base,
                "list" in record.views, "sysfs" in record.views, "mod_tree" in record.views, "scan" in record.views,
                build_id or "-", status, reason or "-", output,
            )

    def run(self):
        return renderers.TreeGrid(
            [("Name", str), ("Address", format_hints.Hex), ("State", str), ("Text", format_hints.Hex),
             ("Text size", int), ("In list", bool), ("In sysfs", bool), ("In mod_tree", bool), ("In scan", bool),
             ("Build-ID", str), ("Status", str), ("Reason", str), ("File", str)],
            self._generator(),
        )
