"""jetson.syscalls.Syscalls - arm64 native and compat (AArch32) system-call tables.

Stock ``linux.malware.check_syscall`` is x86-only and, through the compatibility shim, sizes the
arm64 table from the next symbol (three entries too many) and ignores ``compat_sys_call_table``.
Here the table size comes from the ISF array type when it has a count, else from the kernel
source constant for the image's kernel version (``__NR_syscalls`` / ``__NR_compat_syscalls``,
462 and 462 for 6.8), checked against the distance to the next ISF symbol.  Each entry is
classified with :func:`jetson.kcheck.status.classify_syscall`.
"""

from typing import List

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints
from volatility3.plugins.jetson.kcheck import kernel as kk
from volatility3.plugins.jetson.kcheck import status as st


class Syscalls(interfaces.plugins.PluginInterface):
    """arm64 native and compat syscall tables with a per-entry status (OK / INFO / ALERT)."""

    _required_framework_version = (2, 11, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(name="kernel", description="Linux kernel", architectures=["AArch64"]),
            requirements.ChoiceRequirement(
                name="table", choices=["all", "native", "compat"], default="all", optional=True,
                description="Which table to report",
            ),
            requirements.BooleanRequirement(
                name="flagged", default=False, optional=True, description="Only entries that are not OK",
            ),
        ]

    def _generator(self):
        kernel = kk.Kernel(self.context, self.config["kernel"])
        wanted = self.config.get("table", "all") or "all"
        flagged = self.config.get("flagged", False)
        for table, index, address, handler, verdict, note in kk.check_syscalls(kernel):
            if wanted != "all" and table != wanted:
                continue
            if flagged and verdict.status == st.OK:
                continue
            yield 0, (
                table, format_hints.Hex(address), index, format_hints.Hex(handler), verdict.symbol,
                verdict.location, verdict.status, verdict.reason or "-", note,
            )

    def run(self):
        return renderers.TreeGrid(
            [("Table", str), ("Table address", format_hints.Hex), ("Index", int), ("Handler", format_hints.Hex),
             ("Symbol", str), ("Location", str), ("Status", str), ("Reason", str), ("Size", str)],
            self._generator(),
        )
