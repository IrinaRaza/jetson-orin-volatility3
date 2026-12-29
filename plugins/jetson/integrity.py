"""jetson.integrity.Integrity - one-page kernel integrity summary for arm64 Jetson images.

Runs every check of the suite and reports, per check, the number of items that are OK, INFO and
ALERT (rules: ``docs/plugins.md``, "Kernel integrity"; validation: ``docs/validation.md``):

==================== =========================================================================
syscalls.native      ``sys_call_table`` entries (see ``jetson.syscalls``)
syscalls.compat      ``compat_sys_call_table`` entries
modules              list / sysfs / mod_tree / scan cross-view (see ``jetson.modules``)
bpf                  eBPF programs, maps, links, perf events carrying a program (``jetson.bpf``)
netfilter            hook functions, all net namespaces, IPv4/IPv6/ARP/bridge and netdev hooks
tracepoints          probes attached to core and module tracepoints
keyboard_notifiers   ``keyboard_notifier_list`` callbacks
tty                  ``tty_operations`` and ``tty_ldisc_ops`` function pointers (unique slots)
procnet_seq_ops      ``seq_operations`` / ``single_show`` behind every /proc/net entry
ftrace, kprobes      "not compiled in" from the image's own kernel config, else walked
kernel_stacks        arm64 frame-pointer unwind of every task (part of this check)
==================== =========================================================================

Each check is one row (depth 0) with its counts and worst status.  ``--details`` adds a child row
for every INFO and ALERT item; ``--all-items`` adds the OK items too.
"""

import logging
import time
from typing import Iterator, List

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints
from volatility3.plugins.jetson.kcheck import kernel as kk
from volatility3.plugins.jetson.kcheck import status as st

vollog = logging.getLogger(__name__)


def syscall_findings(kernel: kk.Kernel) -> Iterator[st.Finding]:
    for table, index, _, handler, verdict, _ in kk.check_syscalls(kernel):
        location = verdict.location if verdict.symbol == "-" else f"{verdict.location}!{verdict.symbol}"
        yield st.Finding(f"syscalls.{table}", f"{table}[{index}]", handler, location, verdict.status, verdict.reason)


def module_findings(kernel: kk.Kernel) -> Iterator[st.Finding]:
    records = kernel.module_views(scan=True)
    for address in sorted(records):
        record = records[address]
        failures = st.module_sanity_failures(record, kernel.module_windows)
        status, reason = st.module_status(record, failures)
        views = ",".join(v for v in st.VIEWS if v in record.views)
        yield st.Finding("modules", f"{record.name or '(no name)'} [{views}]", address, "-", status, reason)


class Integrity(interfaces.plugins.PluginInterface):
    """Summary of all arm64 kernel integrity checks (OK / INFO / ALERT counts per check)."""

    _required_framework_version = (2, 11, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(name="kernel", description="Linux kernel", architectures=["AArch64"]),
            requirements.BooleanRequirement(name="details", default=False, optional=True,
                                            description="Add a row for every INFO and ALERT item"),
            requirements.BooleanRequirement(name="all_items", default=False, optional=True,
                                            description="Add a row for every item, OK included"),
            requirements.BooleanRequirement(name="no_stacks", default=False, optional=True,
                                            description="Skip the kernel-stack unwind"),
        ]

    def _checks(self, kernel: kk.Kernel):
        yield "syscalls", lambda: syscall_findings(kernel)
        yield "modules", lambda: module_findings(kernel)
        yield "bpf", lambda: kk.check_bpf(kernel)
        for name, function in kk.CHECKS:
            yield name, (lambda f=function: f(kernel))
        if not self.config.get("no_stacks", False):
            yield "kernel_stacks", lambda: (f for _, f, _ in kk.stack_findings(kernel))

    def _generator(self):
        kernel = kk.Kernel(self.context, self.config["kernel"])
        details = self.config.get("details", False) or self.config.get("all_items", False)
        all_items = self.config.get("all_items", False)
        na = renderers.NotApplicableValue()
        for group, produce in self._checks(kernel):
            started = time.monotonic()
            findings = list(produce())
            elapsed = time.monotonic() - started
            vollog.info(f"integrity check {group}: {len(findings)} items in {elapsed:.1f} s")
            by_check = {}
            for f in findings:
                by_check.setdefault(f.check, []).append(f)
            if not by_check:
                by_check[group] = []
            for check, items in by_check.items():
                counts = st.count(items).get(check, {})
                note = "no items" if not items else ""
                yield 0, (check, f"{len(items)} items", na, note or "-", st.worst(f.status for f in items),
                          "-", counts.get(st.OK, 0), counts.get(st.INFO, 0), counts.get(st.ALERT, 0))
                if details:
                    for f in items:
                        if f.status == st.OK and not all_items:
                            continue
                        address = format_hints.Hex(f.address) if f.address is not None else na
                        yield 1, (check, f.item, address, f.location, f.status, f.reason or "-", na, na, na)

    def run(self):
        return renderers.TreeGrid(
            [("Check", str), ("Item", str), ("Address", format_hints.Hex), ("Location", str), ("Status", str),
             ("Reason", str), ("OK", int), ("INFO", int), ("ALERT", int)],
            self._generator(),
        )
