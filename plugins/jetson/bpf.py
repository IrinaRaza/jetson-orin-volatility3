"""jetson.bpf.Bpf - eBPF programs, maps, links and perf events carrying a program.

Programs, maps and links come from their IDRs (``prog_idr``, ``map_idr``, ``link_idr``); perf
events from every task's ``perf_event_list`` and from perf file descriptors.  Owning processes are
found through file descriptors whose ``f_op`` is ``bpf_prog_fops`` / ``bpf_map_fops`` /
``bpf_link_fops`` / ``perf_fops`` (anon-inode files) and whose ``private_data`` is the object.

Programs (and perf events carrying a program) are matched against the allow-list in
:data:`jetson.kcheck.status.BPF_ALLOW_LIST`: systemd cgroup programs are INFO ``BENIGN``, the
acquisition tool's programs INFO ``ACQUISITION_ARTEFACT``, anything else ALERT.  Maps and links are
listed (OK), not flagged.
"""

from typing import List

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints
from volatility3.plugins.jetson.kcheck import kernel as kk


class Bpf(interfaces.plugins.PluginInterface):
    """eBPF programs, maps, links and perf attachments with owners and allow-list status."""

    _required_framework_version = (2, 11, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(name="kernel", description="Linux kernel", architectures=["AArch64"]),
            requirements.ChoiceRequirement(
                name="kind", choices=["all", "program", "map", "link", "perf_event"], default="all", optional=True,
                description="Which objects to report",
            ),
        ]

    def _generator(self):
        kernel = kk.Kernel(self.context, self.config["kernel"])
        wanted = self.config.get("kind", "all") or "all"
        for obj in kk.bpf_objects(kernel):
            if wanted != "all" and obj["kind"] != wanted:
                continue
            yield 0, (
                obj["kind"], obj["id"], format_hints.Hex(obj["address"]), obj["name"] or "-", obj["type"],
                obj["attach"], obj["tag"], format_hints.Hex(obj["code"]), obj["owners"], obj["rule"],
                obj["status"], obj["reason"],
            )

    def run(self):
        return renderers.TreeGrid(
            [("Kind", str), ("ID", int), ("Address", format_hints.Hex), ("Name", str), ("Type", str),
             ("Attach", str), ("Tag", str), ("Code/Program", format_hints.Hex), ("Owners", str),
             ("Rule", str), ("Status", str), ("Reason", str)],
            self._generator(),
        )
