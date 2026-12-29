"""Check the ISF against a memory image: stack the AArch64 layer (plugins/jetson/aarch64.py) on the
LiME image and run the stock Volatility pslist / lsmod logic (PsList.list_tasks, Lsmod.list_modules)
with the ISF in symbols/ (default: the DWARF ISF; the header ISF is in symbols-headers/).

Stock Volatility 3 2.28.2 alone cannot do this: it has no AArch64 layer and its Linux plugins
require Intel32/Intel64.  This script uses the stock plugin logic directly; with ``-p plugins``,
``vol linux.pslist.PsList`` also works (plugins/jetson/linux_compat.py).

Usage: .venv/bin/python tools/isf/check_isf.py <image.lime>
Prints process names and module names only (no command lines, environment or memory contents).
"""
import collections
import logging
import os
import sys

from volatility3 import framework, plugins, symbols
from volatility3.framework import automagic, constants, contexts
from volatility3.framework.automagic import symbol_cache
from volatility3.framework.layers import lime, physical
from volatility3.framework.objects import utility
from volatility3.framework.symbols import linux as linux_syms

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
img = sys.argv[1]
constants.SYMBOL_BASEPATHS = [REPO + "/symbols"] + list(constants.SYMBOL_BASEPATHS)
plugins.__path__ = [REPO + "/plugins"] + list(plugins.__path__)
symbols.__path__ = [REPO + "/symbols"] + list(constants.SYMBOL_BASEPATHS)
framework.import_files(plugins, True)
from volatility3.plugins.jetson import aarch64  # noqa: E402
from volatility3.plugins.linux import lsmod, pslist  # noqa: E402

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
for n in ("volatility3.framework.symbols", "volatility3.schemas", "volatility3.framework"):
    logging.getLogger(n).setLevel(logging.WARNING)
logging.getLogger("volatility3.plugins.jetson").setLevel(logging.INFO)

ctx = contexts.Context()
for a in automagic.available(ctx):
    if a.__class__.__name__ == "SymbolCacheMagic":
        a(ctx, "automagic.SymbolCacheMagic", None)
ctx.config["FileLayer.location"] = "file://" + os.path.abspath(img)
ctx.layers.add_layer(physical.FileLayer(ctx, "FileLayer", "FileLayer"))
ctx.config["LimeLayer.base_layer"] = "FileLayer"
ctx.layers.add_layer(lime.LimeLayer(ctx, "LimeLayer", "LimeLayer"))
layer = aarch64.LinuxAArch64Stacker.stack(ctx, "LimeLayer")
assert layer is not None, "AArch64 stacker failed"
ctx.layers.add_layer(layer)
banners = symbol_cache.load_cache_manager().get_identifier_dictionary(operating_system="linux")
banner = bytes(layer.config["kernel_banner"], "latin-1")
tbl = linux_syms.LinuxKernelIntermedSymbols(ctx, "symtab", name="symtab", isf_url=banners[banner])
ctx.symbol_space.append(tbl)
mod = ctx.module("symtab", layer.name, layer.config["kernel_virtual_offset"])
if mod.name not in ctx.modules: ctx.modules.add_module(mod)
kname = mod.name
print("dtb", hex(layer.config["page_map_offset"]), "kaslr", hex(layer.config["kernel_virtual_offset"]))
print("linux_banner via kernel VA:", utility.array_to_string(mod.object_from_symbol("linux_banner"))[:32])
rows, names = [], collections.Counter()
for t in pslist.PsList.list_tasks(ctx, kname):
    comm = utility.array_to_string(t.comm)
    names[comm] += 1
    rows.append((int(t.pid), int(t.tgid), int(t.real_parent.pid), comm))
print("tasks", len(rows), "pid range", min(r[0] for r in rows), max(r[0] for r in rows))
for r in rows[:10]:
    print("  ", r)
print("distinct comm", len(names))
print("comms", sorted(names))
threads = sum(1 for _ in pslist.PsList.list_tasks(ctx, kname, include_threads=True))
print("tasks incl. threads", threads)
mods = list(lsmod.Lsmod.list_modules(ctx, kname))
print("modules", len(mods))
print("module names", sorted(utility.array_to_string(m.name) for m in mods))

# consistency checks on struct layouts beyond comm/pid
PF_KTHREAD = 0x00200000
bad, kth, usr, uid0 = 0, 0, 0, 0
for t in pslist.PsList.list_tasks(ctx, kname):
    is_k = bool(int(t.flags) & PF_KTHREAD)
    has_mm = int(t.mm) != 0
    kth += is_k
    usr += (not is_k)
    bad += (is_k == has_mm)
    u = t.cred.uid
    u = int(u.val) if hasattr(u, "val") else int(u)
    if not is_k and u == 0:
        uid0 += 1
print(f"kthreads={kth} user={usr} flag/mm mismatches={bad} user tasks with uid 0={uid0}")
init = [t for t in pslist.PsList.list_tasks(ctx, kname) if int(t.pid) == 1][0]
vmas = list(init.mm.get_vma_iter())
print("pid1 VMAs", len(vmas), "first", hex(int(vmas[0].vm_start)), "mm.pgd", hex(int(init.mm.pgd)))
