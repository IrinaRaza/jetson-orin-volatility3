"""Synthetic positive controls for the integrity suite through a byte-overlay layer (test tooling).

Method: docs/validation.md, section 3 (byte-overlay positive controls).  The original image is opened
read-only.  A test-only stacker (:class:`OverlayStacker`) wraps the LiME layer in a
:class:`ByteOverlayLayer` that returns substituted bytes for a few physical ranges and passes every
other read through; the AArch64 layer and the plugins then read through it.

**These controls show that the detection logic reports a changed pointer or list; they are not
evidence that a real implant would be caught.**

Commands (one Volatility process at a time)::

    python tools/integrity_controls.py define --image IMG --manifest work/integrity/controls/manifest.json \
        --p3-module NAME [--cache-path DIR]
    python tools/integrity_controls.py run --manifest M --control P1 -- <vol arguments ...>
    python tools/integrity_controls.py compare --baseline plain.csv --control P1=p1.csv ...

The manifest (virtual and physical addresses, old and new bytes) is private to your examination:
keep it under the git-ignored ``work/`` directory.  ``define`` expects the nvgpu module, a tty
driver and the LEMON ``read_kernel_mem`` eBPF program in the image (the six controls of the
validation); see docs/validation.md.
"""

import argparse
import csv
import json
import pathlib
import struct
import sys
from typing import Dict, List, Optional, Sequence, Tuple

REPO = pathlib.Path(__file__).resolve().parents[1]

from volatility3.framework import constants, interfaces  # noqa: E402
from volatility3.framework.configuration import requirements  # noqa: E402
from volatility3.framework.layers import lime, segmented  # noqa: E402

Substitution = Tuple[int, bytes]  # (physical address, new bytes)


def apply_substitutions(data: bytes, offset: int, substitutions: Sequence[Substitution]) -> bytes:
    """``data`` read at ``offset`` with every overlapping substitution applied."""
    end = offset + len(data)
    out = None
    for address, new in substitutions:
        lo, hi = max(offset, address), min(end, address + len(new))
        if lo < hi:
            if out is None:
                out = bytearray(data)
            out[lo - offset:hi - offset] = new[lo - address:hi - address]
    return data if out is None else bytes(out)


def encode(substitutions: Sequence[Substitution]) -> str:
    return json.dumps([[address, new.hex()] for address, new in substitutions])


def decode(text: str) -> List[Substitution]:
    return [(int(a), bytes.fromhex(h)) for a, h in json.loads(text or "[]")]


class ByteOverlayLayer(segmented.SegmentedLayer):
    """Physical layer with the LiME segment table; reads return substituted bytes for given ranges.

    The stacker copies the LiME layer's segments (physical address -> file offset) into the
    ``segments`` option and stacks this layer directly on the file layer.  Scans therefore read the
    file layer, as they do without the overlay (going through the LiME layer would fill the stock
    ``LinearlyMappedLayer.read`` LRU cache with 16 MiB scan chunks).  Without ``segments`` the layer
    is an identity mapping of its base layer (unit tests).
    """

    def __init__(self, context: interfaces.context.ContextInterface, config_path: str, name: str,
                 metadata: Optional[Dict] = None) -> None:
        join = interfaces.configuration.path_join
        self._substitutions = decode(context.config.get(join(config_path, "substitutions"), "[]"))
        self._segment_spec = json.loads(context.config.get(join(config_path, "segments"), "[]") or "[]")
        super().__init__(context, config_path, name, metadata)

    def _load_segments(self) -> None:
        if self._segment_spec:
            self._segments = [tuple(int(x) for x in seg) for seg in self._segment_spec]
            return
        base = self._context.layers[self._base_layer]
        if not isinstance(base, interfaces.layers.TranslationLayerInterface):
            size = base.maximum_address - base.minimum_address + 1
            self._segments = [(base.minimum_address, base.minimum_address, size, size)]
            return
        self._segments = [
            (offset, offset, length, length)
            for offset, length, _, _, _ in base.mapping(base.minimum_address,
                                                        base.maximum_address - base.minimum_address + 1,
                                                        ignore_errors=True)
        ]

    def read(self, offset: int, length: int, pad: bool = False) -> bytes:
        return apply_substitutions(super().read(offset, length, pad), offset, self._substitutions)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return super().get_requirements() + [
            requirements.StringRequirement(name="substitutions", optional=True, default="[]",
                                           description="JSON [[physical address, hex bytes], ...]"),
            requirements.StringRequirement(name="segments", optional=True, default="[]",
                                           description="JSON [[offset, mapped offset, length, mapped length], ...]"),
        ]


class OverlayStacker(interfaces.automagic.StackerLayerInterface):
    """Replaces a LiME layer by a ByteOverlayLayer when :attr:`SUBSTITUTIONS` is set (test only)."""

    stack_order = 20
    SUBSTITUTIONS: Optional[List[Substitution]] = None
    EXPECTED_OLD: Optional[List[Substitution]] = None

    @classmethod
    def stack(cls, context, layer_name, progress_callback=None):
        if cls.SUBSTITUTIONS is None or not isinstance(context.layers[layer_name], lime.LimeLayer):
            return None
        source = context.layers[layer_name]
        for address, old in cls.EXPECTED_OLD or []:
            if source.read(address, len(old)) != old:
                raise SystemExit(f"overlay: old bytes differ at a substituted range ({address:#x}); refusing to run")
        segments = [
            [offset, mapped, length, mapped_length]
            for offset, length, mapped, mapped_length, _ in source.mapping(
                source.minimum_address, source.maximum_address - source.minimum_address + 1, ignore_errors=True)
        ]
        new_name = context.layers.free_layer_name("ByteOverlay")
        join = interfaces.configuration.path_join
        context.config[join(new_name, "base_layer")] = source.config["base_layer"]
        context.config[join(new_name, "segments")] = json.dumps(segments)
        context.config[join(new_name, "substitutions")] = encode(cls.SUBSTITUTIONS)
        return ByteOverlayLayer(context, new_name, new_name)


# ---------------------------------------------------------------------------- context building
def setup_paths(cache_path: Optional[str]) -> None:
    import volatility3.plugins
    import volatility3.symbols

    if cache_path:
        constants.CACHE_PATH = cache_path
    for package, path in ((volatility3.plugins, REPO / "plugins"), (volatility3.symbols, REPO / "symbols")):
        if str(path) not in package.__path__:
            package.__path__.insert(0, str(path))


def build_kernel(image: str, cache_path: Optional[str]):
    """Context + kernel module name for ``image`` (plain, no overlay), as the vol CLI builds it."""
    from volatility3 import framework
    from volatility3.framework import automagic, contexts, plugins
    import volatility3.plugins

    setup_paths(cache_path)
    framework.require_interface_version(2, 0, 0)
    framework.import_files(volatility3.plugins, True)
    plugin = framework.list_plugins()["jetson.syscalls.Syscalls"]
    ctx = contexts.Context()
    ctx.config["automagic.LayerStacker.single_location"] = pathlib.Path(image).resolve().as_uri()
    magics = automagic.choose_automagic(automagic.available(ctx), plugin)
    constructed = plugins.construct_plugin(ctx, magics, plugin, "plugins", None, None)
    return ctx, constructed.config["kernel"]


# ---------------------------------------------------------------------------- control definitions
def _translate(kernel, virtual: int, length: int) -> int:
    layer = kernel.layer
    physical, _ = layer.translate(virtual)[:2]
    last, _ = layer.translate(virtual + length - 1)[:2]
    if last - physical != length - 1:
        raise SystemExit(f"range at {virtual:#x} is not physically contiguous")
    return physical


def define_controls(image: str, p3_module: str, cache_path: Optional[str]) -> Dict:
    sys.path.insert(0, str(REPO / "tests"))
    ctx, kernel_name = build_kernel(image, cache_path)
    from volatility3.plugins.jetson.kcheck import kernel as kk

    k = kk.Kernel(ctx, kernel_name)
    controls: Dict[str, Dict] = {"P0": {"item": "none", "substitutions": []}}

    def sub(virtual: int, new: bytes, what: str) -> Dict:
        old = k.read(virtual, len(new))
        return {"what": what, "virtual": virtual, "physical": _translate(k, virtual, len(new)),
                "old": old.hex(), "new": new.hex()}

    init_task = k.sym("init_task")
    nvgpu = next(r for r in k.listed_modules if r.name == "nvgpu")
    p8 = lambda v: struct.pack("<Q", v)  # noqa: E731
    controls["P1"] = {"item": "native syscall 61 (getdents64)", "expected": "syscalls.native native[61] ALERT in module text",
                      "substitutions": [sub(k.sym("sys_call_table") + 61 * 8, p8(nvgpu.text[0]), "-> nvgpu MOD_TEXT base")]}
    controls["P2"] = {"item": "compat syscall 217 (getdents64)", "expected": "syscalls.compat compat[217] ALERT outside kernel text",
                      "substitutions": [sub(k.sym("compat_sys_call_table") + 217 * 8, p8(init_task), "-> init_task")]}
    # P3: unlink one module from the module list (two writes, one tamper)
    target = next(r for r in k.listed_modules if r.name == p3_module)
    node = target.address + k.off("module", "list")
    prev_node, next_node = k.u64(node + 8), k.u64(node)
    controls["P3"] = {"item": f"module {p3_module} unlinked from the module list",
                      "expected": f"modules: {p3_module} possibly hidden ALERT",
                      "substitutions": [sub(prev_node, p8(next_node), "prev->next skips the module"),
                                        sub(next_node + 8, p8(prev_node), "next->prev skips the module")]}
    # P4: write() of one tty_operations structure inside the kernel image
    image_lo, image_hi = k.sym("_text"), k.sym("_end")
    ops_choice = None
    for drv_node in k.list_entries(k.sym("tty_drivers"), 4096):
        drv = drv_node - k.off("tty_driver", "tty_drivers")
        ops = k.u64(drv + k.off("tty_driver", "ops"))
        if ops and image_lo <= ops < image_hi and k.u64(ops + k.off("tty_operations", "write")):
            ops_choice = (ops, k.cstring(k.u64(drv + k.off("tty_driver", "name")) or 0, 64))
            break
    ops, driver = ops_choice
    controls["P4"] = {"item": f"tty_operations.write of driver {driver}", "expected": "tty: one slot .write ALERT",
                      "substitutions": [sub(ops + k.off("tty_operations", "write"), p8(init_task), "-> init_task")]}
    # P5: name of the acquisition tool's KPROBE program
    prog = next(o for o in kk.bpf_objects(k) if o["kind"] == "program" and o["name"] == "read_kernel_mem"
                and o["type"] == "BPF_PROG_TYPE_KPROBE")
    aux = k.u64(prog["address"] + k.off("bpf_prog", "aux"))
    controls["P5"] = {"item": "name of the read_kernel_mem KPROBE program", "expected": "bpf: that program ALERT",
                      "substitutions": [sub(aux + k.off("bpf_prog_aux", "name"), b"synthetic_prog".ljust(16, b"\0"),
                                            "program name -> synthetic_prog")]}
    return {"image": str(image), "kernel_release": k.release, "controls": controls}


# ---------------------------------------------------------------------------- run
def run_control(manifest: Dict, control: str, vol_args: Sequence[str]) -> None:
    entry = manifest["controls"][control]
    OverlayStacker.SUBSTITUTIONS = [(s["physical"], bytes.fromhex(s["new"])) for s in entry["substitutions"]]
    OverlayStacker.EXPECTED_OLD = [(s["physical"], bytes.fromhex(s["old"])) for s in entry["substitutions"]]
    from volatility3 import cli

    sys.argv = ["vol"] + list(vol_args)
    cli.main()


# ---------------------------------------------------------------------------- compare
def load_rows(path: str) -> List[Dict[str, str]]:
    with open(path, newline="") as handle:
        return list(csv.DictReader(handle))


def item_rows(rows: Sequence[Dict[str, str]]) -> Dict[Tuple[str, str], Dict[str, str]]:
    return {(r["Check"], r["Item"]): r for r in rows if r.get("TreeDepth") == "1"}


def summary(rows: Sequence[Dict[str, str]]) -> Dict[str, Tuple[int, int, int]]:
    return {r["Check"]: (int(r["OK"]), int(r["INFO"]), int(r["ALERT"])) for r in rows if r.get("TreeDepth") == "0"}


def diff(baseline: Sequence[Dict[str, str]], other: Sequence[Dict[str, str]]) -> Dict:
    """Changed items (status/reason/location) and ALERT counts per check, other vs baseline."""
    a, b = item_rows(baseline), item_rows(other)
    changed = []
    for key in sorted(set(a) | set(b)):
        ra, rb = a.get(key), b.get(key)
        sa = (ra["Status"], ra["Reason"], ra["Location"], ra["Address"]) if ra else None
        sb = (rb["Status"], rb["Reason"], rb["Location"], rb["Address"]) if rb else None
        if sa != sb:
            changed.append({"check": key[0], "item": key[1], "before": sa, "after": sb})
    alerts_a = {c: v[2] for c, v in summary(baseline).items()}
    alerts_b = {c: v[2] for c, v in summary(other).items()}
    return {"changed": changed, "alerts_before": alerts_a, "alerts_after": alerts_b,
            "alert_delta": {c: alerts_b.get(c, 0) - alerts_a.get(c, 0) for c in sorted(set(alerts_a) | set(alerts_b))
                            if alerts_b.get(c, 0) != alerts_a.get(c, 0)}}


def main(argv: Optional[Sequence[str]] = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    d = sub.add_parser("define")
    d.add_argument("--image", required=True)
    d.add_argument("--manifest", required=True)
    d.add_argument("--p3-module", required=True)
    d.add_argument("--cache-path")
    r = sub.add_parser("run")
    r.add_argument("--manifest", required=True)
    r.add_argument("--control", required=True)
    r.add_argument("vol_args", nargs=argparse.REMAINDER)
    c = sub.add_parser("compare")
    c.add_argument("--baseline", required=True)
    c.add_argument("--control", action="append", default=[], help="NAME=csv")
    args = parser.parse_args(argv)
    if args.command == "define":
        manifest = define_controls(args.image, args.p3_module, args.cache_path)
        path = pathlib.Path(args.manifest)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(manifest, indent=1))
        for name, entry in manifest["controls"].items():
            print(f"{name}: {entry['item']} ({len(entry['substitutions'])} substitution(s))")
    elif args.command == "run":
        vol_args = args.vol_args[1:] if args.vol_args[:1] == ["--"] else args.vol_args
        run_control(json.loads(pathlib.Path(args.manifest).read_text()), args.control, vol_args)
    else:
        baseline = load_rows(args.baseline)
        out = {}
        for spec in args.control:
            name, path = spec.split("=", 1)
            out[name] = diff(baseline, load_rows(path))
        print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
