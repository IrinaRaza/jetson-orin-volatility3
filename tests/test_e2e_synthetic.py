"""End-to-end through the real ``vol`` CLI on a synthetic arm64 Linux memory image.

The image (4 MiB LiME range at 0x80000000) and a minimal ISF are generated here.  They contain
an arm64 VMCOREINFO note, a banner, a KASLR-shifted kernel image mapped through swapper_pg_dir,
init_task plus two processes (``llama-server`` with a heap, a 16 MiB dma-buf VMA and a VM_PFNMAP
VMA; ``firefox`` sharing one heap page), and a synthetic, non-restricted test string in UTF-8 and
UTF-16LE.  Mm uses the pre-6.1 ``mmap`` list (the maple tree is exercised only on real symbols).

This checks the glue that unit tests cannot: automagic stacking with LinuxAArch64Stacker, symbol
finding, process layers via task_struct.add_process_layer, VMA description, the reverse map, CSV
output and TreeGrid rendering of the plugins.
"""

import base64
import csv
import io
import json
import pathlib
import struct
import subprocess
import sys
import tempfile
import unittest

from _paths import PLUGIN_DIR

PHYS = 0x80000000
SIZE = 0x400000
IMG = 0x100000  # kernel image offset in RAM
LINK = 0xFFFF800080000000  # ISF address of image offset 0
ASLR = 0x200000
RT = LINK + ASLR
KBASE = (1 << 64) - (1 << 48)
BANNER = b"Linux version 6.8.12-jetsontest (builder@test) (gcc) #1 SMP PREEMPT\n\x00"
PATTERN = "jetson-synthetic-test-string"
TBL = 0b11
AF = 1 << 10
F_RW = 0x1 | 0x2 | 0x10 | 0x20
F_SHARED = 0x8 | 0x80
F_PFNMAP_IO = 0x400 | 0x4000

# image offsets
INIT_TASK, TASK_A, TASK_B = 0x0000, 0x0200, 0x0400
INIT_MM, MM_A, MM_B = 0x0600, 0x0700, 0x0780
VMA_A1, VMA_A2, VMA_A3, VMA_B1 = 0x0800, 0x0880, 0x0900, 0x0980
FILE, INODE, DMABUF = 0x0A00, 0x0A40, 0x0A80
DMA_BUF_FOPS, KIMAGE_VOFFSET = 0x0B00, 0x0B40
SWAPPER = 0x10000
A_PGD, B_PGD = 0x20000, 0x30000
# RAM offsets of user pages
HEAP0, HEAP1, DMA0, DMA1, B_HEAP1 = 0x300000, 0x301000, 0x302000, 0x303000, 0x304000
OUTSIDE = 0x100000000


def pa_img(off):
    return PHYS + IMG + off


def rt(off):
    return RT + off


class Mem:
    def __init__(self):
        self.b = bytearray(SIZE)

    def q(self, ram, value):
        struct.pack_into("<Q", self.b, ram, value & ((1 << 64) - 1))

    def i(self, ram, value):
        struct.pack_into("<i", self.b, ram, value)

    def put(self, ram, data):
        self.b[ram:ram + len(data)] = data

    def img_q(self, off, value):
        self.q(IMG + off, value)


def map_page(mem, l0_off, va, pa, next_free):
    """Map one 4 KiB page in a 4-level table rooted at image offset l0_off; allocate tables from next_free."""
    table = l0_off
    for shift in (39, 30, 21):
        idx = (va >> shift) & 511
        slot = IMG + table + 8 * idx
        entry = struct.unpack_from("<Q", mem.b, slot)[0]
        if not entry:
            new = next_free[0]
            next_free[0] += 0x1000
            mem.q(slot, pa_img(new) | TBL)
            table = new
        else:
            table = (entry & 0x0000FFFFFFFFF000) - PHYS - IMG
    mem.q(IMG + table + 8 * ((va >> 12) & 511), pa | TBL | AF)


def build_image(path: pathlib.Path, vmcoreinfo: bool = True):
    mem = Mem()
    mem.put(0, BANNER)
    kimage_voffset = RT - (PHYS + IMG)
    info = (
        "OSRELEASE=6.8.12-jetsontest\nPAGESIZE=4096\n"
        f"SYMBOL(swapper_pg_dir)={rt(SWAPPER):x}\nNUMBER(VA_BITS)=48\n"
        f"NUMBER(kimage_voffset)=0x{kimage_voffset:x}\nKERNELOFFSET={ASLR:x}\nNUMBER(TCR_EL1_T1SZ)=0x10\n"
    ).encode()
    if vmcoreinfo:
        mem.put(0x1000, struct.pack("<III", 11, len(info), 0) + b"VMCOREINFO\0\0" + info)

    # kernel: map the 1 MiB image at RT through swapper_pg_dir (kernel half offsets)
    free = [0x11000]
    for page in range(0, 0x100000, 0x1000):
        map_page(mem, SWAPPER, (RT + page) - KBASE, pa_img(page), free)
    mem.img_q(KIMAGE_VOFFSET, kimage_voffset)

    def task(off, pid, comm, mm, nxt, prev):
        mem.img_q(off + 0, rt(nxt))
        mem.img_q(off + 8, rt(prev))
        mem.i(IMG + off + 16, pid)
        mem.i(IMG + off + 20, pid)
        mem.put(IMG + off + 24, comm.encode().ljust(16, b"\0"))
        mem.img_q(off + 40, rt(mm) if mm else 0)
        mem.img_q(off + 48, rt(mm) if mm else rt(INIT_MM))
        mem.img_q(off + 56, rt(INIT_TASK))

    task(INIT_TASK, 0, "swapper/0", None, TASK_A, TASK_B)
    task(TASK_A, 100, "llama-server", MM_A, TASK_B, INIT_TASK)
    task(TASK_B, 200, "firefox", MM_B, INIT_TASK, TASK_A)

    def mm(off, first_vma, pgd):
        for i, v in enumerate((rt(first_vma), rt(pgd), 0x400000, 0x402000, 0x7FF00000, 0, 0)):
            mem.img_q(off + 8 * i, v)

    mm(MM_A, VMA_A1, A_PGD)
    mm(MM_B, VMA_B1, B_PGD)

    def vma(off, start, end, nxt, flags, filp, owner):
        for i, v in enumerate((start, end, rt(nxt) if nxt else 0, flags, rt(filp) if filp else 0, 0, 0, 0, rt(owner))):
            mem.img_q(off + 8 * i, v)

    vma(VMA_A1, 0x400000, 0x402000, VMA_A2, F_RW, None, MM_A)
    vma(VMA_A2, 0x10000000, 0x11000000, VMA_A3, F_RW | F_SHARED, FILE, MM_A)
    vma(VMA_A3, 0x20000000, 0x20001000, None, F_RW | F_SHARED | F_PFNMAP_IO, None, MM_A)
    vma(VMA_B1, 0x400000, 0x402000, None, F_RW, None, MM_B)
    mem.img_q(FILE + 0, rt(DMA_BUF_FOPS))
    mem.img_q(FILE + 8, rt(INODE))
    mem.img_q(FILE + 16, rt(DMABUF))
    mem.img_q(INODE + 0, 5)
    mem.i(IMG + INODE + 8, 1)

    free_a = [A_PGD + 0x1000]
    for va, pa in ((0x400000, PHYS + HEAP0), (0x401000, PHYS + HEAP1), (0x10000000, PHYS + DMA0),
                   (0x10001000, PHYS + DMA1), (0x20000000, OUTSIDE)):
        map_page(mem, A_PGD, va, pa, free_a)
    free_b = [B_PGD + 0x1000]
    for va, pa in ((0x400000, PHYS + HEAP0), (0x401000, PHYS + B_HEAP1)):
        map_page(mem, B_PGD, va, pa, free_b)
    mem.put(HEAP0 + 0x10, PATTERN.encode("utf-8"))
    mem.put(HEAP1 + 0x20, PATTERN.encode("utf-16le"))

    header = struct.pack("<IIQQQ", 0x4C694D45, 1, PHYS, PHYS + SIZE - 1, 0)
    path.write_bytes(header + bytes(mem.b))


def build_isf(path: pathlib.Path):
    def base(kind, size, signed):
        return {"kind": kind, "size": size, "signed": signed, "endian": "little"}

    def ptr(name, kind="struct"):
        return {"kind": "pointer", "subtype": {"kind": kind, "name": name}}

    def b(name):
        return {"kind": "base", "name": name}

    def st(name):
        return {"kind": "struct", "name": name}

    def struct_(size, **fields):
        return {"kind": "struct", "size": size, "fields": {k: {"offset": o, "type": t} for k, (o, t) in fields.items()}}

    ul = b("unsigned long")
    user_types = {
        "list_head": struct_(16, next=(0, ptr("list_head")), prev=(8, ptr("list_head"))),
        "task_struct": struct_(
            64, tasks=(0, st("list_head")), pid=(16, b("int")), tgid=(20, b("int")),
            comm=(24, {"kind": "array", "count": 16, "subtype": b("char")}),
            mm=(40, ptr("mm_struct")), active_mm=(48, ptr("mm_struct")), real_parent=(56, ptr("task_struct")),
        ),
        "mm_struct": struct_(
            56, mmap=(0, ptr("vm_area_struct")), pgd=(8, ptr("unsigned long", "base")), start_brk=(16, ul),
            brk=(24, ul), start_stack=(32, ul), arg_start=(40, ul), arg_end=(48, ul),
        ),
        "vm_area_struct": struct_(
            72, vm_start=(0, ul), vm_end=(8, ul), vm_next=(16, ptr("vm_area_struct")), vm_flags=(24, ul),
            vm_file=(32, ptr("file")), vm_ops=(40, ptr("void", "base")), vm_pgoff=(48, ul),
            vm_private_data=(56, ptr("void", "base")), vm_mm=(64, ptr("mm_struct")),
        ),
        "file": struct_(24, f_op=(0, ptr("void", "base")), f_inode=(8, ptr("inode")), private_data=(16, ptr("void", "base"))),
        "inode": struct_(24, i_ino=(0, ul), i_count=(8, st("atomic_t")), i_size=(16, b("long long"))),
        "atomic_t": struct_(4, counter=(0, b("int"))),
        "dma_buf": struct_(8, name=(0, ptr("char", "base"))),
    }
    for stub in ("hlist_head", "super_block", "qstr", "dentry", "fs_struct", "files_struct", "kobject", "cred",
                 "idr", "address_space", "page", "vfsmount", "net", "socket", "sock", "inet_sock", "unix_sock"):
        user_types[stub] = struct_(8)

    def sym(off, type_=None):
        d = {"address": LINK + off}
        if type_:
            d["type"] = type_
        return d

    isf = {
        "metadata": {"format": "6.2.0", "producer": {"name": "jetson-volatility-test", "version": "0"}},
        "base_types": {
            "char": base("char", 1, True), "unsigned char": base("char", 1, False), "int": base("int", 4, True),
            "unsigned int": base("int", 4, False), "long": base("int", 8, True), "unsigned long": base("int", 8, False),
            "long long": base("int", 8, True), "pointer": base("int", 8, False), "void": base("void", 0, False),
        },
        "user_types": user_types,
        "enums": {},
        "symbols": {
            "init_task": sym(INIT_TASK, st("task_struct")),
            "init_mm": sym(INIT_MM, st("mm_struct")),
            "swapper_pg_dir": sym(SWAPPER),
            "kimage_voffset": sym(KIMAGE_VOFFSET, ul),
            "dma_buf_fops": sym(DMA_BUF_FOPS),
            "linux_banner": {"address": LINK + 0x0C00, "constant_data": base64.b64encode(BANNER).decode()},
        },
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(isf))


class SyntheticImageTest(unittest.TestCase):
    VMCOREINFO = True

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = pathlib.Path(cls.tmp.name)
        cls.root = root
        cls.image = root / "synthetic.lime"
        build_image(cls.image, cls.VMCOREINFO)
        build_isf(root / "symbols" / "linux" / "jetsontest.json")
        (root / "out").mkdir()
        (root / "cache").mkdir()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def vol(self, *args, renderer="csv"):
        vol = pathlib.Path(sys.executable).with_name("vol")
        cmd = [str(vol) if vol.exists() else "vol", "-q", "-r", renderer,
               "--cache-path", str(self.root / "cache"), "-s", str(self.root / "symbols"),
               "--plugin-dirs", str(PLUGIN_DIR), "-o", str(self.root / "out"), "-f", str(self.image), *args]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        self.assertEqual(proc.returncode, 0, proc.stdout[-2000:] + proc.stderr[-4000:])
        return list(csv.DictReader(io.StringIO(proc.stdout)))

    def test_gpubuffers_user_rules(self):
        user = self.root / "user-rules.toml"
        user.write_text('[[role]]\nrole = "MY_FRONTEND"\ncomm = ["firefox"]\n'
                        '[thresholds]\ncuda_host_min_bytes = 33554432\n')
        rows = self.vol("jetson.gpubuffers.GpuBuffers", "--pid", "100", "--rules", str(user))
        by_class = {r["Kind"]: r for r in rows}
        self.assertEqual(set(by_class), {"DMABUF_SMALL", "PFNMAP_IO"})  # 16 MiB dma-buf is now small
        self.assertEqual(by_class["DMABUF_SMALL"]["Present pages"], "2")
        rows = self.vol("jetson.gpubuffers.GpuBuffers", "--pid", "100", "--preset", "ai-inference")
        self.assertEqual({r["Kind"] for r in rows}, {"CUDA_HOST", "PFNMAP_IO"})

    def test_gpubuffers(self):
        rows = self.vol("jetson.gpubuffers.GpuBuffers", "--pid", "100")
        by_class = {r["Kind"]: r for r in rows}
        self.assertEqual(set(by_class), {"CUDA_HOST", "PFNMAP_IO"})
        cuda = by_class["CUDA_HOST"]
        self.assertEqual((cuda["Path"], cuda["Owner class"], cuda["Present pages"]), ("/dmabuf:", "TARGET_CUDA_HOST", "2"))
        self.assertEqual(cuda["PFNs"], f"{(PHYS + DMA0) >> 12:#x}+2")
        pf = by_class["PFNMAP_IO"]
        self.assertEqual((pf["Pagemap visible"], pf["Present pages"], pf["In image"]), ("no (VM_PFNMAP)", "1", "0"))

    def test_pageowner_summary_lookup_and_csv(self):
        rows = self.vol("jetson.pageowner.PageOwner", "--target-pid", "100", "--output-csv")
        counts = {(r["Scope"], r["Outcome"]): int(r["Pages"]) for r in rows}
        self.assertEqual(counts[("target", "TARGET_CUDA_HOST")], 2)
        self.assertEqual(counts[("target", "TARGET_ANON")], 2)
        self.assertEqual(counts[("other", "OTHER_PROCESS")], 1)
        self.assertEqual(counts[("process", "OUTSIDE_IMAGE")], 1)
        self.assertEqual(counts[("none", "UNMAPPED")], SIZE // 4096 - 5)
        with (self.root / "out" / "pageowner.pfn.csv").open() as handle:
            csv_rows = list(csv.DictReader(handle))
        shared = [r for r in csv_rows if int(r["pfn"]) == (PHYS + HEAP0) >> 12]
        self.assertEqual(sorted(r["pid"] for r in shared), ["100", "200"])
        self.assertTrue(all(r["n_owners"] == "2" for r in shared))
        self.assertEqual({r["owner_class"] for r in shared}, {"TARGET_ANON"})
        self.assertNotIn("e04_class", csv_rows[0])
        lookup = self.vol("jetson.pageowner.PageOwner", "--phys-offset", hex(PHYS + HEAP1 + 0x20), "--target-pid", "100")
        self.assertEqual((lookup[0]["PID"], lookup[0]["Virtual"], lookup[0]["Kind"]), ("100", "0x401000", "ANON"))


class SyntheticImageNoVmcoreinfoTest(unittest.TestCase):
    """Stacker fallback: no VMCOREINFO note, so init_task is found physically and kimage_voffset read."""

    def test_plugins_via_init_task_fallback(self):
        SyntheticImageTest.VMCOREINFO = False
        try:
            SyntheticImageTest.setUpClass()
            for name in ("test_gpubuffers", "test_pageowner_summary_lookup_and_csv"):
                with self.subTest(test=name):
                    getattr(SyntheticImageTest(name), name)()
        finally:
            SyntheticImageTest.tearDownClass()
            SyntheticImageTest.VMCOREINFO = True


if __name__ == "__main__":
    unittest.main()
