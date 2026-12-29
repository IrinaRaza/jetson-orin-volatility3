"""Minimal read-only LiME reader: physical address <-> file offset mapping.

LiME range header (32 bytes, little-endian):
  u32 magic 0x4C694D45 ('EMiL' on disk), u32 version, u64 start, u64 end (inclusive), u8[8] reserved
followed by (end - start + 1) bytes of payload.
"""
import mmap
import struct
import sys

LIME_MAGIC = 0x4C694D45
HDR = struct.Struct("<IIQQ8s")


class LimeImage:
    def __init__(self, path):
        self.path = path
        self.f = open(path, "rb")
        self.mm = mmap.mmap(self.f.fileno(), 0, access=mmap.ACCESS_READ)
        self.ranges = []  # (phys_start, phys_end_exclusive, payload_file_offset)
        off = 0
        size = len(self.mm)
        while off + HDR.size <= size:
            magic, ver, start, end, _ = HDR.unpack_from(self.mm, off)
            if magic != LIME_MAGIC:
                raise ValueError(f"bad LiME magic at file offset {off:#x}")
            length = end - start + 1
            self.ranges.append((start, end + 1, off + HDR.size))
            off += HDR.size + length

    def phys_to_off(self, pa):
        for s, e, fo in self.ranges:
            if s <= pa < e:
                return fo + (pa - s)
        return None

    def off_to_phys(self, fo_):
        for s, e, fo in self.ranges:
            if fo <= fo_ < fo + (e - s):
                return s + (fo_ - fo)
        return None

    def read(self, pa, n):
        """Read n bytes at physical address pa; unmapped bytes are zero-filled."""
        out = bytearray()
        while n > 0:
            for s, e, fo in self.ranges:
                if s <= pa < e:
                    k = min(n, e - pa)
                    out += self.mm[fo + (pa - s): fo + (pa - s) + k]
                    break
            else:
                nxt = min([s for s, e, fo in self.ranges if s > pa] or [pa + n])
                k = min(n, nxt - pa)
                out += b"\0" * k
            pa += k
            n -= k
        return bytes(out)


if __name__ == "__main__":
    # lime.py <image>                         -> list ranges
    # lime.py <image> cstring <phys> <out>    -> save the NUL-terminated string at <phys> (incl. NUL)
    img = LimeImage(sys.argv[1])
    if len(sys.argv) == 2:
        for s, e, fo in img.ranges:
            print(f"phys {s:#014x}-{e - 1:#014x} payload@{fo:#x} ({(e - s) >> 20} MiB)")
    elif sys.argv[2] == "cstring":
        b = img.read(int(sys.argv[3], 0), 4096)
        b = b[: b.index(b"\0") + 1]
        open(sys.argv[4], "wb").write(b)
        print(f"{len(b)} bytes")
