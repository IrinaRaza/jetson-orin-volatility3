#!/usr/bin/env python3
"""Recover the kernel symbol table (kallsyms) from a raw arm64 kernel Image or from a
physical-memory window of a LiME image, and write it as a System.map.

Two layouts are supported (CONFIG_KALLSYMS_BASE_RELATIVE, 64-bit, ALGN = 8), chosen automatically
and printed as layout=6.8 or layout=5.15; --layout forces one.

Linux 6.8 layout (scripts/kallsyms.c; the same from Linux 6.2):

    kallsyms_num_syms   .long n                     (then align 8)
    kallsyms_names      n x { uleb128 len (1-2 bytes), len token bytes }
    kallsyms_markers    .long per 256 symbols       (offset into names)
    kallsyms_token_table 256 NUL-terminated strings
    kallsyms_token_index 256 x .short               (offset into token_table)
    kallsyms_offsets    n x .long                   (address - relative_base)
    kallsyms_relative_base  .quad                   (_text after relocation; 0 in an unrelocated Image file)
    kallsyms_seqs_of_names  n x 3 bytes

Linux 5.15 layout (no seqs_of_names; the address table comes first):

    kallsyms_offsets    n x .long                   (address - relative_base)
    kallsyms_relative_base  .quad
    kallsyms_num_syms   .long n                     (then align 8)
    kallsyms_names, kallsyms_markers, kallsyms_token_table, kallsyms_token_index   (as above)

Auto detection compares how well the offsets table of each layout is in ascending order. After
decoding, a self-check runs before anything is written: _text, _stext, init_task, linux_banner and
_end exist, lie inside [_text, _end], _text equals the relative base, and the symbols inside the
kernel range are in non-decreasing address order. If a check fails the tool exits non-zero with a
message and writes no map.

The table is located from the token table (the single-character tokens '0'..'9' are always
present at indices 0x30..0x39) and accepted only if token_index, markers, names and num_syms
are mutually consistent.  The algorithm follows marin-m/vmlinux-to-elf (kallsyms_finder), with
the full consistency check used to reject the false token-table candidates seen in this kernel.

Usage:
    kallsyms_extract.py image  <Image>  --relative-base 0x... -o System.map
    (either mode accepts --layout {auto,6.8,5.15}; default auto)
    kallsyms_extract.py lime   <file.lime> --phys-start 0x... --phys-end 0x... [--link-text 0x...] -o System.map

For a LiME window the runtime (KASLR-slid) relative_base is read from memory.  With
--link-text the output is rebased so that relative_base == link-time _text (i.e. unslid,
System.map-compatible addresses) and the slide is reported.
"""
import argparse
import re
import struct
import sys
from pathlib import Path

DIGITS = b"".join(b"%c\0" % c for c in range(ord("0"), ord("9") + 1))


def align(x, a=8):
    return (x + a - 1) & ~(a - 1)


class Kallsyms:
    def __init__(self, data, layout="auto"):
        self.d = data
        self.locate()
        self.set_layout(layout)

    def set_layout(self, layout):
        """Place the offsets table and relative_base for the chosen layout."""
        n = self.n
        cand = {}
        o = align(self.token_index_off + 512)  # 6.8: offsets and relative_base follow token_index
        cand["6.8"] = (o, align(o + 4 * n))
        r = self.num_syms_off - 8  # 5.15: offsets and relative_base precede num_syms
        cand["5.15"] = ((r - 4 * n) & ~7, r)
        if layout == "auto":
            layout = max(cand, key=lambda k: self._sortedness(cand[k][0]))
        self.layout = layout
        self.offsets_off, self.relbase_off = cand[layout]
        if self.offsets_off < 0 or self.relbase_off + 8 > len(self.d):
            raise SystemExit(f"kallsyms: layout {layout} puts the offsets table outside the data")

    def _sortedness(self, off):
        """Fraction of adjacent offsets in non-decreasing order (about 1.0 for a real table)."""
        d, n = self.d, self.n
        if off < 0 or off + 4 * n > len(d):
            return -1.0
        v = struct.unpack_from(f"<{n}I", d, off)
        return sum(1 for a, b in zip(v, v[1:]) if a <= b) / max(1, n - 1)

    # -- locating -------------------------------------------------------------------------
    def _token_table_start(self, pos_of_0):
        """Walk back from token '0' (index 0x30) over 0x30 NUL-terminated tokens."""
        p = pos_of_0 - 1  # NUL terminating token 0x2f
        if p < 0 or self.d[p] != 0:
            return None
        for _ in range(0x30):
            p -= 1
            n = 0
            while p >= 0 and self.d[p] != 0:
                p -= 1
                n += 1
                if n > 64:
                    return None
            if n == 0:
                return None  # empty token is impossible
        return p + 1

    def _try(self, pos_of_0):
        d = self.d
        T = self._token_table_start(pos_of_0)
        if T is None:
            return None
        # parse 256 tokens
        toks, offs, p = [], [], T
        for _ in range(256):
            e = d.find(b"\0", p, p + 128)
            if e < 0:
                return None
            offs.append(p - T)
            toks.append(d[p:e])
            p = e + 1
        I = align(p)
        idx = struct.unpack_from("<256H", d, I)
        if list(idx) != offs:
            return None
        # markers end at T, possibly followed by 4 bytes of alignment padding
        for q0 in (T - 4, T - 8):
            r = self._try_markers(T, I, toks, q0)
            if r:
                return r
        return None

    def _try_markers(self, T, I, toks, q0):
        d = self.d
        markers, q, prev = [], q0, None
        while q > 0:
            v = struct.unpack_from("<I", d, q)[0]
            if prev is not None and v >= prev:
                return None
            markers.append(v)
            if v == 0:
                break
            prev = v
            q -= 4
            if len(markers) > 1 << 16:
                return None
        markers.reverse()
        if len(markers) < 2:
            return None
        M, nmark = q, len(markers)
        lo, hi = (nmark - 1) * 256 + 1, nmark * 256
        start = (M - markers[-1] - 8) & ~7
        stop = max(0, M - markers[-1] - 0x1000000)
        for N in range(start, stop, -8):
            n = struct.unpack_from("<I", d, N)[0]
            if lo <= n <= hi and self._check_names(N + 8, n, markers, M):
                self.num_syms_off, self.names_off, self.markers_off = N, N + 8, M
                self.n, self.markers = n, markers
                self.token_table_off, self.token_index_off = T, I
                self.tokens = toks
                return True
        return None

    def _check_names(self, names, n, markers, M):
        d, p = self.d, names
        for i in range(n):
            if (i & 0xFF) == 0 and p - names != markers[i >> 8]:
                return False
            ln = d[p]
            if ln & 0x80:
                ln = (ln & 0x7F) | (d[p + 1] << 7)
                p += 2
            else:
                p += 1
            if ln == 0:
                return False
            p += ln
            if p > M:
                return False
        return M - p < 8

    def locate(self):
        found = []
        for m in re.finditer(re.escape(DIGITS), self.d):
            if self._try(m.start()):
                found.append(self.token_table_off)
        if len(found) != 1:
            raise SystemExit(f"kallsyms: expected exactly one consistent table, found {len(found)}")
        self._try(self.d.find(DIGITS, found[0]))

    # -- decoding -------------------------------------------------------------------------
    def symbols(self, relative_base=None):
        d = self.d
        if relative_base is None:
            relative_base = struct.unpack_from("<Q", d, self.relbase_off)[0]
        offs = struct.unpack_from(f"<{self.n}I", d, self.offsets_off)
        p = self.names_off
        out = []
        for i in range(self.n):
            ln = d[p]
            if ln & 0x80:
                ln = (ln & 0x7F) | (d[p + 1] << 7)
                p += 2
            else:
                p += 1
            s = b"".join(self.tokens[b] for b in d[p:p + ln])
            p += ln
            out.append(((relative_base + offs[i]) & 0xFFFFFFFFFFFFFFFF, chr(s[0]), s[1:].decode("latin-1")))
        return out


def self_check(syms, relative_base, layout):
    """Return a list of problems found in the decoded table (empty list = consistent)."""
    bad = []
    by_name = {}
    for addr, _, name in syms:
        by_name.setdefault(name, addr)
    for need in ("_text", "_stext", "_end", "init_task", "linux_banner"):
        if need not in by_name:
            bad.append(f"symbol {need} is missing")
    if bad:
        return bad
    text, end = by_name["_text"], by_name["_end"]
    if not text < end:
        bad.append(f"_text {text:#x} is not below _end {end:#x}")
        return bad
    if text != relative_base:
        bad.append(f"_text {text:#x} differs from the relative base {relative_base:#x}")
    for need in ("_stext", "init_task", "linux_banner"):
        if not text <= by_name[need] <= end:
            bad.append(f"{need} {by_name[need]:#x} lies outside the kernel range {text:#x}..{end:#x}")
    inside = [a for a, _, _ in syms if text <= a <= end]
    drops = sum(1 for x, y in zip(inside, inside[1:]) if y < x)
    if drops:
        bad.append(f"{drops} symbols inside the kernel range are out of address order")
    if len(inside) < 0.9 * len(syms):
        bad.append(f"only {len(inside)} of {len(syms)} symbols lie inside the kernel range")
    return bad


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["image", "lime"])
    ap.add_argument("path")
    ap.add_argument("--phys-start", type=lambda s: int(s, 0))
    ap.add_argument("--phys-end", type=lambda s: int(s, 0))
    ap.add_argument("--relative-base", type=lambda s: int(s, 0), help="override relative_base (image mode)")
    ap.add_argument("--link-text", type=lambda s: int(s, 0), help="link-time _text, to rebase runtime addresses")
    ap.add_argument("--layout", choices=["auto", "6.8", "5.15"], default="auto", help="kallsyms table layout")
    ap.add_argument("-o", "--output", required=True)
    a = ap.parse_args()

    if a.mode == "image":
        data = Path(a.path).read_bytes()
        base_note = "file"
    else:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from lime import LimeImage
        img = LimeImage(a.path)
        data = img.read(a.phys_start, a.phys_end - a.phys_start)
        base_note = f"phys {a.phys_start:#x}"

    k = Kallsyms(data, a.layout)
    stored_base = struct.unpack_from("<Q", data, k.relbase_off)[0]
    rb = a.relative_base if a.relative_base is not None else stored_base
    slide = 0
    if a.link_text is not None:
        slide = (stored_base - a.link_text) & 0xFFFFFFFFFFFFFFFF
        rb = a.link_text
    try:
        syms = k.symbols(rb)
    except (IndexError, KeyError, struct.error, UnicodeDecodeError) as e:
        sys.exit(f"kallsyms: layout={k.layout} could not be decoded ({e!r}); no map written")
    problems = self_check(syms, rb, k.layout)
    if problems:
        sys.exit(f"kallsyms: layout={k.layout} failed the self-check; no map written:\n  " + "\n  ".join(problems))
    syms.sort(key=lambda s: s[0])
    with open(a.output, "w") as f:
        for addr, t, name in syms:
            f.write(f"{addr:016x} {t} {name}\n")
    print(f"layout={k.layout} num_syms={k.n} token_table@{base_note}+{k.token_table_off:#x} names@+{k.names_off:#x} "
          f"offsets@+{k.offsets_off:#x} relative_base@+{k.relbase_off:#x} stored_relative_base={stored_base:#x} "
          f"used_relative_base={rb:#x} slide={slide:#x}", file=sys.stderr)


if __name__ == "__main__":
    main()
