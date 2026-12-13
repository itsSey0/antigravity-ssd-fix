#!/usr/bin/env python3
"""
antigravity-ssd-fix: diagnose, clean app_storage.json, and patch Antigravity
IDE (language_server) / CLI (agy) to use O_APPEND delta writes.
Zero external dependencies (Python 3 stdlib).
"""

import argparse
import glob
import json
import os
import platform
import shutil
import struct
import subprocess
import sys

__version__ = "1.0.0"

SYM_LOG_PROGRESS = "google3/third_party/gemini_coder/framework/task/task.(*taskImpl).LogProgress"
SYM_WRITE_FILE = "google3/third_party/oneharness/internal/fs/fs.Path.WriteFile"
SYM_APPEND_FILE = "google3/third_party/oneharness/internal/fs/fs.Path.AppendFile"
SYM_WAIT_BG_F1 = "google3/third_party/oneharness/internal/tools/tools.(*runningCommand).waitInBackground.func1"
SYM_MEMEQUAL = "runtime.memequal"
SYM_TO_UTF8 = "google3/third_party/oneharness/internal/goutils/goutils.ToValidUTF8StringWithReplacement"
SYM_FMT_ERRORF = "fmt.errorf"
SYM_REPORT_ERR = "google3/third_party/jetski/go_utils/errorreport/errorreport.ReportErrorContext"
SYM_STRING_TO_SLICE = "runtime.stringtoslicebyte"


def read_uvarint(buf: bytes, pos: int):
    x, s = 0, 0
    while True:
        b = buf[pos]
        pos += 1
        x |= (b & 0x7F) << s
        if b < 0x80:
            return x, pos
        s += 7


def rel32(src_next_va: int, dst_va: int) -> bytes:
    d = dst_va - src_next_va
    if not (-0x80000000 <= d <= 0x7FFFFFFF):
        raise ValueError(f"x86 rel32 out of range: {hex(src_next_va)} -> {hex(dst_va)}")
    return struct.pack("<i", d)


def rel8(src_next_va: int, dst_va: int) -> bytes:
    d = dst_va - src_next_va
    if not (-128 <= d <= 127):
        raise ValueError(f"x86 rel8 out of range: {hex(src_next_va)} -> {hex(dst_va)} (d={d})")
    return struct.pack("<b", d)


ARM64_NOP = struct.pack("<I", 0xD503201F)


def a64_u32(val: int) -> bytes:
    return struct.pack("<I", val & 0xFFFFFFFF)


def a64_b(pc: int, target: int, link: bool = False) -> bytes:
    d = target - pc
    if d % 4 != 0 or not (-0x8000000 <= d <= 0x7FFFFFC):
        raise ValueError(f"ARM64 B/BL out of range: {hex(pc)} -> {hex(target)}")
    imm26 = (d >> 2) & 0x03FFFFFF
    op = 0x94000000 if link else 0x14000000
    return a64_u32(op | imm26)


def a64_bcond(pc: int, target: int, cond: int) -> bytes:
    # cond: EQ=0, NE=1, LO/CC=3, HS/CS=2
    d = target - pc
    if d % 4 != 0 or not (-0x100000 <= d <= 0xFFFFC):
        raise ValueError(f"ARM64 B.cond out of range: {hex(pc)} -> {hex(target)}")
    imm19 = (d >> 2) & 0x7FFFF
    return a64_u32(0x54000000 | (imm19 << 5) | (cond & 0xF))


def a64_cbz(pc: int, target: int, reg: int, nz: bool = False, is64: bool = True) -> bytes:
    d = target - pc
    if d % 4 != 0 or not (-0x100000 <= d <= 0xFFFFC):
        raise ValueError(f"ARM64 CBZ/CBNZ out of range: {hex(pc)} -> {hex(target)}")
    imm19 = (d >> 2) & 0x7FFFF
    op = (0xB4000000 if is64 else 0x34000000) | (0x01000000 if nz else 0)
    return a64_u32(op | (imm19 << 5) | (reg & 0x1F))


def a64_tbnz(pc: int, target: int, reg: int, bit: int, nz: bool = True) -> bytes:
    d = target - pc
    if d % 4 != 0 or not (-0x8000 <= d <= 0x7FFC):
        raise ValueError(f"ARM64 TBZ/TBNZ out of range: {hex(pc)} -> {hex(target)}")
    imm14 = (d >> 2) & 0x3FFF
    b5 = (bit >> 5) & 1
    b40 = bit & 0x1F
    op = (b5 << 31) | 0x36000000 | (0x01000000 if nz else 0)
    return a64_u32(op | (b40 << 19) | (imm14 << 5) | (reg & 0x1F))


def a64_adrp_add(pc: int, target: int, reg: int) -> bytes:
    page_diff = (target >> 12) - (pc >> 12)
    if not (-0x100000 <= page_diff <= 0xFFFFF):
        raise ValueError(f"ARM64 ADRP out of range: {hex(pc)} -> {hex(target)}")
    immlo = page_diff & 0x3
    immhi = (page_diff >> 2) & 0x7FFFF
    adrp = 0x90000000 | (immlo << 29) | (immhi << 5) | (reg & 0x1F)
    off12 = target & 0xFFF
    add = 0x91000000 | (off12 << 10) | ((reg & 0x1F) << 5) | (reg & 0x1F)
    return a64_u32(adrp) + a64_u32(add)


def a64_ldr_uimm(rt: int, rn: int, off: int, size: int = 8) -> bytes:
    if size == 8:
        assert off % 8 == 0
        return a64_u32(0xF9400000 | ((off // 8) << 10) | (rn << 5) | rt)
    elif size == 1:
        return a64_u32(0x39400000 | (off << 10) | (rn << 5) | rt)
    raise ValueError(size)


def a64_str_uimm(rt: int, rn: int, off: int, size: int = 8) -> bytes:
    if size == 8:
        assert off % 8 == 0
        return a64_u32(0xF9000000 | ((off // 8) << 10) | (rn << 5) | rt)
    elif size == 1:
        return a64_u32(0x39000000 | (off << 10) | (rn << 5) | rt)
    raise ValueError(size)


def a64_ldp(rt1: int, rt2: int, rn: int, off: int = 0) -> bytes:
    assert off % 8 == 0
    imm7 = (off // 8) & 0x7F
    return a64_u32(0xA9400000 | (imm7 << 15) | (rt2 << 10) | (rn << 5) | rt1)


def a64_mov_reg(rd: int, rm: int) -> bytes:
    return a64_u32(0xAA0003E0 | (rm << 16) | rd)


def a64_movz_imm(rd: int, imm16: int) -> bytes:
    return a64_u32(0xD2800000 | ((imm16 & 0xFFFF) << 5) | rd)


def a64_add_reg(rd: int, rn: int, rm: int) -> bytes:
    return a64_u32(0x8B000000 | (rm << 16) | (rn << 5) | rd)


def a64_sub_reg(rd: int, rn: int, rm: int) -> bytes:
    return a64_u32(0xCB000000 | (rm << 16) | (rn << 5) | rd)


def a64_sub_imm(rd: int, rn: int, imm12: int) -> bytes:
    return a64_u32(0xD1000000 | ((imm12 & 0xFFF) << 10) | (rn << 5) | rd)


def a64_cmp_reg(rn: int, rm: int) -> bytes:
    return a64_u32(0xEB00001F | (rm << 16) | (rn << 5))


def a64_ldrb_reg(rt: int, rn: int, rm: int) -> bytes:
    return a64_u32(0x38606800 | (rm << 16) | (rn << 5) | rt)


def a64_blr(rn: int) -> bytes:
    return a64_u32(0xD63F0000 | (rn << 5))


def a64_decode_bl(word: int, pc: int):
    if (word & 0xFC000000) == 0x94000000:
        imm = word & 0x03FFFFFF
        if imm & 0x02000000:
            imm -= 0x04000000
        return pc + (imm << 2)
    return None


def a64_decode_b(word: int, pc: int):
    if (word & 0xFC000000) == 0x14000000:
        imm = word & 0x03FFFFFF
        if imm & 0x02000000:
            imm -= 0x04000000
        return pc + (imm << 2)
    return None


def a64_decode_tbz(word: int, pc: int):
    if (word & 0x7E000000) == 0x36000000:
        imm = (word >> 5) & 0x3FFF
        if imm & 0x2000:
            imm -= 0x4000
        return pc + (imm << 2)
    return None


def a64_decode_cbz(word: int, pc: int):
    if (word & 0x7E000000) == 0x34000000:
        imm = (word >> 5) & 0x7FFFF
        if imm & 0x40000:
            imm -= 0x80000
        return pc + (imm << 2)
    return None


class GoBinary:
    def __init__(self, path: str, slice_offset: int = 0, slice_size: int = 0):
        self.path = path
        self.slice_offset = slice_offset
        with open(path, "rb") as f:
            if slice_size:
                f.seek(slice_offset)
                self.data = bytearray(f.read(slice_size))
            else:
                self.data = bytearray(f.read())
        self.fmt = None
        self.arch = None
        self.sections = []  # (name, va, vsize, raw_off, raw_size)
        self.min_lc = 1
        self._parse_container()
        self._parse_pclntab()

    def _parse_container(self):
        d = self.data
        if d[:2] == b"MZ":
            self.fmt = "PE"
            pe_off = struct.unpack_from("<I", d, 0x3C)[0]
            if d[pe_off : pe_off + 4] != b"PE\x00\x00":
                raise RuntimeError("Invalid PE header")
            machine, nsec = struct.unpack_from("<HH", d, pe_off + 4)
            opt_sz = struct.unpack_from("<H", d, pe_off + 20)[0]
            self.arch = "amd64" if machine == 0x8664 else ("arm64" if machine == 0xAA64 else None)
            if not self.arch:
                raise RuntimeError(f"Unsupported PE machine {hex(machine)}")
            img_base = struct.unpack_from("<Q", d, pe_off + 24 + 24)[0]
            sec_off = pe_off + 24 + opt_sz
            self.default_text_va = 0
            for i in range(nsec):
                s = sec_off + i * 40
                sname = d[s : s + 8].rstrip(b"\x00").decode(errors="ignore")
                vsz, vaddr, rsz, roff = struct.unpack_from("<IIII", d, s + 8)
                self.sections.append((sname, img_base + vaddr, max(vsz, rsz), roff, rsz))
                if sname == ".text":
                    self.default_text_va = img_base + vaddr
        elif d[:4] == b"\x7fELF":
            self.fmt = "ELF"
            ei_class, ei_data = d[4], d[5]
            if ei_class != 2 or ei_data != 1:
                raise RuntimeError("Only 64-bit little-endian ELF is supported")
            e_machine = struct.unpack_from("<H", d, 18)[0]
            self.arch = "amd64" if e_machine == 62 else ("arm64" if e_machine == 183 else None)
            if not self.arch:
                raise RuntimeError(f"Unsupported ELF e_machine {e_machine}")
            e_shoff = struct.unpack_from("<Q", d, 40)[0]
            e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", d, 58)
            shstr_off = struct.unpack_from("<Q", d, e_shoff + e_shstrndx * e_shentsize + 24)[0]
            self.elf_rela_sections = []
            self.default_text_va = 0
            for i in range(e_shnum):
                s = e_shoff + i * e_shentsize
                sh_name, sh_type, _flags, sh_addr, sh_offset, sh_size = struct.unpack_from("<IIQQQQ", d, s)
                ne = d.find(b"\x00", shstr_off + sh_name)
                sname = d[shstr_off + sh_name : ne].decode(errors="ignore")
                if sh_addr:
                    self.sections.append((sname, sh_addr, sh_size, sh_offset, sh_size))
                    if sname == ".text":
                        self.default_text_va = sh_addr
                if sh_type == 4:  # SHT_RELA
                    self.elf_rela_sections.append((sh_offset, sh_size))
        elif d[:4] == b"\xcf\xfa\xed\xfe":
            self.fmt = "MACH-O"
            cputype = struct.unpack_from("<I", d, 4)[0]
            self.arch = "arm64" if cputype == 0x0100000C else ("amd64" if cputype == 0x01000007 else None)
            if not self.arch:
                raise RuntimeError(f"Unsupported Mach-O cputype {hex(cputype)}")
            ncmds = struct.unpack_from("<I", d, 16)[0]
            pos = 32
            self.default_text_va = 0
            for _ in range(ncmds):
                cmd, cmdsize = struct.unpack_from("<II", d, pos)
                if cmd == 0x19:  # LC_SEGMENT_64
                    nsects = struct.unpack_from("<I", d, pos + 64)[0]
                    spos = pos + 72
                    for _ in range(nsects):
                        sectname = d[spos : spos + 16].rstrip(b"\x00").decode(errors="ignore")
                        segname = d[spos + 16 : spos + 32].rstrip(b"\x00").decode(errors="ignore")
                        addr, size, offset = struct.unpack_from("<QQI", d, spos + 32)
                        self.sections.append((f"{segname},{sectname}", addr, size, offset, size))
                        if sectname == "__text":
                            self.default_text_va = addr
                        spos += 80
                pos += cmdsize
        else:
            raise RuntimeError("Unrecognized binary format (expected PE, ELF64, or Mach-O 64)")

    def va_to_off(self, va: int) -> int:
        for _name, sa, vsz, roff, _rsz in self.sections:
            if sa <= va < sa + vsz:
                return roff + (va - sa)
        raise ValueError(f"VA {hex(va)} not mapped to any section")

    def off_to_va(self, off: int):
        for _name, sa, _vsz, roff, rsz in self.sections:
            if roff <= off < roff + rsz:
                return sa + (off - roff)
        return None

    def _resolve_elf_text_start(self, pcln_va: int) -> int:
        # are populated via R_*_RELATIVE entries in SHT_RELA (.rela.dyn).
        for roff, rsz in getattr(self, "elf_rela_sections", []):
            rel_map = {}
            candidates = []
            for p in range(roff, roff + rsz, 24):
                r_offset, _r_info, r_addend = struct.unpack_from("<QQq", self.data, p)
                rel_map[r_offset] = r_addend
                if r_addend == pcln_va:
                    candidates.append(r_offset)
            for mod_va in candidates:
                fnt = rel_map.get(mod_va + 8, 0)
                txt = rel_map.get(mod_va + 0xB0, 0)
                if fnt == pcln_va + 0x48 and txt:
                    return txt
        return self.default_text_va

    def _parse_pclntab(self):
        idx = self.data.find(b"\xf1\xff\xff\xff\x00\x00")
        while idx != -1:
            if self.data[idx + 6] in (1, 2, 4) and self.data[idx + 7] == 8:
                break
            idx = self.data.find(b"\xf1\xff\xff\xff\x00\x00", idx + 1)
        if idx == -1:
            raise RuntimeError("Go 1.20+ pclntab magic (0xfffffff1) not found")
        self.pcln_off = idx
        self.min_lc = self.data[idx + 6]
        (
            self.nfunc,
            self.nfiles,
            textStart,
            funcnameOffset,
            _cuOffset,
            _filetabOffset,
            pctabOffset,
            pclnOffset,
        ) = struct.unpack_from("<QQQQQQQQ", self.data, idx + 8)

        if textStart != 0:
            self.text_base = textStart
        elif self.fmt == "ELF":
            pcln_va = self.off_to_va(self.pcln_off)
            self.text_base = self._resolve_elf_text_start(pcln_va) if pcln_va else self.default_text_va
        else:
            self.text_base = self.default_text_va

        self.ftab_off = idx + pclnOffset
        self.funcname_base = idx + funcnameOffset
        self.pctab_base = idx + pctabOffset

        self.funcs = []
        self.by_name = {}
        self.fi_by_name = {}
        for i in range(self.nfunc):
            eoff, fioff = struct.unpack_from("<II", self.data, self.ftab_off + i * 8)
            va = self.text_base + eoff
            fi = self.ftab_off + fioff
            _, name_off = struct.unpack_from("<Ii", self.data, fi)
            ns = self.funcname_base + name_off
            ne = self.data.find(b"\x00", ns)
            name = self.data[ns:ne].decode("utf-8", errors="replace")
            self.funcs.append((va, name))
            self.by_name[name] = va
            self.fi_by_name[name] = fi

        self.sizes = {}
        for i, (va, name) in enumerate(self.funcs):
            nxt = self.funcs[i + 1][0] if i + 1 < len(self.funcs) else va + 0x100
            self.sizes[name] = nxt - va

    def resolve_gofunc_va(self) -> int:
        pcln_va = self.off_to_va(self.pcln_off)
        if not pcln_va:
            raise RuntimeError("Could not map pclntab offset to VA")
        if self.fmt == "PE":
            mo = self.data.find(struct.pack("<Q", pcln_va))
            while mo != -1:
                if mo + 0x160 <= len(self.data) and struct.unpack_from("<Q", self.data, mo + 8)[0] == pcln_va + 0x48:
                    return struct.unpack_from("<Q", self.data, mo + 0x158)[0]
                mo = self.data.find(struct.pack("<Q", pcln_va), mo + 8)
        elif self.fmt == "ELF":
            for roff, rsz in getattr(self, "elf_rela_sections", []):
                rmap = {}
                cands = []
                for pos in range(roff, roff + rsz, 24):
                    ro, _ri, ra = struct.unpack_from("<QQq", self.data, pos)
                    rmap[ro] = ra
                    if ra == pcln_va:
                        cands.append(ro)
                for mv in cands:
                    if rmap.get(mv + 8) == pcln_va + 0x48 and rmap.get(mv + 0x158):
                        return rmap[mv + 0x158]
        elif self.fmt == "MACH-O":
            low32 = pcln_va & 0xFFFFFFFF
            hi_base = pcln_va & ~0xFFFFFFFF
            for sn, _sa, _vsz, roff, rsz in self.sections:
                if "__DATA" not in sn:
                    continue
                chunk = self.data[roff : roff + rsz]
                pos = chunk.find(struct.pack("<I", low32))
                while pos != -1:
                    if pos % 8 == 0 and pos + 0x160 <= len(chunk):
                        if struct.unpack_from("<I", chunk, pos + 8)[0] == ((pcln_va + 0x48) & 0xFFFFFFFF):
                            return hi_base | struct.unpack_from("<I", chunk, pos + 0x158)[0]
                    pos = chunk.find(struct.pack("<I", low32), pos + 4)
        raise RuntimeError(f"Could not resolve moduledata.gofunc ({self.fmt} {self.arch})")

    def verify_scratch_non_pointer(self, name: str, frame_size: int, scratch_sp_offsets):
        fi = self.fi_by_name[name]
        npcdata = struct.unpack_from("<I", self.data, fi + 28)[0]
        nfuncdata = self.data[fi + 43]
        if nfuncdata < 2:
            raise RuntimeError(f"{name}: missing FUNCDATA[1] (LocalsPointerMaps)")
        fd1 = struct.unpack_from("<I", self.data, fi + 44 + 4 * npcdata + 4)[0]
        if fd1 == 0xFFFFFFFF:
            raise RuntimeError(f"{name}: FUNCDATA[1] is absent")
        gofunc_va = self.resolve_gofunc_va()
        sm_off = self.va_to_off(gofunc_va + fd1)
        n, nbit = struct.unpack_from("<ii", self.data, sm_off)
        if not (1 <= n <= 64 and 0 <= nbit <= frame_size // 8):
            raise RuntimeError(f"{name}: invalid LocalsPointerMaps header (n={n}, nbit={nbit})")
        locals_start = frame_size - nbit * 8
        row_bytes = (nbit + 7) // 8
        for slot in scratch_sp_offsets:
            if slot < locals_start:
                continue
            bit_idx = (slot - locals_start) // 8
            for r in range(n):
                raw = self.data[sm_off + 8 + r * row_bytes : sm_off + 8 + (r + 1) * row_bytes]
                if (raw[bit_idx // 8] >> (bit_idx % 8)) & 1:
                    raise RuntimeError(
                        f"{name}: scratch slot [sp+{hex(slot)}] is a live GC pointer in stackmap[{r}] - aborting"
                    )

    def decode_pcdata(self, name: str, pcdata_idx: int):
        va = self.by_name[name]
        fi = self.fi_by_name[name]
        npcdata = struct.unpack_from("<I", self.data, fi + 28)[0]
        if pcdata_idx >= npcdata:
            raise RuntimeError(f"{name}: npcdata={npcdata} <= {pcdata_idx}")
        pc_off = struct.unpack_from("<I", self.data, fi + 44 + 4 * pcdata_idx)[0]
        pos = self.pctab_base + pc_off
        val, pc = -1, va
        entries = []
        while True:
            v_pos = pos
            uv, pos = read_uvarint(self.data, pos)
            if uv == 0 and pc != va:
                break
            sv = -(uv >> 1) - 1 if (uv & 1) else (uv >> 1)
            val += sv
            d_pos = pos
            d, pos = read_uvarint(self.data, pos)
            nxt = pc + d * self.min_lc
            entries.append((v_pos, uv, val, d_pos, d, pc, nxt))
            pc = nxt
        return entries


def _x86_find_call_rel32(data: bytes, start_va: int, target_va: int):
    hits = []
    for i in range(len(data) - 5):
        if data[i] == 0xE8:
            disp = struct.unpack_from("<i", data, i + 1)[0]
            if start_va + i + 5 + disp == target_va:
                hits.append(start_va + i)
    return hits


def patch_log_progress_x64(g: GoBinary, dry_run: bool) -> str:
    va = g.by_name[SYM_LOG_PROGRESS]
    sz = g.sizes[SYM_LOG_PROGRESS]
    write_va = g.by_name[SYM_WRITE_FILE]
    append_va = g.by_name[SYM_APPEND_FILE]
    s2b_va = g.by_name[SYM_STRING_TO_SLICE]
    off = g.va_to_off(va)
    code = bytes(g.data[off : off + sz])

    calls_write = _x86_find_call_rel32(code, va, write_va)
    calls_append = _x86_find_call_rel32(code, va, append_va)
    calls_s2b = _x86_find_call_rel32(code, va, s2b_va)

    if calls_append:
        return "UPSTREAM_FIXED"
    if not calls_write and b"\x90\x90\x90\xff\xd2" in code:
        return "ALREADY_PATCHED"
    if len(calls_write) != 1 or len(calls_s2b) != 1:
        raise RuntimeError(f"LogProgress(x64): unexpected call counts write={len(calls_write)} s2b={len(calls_s2b)}")

    call_write_va = calls_write[0]
    call_s2b_va = calls_s2b[0]

    ovw_disp = None
    m32 = code.find(b"\x44\x88\x84\x24", 0, 0x50)
    m8 = code.find(b"\x44\x88\x44\x24", 0, 0x50)
    if m32 != -1:
        ovw_disp = struct.unpack_from("<I", code, m32 + 4)[0]
    elif m8 != -1:
        ovw_disp = code[m8 + 4]
    else:
        raise RuntimeError("LogProgress(x64): could not locate overwrite param spill")

    s2b_rel = call_s2b_va - va
    pre_s2b = code[max(0, s2b_rel - 40) : s2b_rel]
    xor_idx = pre_s2b.rfind(b"\x31\xc0")
    if xor_idx == -1:
        raise RuntimeError("LogProgress(x64): could not find xor eax,eax before stringtoslicebyte")
    branch_end_va = (call_s2b_va - len(pre_s2b)) + xor_idx
    be_rel = branch_end_va - va
    if code[be_rel - 4 : be_rel - 1] != b"\x84\xd2\x74":
        raise RuntimeError("LogProgress(x64): unexpected overwrite branch encoding")
    if code[be_rel - 12 : be_rel - 8] == b"\x0f\xb6\x94\x24":
        branch_start_va = branch_end_va - 12
    elif code[be_rel - 9 : be_rel - 5] == b"\x0f\xb6\x54\x24":
        branch_start_va = branch_end_va - 9
    else:
        raise RuntimeError("LogProgress(x64): unexpected movzx encoding before overwrite check")

    jmp_va = call_s2b_va + 5
    jmp_rel = jmp_va - va
    if code[jmp_rel] != 0xE9:
        raise RuntimeError("LogProgress(x64): expected E9 jmp after stringtoslicebyte")
    write_setup_va = jmp_va + 5 + struct.unpack_from("<i", code, jmp_rel + 1)[0]
    cave_va = jmp_va + 5
    cave_avail = write_setup_va - cave_va
    if cave_avail < 120:
        raise RuntimeError(f"LogProgress(x64): cave too small ({cave_avail} B)")

    setup_bytes = code[write_setup_va - va : call_write_va - va]
    call_rdx_va = call_write_va + 3

    patch = bytearray(setup_bytes)
    cur = cave_va + len(patch)
    patch += b"\x48\x8d\x15" + rel32(cur + 7, write_va)
    cur += 7
    if ovw_disp <= 0x7F:
        patch += b"\x80\x7c\x24" + struct.pack("<B", ovw_disp) + b"\x00"
        cur += 5
    else:
        patch += b"\x80\xbc\x24" + struct.pack("<I", ovw_disp) + b"\x00"
        cur += 8
    patch += b"\x75\x07"
    cur += 2
    patch += b"\x48\x8d\x15" + rel32(cur + 7, append_va)
    cur += 7
    patch += b"\xe9" + rel32(cur + 5, call_rdx_va)
    cur += 5
    if len(patch) > cave_avail:
        raise RuntimeError(f"LogProgress(x64): cave overflow ({len(patch)} > {cave_avail})")

    if not dry_run:
        o1 = g.va_to_off(branch_start_va)
        g.data[o1 : o1 + (branch_end_va - branch_start_va)] = b"\x90" * (branch_end_va - branch_start_va)
        o2 = g.va_to_off(jmp_va)
        g.data[o2 : o2 + 5] = b"\x90" * 5
        o3 = g.va_to_off(cave_va)
        g.data[o3 : o3 + len(patch)] = patch
        g.data[o3 + len(patch) : o3 + cave_avail] = b"\xcc" * (cave_avail - len(patch))
        o4 = g.va_to_off(call_write_va)
        g.data[o4 : o4 + 5] = b"\x90\x90\x90\xff\xd2"

    return f"PATCHED (x64 cave={hex(cave_va)} {len(patch)}B, call_rdx={hex(call_rdx_va)})"


def patch_wait_bg_x64(g: GoBinary, dry_run: bool) -> str:
    va = g.by_name[SYM_WAIT_BG_F1]
    sz = g.sizes[SYM_WAIT_BG_F1]
    memeq_va = g.by_name[SYM_MEMEQUAL]
    utf8_va = g.by_name[SYM_TO_UTF8]
    errorf_va = g.by_name[SYM_FMT_ERRORF]
    off = g.va_to_off(va)
    code = bytes(g.data[off : off + sz])

    if b"\x48\x83\x7d\x90\x00\x41\x0f\x94\xc0" in code:
        return "ALREADY_PATCHED"

    calls_memeq = _x86_find_call_rel32(code, va, memeq_va)
    calls_utf8 = _x86_find_call_rel32(code, va, utf8_va)
    calls_errorf = _x86_find_call_rel32(code, va, errorf_va)
    if len(calls_memeq) != 1 or len(calls_utf8) != 1 or len(calls_errorf) != 1:
        raise RuntimeError(
            f"waitInBackground.func1(x64): unexpected anchors memeq={len(calls_memeq)} utf8={len(calls_utf8)} errf={len(calls_errorf)}"
        )
    call_memeq_va, call_utf8_va, call_errorf_va = calls_memeq[0], calls_utf8[0], calls_errorf[0]

    if b"\x48\x81\xec\x90\x00\x00\x00" not in code[:0x20]:
        raise RuntimeError("waitInBackground.func1(x64): frame size != 0x90 (unsupported build)")
    required_spills = (
        (b"\x48\x89\x8c\x24\x88\x00\x00\x00", "[rsp+0x88] lastLoggedOutput"),
        (b"\x48\x89\x5c\x24\x38", "[rsp+0x38] ctx.itab"),
        (b"\x48\x89\x5c\x24\x40", "[rsp+0x40] handle.itab"),
        (b"\x48\x89\x5c\x24\x50", "[rsp+0x50] ctx.data"),
        (b"\x48\x89\x54\x24\x58", "[rsp+0x58] handle.data"),
        (b"\x48\x89\x5c\x24\x30", "[rsp+0x30] output_len"),
        (b"\x48\x89\x44\x24\x48", "[rsp+0x48] output_ptr"),
        (b"\x48\x89\x44\x24\x60", "[rsp+0x60] withoutCancel.data"),
    )
    for pat, label in required_spills:
        if pat not in code[:0xD0]:
            raise RuntimeError(f"waitInBackground.func1(x64): missing expected spill {label}")
    g.verify_scratch_non_pointer(SYM_WAIT_BG_F1, 0x90, [0x20])

    cmp_rel = code.find(b"\x48\x8b\x8c\x24\x88\x00\x00\x00", 0, call_memeq_va - va)
    if cmp_rel == -1:
        raise RuntimeError("waitInBackground.func1(x64): missing mov rcx, [rsp+0x88]")
    cmp_start_va = va + cmp_rel
    reg1_avail = call_memeq_va - cmp_start_va
    if reg1_avail < 27:
        raise RuntimeError(f"waitInBackground.func1(x64): reg1 too small ({reg1_avail} B)")

    post_memeq_va = call_memeq_va + 5
    pm_rel = post_memeq_va - va
    if code[pm_rel : pm_rel + 4] != b"\x84\xc0\x0f\x85":
        raise RuntimeError("waitInBackground.func1(x64): unexpected post-memequal bytes")
    ret_eq_va = post_memeq_va + 8 + struct.unpack_from("<i", code, pm_rel + 4)[0]
    convt_start_va = post_memeq_va + 8

    pre_utf8_va = call_utf8_va - 10
    if code[pre_utf8_va - va : call_utf8_va - va] != b"\x48\x8b\x44\x24\x48\x48\x8b\x5c\x24\x30":
        raise RuntimeError("waitInBackground.func1(x64): unexpected pre-ToValidUTF8 loads")

    reg4_va = call_utf8_va + 5
    r4_slice = code[reg4_va - va : reg4_va - va + 48]
    if b"\x41\xb8\x01\x00\x00\x00" not in r4_slice:
        raise RuntimeError("waitInBackground.func1(x64): missing mov r8d, 1 (already fixed upstream?)")
    lea_idx = r4_slice.find(b"\x48\x8d\x1d")
    call_idx = r4_slice.find(b"\xff\xd2")
    if lea_idx == -1 or call_idx == -1:
        raise RuntimeError("waitInBackground.func1(x64): missing itab LEA or call rdx")
    lea_va = reg4_va + lea_idx
    lea_itab_target = lea_va + 7 + struct.unpack_from("<i", r4_slice, lea_idx + 3)[0]
    call_logp_va = reg4_va + call_idx

    err_jump_va = call_errorf_va + 5
    ef_rel = err_jump_va - va
    jne_idx = code.find(b"\x48\x85\xc0\x75", ef_rel, ef_rel + 12)
    if jne_idx == -1:
        raise RuntimeError("waitInBackground.func1(x64): missing test rax,rax; jne after fmt.errorf")
    report_err_va = (va + jne_idx + 5) + struct.unpack_from("<b", code, jne_idx + 4)[0]
    cave_va = err_jump_va + 2
    cave_avail = report_err_va - cave_va
    if cave_avail < 52:
        raise RuntimeError(f"waitInBackground.func1(x64): cave too small ({cave_avail} B)")

    entries = g.decode_pcdata(SYM_WAIT_BG_F1, 1)
    e_map1 = next((e for e in entries if e[2] == 1), None)
    e_map2 = next((e for e in entries if e[2] == 2), None)
    e_map5 = next((e for e in entries if e[2] == 5), None)
    if not (e_map1 and e_map2 and e_map5):
        raise RuntimeError("waitInBackground.func1(x64): unexpected PCDATA[1] maps")
    e_after5 = entries[entries.index(e_map5) + 1]
    if not (e_map1[6] == e_map2[5] and e_map5[5] == call_errorf_va and e_after5[2] == 0):
        raise RuntimeError("waitInBackground.func1(x64): PCDATA[1] layout mismatch")
    new_d1 = cmp_start_va - e_map1[5]
    new_d2 = e_map2[6] - cmp_start_va
    if not (0 < new_d1 < 0x80 and 0 < new_d2 < 0x80 and e_map1[4] < 0x80 and e_map2[4] < 0x80):
        raise RuntimeError("waitInBackground.func1(x64): PCDATA[1] delta exceeds 1B varint")

    delta_va = cmp_start_va + 15
    reg1 = bytearray()
    reg1 += b"\x31\xc9"                                   # xor ecx, ecx
    reg1 += b"\x48\x89\x4d\x90"                           # mov [rbp-0x70], rcx  (append_off = 0)
    reg1 += b"\x48\x8b\x55\xf8"                           # mov rdx, [rbp-0x08]  (lastLoggedOutput)
    reg1 += b"\xe9" + rel32(cmp_start_va + 15, cave_va)   # jmp cave_va
    reg1 += b"\x48\x8b\x5d\xa0"                           # mov rbx, [rbp-0x60]  (output_len)
    reg1 += b"\x48\x01\xd0"                               # add rax, rdx
    reg1 += b"\x48\x29\xd3"                               # sub rbx, rdx
    reg1 += b"\xeb" + rel8(delta_va + 12, call_utf8_va)   # jmp short call_utf8_va
    reg1 += b"\x90" * (reg1_avail - len(reg1))

    post_eq_va = cave_va + 29
    go_cad_va = post_eq_va + 18
    cave = bytearray()
    cave += b"\x48\x8b\x4a\x08"                                 # mov rcx, [rdx+8]
    cave += b"\x48\x85\xc9"                                     # test rcx, rcx
    cave += b"\x74" + rel8(cave_va + len(cave) + 2, go_cad_va)  # jz go_cad_va
    cave += b"\x48\x39\xcb"                                     # cmp rbx, rcx
    cave += b"\x72" + rel8(cave_va + len(cave) + 2, go_cad_va)  # jb go_cad_va
    cave += b"\x48\x8b\x1a"                                     # mov rbx, [rdx]
    cave += b"\xf6\x44\x0b\xff\x80"                             # test byte [rbx+rcx-1], 0x80
    cave += b"\x75" + rel8(cave_va + len(cave) + 2, go_cad_va)  # jnz go_cad_va
    cave += b"\xe9" + rel32(cave_va + len(cave) + 5, call_memeq_va)
    assert cave_va + len(cave) == post_eq_va
    cave += b"\x48\x8b\x55\xf8"                                 # mov rdx, [rbp-0x08]
    cave += b"\x48\x8b\x4a\x08"                                 # mov rcx, [rdx+8]
    cave += b"\x48\x39\x4d\xa0"                                 # cmp [rbp-0x60], rcx
    cave += b"\x74" + rel8(cave_va + len(cave) + 2, ret_eq_va)  # je short ret_eq_va
    cave += b"\x48\x89\x4d\x90"                                 # mov [rbp-0x70], rcx
    assert cave_va + len(cave) == go_cad_va
    cave += b"\xe9" + rel32(cave_va + len(cave) + 5, convt_start_va)

    reg2 = b"\x84\xc0\x0f\x85" + rel32(post_memeq_va + 8, post_eq_va)
    reg3 = b"\x48\x8b\x55\x90\x48\x8b\x45\xb8\xeb" + rel8(pre_utf8_va + 10, delta_va)

    reg4 = bytearray()
    reg4 += b"\x48\x8b\x55\xb0"                                 # mov rdx, [rbp-0x50] ([rsp+0x40])
    reg4 += b"\x48\x8b\x52\x18"                                 # mov rdx, [rdx+0x18]
    reg4 += b"\x48\x89\xc7"                                     # mov rdi, rax
    reg4 += b"\x48\x89\xde"                                     # mov rsi, rbx
    reg4 += b"\x48\x83\x7d\x90\x00"                             # cmp qword [rbp-0x70], 0
    reg4 += b"\x41\x0f\x94\xc0"                                 # sete r8b
    reg4 += b"\x48\x8b\x45\xc8"                                 # mov rax, [rbp-0x38] ([rsp+0x58])
    reg4 += b"\x48\x8d\x1d" + rel32(reg4_va + len(reg4) + 7, lea_itab_target)
    reg4 += b"\x48\x8b\x4d\xd0"                                 # mov rcx, [rbp-0x30] ([rsp+0x60])
    pad = call_logp_va - (reg4_va + len(reg4))
    if pad < 0:
        raise RuntimeError(f"waitInBackground.func1(x64): reg4 overflow by {-pad}B")
    reg4 += b"\x90" * pad + b"\xff\xd2"

    err_jmp = b"\xeb" + rel8(err_jump_va + 2, report_err_va)

    if not dry_run:
        for dst_va, blob in (
            (cmp_start_va, reg1),
            (post_memeq_va, reg2),
            (pre_utf8_va, reg3),
            (reg4_va, reg4),
            (err_jump_va, err_jmp),
        ):
            o = g.va_to_off(dst_va)
            g.data[o : o + len(blob)] = blob
        o = g.va_to_off(cave_va)
        g.data[o : o + len(cave)] = cave
        g.data[o + len(cave) : o + cave_avail] = b"\xcc" * (cave_avail - len(cave))
        g.data[e_map1[3]] = new_d1
        g.data[e_map2[3]] = new_d2
        g.data[e_map5[0]] = 0x03
        g.data[e_after5[0]] = 0x03

    return f"PATCHED (x64 cave={hex(cave_va)} {len(cave)}B/{cave_avail}B, call_logp={hex(call_logp_va)}, pcdata1 updated)"


def _a64_find_bl(code: bytes, start_va: int, target_va: int):
    hits = []
    for i in range(0, len(code) - 3, 4):
        w = struct.unpack_from("<I", code, i)[0]
        if a64_decode_bl(w, start_va + i) == target_va:
            hits.append(start_va + i)
    return hits


def patch_log_progress_arm64(g: GoBinary, dry_run: bool) -> str:
    va = g.by_name[SYM_LOG_PROGRESS]
    sz = g.sizes[SYM_LOG_PROGRESS]
    write_va = g.by_name[SYM_WRITE_FILE]
    append_va = g.by_name[SYM_APPEND_FILE]
    s2b_va = g.by_name[SYM_STRING_TO_SLICE]
    off = g.va_to_off(va)
    code = bytes(g.data[off : off + sz])

    calls_write = _a64_find_bl(code, va, write_va)
    calls_append = _a64_find_bl(code, va, append_va)
    calls_s2b = _a64_find_bl(code, va, s2b_va)

    if calls_append:
        return "UPSTREAM_FIXED"
    if not calls_write and a64_blr(16) in code:
        return "ALREADY_PATCHED"
    if len(calls_write) != 1 or len(calls_s2b) != 1:
        raise RuntimeError(f"LogProgress(arm64): unexpected bl counts write={len(calls_write)} s2b={len(calls_s2b)}")

    bl_write_va = calls_write[0]
    bl_s2b_va = calls_s2b[0]

    ovw_off = None
    for i in range(0, min(0x40, len(code)), 4):
        w = struct.unpack_from("<I", code, i)[0]
        if (w & 0xFFC003FF) == 0x390003E5:  # STRB W5, [SP, #imm12]
            ovw_off = (w >> 10) & 0xFFF
            break
    if ovw_off is None:
        raise RuntimeError("LogProgress(arm64): could not locate overwrite param spill")

    tbz_va = bl_s2b_va - 12
    ldrb_va = bl_s2b_va - 16
    w_ldrb = struct.unpack_from("<I", code, ldrb_va - va)[0]
    w_tbz = struct.unpack_from("<I", code, tbz_va - va)[0]
    if w_ldrb != (0x394003E0 | (ovw_off << 10)) or a64_decode_tbz(w_tbz, tbz_va) is None:
        raise RuntimeError("LogProgress(arm64): unexpected overwrite branch before stringtoslicebyte")

    b_after_s2b_va = bl_s2b_va + 4
    w_b = struct.unpack_from("<I", code, b_after_s2b_va - va)[0]
    write_setup_va = a64_decode_b(w_b, b_after_s2b_va)
    if write_setup_va is None:
        raise RuntimeError("LogProgress(arm64): expected unconditional B after stringtoslicebyte")

    cave_va = b_after_s2b_va + 4
    cave_avail = write_setup_va - cave_va
    setup_bytes = code[write_setup_va - va : bl_write_va - va]

    patch = bytearray(setup_bytes)
    cur = cave_va + len(patch)
    patch += a64_adrp_add(cur, write_va, 16)
    cur += 8
    patch += a64_ldr_uimm(17, 31, ovw_off, size=1)
    cur += 4
    patch += a64_cbz(cur, cur + 12, 17, nz=True, is64=False)
    cur += 4
    patch += a64_adrp_add(cur, append_va, 16)
    cur += 8
    patch += a64_b(cur, bl_write_va)
    cur += 4
    if len(patch) > cave_avail:
        raise RuntimeError(f"LogProgress(arm64): cave overflow ({len(patch)} > {cave_avail})")

    if not dry_run:
        o1 = g.va_to_off(ldrb_va)
        g.data[o1 : o1 + 8] = ARM64_NOP * 2
        o2 = g.va_to_off(b_after_s2b_va)
        g.data[o2 : o2 + 4] = ARM64_NOP
        o3 = g.va_to_off(cave_va)
        g.data[o3 : o3 + len(patch)] = patch
        rem_insns = (cave_avail - len(patch)) // 4
        g.data[o3 + len(patch) : o3 + cave_avail] = ARM64_NOP * rem_insns
        o4 = g.va_to_off(bl_write_va)
        g.data[o4 : o4 + 4] = a64_blr(16)

    return f"PATCHED (arm64 cave={hex(cave_va)} {len(patch)}B, blr_x16={hex(bl_write_va)})"


def patch_wait_bg_arm64(g: GoBinary, dry_run: bool) -> str:
    va = g.by_name[SYM_WAIT_BG_F1]
    sz = g.sizes[SYM_WAIT_BG_F1]
    memeq_va = g.by_name[SYM_MEMEQUAL]
    utf8_va = g.by_name[SYM_TO_UTF8]
    errorf_va = g.by_name[SYM_FMT_ERRORF]
    report_va = g.by_name[SYM_REPORT_ERR]
    off = g.va_to_off(va)
    code = bytes(g.data[off : off + sz])

    if a64_ldr_uimm(5, 31, 0x30, size=1) in code:
        return "ALREADY_PATCHED"

    calls_memeq = _a64_find_bl(code, va, memeq_va)
    calls_utf8 = _a64_find_bl(code, va, utf8_va)
    calls_errorf = _a64_find_bl(code, va, errorf_va)
    calls_report = _a64_find_bl(code, va, report_va)
    if not (len(calls_memeq) == 1 and len(calls_utf8) == 1 and len(calls_errorf) == 1 and len(calls_report) == 1):
        raise RuntimeError("waitInBackground.func1(arm64): unexpected BL anchors")
    bl_memeq_va, bl_utf8_va, bl_errorf_va, bl_report_va = (
        calls_memeq[0], calls_utf8[0], calls_errorf[0], calls_report[0]
    )

    if struct.pack("<I", 0xF8160FFE) not in code[:0x20]:
        raise RuntimeError("waitInBackground.func1(arm64): frame != 0xa0 (unsupported build)")
    required_arm64_spills = (
        (a64_str_uimm(1, 31, 0x48, size=8), "[sp+0x48] handle.itab"),
        (a64_str_uimm(2, 31, 0x60, size=8), "[sp+0x60] handle.data"),
        (a64_str_uimm(1, 31, 0x40, size=8), "[sp+0x40] ctx.itab"),
        (a64_str_uimm(2, 31, 0x58, size=8), "[sp+0x58] ctx.data"),
        (a64_str_uimm(2, 31, 0x90, size=8), "[sp+0x90] lastLoggedOutput"),
        (a64_str_uimm(1, 31, 0x38, size=8), "[sp+0x38] output_len"),
        (a64_str_uimm(0, 31, 0x50, size=8), "[sp+0x50] output_ptr"),
        (a64_str_uimm(0, 31, 0x68, size=8), "[sp+0x68] withoutCancel.data"),
    )
    for pat, label in required_arm64_spills:
        if pat not in code[:0xA0]:
            raise RuntimeError(f"waitInBackground.func1(arm64): missing expected spill {label}")
    g.verify_scratch_non_pointer(SYM_WAIT_BG_F1, 0xA0, [0x28, 0x30])

    cmp_start_va = bl_memeq_va - 24
    if code[cmp_start_va - va : cmp_start_va - va + 4] != a64_ldr_uimm(2, 31, 0x90, size=8):
        raise RuntimeError("waitInBackground.func1(arm64): missing ldr x2, [sp, #0x90] before memequal")

    post_memeq_va = bl_memeq_va + 4
    w_tbnz = struct.unpack_from("<I", code, post_memeq_va - va)[0]
    ret_eq_va = a64_decode_tbz(w_tbnz, post_memeq_va)
    if ret_eq_va is None:
        raise RuntimeError("waitInBackground.func1(arm64): missing tbnz after memequal")
    convt_start_va = post_memeq_va + 4

    pre_utf8_va = bl_utf8_va - 8
    if code[pre_utf8_va - va : bl_utf8_va - va] != (
        a64_ldr_uimm(0, 31, 0x50, size=8) + a64_ldr_uimm(1, 31, 0x38, size=8)
    ):
        raise RuntimeError("waitInBackground.func1(arm64): unexpected pre-ToValidUTF8 loads")

    # Verify `mov x5, #1` (ORR X5,XZR,#1 = 0xb24003e5, or MOVZ X5/W5,#1) between bl_utf8 and `blr x6`
    mov_x5_va = None
    blr_logp_va = None
    for pc in range(bl_utf8_va + 4, bl_utf8_va + 60, 4):
        w = struct.unpack_from("<I", code, pc - va)[0]
        if w in (0xB24003E5, 0xD2800025, 0x52800025) and mov_x5_va is None:
            mov_x5_va = pc
        if w == 0xD63F00C0:
            blr_logp_va = pc
            break
    if mov_x5_va is None or blr_logp_va is None:
        raise RuntimeError("waitInBackground.func1(arm64): missing mov x5,#1 or blr x6")

    cbz_ok_va = blr_logp_va + 4
    err_entry_va = cbz_ok_va + 4
    report_setup_va = bl_report_va - 16
    if code[report_setup_va - va : report_setup_va - va + 8] != (a64_mov_reg(2, 0) + a64_mov_reg(3, 1)):
        raise RuntimeError("waitInBackground.func1(arm64): unexpected ReportErrorContext setup")

    cave_va = err_entry_va + 4
    cave_avail = report_setup_va - cave_va
    if cave_avail < 84:
        raise RuntimeError(f"waitInBackground.func1(arm64): cave too small ({cave_avail} B)")

    entries = g.decode_pcdata(SYM_WAIT_BG_F1, 1)
    e_map1 = next((e for e in entries if e[2] == 1), None)
    e_map2 = next((e for e in entries if e[2] == 2), None)
    e_map4 = next((e for e in entries if e[2] == 4), None)
    e_map5 = next((e for e in entries if e[2] == 5), None)
    if not (e_map1 and e_map2 and e_map4 and e_map5):
        raise RuntimeError("waitInBackground.func1(arm64): unexpected PCDATA[1] maps")
    e_after5 = entries[entries.index(e_map5) + 1]
    if not (
        e_map1[6] == e_map2[5]
        and e_map4[5] == blr_logp_va
        and e_map5[5] == bl_errorf_va
        and e_after5[2] == 0
    ):
        raise RuntimeError("waitInBackground.func1(arm64): PCDATA[1] layout mismatch")

    new_d1 = (cmp_start_va - e_map1[5]) // 4
    new_d2 = (e_map2[6] - cmp_start_va) // 4
    new_d4 = (cave_va - e_map4[5]) // 4
    new_d5 = (e_map5[6] - cave_va) // 4
    for nm, dv in (("d1", new_d1), ("d2", new_d2), ("d4", new_d4), ("d5", new_d5)):
        if not (0 < dv < 0x80):
            raise RuntimeError(f"waitInBackground.func1(arm64): PCDATA[1] {nm}={dv} exceeds 1B varint")
    if not (e_map1[4] < 0x80 and e_map2[4] < 0x80 and e_map4[4] < 0x80 and e_map5[4] < 0x80):
        raise RuntimeError("waitInBackground.func1(arm64): existing PCDATA[1] delta > 1B")

    delta_va = cmp_start_va + 4
    reg1 = bytearray()
    reg1 += a64_b(cmp_start_va, cave_va)
    reg1 += a64_ldr_uimm(1, 31, 0x38, size=8)
    reg1 += a64_ldr_uimm(2, 31, 0x28, size=8)
    reg1 += a64_add_reg(0, 0, 2)
    reg1 += a64_sub_reg(1, 1, 2)
    reg1 += a64_b(cmp_start_va + 20, bl_utf8_va)
    assert len(reg1) == 24

    post_eq_va = cave_va + 14 * 4
    cave = bytearray()
    c = cave_va
    cave += a64_str_uimm(31, 31, 0x28, size=8); c += 4          # str xzr, [sp, #0x28]
    cave += a64_movz_imm(5, 1); c += 4                          # mov x5, #1
    cave += a64_str_uimm(5, 31, 0x30, size=1); c += 4           # strb w5, [sp, #0x30]
    cave += a64_ldr_uimm(2, 31, 0x90, size=8); c += 4           # ldr x2, [sp, #0x90]
    cave += a64_ldp(3, 4, 2, 0); c += 4                         # ldp x3, x4, [x2]
    cave += a64_cbz(c, convt_start_va, 4, nz=False); c += 4     # cbz x4, convt
    cave += a64_cmp_reg(1, 4); c += 4                           # cmp x1, x4
    cave += a64_bcond(c, convt_start_va, 3); c += 4             # b.lo convt
    cave += a64_sub_imm(5, 4, 1); c += 4                        # sub x5, x4, #1
    cave += a64_ldrb_reg(5, 3, 5); c += 4                       # ldrb w5, [x3, x5]
    cave += a64_tbnz(c, convt_start_va, 5, 7, nz=True); c += 4  # tbnz w5, #7, convt
    cave += a64_mov_reg(1, 3); c += 4                           # mov x1, x3
    cave += a64_mov_reg(2, 4); c += 4                           # mov x2, x4
    cave += a64_b(c, bl_memeq_va); c += 4                       # b bl_memeq_va
    assert c == post_eq_va
    cave += a64_ldr_uimm(2, 31, 0x90, size=8); c += 4           # ldr x2, [sp, #0x90]
    cave += a64_ldr_uimm(4, 2, 8, size=8); c += 4               # ldr x4, [x2, #8]
    cave += a64_ldr_uimm(1, 31, 0x38, size=8); c += 4           # ldr x1, [sp, #0x38]
    cave += a64_cmp_reg(1, 4); c += 4                           # cmp x1, x4
    cave += a64_bcond(c, ret_eq_va, 0); c += 4                  # b.eq ret_eq_va
    cave += a64_str_uimm(4, 31, 0x28, size=8); c += 4           # str x4, [sp, #0x28]
    cave += a64_str_uimm(31, 31, 0x30, size=1); c += 4          # strb wzr, [sp, #0x30]
    cave += a64_b(c, convt_start_va); c += 4                    # b convt_start_va
    if len(cave) > cave_avail:
        raise RuntimeError(f"waitInBackground.func1(arm64): cave overflow {len(cave)} > {cave_avail}")

    post_memeq_insn = a64_tbnz(post_memeq_va, post_eq_va, 0, 0, nz=True)  # tbnz w0, #0, post_eq_va
    pre_utf8_b = a64_b(pre_utf8_va + 4, delta_va)                         # replace `ldr x1, [sp, #0x38]` with `b delta_va`
    ldrb_ovw = a64_ldr_uimm(5, 31, 0x30, size=1)                          # replace `mov x5, #1` with `ldrb w5, [sp, #0x30]`
    err_b = a64_b(err_entry_va, report_setup_va)                          # pass err directly to ReportErrorContext

    if not dry_run:
        for dst_va, blob in (
            (cmp_start_va, reg1),
            (post_memeq_va, post_memeq_insn),
            (pre_utf8_va + 4, pre_utf8_b),
            (mov_x5_va, ldrb_ovw),
            (err_entry_va, err_b),
        ):
            o = g.va_to_off(dst_va)
            g.data[o : o + len(blob)] = blob
        o = g.va_to_off(cave_va)
        g.data[o : o + len(cave)] = cave
        rem_insns = (cave_avail - len(cave)) // 4
        g.data[o + len(cave) : o + cave_avail] = ARM64_NOP * rem_insns
        g.data[e_map1[3]] = new_d1
        g.data[e_map2[3]] = new_d2
        g.data[e_map4[3]] = new_d4
        g.data[e_map5[3]] = new_d5
        g.data[e_map5[0]] = 0x03
        g.data[e_after5[0]] = 0x03

    return f"PATCHED (arm64 cave={hex(cave_va)} {len(cave)}B/{cave_avail}B, blr_x6={hex(blr_logp_va)}, pcdata1 updated)"


def finalize_pe_checksum(buf: bytearray) -> int:
    pe_off = struct.unpack_from("<I", buf, 0x3C)[0]
    opt_off = pe_off + 24
    if struct.unpack_from("<H", buf, opt_off)[0] != 0x20B:
        return 0
    sec_dir_off = opt_off + 144
    sec_rva, sec_sz = struct.unpack_from("<II", buf, sec_dir_off)
    if sec_rva and sec_sz:
        struct.pack_into("<II", buf, sec_dir_off, 0, 0)
        if sec_rva + sec_sz == len(buf):
            del buf[sec_rva:]
    ck_off = opt_off + 64
    struct.pack_into("<I", buf, ck_off, 0)
    checksum = 0
    rem = len(buf) % 4
    padded_len = len(buf) - rem
    for (val,) in struct.iter_unpack("<I", memoryview(buf)[:padded_len]):
        checksum += val
        if checksum > 0xFFFFFFFF:
            checksum = (checksum & 0xFFFFFFFF) + (checksum >> 32)
    if rem:
        tail = bytes(buf[padded_len:]) + b"\x00" * (4 - rem)
        checksum += struct.unpack("<I", tail)[0]
        if checksum > 0xFFFFFFFF:
            checksum = (checksum & 0xFFFFFFFF) + (checksum >> 32)
    checksum = (checksum & 0xFFFF) + (checksum >> 16)
    checksum = (checksum + (checksum >> 16)) & 0xFFFF
    checksum += len(buf)
    struct.pack_into("<I", buf, ck_off, checksum)
    return checksum


def adhoc_codesign_if_macos(path: str):
    if platform.system() != "Darwin":
        return
    if not shutil.which("codesign"):
        print("  [WARN] `codesign` not found; macOS may reject modified Mach-O until ad-hoc signed.")
        return
    r = subprocess.run(["codesign", "--force", "--sign", "-", path], capture_output=True, text=True)
    if r.returncode != 0:
        print(f"  [WARN] codesign failed: {r.stderr.strip()}")
    else:
        print("  Ad-hoc codesigned for macOS (codesign --force --sign -)")


def patch_binary_file(path: str, dry_run: bool = False, out_path: str = None):
    with open(path, "rb") as f:
        head = f.read(8)
    is_fat = head[:4] in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca")
    slices = []
    if is_fat:
        endian = ">" if head[:4] == b"\xca\xfe\xba\xbe" else "<"
        nfat = struct.unpack_from(f"{endian}I", head, 4)[0]
        with open(path, "rb") as f:
            f.seek(8)
            for _ in range(nfat):
                _cputype, _cpusub, offset, size, _align = struct.unpack(f"{endian}IIIII", f.read(20))
                slices.append((offset, size))
    else:
        slices.append((0, 0))

    results = []
    full_buf = None
    dirty = False
    if not dry_run and is_fat:
        with open(path, "rb") as f:
            full_buf = bytearray(f.read())

    for s_off, s_sz in slices:
        g = GoBinary(path, slice_offset=s_off, slice_size=s_sz)
        if g.arch == "amd64":
            r1 = patch_log_progress_x64(g, dry_run=dry_run)
            r2 = patch_wait_bg_x64(g, dry_run=dry_run)
        elif g.arch == "arm64":
            r1 = patch_log_progress_arm64(g, dry_run=dry_run)
            r2 = patch_wait_bg_arm64(g, dry_run=dry_run)
        else:
            raise RuntimeError(f"Unsupported architecture: {g.arch}")
        results.append((g.fmt, g.arch, r1, r2))

        if not dry_run and (r1.startswith("PATCHED") or r2.startswith("PATCHED")):
            dirty = True
            if is_fat:
                full_buf[s_off : s_off + s_sz] = g.data
            else:
                if g.fmt == "PE":
                    finalize_pe_checksum(g.data)
                full_buf = g.data

    if not dry_run and dirty and full_buf is not None:
        dst = os.path.abspath(out_path) if out_path else os.path.abspath(path)
        if not out_path:
            bak = dst + ".orig.bak"
            is_fresh_stock = all(r1 != "ALREADY_PATCHED" and r2 != "ALREADY_PATCHED" for _, _, r1, r2 in results)
            if is_fresh_stock or not os.path.exists(bak):
                shutil.copy2(dst, bak)
                print(f"  Backup saved: {bak}")
        tmp = dst + ".tmp"
        st_mode = os.stat(path).st_mode
        with open(tmp, "wb") as f:
            f.write(full_buf)
        os.chmod(tmp, st_mode)
        os.replace(tmp, dst)
        if results and results[0][0] == "MACH-O":
            adhoc_codesign_if_macos(dst)

    return results


def discover_binaries():
    sys_name = platform.system()
    candidates = []
    if sys_name == "Windows":
        la = os.environ.get("LOCALAPPDATA", "")
        pf = os.environ.get("ProgramFiles", r"C:\Program Files")
        candidates += [
            os.path.join(la, "Programs", "antigravity", "resources", "bin", "language_server.exe"),
            os.path.join(la, "Programs", "Antigravity", "resources", "bin", "language_server.exe"),
            os.path.join(pf, "Antigravity", "resources", "bin", "language_server.exe"),
            os.path.join(la, "agy", "bin", "agy.exe"),
        ]
        which_agy = shutil.which("agy")
        if which_agy:
            candidates.append(which_agy)
    elif sys_name == "Darwin":
        home = os.path.expanduser("~")
        candidates += [
            "/Applications/Antigravity.app/Contents/Resources/bin/language_server",
            os.path.join(home, "Applications/Antigravity.app/Contents/Resources/bin/language_server"),
            os.path.join(home, ".local/bin/agy"),
            "/usr/local/bin/agy",
            "/opt/homebrew/bin/agy",
        ]
        which_agy = shutil.which("agy")
        if which_agy:
            candidates.append(which_agy)
    else:
        home = os.path.expanduser("~")
        candidates += [
            "/opt/Antigravity/resources/bin/language_server",
            "/usr/share/antigravity/resources/bin/language_server",
            "/usr/lib/antigravity/resources/bin/language_server",
            os.path.join(home, ".local/share/antigravity/resources/bin/language_server"),
            os.path.join(home, ".local/bin/agy"),
            "/usr/local/bin/agy",
        ]
        which_agy = shutil.which("agy")
        if which_agy:
            candidates.append(which_agy)

    seen = set()
    found = []
    for c in candidates:
        if c and os.path.isfile(c):
            real = os.path.realpath(c)
            key = real.lower() if sys_name == "Windows" else real
            if key not in seen:
                seen.add(key)
                found.append(real)
    return found


def discover_app_storage():
    sys_name = platform.system()
    if sys_name == "Windows":
        p = os.path.join(os.environ.get("APPDATA", ""), "Antigravity", "app_storage.json")
    elif sys_name == "Darwin":
        p = os.path.expanduser("~/Library/Application Support/Antigravity/app_storage.json")
    else:
        xdg = os.environ.get("XDG_CONFIG_HOME", os.path.expanduser("~/.config"))
        p = os.path.join(xdg, "Antigravity", "app_storage.json")
    return p if os.path.isfile(p) else None


def prune_app_storage(path: str, threshold_bytes: int = 65536, apply: bool = False):
    before_sz = os.path.getsize(path)
    with open(path, "r", encoding="utf-8") as f:
        obj = json.load(f)
    if not isinstance(obj, dict):
        raise ValueError("app_storage.json root is not a JSON object")
    raw_comments = obj.get("comments")
    removed = []
    if isinstance(raw_comments, str):
        try:
            comments = json.loads(raw_comments)
        except Exception:
            comments = None
        if isinstance(comments, dict):
            for sec in ("files", "artifacts", "diffs", "drafts"):
                container = comments.get(sec)
                if not isinstance(container, dict):
                    continue
                for conv_id, fdict in container.items():
                    if not isinstance(fdict, dict):
                        continue
                    for _furi, items in fdict.items():
                        if not isinstance(items, list):
                            continue
                        for item in items:
                            if not isinstance(item, dict):
                                continue
                            isel = item.get("imageSelection")
                            if isinstance(isel, dict) and "croppedMedia" in isel:
                                sz = len(json.dumps(isel["croppedMedia"]))
                                if sz >= threshold_bytes:
                                    del isel["croppedMedia"]
                                    removed.append((sec, conv_id, item.get("commentId"), sz))
            if removed:
                obj["comments"] = json.dumps(comments, separators=(",", ":"))

    after_sz = before_sz
    if apply and removed:
        bak = path + ".orig.bak"
        shutil.copy2(path, bak)
        print(f"  Backup saved: {bak}")
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(obj, f, indent=2)
        os.replace(tmp, path)
        after_sz = os.path.getsize(path)
    return before_sz, after_sz, removed


def cmd_diagnose(args):
    print(f"antigravity-ssd-fix v{__version__} ({platform.system()} {platform.machine()})\n")

    bins = [args.target] if args.target else discover_binaries()
    print("=== 1. Binaries (IDE language_server & CLI agy) ===")
    if not bins:
        print("  No Antigravity binaries auto-detected. Pass --target <path> explicitly.")
    for b in bins:
        print(f"  {b} ({os.path.getsize(b)/1024/1024:.1f} MB)")
        try:
            res = patch_binary_file(b, dry_run=True)
            for fmt, arch, r1, r2 in res:
                s1 = "VULNERABLE" if r1.startswith("PATCHED") else r1
                s2 = "VULNERABLE" if r2.startswith("PATCHED") else r2
                print(f"    [{fmt} {arch}] LogProgress: {s1} | waitInBackground: {s2}")
        except Exception as e:
            print(f"    [CHECK ERROR] {e}")

    print("\n=== 2. app_storage.json (Electron UI state bloat) ===")
    sp = discover_app_storage()
    if sp:
        try:
            bsz, _, rem = prune_app_storage(sp, apply=False)
            print(f"  {sp}: {bsz/1024:.1f} KB")
            if rem:
                tot = sum(x[3] for x in rem)
                print(f"  [!] Found {len(rem)} bloated croppedMedia blob(s) totaling {tot/1024:.1f} KB -> run `clean-storage`")
            else:
                print("  OK (no oversized croppedMedia blobs)")
        except Exception as e:
            print(f"  [CHECK ERROR] {sp}: {e}")
    else:
        print("  Not found (IDE not installed or custom config dir)")

    print("\n=== 3. Task logs (task-*.log) ===")
    home = os.path.expanduser("~")
    for label, sub in (("IDE", ".gemini/antigravity/brain"), ("CLI", ".gemini/antigravity-cli/brain")):
        root = os.path.join(home, sub)
        if not os.path.isdir(root):
            continue
        logs = glob.glob(os.path.join(root, "*", ".system_generated", "tasks", "task-*.log"))
        if not logs:
            print(f"  {label}: 0 task-*.log files")
            continue
        sizes = sorted([(os.path.getsize(p), p) for p in logs], reverse=True)
        tot_mb = sum(x[0] for x in sizes) / 1024 / 1024
        max_mb = sizes[0][0] / 1024 / 1024
        print(f"  {label}: {len(sizes)} files, total {tot_mb:.2f} MB, largest {max_mb:.2f} MB ({os.path.basename(sizes[0][1])})")


def cmd_clean_storage(args):
    sp = args.target or discover_app_storage()
    if not sp or not os.path.isfile(sp):
        sys.exit("app_storage.json not found (pass --target <path>).")
    try:
        bsz, asz, rem = prune_app_storage(sp, apply=not args.dry_run)
    except PermissionError:
        sys.exit(f"  [ERROR] File is locked/in use: {sp}\n  Close Antigravity first, then retry.")
    except (json.JSONDecodeError, ValueError) as e:
        sys.exit(f"  [ERROR] Invalid app_storage.json ({sp}): {e}")
    print(f"Target: {sp} ({bsz/1024:.1f} KB)")
    if not rem:
        print("  Already clean (no oversized croppedMedia blobs).")
        return
    for sec, cid, cmid, sz in rem:
        print(f"  croppedMedia: section={sec} conv={cid[:8]}... comment={cmid} size={sz/1024:.1f} KB")
    if args.dry_run:
        print("  [dry-run] No changes written.")
    else:
        print(f"  Cleaned: {bsz/1024:.1f} KB -> {asz/1024:.1f} KB ({bsz/max(1, asz):.1f}x smaller)")


def cmd_patch(args):
    bins = [args.target] if args.target else discover_binaries()
    if not bins:
        sys.exit("No Antigravity binaries found. Pass --target <path>.")
    if args.out and len(bins) != 1:
        sys.exit("--out requires a single --target binary.")
    for b in bins:
        print(f"Patching: {b}")
        try:
            res = patch_binary_file(b, dry_run=args.dry_run, out_path=args.out)
            for fmt, arch, r1, r2 in res:
                print(f"  [{fmt} {arch}] LogProgress:            {r1}")
                print(f"  [{fmt} {arch}] waitInBackground.func1: {r2}")
        except PermissionError:
            sys.exit(f"  [ERROR] File is locked/in use: {b}\n  Close Antigravity / agy processes first, then retry.")


def cmd_restore(args):
    bins = [args.target] if args.target else discover_binaries()
    if not bins:
        sys.exit("No Antigravity binaries found. Pass --target <path>.")
    for b in bins:
        bak = b + ".orig.bak"
        if not os.path.isfile(bak):
            print(f"  [SKIP] No backup found: {bak}")
            continue
        if not args.force:
            try:
                res = patch_binary_file(b, dry_run=True)
                is_patched = any(r1 == "ALREADY_PATCHED" or r2 == "ALREADY_PATCHED" for _, _, r1, r2 in res)
                if not is_patched:
                    print(f"  [SKIP] {b} is not patched (already stock/updated). Pass --force to overwrite with {bak}.")
                    continue
            except Exception as e:
                print(f"  [SKIP] Could not verify {b} ({e}). Pass --force to overwrite with {bak}.")
                continue
        try:
            shutil.copy2(bak, b)
            print(f"  Restored: {b} <- {bak}")
        except PermissionError:
            sys.exit(f"  [ERROR] File is locked/in use: {b}\n  Close Antigravity / agy processes first, then retry.")


def main():
    ap = argparse.ArgumentParser(
        prog="antigravity_ssd_fix.py",
        description="Fix Google Antigravity IDE & CLI SSD write amplification (Windows / macOS / Linux).",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_diag = sub.add_parser("diagnose", help="Read-only audit of binaries, app_storage.json, and task logs")
    p_diag.add_argument("--target", help="Optional explicit path to a binary")
    p_diag.set_defaults(func=cmd_diagnose)

    p_clean = sub.add_parser("clean-storage", help="Prune bloated inline croppedMedia blobs in app_storage.json (zero binary risk)")
    p_clean.add_argument("--target", help="Optional explicit path to app_storage.json")
    p_clean.add_argument("--dry-run", action="store_true")
    p_clean.set_defaults(func=cmd_clean_storage)

    p_patch = sub.add_parser("patch", help="Patch LogProgress + waitInBackground to use true O_APPEND delta writes")
    p_patch.add_argument("--target", help="Optional explicit path to language_server / agy binary")
    p_patch.add_argument("--out", help="Write patched binary to a separate file (requires --target)")
    p_patch.add_argument("--dry-run", action="store_true")
    p_patch.set_defaults(func=cmd_patch)

    p_rest = sub.add_parser("restore", help="Restore original .orig.bak binary backup(s)")
    p_rest.add_argument("--target", help="Optional explicit path to binary")
    p_rest.add_argument("--force", action="store_true", help="Restore even if target is not currently patched")
    p_rest.set_defaults(func=cmd_restore)

    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
