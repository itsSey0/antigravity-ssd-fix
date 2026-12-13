#!/usr/bin/env python3
"""Unicorn (x86_64 & ARM64) + PCDATA verification suite for antigravity_ssd_fix.py."""

import os
import struct
import sys
import tempfile
import unicorn as uc
import unicorn.arm64_const as a64
import unicorn.x86_const as x86

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from antigravity_ssd_fix import (  # noqa: E402
    GoBinary,
    SYM_APPEND_FILE,
    SYM_FMT_ERRORF,
    SYM_LOG_PROGRESS,
    SYM_MEMEQUAL,
    SYM_REPORT_ERR,
    SYM_STRING_TO_SLICE,
    SYM_TO_UTF8,
    SYM_WAIT_BG_F1,
    SYM_WRITE_FILE,
    patch_binary_file,
)

STACK_BASE = 0x70000000
STACK_SIZE = 0x100000
HEAP_BASE = 0x71000000
HEAP_SIZE = 0x200000


def _map_page_stub(mu, addr, insn_bytes):
    pg = addr & ~0xFFF
    try:
        mu.mem_map(pg, 0x1000)
    except uc.UcError:
        pass
    mu.mem_write(addr, insn_bytes)


def verify_x64_binary(g: GoBinary):
    sentinel = 0x7FFF0000
    stub_get_out = 0x7FFE1000
    stub_logp = 0x7FFE2000

    entries = g.decode_pcdata(SYM_WAIT_BG_F1, 1)
    def map_at(pc):
        for _vp, _uv, val, _dp, _d, a, b in entries:
            if a <= pc < b:
                return val
        return None
    wva = g.by_name[SYM_WAIT_BG_F1]
    assert map_at(wva + 0x65) == 2, f"x64 reg1 map={map_at(wva+0x65)}"
    assert map_at(wva + 0x74) == 2, f"x64 delta map={map_at(wva+0x74)}"
    assert map_at(wva + 0x13E) == 2, f"x64 cave map={map_at(wva+0x13E)}"

    lva = g.by_name[SYM_LOG_PROGRESS]
    lsz = g.sizes[SYM_LOG_PROGRESS]
    is_zero_va = g.by_name["google3/third_party/oneharness/internal/fs/fs.Path.IsZero"]
    s2b_va = g.by_name[SYM_STRING_TO_SLICE]
    write_va = g.by_name[SYM_WRITE_FILE]
    append_va = g.by_name[SYM_APPEND_FILE]
    read_va = g.by_name["google3/third_party/oneharness/internal/fs/fs.Path.ReadFile"]

    def run_lp(msg: bytes, ovw: int):
        mu = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64)
        cb = lva & ~0xFFF
        cl = ((lva + lsz - cb) + 0xFFF) & ~0xFFF
        mu.mem_map(cb, cl)
        mu.mem_write(cb, bytes(g.data[g.va_to_off(cb) : g.va_to_off(cb) + cl]))
        for t in (is_zero_va, s2b_va, write_va, append_va, read_va, sentinel):
            _map_page_stub(mu, t, b"\xc3")
        mu.mem_map(STACK_BASE, STACK_SIZE)
        mu.mem_map(HEAP_BASE, HEAP_SIZE)
        mu.mem_write(HEAP_BASE + 0x10, struct.pack("<Q", STACK_BASE))
        t_ptr = HEAP_BASE + 0x100
        mu.mem_write(t_ptr, struct.pack("<QQQQ", 0x11, 0x22, 0x33, 0x44))
        m_ptr = HEAP_BASE + 0x200
        mu.mem_write(m_ptr, msg)
        sl_ptr = HEAP_BASE + 0x400
        evs = []

        def hk(emu, addr, _sz, _ud):
            if addr == sentinel:
                emu.emu_stop()
            elif addr == is_zero_va:
                emu.reg_write(x86.UC_X86_REG_RAX, 0)
            elif addr == s2b_va:
                p, n = emu.reg_read(x86.UC_X86_REG_RBX), emu.reg_read(x86.UC_X86_REG_RCX)
                raw = bytes(emu.mem_read(p, n))
                emu.mem_write(sl_ptr, raw)
                emu.reg_write(x86.UC_X86_REG_RAX, sl_ptr)
                emu.reg_write(x86.UC_X86_REG_RBX, n)
                emu.reg_write(x86.UC_X86_REG_RCX, n)
            elif addr == read_va:
                evs.append(("READ_FORBIDDEN",))
                emu.emu_stop()
            elif addr in (write_va, append_va):
                kind = "WriteFile" if addr == write_va else "AppendFile"
                rsp = emu.reg_read(x86.UC_X86_REG_RSP)
                perm = struct.unpack("<I", bytes(emu.mem_read(rsp + 8, 4)))[0]
                dp, dl = emu.reg_read(x86.UC_X86_REG_R9), emu.reg_read(x86.UC_X86_REG_R10)
                evs.append((kind, bytes(emu.mem_read(dp, dl)), perm))
                emu.reg_write(x86.UC_X86_REG_RAX, 0)
                emu.reg_write(x86.UC_X86_REG_RBX, 0)

        mu.hook_add(uc.UC_HOOK_CODE, hk)
        rsp = STACK_BASE + STACK_SIZE - 0x200
        mu.mem_write(rsp, struct.pack("<Q", sentinel))
        mu.reg_write(x86.UC_X86_REG_RSP, rsp)
        mu.reg_write(x86.UC_X86_REG_R14, HEAP_BASE)
        mu.reg_write(x86.UC_X86_REG_RAX, t_ptr)
        mu.reg_write(x86.UC_X86_REG_RBX, 0xAA)
        mu.reg_write(x86.UC_X86_REG_RCX, 0xBB)
        mu.reg_write(x86.UC_X86_REG_RDI, m_ptr)
        mu.reg_write(x86.UC_X86_REG_RSI, len(msg))
        mu.reg_write(x86.UC_X86_REG_R8, ovw)
        mu.emu_start(lva, sentinel, count=5000)
        return evs

    assert run_lp(b"full\n", 1) == [("WriteFile", b"full\n", 0x1A4)]
    assert run_lp(b"delta\n", 0) == [("AppendFile", b"delta\n", 0x1A4)]

    wsz = g.sizes[SYM_WAIT_BG_F1]
    memeq_va = g.by_name[SYM_MEMEQUAL]
    convt_va = g.by_name["runtime.convT"]
    utf8_va = g.by_name[SYM_TO_UTF8]
    errorf_va = g.by_name[SYM_FMT_ERRORF]
    report_va = g.by_name[SYM_REPORT_ERR]

    wcode = bytes(g.data[g.va_to_off(wva) : g.va_to_off(wva) + wsz])
    wb_idx = wcode.find(b"\x83\x3d", 0x180)
    wb_va = wva + wb_idx + 7 + struct.unpack_from("<i", wcode, wb_idx + 2)[0]

    def run_wb(last_b: bytes, out_b: bytes, err: bool = False):
        mu = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64)
        cb = wva & ~0xFFF
        cl = ((wva + wsz - cb) + 0xFFF) & ~0xFFF
        mu.mem_map(cb, cl)
        mu.mem_write(cb, bytes(g.data[g.va_to_off(cb) : g.va_to_off(cb) + cl]))
        try:
            mu.mem_map(wb_va & ~0xFFF, 0x1000)
        except uc.UcError:
            pass
        for t in (memeq_va, convt_va, utf8_va, errorf_va, report_va, sentinel, stub_get_out, stub_logp):
            _map_page_stub(mu, t, b"\xc3")
        mu.mem_map(STACK_BASE, STACK_SIZE)
        mu.mem_map(HEAP_BASE, HEAP_SIZE)
        mu.mem_write(HEAP_BASE + 0x10, struct.pack("<Q", STACK_BASE))

        closure = HEAP_BASE + 0x100
        cmd_box, cmd_itab = HEAP_BASE + 0x200, HEAP_BASE + 0x240
        last_hdr, h_itab = HEAP_BASE + 0x300, HEAP_BASE + 0x340
        last_buf, out_buf = HEAP_BASE + 0x1000, HEAP_BASE + 0x20000
        mu.mem_write(last_buf, last_b)
        mu.mem_write(out_buf, out_b)
        mu.mem_write(last_hdr, struct.pack("<QQ", last_buf if last_b else 0, len(last_b)))
        mu.mem_write(cmd_itab + 0x28, struct.pack("<Q", stub_get_out))
        mu.mem_write(cmd_box, struct.pack("<QQ", cmd_itab, 0xC0DE))
        mu.mem_write(h_itab + 0x18, struct.pack("<Q", stub_logp))
        mu.mem_write(closure + 0x08, struct.pack("<Q", cmd_box))
        mu.mem_write(closure + 0x10, struct.pack("<Q", last_hdr))
        mu.mem_write(closure + 0x18, struct.pack("<Q", h_itab))
        mu.mem_write(closure + 0x20, struct.pack("<Q", 0xCAFE))
        mu.mem_write(closure + 0x28, struct.pack("<Q", 0x1234))
        mu.mem_write(closure + 0x30, struct.pack("<Q", 0x5678))

        evs = []

        def hk(emu, addr, _sz, _ud):
            if addr == sentinel:
                emu.emu_stop()
            elif addr == stub_get_out:
                emu.reg_write(x86.UC_X86_REG_RAX, out_buf)
                emu.reg_write(x86.UC_X86_REG_RBX, len(out_b))
            elif addr == memeq_va:
                p1, p2, n = emu.reg_read(x86.UC_X86_REG_RAX), emu.reg_read(x86.UC_X86_REG_RBX), emu.reg_read(x86.UC_X86_REG_RCX)
                eq = 1 if bytes(emu.mem_read(p1, n)) == bytes(emu.mem_read(p2, n)) else 0
                evs.append(("memeq", n, eq))
                emu.reg_write(x86.UC_X86_REG_RAX, eq)
            elif addr == convt_va:
                emu.reg_write(x86.UC_X86_REG_RAX, HEAP_BASE + 0x400)
            elif addr == utf8_va:
                p, n = emu.reg_read(x86.UC_X86_REG_RAX), emu.reg_read(x86.UC_X86_REG_RBX)
                evs.append(("utf8", bytes(emu.mem_read(p, n))))
            elif addr == stub_logp:
                mp, ml = emu.reg_read(x86.UC_X86_REG_RDI), emu.reg_read(x86.UC_X86_REG_RSI)
                ovw = emu.reg_read(x86.UC_X86_REG_R8) & 0xFF
                evs.append(("logp", bytes(emu.mem_read(mp, ml)), ovw))
                if err:
                    mu.mem_write(HEAP_BASE + 0x508, struct.pack("<Q", 0xEE1))
                    emu.reg_write(x86.UC_X86_REG_RAX, HEAP_BASE + 0x500)
                    emu.reg_write(x86.UC_X86_REG_RBX, 0xEE2)
                else:
                    emu.reg_write(x86.UC_X86_REG_RAX, 0)
                    emu.reg_write(x86.UC_X86_REG_RBX, 0)
            elif addr == errorf_va:
                evs.append(("errorf",))
                emu.reg_write(x86.UC_X86_REG_RAX, 0xEE1)
                emu.reg_write(x86.UC_X86_REG_RBX, 0xEE2)
            elif addr == report_va:
                evs.append(("report",))

        mu.hook_add(uc.UC_HOOK_CODE, hk)
        rsp = STACK_BASE + STACK_SIZE - 0x200
        mu.mem_write(rsp, struct.pack("<Q", sentinel))
        mu.reg_write(x86.UC_X86_REG_RSP, rsp)
        mu.reg_write(x86.UC_X86_REG_R14, HEAP_BASE)
        mu.reg_write(x86.UC_X86_REG_RDX, closure)
        mu.emu_start(wva, sentinel, count=10000)
        np, nl = struct.unpack("<QQ", bytes(mu.mem_read(last_hdr, 16)))
        return evs, (bytes(mu.mem_read(np, nl)) if nl else b"")

    _run_common_wait_cases(run_wb, expect_errorf=True)


def verify_arm64_binary(g: GoBinary):
    sentinel = 0x7FFF0000
    stub_get_out = 0x7FFE1000
    stub_logp = 0x7FFE2000
    a64_ret = struct.pack("<I", 0xD65F03C0)

    entries = g.decode_pcdata(SYM_WAIT_BG_F1, 1)
    def map_at(pc):
        for _vp, _uv, val, _dp, _d, a, b in entries:
            if a <= pc < b:
                return val
        return None
    wva = g.by_name[SYM_WAIT_BG_F1]
    assert map_at(wva + 0x50) == 2, f"arm64 reg1 map={map_at(wva+0x50)}"
    assert map_at(wva + 0x54) == 2, f"arm64 delta map={map_at(wva+0x54)}"
    assert map_at(wva + 0xD4) == 2, f"arm64 cave map={map_at(wva+0xD4)}"

    lva = g.by_name[SYM_LOG_PROGRESS]
    lsz = g.sizes[SYM_LOG_PROGRESS]
    is_zero_va = g.by_name["google3/third_party/oneharness/internal/fs/fs.Path.IsZero"]
    s2b_va = g.by_name[SYM_STRING_TO_SLICE]
    write_va = g.by_name[SYM_WRITE_FILE]
    append_va = g.by_name[SYM_APPEND_FILE]
    read_va = g.by_name["google3/third_party/oneharness/internal/fs/fs.Path.ReadFile"]

    def run_lp(msg: bytes, ovw: int):
        mu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
        cb = lva & ~0xFFF
        cl = ((lva + lsz - cb) + 0xFFF) & ~0xFFF
        mu.mem_map(cb, cl)
        mu.mem_write(cb, bytes(g.data[g.va_to_off(cb) : g.va_to_off(cb) + cl]))
        for t in (is_zero_va, s2b_va, write_va, append_va, read_va, sentinel):
            _map_page_stub(mu, t, a64_ret)
        mu.mem_map(STACK_BASE, STACK_SIZE)
        mu.mem_map(HEAP_BASE, HEAP_SIZE)
        mu.mem_write(HEAP_BASE + 0x10, struct.pack("<Q", STACK_BASE))
        t_ptr = HEAP_BASE + 0x100
        mu.mem_write(t_ptr, struct.pack("<QQQQ", 0x11, 0x22, 0x33, 0x44))
        m_ptr = HEAP_BASE + 0x200
        mu.mem_write(m_ptr, msg)
        sl_ptr = HEAP_BASE + 0x400
        evs = []

        def hk(emu, addr, _sz, _ud):
            if addr == sentinel:
                emu.emu_stop()
            elif addr == is_zero_va:
                emu.reg_write(a64.UC_ARM64_REG_X0, 0)
            elif addr == s2b_va:
                p, n = emu.reg_read(a64.UC_ARM64_REG_X1), emu.reg_read(a64.UC_ARM64_REG_X2)
                raw = bytes(emu.mem_read(p, n))
                emu.mem_write(sl_ptr, raw)
                emu.reg_write(a64.UC_ARM64_REG_X0, sl_ptr)
                emu.reg_write(a64.UC_ARM64_REG_X1, n)
                emu.reg_write(a64.UC_ARM64_REG_X2, n)
            elif addr == read_va:
                evs.append(("READ_FORBIDDEN",))
                emu.emu_stop()
            elif addr in (write_va, append_va):
                kind = "WriteFile" if addr == write_va else "AppendFile"
                dp, dl = emu.reg_read(a64.UC_ARM64_REG_X6), emu.reg_read(a64.UC_ARM64_REG_X7)
                perm = emu.reg_read(a64.UC_ARM64_REG_X9)
                evs.append((kind, bytes(emu.mem_read(dp, dl)), perm))
                emu.reg_write(a64.UC_ARM64_REG_X0, 0)
                emu.reg_write(a64.UC_ARM64_REG_X1, 0)

        mu.hook_add(uc.UC_HOOK_CODE, hk)
        sp = STACK_BASE + STACK_SIZE - 0x200
        mu.reg_write(a64.UC_ARM64_REG_SP, sp)
        mu.reg_write(a64.UC_ARM64_REG_X30, sentinel)
        mu.reg_write(a64.UC_ARM64_REG_X28, HEAP_BASE)
        mu.reg_write(a64.UC_ARM64_REG_X0, t_ptr)
        mu.reg_write(a64.UC_ARM64_REG_X1, 0xAA)
        mu.reg_write(a64.UC_ARM64_REG_X2, 0xBB)
        mu.reg_write(a64.UC_ARM64_REG_X3, m_ptr)
        mu.reg_write(a64.UC_ARM64_REG_X4, len(msg))
        mu.reg_write(a64.UC_ARM64_REG_X5, ovw)
        mu.emu_start(lva, sentinel, count=5000)
        return evs

    assert run_lp(b"full\n", 1) == [("WriteFile", b"full\n", 0x1A4)]
    assert run_lp(b"delta\n", 0) == [("AppendFile", b"delta\n", 0x1A4)]

    wsz = g.sizes[SYM_WAIT_BG_F1]
    memeq_va = g.by_name[SYM_MEMEQUAL]
    convt_va = g.by_name["runtime.convT"]
    utf8_va = g.by_name[SYM_TO_UTF8]
    report_va = g.by_name[SYM_REPORT_ERR]

    wcode = bytes(g.data[g.va_to_off(wva) : g.va_to_off(wva) + wsz])
    wb_page = None
    for i in range(0x140, wsz - 4, 4):
        w = struct.unpack_from("<I", wcode, i)[0]
        if (w & 0x9F00001F) == 0x9000001B:  # ADRP X27, page
            immlo = (w >> 29) & 3
            immhi = (w >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm & 0x100000:
                imm -= 0x200000
            wb_page = ((wva + i) & ~0xFFF) + (imm << 12)
            break

    def run_wb(last_b: bytes, out_b: bytes, err: bool = False):
        mu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
        cb = wva & ~0xFFF
        cl = ((wva + wsz - cb) + 0xFFF) & ~0xFFF
        mu.mem_map(cb, cl)
        mu.mem_write(cb, bytes(g.data[g.va_to_off(cb) : g.va_to_off(cb) + cl]))
        if wb_page:
            try:
                mu.mem_map(wb_page, 0x1000)
            except uc.UcError:
                pass
        for t in (memeq_va, convt_va, utf8_va, report_va, sentinel, stub_get_out, stub_logp):
            _map_page_stub(mu, t, a64_ret)
        mu.mem_map(STACK_BASE, STACK_SIZE)
        mu.mem_map(HEAP_BASE, HEAP_SIZE)
        mu.mem_write(HEAP_BASE + 0x10, struct.pack("<Q", STACK_BASE))

        closure = HEAP_BASE + 0x100
        cmd_box, cmd_itab = HEAP_BASE + 0x200, HEAP_BASE + 0x240
        last_hdr, h_itab = HEAP_BASE + 0x300, HEAP_BASE + 0x340
        last_buf, out_buf = HEAP_BASE + 0x1000, HEAP_BASE + 0x20000
        mu.mem_write(last_buf, last_b)
        mu.mem_write(out_buf, out_b)
        mu.mem_write(last_hdr, struct.pack("<QQ", last_buf if last_b else 0, len(last_b)))
        mu.mem_write(cmd_itab + 0x28, struct.pack("<Q", stub_get_out))
        mu.mem_write(cmd_box, struct.pack("<QQ", cmd_itab, 0xC0DE))
        mu.mem_write(h_itab + 0x18, struct.pack("<Q", stub_logp))
        mu.mem_write(closure + 0x08, struct.pack("<Q", cmd_box))
        mu.mem_write(closure + 0x10, struct.pack("<Q", last_hdr))
        mu.mem_write(closure + 0x18, struct.pack("<Q", h_itab))
        mu.mem_write(closure + 0x20, struct.pack("<Q", 0xCAFE))
        mu.mem_write(closure + 0x28, struct.pack("<Q", 0x1234))
        mu.mem_write(closure + 0x30, struct.pack("<Q", 0x5678))

        evs = []

        def hk(emu, addr, _sz, _ud):
            if addr == sentinel:
                emu.emu_stop()
            elif addr == stub_get_out:
                emu.reg_write(a64.UC_ARM64_REG_X0, out_buf)
                emu.reg_write(a64.UC_ARM64_REG_X1, len(out_b))
            elif addr == memeq_va:
                p1, p2, n = emu.reg_read(a64.UC_ARM64_REG_X0), emu.reg_read(a64.UC_ARM64_REG_X1), emu.reg_read(a64.UC_ARM64_REG_X2)
                eq = 1 if bytes(emu.mem_read(p1, n)) == bytes(emu.mem_read(p2, n)) else 0
                evs.append(("memeq", n, eq))
                emu.reg_write(a64.UC_ARM64_REG_X0, eq)
            elif addr == convt_va:
                emu.reg_write(a64.UC_ARM64_REG_X0, HEAP_BASE + 0x400)
            elif addr == utf8_va:
                p, n = emu.reg_read(a64.UC_ARM64_REG_X0), emu.reg_read(a64.UC_ARM64_REG_X1)
                evs.append(("utf8", bytes(emu.mem_read(p, n))))
            elif addr == stub_logp:
                mp, ml = emu.reg_read(a64.UC_ARM64_REG_X3), emu.reg_read(a64.UC_ARM64_REG_X4)
                ovw = emu.reg_read(a64.UC_ARM64_REG_X5) & 0xFF
                evs.append(("logp", bytes(emu.mem_read(mp, ml)), ovw))
                if err:
                    emu.reg_write(a64.UC_ARM64_REG_X0, 0xEE1)
                    emu.reg_write(a64.UC_ARM64_REG_X1, 0xEE2)
                else:
                    emu.reg_write(a64.UC_ARM64_REG_X0, 0)
                    emu.reg_write(a64.UC_ARM64_REG_X1, 0)
            elif addr == report_va:
                evs.append(("report",))

        mu.hook_add(uc.UC_HOOK_CODE, hk)
        sp = STACK_BASE + STACK_SIZE - 0x200
        mu.reg_write(a64.UC_ARM64_REG_SP, sp)
        mu.reg_write(a64.UC_ARM64_REG_X30, sentinel)
        mu.reg_write(a64.UC_ARM64_REG_X28, HEAP_BASE)
        mu.reg_write(a64.UC_ARM64_REG_X26, closure)
        mu.emu_start(wva, sentinel, count=10000)
        np, nl = struct.unpack("<QQ", bytes(mu.mem_read(last_hdr, 16)))
        return evs, (bytes(mu.mem_read(np, nl)) if nl else b"")

    _run_common_wait_cases(run_wb, expect_errorf=False)


def _run_common_wait_cases(run_wb, expect_errorf: bool):
    ev, nl = run_wb(b"", b"hello\n")
    assert ev == [("utf8", b"hello\n"), ("logp", b"hello\n", 1)] and nl == b"hello\n", ev
    ev, nl = run_wb(b"hello\n", b"hello\n")
    assert ev == [("memeq", 6, 1)] and nl == b"hello\n", ev
    ev, nl = run_wb(b"hello\n", b"hello\nworld\n")
    assert ev == [("memeq", 6, 1), ("utf8", b"world\n"), ("logp", b"world\n", 0)] and nl == b"hello\nworld\n", ev
    big = b"A" * 65536 + b"\n"
    ev, nl = run_wb(big, big + b"new 12 bytes")
    assert ev == [("memeq", len(big), 1), ("utf8", b"new 12 bytes"), ("logp", b"new 12 bytes", 0)] and len(nl) == len(big) + 12, ev
    ev, nl = run_wb(b"hello\n", b"hellX\nworld\n")
    assert ev == [("memeq", 6, 0), ("utf8", b"hellX\nworld\n"), ("logp", b"hellX\nworld\n", 1)] and nl == b"hellX\nworld\n", ev
    ev, nl = run_wb(b"hello\n", b"hi\n")
    assert ev == [("utf8", b"hi\n"), ("logp", b"hi\n", 1)] and nl == b"hi\n", ev
    ev, nl = run_wb(b"abc\xc3", b"abc\xc3\xa9")
    assert ev == [("utf8", b"abc\xc3\xa9"), ("logp", b"abc\xc3\xa9", 1)] and nl == b"abc\xc3\xa9", ev
    ev, nl = run_wb(b"hello\n", b"hello\nworld\n", err=True)
    expected_tail = [("errorf",), ("report",)] if expect_errorf else [("report",)]
    assert ev == [("memeq", 6, 1), ("utf8", b"world\n"), ("logp", b"world\n", 0)] + expected_tail and nl == b"hello\n", ev


def test_target(path: str):
    with tempfile.TemporaryDirectory() as td:
        out = os.path.join(td, "patched_bin")
        res = patch_binary_file(path, dry_run=False, out_path=out)
        fmt, arch, r1, r2 = res[0]
        print(f"=== {os.path.basename(path)} [{fmt} {arch}] ===")
        print(f"  LogProgress:      {r1}")
        print(f"  waitInBackground: {r2}")
        res2 = patch_binary_file(out, dry_run=True)
        assert res2[0][2] == "ALREADY_PATCHED" and res2[0][3] == "ALREADY_PATCHED", res2
        g = GoBinary(out)
        if arch == "amd64":
            verify_x64_binary(g)
        elif arch == "arm64":
            verify_arm64_binary(g)
        else:
            raise AssertionError(arch)
        print(f"  [PASS] ALL 10/10 Unicorn + PCDATA[1] + idempotence checks passed ({fmt} {arch})!")


def main():
    if len(sys.argv) < 2:
        sys.exit("Usage: python3 tests/test_unicorn.py <binary> [binary2 ...]")
    for p in sys.argv[1:]:
        test_target(p)
    print("\nALL TARGETS PASSED!")


if __name__ == "__main__":
    main()
