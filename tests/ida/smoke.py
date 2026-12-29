"""Executed by IDAPython inside the disposable test database."""

import os
import traceback

import ida_auto
import ida_bytes
import ida_funcs
import ida_ida
import ida_idp
import ida_kernwin
import ida_lines
import ida_nalt
import ida_pro
import ida_segment
import ida_ua
import idautils
import idc


def require(condition, detail):
    if not condition:
        raise RuntimeError(str(detail))


def line(ea):
    return ida_lines.tag_remove(ida_lines.generate_disasm_line(ea, 0) or "")


def test():
    phase = os.environ["FALCON_PHASE"]
    version = ida_kernwin.get_kernel_version()
    require(version.startswith(os.environ["FALCON_VERSION"]), version)
    require(ida_idp.ph_get_id() == 0xfa1c, ida_idp.ph_get_id())
    ida_auto.auto_wait()

    if phase in ("v0", "v3"):
        ida_bytes.del_items(0, ida_bytes.DELIT_SIMPLE, ida_ida.inf_get_max_ea())
        ida_bytes.patch_bytes(0, bytes.fromhex("b9 12 02 f8 00"))
        ida_ua.create_insn(0)
        ida_auto.auto_wait()
        expected = "movf.b32" if phase == "v0" else "mov.b32"
        require(expected in line(0), (phase, expected, line(0)))
        print("FALCON_OK", phase)
        return

    if phase in ("legacy", "ada"):
        ida_ua.create_insn(0)
        ida_funcs.add_func(0)
        ida_auto.auto_wait()

        call, destination = (10, 0x9e) if phase == "legacy" else (8, 0x9652)
        require("mov" in line(0) and "lcall" in line(call), (line(0), line(call)))
        require(destination in idautils.CodeRefsFrom(call, False), "firmware call")
        count = len(list(idautils.Functions()))
        require(count >= 2, count)
        print("FALCON_OK", phase, count, "functions")
        return

    if phase == "create":
        code = bytes.fromhex(
            "f9 32 "        # mpush r3
            "01 10 "        # mov r1, 0x10
            "98 12 01 "     # ld.b32 r2, D[r1+4]
            "f4 1b 06 "     # bra ne, 13
            "f3 10 00 "     # call 16
            "fb 31 "        # mpopret r3
            "00 "
            "f8 00"         # ret
        )
        ida_bytes.del_items(0, ida_bytes.DELIT_SIMPLE, ida_ida.inf_get_max_ea())
        ida_bytes.patch_bytes(0, code)
        require(ida_segment.add_segm(0, 0x10000, 0x10100, "DMEM", "DATA"), "DMEM")
        ida_bytes.patch_bytes(0x20, bytes.fromhex("01 20 b0 24 01 f4 0c 0b bc 12 38 f9 34"))
        ida_bytes.patch_bytes(0x30, bytes.fromhex("f8 00 f8 00 f8 00"))
        ida_bytes.patch_bytes(0x10020, bytes.fromhex("32 00 00 00 34 00 00 00"))
        ida_bytes.patch_bytes(0x40, bytes.fromhex("01 50 f9 15 f8 00"))
        ida_bytes.patch_bytes(0x50, bytes.fromhex("f8 00"))
        ida_ua.create_insn(0x40)
        ida_funcs.add_func(0x40)
        ida_ua.create_insn(0x20)
        ida_funcs.add_func(0x20)
        ida_ua.create_insn(0)
        ida_funcs.add_func(0)
        ida_auto.auto_wait()

    for ea, name, size in [(0, "mpush", 2), (2, "mov", 2), (4, "ld.b32", 3),
                           (7, "bra", 3), (10, "call", 3), (13, "mpopret", 2), (16, "ret", 2)]:
        insn = ida_ua.insn_t()
        require(ida_ua.decode_insn(insn, ea) == size, (ea, size))
        text = line(ea)
        print(ea, text)
        require(name in text, (ea, name, text))
        require(ida_idp.is_call_insn(insn) == (ea == 10), (ea, "call"))
        require(ida_idp.is_ret_insn(insn, 0) == (ea in (13, 16)), (ea, "return"))

    require(set(idautils.CodeRefsFrom(7, True)) == {10, 13}, "branch references")
    require(16 in idautils.CodeRefsFrom(10, False), "call reference")
    require(0x50 in idautils.CodeRefsFrom(0x42, False), "constant register call")
    require(not list(idautils.CodeRefsFrom(13, True)), "return fallthrough")
    require(0x10014 in idautils.DataRefsFrom(4), "data reference")
    require(ida_funcs.get_func(16) is not None, "callee")
    require(idc.get_spd(2) == -16, ("SP", idc.get_spd(2)))
    switch = ida_nalt.get_switch_info(0x2b)
    require(switch and switch.ncases == 2, ("switch", switch, line(0x2b)))
    require(switch.jumps == 0x10020 and switch.defjump == 0x30, "switch addresses")

    push = ida_ua.insn_t()
    ida_ua.decode_insn(push, 0)
    accesses = ida_idp.reg_accesses_t()
    require(ida_idp.ph_get_reg_accesses(accesses, push, 0) == 1, "register access callback")
    require({item.regnum for item in accesses} == {0, 1, 2, 3, 20}, "mpush registers")

    if phase == "reopen":
        result = ida_segment.rebase_program(0x2000, ida_segment.MSF_FIXONCE)
        require(result == ida_segment.MOVE_SEGM_OK, ("rebase", result))
        ida_auto.plan_and_wait(0x2000, 0x2036)
        require(0x200d in idautils.CodeRefsFrom(0x2007, False), "rebased branch")
        require(0x2010 in idautils.CodeRefsFrom(0x200a, False), ("rebased call", line(0x200a)))
        require(0x12014 in idautils.DataRefsFrom(0x2004), "rebased data")
    print("FALCON_OK", phase)


try:
    test()
except Exception:
    print(traceback.format_exc())
    ida_pro.qexit(1)

ida_pro.qexit(0)
