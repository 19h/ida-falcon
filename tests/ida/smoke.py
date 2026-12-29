"""Executed by IDAPython inside the disposable test database."""

import os
import traceback

import ida_auto
import ida_bytes
import ida_funcs
import ida_ida
import ida_idaapi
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


def function_start(ea):
    if hasattr(ida_funcs, "get_func_start"):
        return ida_funcs.get_func_start(ea)

    function = ida_funcs.get_func(ea)
    return function.start_ea if function is not None else ida_idaapi.BADADDR


def check_entry(entry):
    start = ida_ida.inf_get_start_ea()
    require(start == entry, ("start", hex(start), hex(entry)))
    require(ida_bytes.is_code(ida_bytes.get_flags(entry)), ("code", line(entry)))

    require(function_start(entry) == entry, ("entry", line(entry)))


def check_pmu():
    # Decode independently of IDA's item map. A walk of defined heads alone
    # would silently miss calls in the very routines being tested.
    insn = ida_ua.insn_t()
    targets = set()
    covered = 0
    ea = 0
    while ea < ida_ida.inf_get_max_ea():
        length = ida_ua.decode_insn(insn, ea)
        require(length > 0, ("PMU layout", hex(ea)))
        if ida_bytes.is_code(ida_bytes.get_flags(ea)):
            covered += length

        if ida_idp.is_call_insn(insn) and insn.Op1.type == ida_ua.o_near:
            target = insn.Op1.addr
            require(target in idautils.CodeRefsFrom(ea, False), ("missing call", hex(ea)))
            require(function_start(target) == target, ("missing callee", hex(target)))
            targets.add(target)
        ea += length

    require(len(targets) == 250, ("PMU targets", len(targets)))
    require(covered >= 0.99 * ea, ("PMU coverage", covered, ea))
    for start in (0x18, 0x9812, 0x9905, 0xf0f):
        require(function_start(start) == start, ("PMU routine", hex(start)))
    require(function_start(0xf27) == 0xf0f, "split PMU branch target")
    require(ida_bytes.is_unknown(ida_bytes.get_flags(0x9a8a)), "PMU end padding")


def check_rescan():
    # Two disconnected calls, of which one is inside an explicit data item.
    ida_bytes.patch_bytes(0x20, bytes.fromhex("f3 25 00 f8 00 f8 00"))
    ida_bytes.patch_bytes(0x30, bytes.fromhex("f3 35 00 f8 00 f8 00"))
    require(ida_bytes.create_byte(0x30, 5), "define embedded data")
    ida_auto.auto_wait()
    require(function_start(0x20) == ida_idaapi.BADADDR, "unexpected rescan on reopen")

    ida_idp.process_config_directive("FALCON_DISCOVER = YES")
    ida_auto.auto_wait()
    require(function_start(0x20) == 0x20, "rescan caller")
    require(function_start(0x25) == 0x25, "rescan callee")
    require(ida_bytes.is_data(ida_bytes.get_flags(0x30)), "lost data")
    require(ida_bytes.is_unknown(ida_bytes.get_flags(0x35)), "call from defined data")


def test():
    phase = os.environ["FALCON_PHASE"]
    version = ida_kernwin.get_kernel_version()
    require(version.startswith(os.environ["FALCON_VERSION"]), version)
    require(ida_idp.ph_get_id() == 0xfa1c, ida_idp.ph_get_id())
    if phase == "disabled":
        require(not ida_ida.inf_is_auto_enabled(), "analysis unexpectedly enabled")
    else:
        ida_auto.auto_wait()

    if phase in ("truncated", "overlay", "disabled"):
        require(ida_ida.inf_get_start_ea() == ida_idaapi.BADADDR, "unexpected entry")
        require(ida_funcs.get_func_qty() == 0, "unexpected function")
        print("FALCON_OK", phase)
        return

    entry = {"offset": 0x804, "xusb": 0xe000}.get(phase, 0)
    check_entry(entry)

    if phase in ("offset", "stale"):
        other = 0x800 if phase == "offset" else 4
        require(function_start(other) == ida_idaapi.BADADDR, ("unexpected function", other))
        print("FALCON_OK", phase, line(entry))
        return

    if phase in ("v0", "v3"):
        expected = "movf.b32" if phase == "v0" else "mov.b32"
        require(expected in line(0), (phase, expected, line(0)))
        print("FALCON_OK", phase)
        return

    if phase == "xusb":
        require(0xe01c in idautils.CodeRefsFrom(0xe015, False), "XUSB branch")
        print("FALCON_OK", phase, line(entry))
        return

    if phase in ("disconnected", "rescan"):
        require(set(idautils.Functions()) == {0, 2, 14}, "disconnected functions")
        require(function_start(9) == 2, "internal branch target")
        require(14 in idautils.CodeRefsFrom(9, False), "disconnected call")
        if phase == "rescan":
            check_rescan()
        print("FALCON_OK", phase)
        return

    if phase in ("legacy", "ada_v5", "ada_v6"):
        call, destination = (10, 0x9e) if phase == "legacy" else (8, 0x9652)
        require("mov" in line(0) and "lcall" in line(call), (line(0), line(call)))
        require(destination in idautils.CodeRefsFrom(call, False), "firmware call")
        count = len(list(idautils.Functions()))
        if phase != "legacy":
            check_pmu()
        require(count >= 2, count)
        print("FALCON_OK", phase, count, "functions")
        return

    if phase == "create":
        require(16 in idautils.CodeRefsFrom(10, False), "initial call reference")
        require(function_start(16) == 16, "initial callee")
        require(ida_segment.add_segm(0, 0x10000, 0x10100, "DMEM", "DATA"), "DMEM")
        ida_bytes.patch_bytes(0x20, bytes.fromhex("01 20 b0 24 01 f4 0c 0b bc 12 38 f9 34"))
        ida_bytes.patch_bytes(0x30, bytes.fromhex("f8 00 f8 00 f8 00"))
        ida_bytes.patch_bytes(0x10020, bytes.fromhex("32 00 00 00 34 00 00 00"))
        ida_bytes.patch_bytes(0x40, bytes.fromhex("01 50 f9 15 f8 00"))
        ida_bytes.patch_bytes(0x50, bytes.fromhex("f8 00"))
        # The switch and indirect call are independent of the file entry.
        ida_auto.auto_make_proc(0x40)
        ida_auto.auto_make_proc(0x20)
        ida_auto.plan_and_wait(0, 0x12)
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
    require(function_start(16) == 16, "callee")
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
