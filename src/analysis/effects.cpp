#include "falcon/analysis.hpp"

namespace falcon {

void Effects::record(Register reg, Access access, Byte operand, Byte offset, Byte bits) noexcept {
    if (reg != Register::none) {
        registers[count++] = {reg, access, operand, offset, bits};
    }
}

namespace {

void flags(Effects& result, const Instruction& insn, Revision revision) noexcept {
    using enum Operation;

    const bool early = revision == Revision::v0;
    const auto write_flags = [&](Byte start, Byte size) {
        result.record(Register::flags, Access::write, 0xff, start, size);
    };

    switch (insn.op) {
    case bra:
        if (insn.condition != always && !insn.width) {
            const auto select = insn.condition & 15;
            if (select < 12) {
                result.record(Register::flags, Access::read, 0xff, select, 1);
            } else if (insn.condition < 16) {
                result.record(Register::flags, Access::read, 0xff, 8, 1);
                result.record(Register::flags, Access::read, 0xff, 11, 1);
            } else {
                result.record(Register::flags, Access::read, 0xff, 9, select < 14 ? 3 : 2);
            }
        }
        break;

    case adc:
    case sbb:
    case shlc:
    case shrc:
        result.record(Register::flags, Access::read, 0xff, 8, 1);
        [[fallthrough]];
    case shl:
    case shr:
    case sar:
        if (early && insn.op != adc && insn.op != sbb) {
            write_flags(8, 1);
            break;
        }
        [[fallthrough]];
    case cmp:
    case add:
    case sub:
        if (insn.operands[0].base != Register::sp) {
            write_flags(8, 4);
        }
        break;

    case cmpu:
    case cmps:
        write_flags(8, 1);
        write_flags(11, 1);
        break;

    case neg:
    case bit_not:
    case hswap:
    case movf:
    case setf:
        write_flags(9, 3);
        break;

    case bit_and:
    case bit_xor:
    case bit_or:
        if (!early) {
            write_flags(8, 4);
        }
        break;

    case xbit:
        if (early) {
            break;
        }
        [[fallthrough]];
    case sext:
    case extr:
    case extrs:
        write_flags(10, 2);
        break;

    case setp:
        if (insn.operands[0].kind == Kind::reg) {
            result.record(Register::flags, Access::modify);
        }
        break;

    default:
        break;
    }
}

void interrupt_effects(Effects& result, Operation op, Revision revision) noexcept {
    if (op == Operation::iret) {
        const Byte count = revision >= Revision::v4 ? 3 : 2;
        result.record(Register::flags, Access::read, 0xff, 20, count);
        result.record(Register::flags, Access::write, 0xff, 16, count);

        return;
    }

    if (op != Operation::trap || revision == Revision::v0) {
        return;
    }

    // Software traps save the continuation PC. As with calls, the stack
    // delta at the continuation assumes a handler that returns normally.
    result.record(Register::pc, Access::modify);
    result.record(Register::sp, Access::modify);
    result.record(Register::tv, Access::read);
    result.record(Register::tstatus, Access::write);
    result.record(Register::flags, Access::modify, 0xff, 24, 1);

    if (revision >= Revision::v4) {
        result.record(Register::flags, Access::modify, 0xff, 16, 3);
        result.record(Register::flags, Access::write, 0xff, 20, 3);
    }
}

void stack(Effects& result, const Instruction& insn) noexcept {
    using enum Operation;

    const auto& first = insn.operands[0];
    const auto& second = insn.operands[1];
    const auto multiple = (std::to_underlying(first.base) + 1) * 4;

    switch (insn.op) {
    case push:
        result.stack_delta = -4;
        break;
    case pop:
        result.stack_delta = 4;
        break;
    case mpush:
        result.stack_delta = -multiple;
        break;
    case mpop:
    case mpopret:
    case mpopadd:
    case mpopaddret:
        result.stack_delta = multiple + static_cast<std::int32_t>(second.value & ~3u);
        break;
    case add:
    case mov:
        if (first.base == Register::sp) {
            if (second.kind == Kind::immediate) {
                result.stack_delta = static_cast<std::int32_t>(second.value & ~3u);
            } else {
                result.stack_delta.reset();
            }
        }
        return;
    case call:
    case lcall:
    case ret:
    case iret:
        // At a call's continuation IDA tracks the caller's restored SP.
        break;
    default:
        return;
    }

    result.record(Register::sp, Access::modify);
}

} // namespace

Effects effects(const Instruction& insn, Revision revision) noexcept {
    const auto& description = descriptions()[insn.form];
    Effects result;

    for (Byte i = 0; i < insn.count; ++i) {
        const auto& operand = insn.operands[i];
        const auto access = description.access(i);

        if (operand.kind == Kind::memory) {
            result.record(operand.base, Access::read, i);
            result.record(operand.index, Access::read, i);
        } else if (operand.kind == Kind::flag) {
            if (i == 0 || insn.operands[i - 1].base != Register::flags) {
                result.record(Register::flags, access, i, static_cast<Byte>(operand.value), 1);
            }
        } else if (operand.kind == Kind::reg) {
            if (operand.base == Register::flags && i + 1 < insn.count &&
                insn.operands[i + 1].kind == Kind::flag) {
                const auto bit = static_cast<Byte>(insn.operands[i + 1].value);
                result.record(operand.base, access, i, bit, 1);
            } else {
                const Byte width = operand.base >= Register::c0 ? 128
                                   : insn.width                 ? insn.width * 8
                                                                : 32;
                result.record(operand.base, access, i, 0, width);
            }
        }
    }

    if (insn.op >= Operation::mpush && insn.op <= Operation::mpopaddret) {
        for (Byte index = 0; index < std::to_underlying(insn.operands[0].base); ++index) {
            result.record(static_cast<Register>(index), description.first, 0);
        }
    }

    if (description.flow != Flow::next && description.flow != Flow::stop) {
        result.record(
            Register::pc,
            description.flow == Flow::returns ? Access::write : Access::modify);
    }
    if (insn.op == Operation::xcld || insn.op == Operation::xdld || insn.op == Operation::xdst) {
        result.record(
            insn.op == Operation::xcld ? Register::xcbase : Register::xdbase,
            Access::read);
        result.record(Register::xtargets, Access::read);
    }

    flags(result, insn, revision);
    interrupt_effects(result, insn.op, revision);
    stack(result, insn);

    return result;
}

} // namespace falcon
