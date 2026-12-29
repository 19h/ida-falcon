#include "module.hpp"

namespace falcon::ida {

void segment_header(outctx_t& ctx, ea_t start) {
    qstring name;
#if IDA_SDK_VERSION >= 940
    get_segment_name(&name, start);
#else
    get_segm_name(&name, getseg(start));
#endif

    ctx.gen_printf(0, COLSTR(".section", SCOLOR_ASMDIR) " %s", name.c_str());
}

void Processor::render(outctx_t& ctx) const {
    const auto& insn = ctx.insn;
    ctx.out_mnem(12, size_suffix(static_cast<Byte>(insn.auxpref)));

    const auto count = descriptions()[insn.itype].count;
    for (int i = 0; i < count; ++i) {
        if (i != 0) {
            ctx.out_symbol(',');
            ctx.out_char(' ');
        }

        if (insn.insnpref != always && i == count - 1) {
            ctx.out_line(condition_names[static_cast<Byte>(insn.insnpref)], COLOR_KEYWORD);
            ctx.out_symbol(',');
            ctx.out_char(' ');
        }

        ctx.out_one_operand(i);
    }

    ctx.out_immchar_cmts();
    ctx.flush_outbuf();
}

bool Processor::operand(outctx_t& ctx, const op_t& op) const {
    const auto reg = [&](Register index) { ctx.out_register(register_name(index, profile_)); };

    switch (op.type) {
    case o_reg:
        reg(static_cast<Register>(op.reg));
        return true;

    case o_near: {
        const auto target = to_ea(ctx.insn.cs, op.addr);
        if (!ctx.out_name_expr(op, target, static_cast<adiff_t>(op.addr))) {
            ctx.out_value(op, OOF_ADDR | OOFW_32);
        }

        return true;
    }

    case o_imm: {
        const auto kind = static_cast<Kind>(op.specflag1);
        const auto custom = is_defarg(get_flags(ctx.insn.ea), op.n);

        if (!custom && kind == Kind::flag) {
            ctx.out_register(flag_names[op.value]);
        } else if (!custom && kind == Kind::bitfield) {
            const auto start = static_cast<sval_t>(op.value & 31);
            const auto length = static_cast<sval_t>(op.value >> 5);

            ctx.out_long(start, 10);
            ctx.out_symbol(':');
            ctx.out_long(start + length, 10);
        } else {
            ctx.out_value(op, OOFW_32 | (op.specval ? OOF_SIGNED : 0));
        }

        return true;
    }

    case o_displ: {
        const auto index = static_cast<Register>(op.specflag2);
        const auto space = static_cast<Space>(op.specflag4);
        ctx.out_line(space == Space::data ? "D" : "I", COLOR_KEYWORD);
        ctx.out_symbol('[');
        reg(static_cast<Register>(op.reg));

        if (index != Register::none) {
            ctx.out_symbol('+');
            reg(index);
            if (op.specflag3 > 1) {
                ctx.out_symbol('*');
                ctx.out_long(op.specflag3, 10);
            }
        } else if (op.addr != 0 || is_defarg(get_flags(ctx.insn.ea), op.n)) {
            ctx.out_value(op, OOF_ADDR | OOFW_32 | OOFS_NEEDSIGN | OOF_SIGNED);
        }

        ctx.out_symbol(']');
        return true;
    }

    default:
        return false;
    }
}

} // namespace falcon::ida
