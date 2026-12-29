#include "module.hpp"

namespace falcon::ida {
namespace {

void trace_stack(const insn_t& insn, const Effects& usage) {
    if (!may_trace_sp() || !usage.stack_delta || *usage.stack_delta == 0) {
        return;
    }

    const auto start = function_start(insn.ea);
    if (start == BADADDR) {
        return;
    }

#if IDA_SDK_VERSION >= 940
    add_func_auto_stkpnt(start, insn.ea + insn.size, *usage.stack_delta);
#else
    add_auto_stkpnt(get_func(start), insn.ea + insn.size, *usage.stack_delta);
#endif
}

void data_reference(
    const insn_t& insn,
    const Operand& memory,
    const op_t& op,
    const Constants& state,
    bool store) {
    const auto flags = get_flags(insn.ea);
    if (is_forced_operand(insn.ea, op.n)) {
        return;
    }

    if (op_adds_xrefs(flags, op.n)) {
        insn.add_off_drefs(op, store ? dr_W : dr_R, OOF_ADDR | OOFW_32);
        return;
    }

    if (memory.base == Register::sp) {
        if (memory.index == Register::none && may_create_stkvars() && !is_defarg(flags, op.n) &&
            function_start(insn.ea) != BADADDR &&
            insn.create_stkvar(op, static_cast<adiff_t>(op.addr), STKVAR_VALID_SIZE)) {
            op_stkvar(insn.ea, op.n);
        }
        return;
    }

    const auto logical = state.address(memory);
    if (!logical) {
        return;
    }

    const auto target = data_address(memory.space, *logical, get_dtype_size(op.dtype));
    if (target == BADADDR) {
        return;
    }

    if (is_unknown(get_flags(target))) {
        insn.create_op_data(target, op);
    }

    insn.add_dref(target, op.offb, store ? dr_W : dr_R);
}

} // namespace

Constants Processor::incoming(ea_t ea) const {
    // Collect a bounded predecessor graph. Missing edges, calls and exhausted
    // budgets are barriers. No decoded state survives an IDB edit or rebase.
    struct Node {
        ea_t address;
        unsigned parent;
        Constants state{};
        bool merged = false;
    };

    std::array<Node, 32> nodes{};
    nodes[0].address = ea;
    unsigned count = 1;

    for (unsigned i = 0; i < count; ++i) {
        const auto address = nodes[i].address;
        if (function_start(address) == address) {
            continue;
        }

        const auto mark = count;
        xrefblk_t edge;
        for (bool valid = edge.first_to(address, XREF_CODE); valid; valid = edge.next_to()) {
            if (count == nodes.size() || (edge.type != fl_F && edge.type != fl_JN) ||
                edge.from >= address || count - mark >= 4) {
                count = mark;
                break;
            }

            nodes[count++] = {edge.from, i};
        }
    }

    while (count > 1) {
        auto& current = nodes[--count];
        auto& parent = nodes[current.parent];

        insn_t predecessor;
        if (decode_insn(&predecessor, current.address) <= 0 ||
            predecessor.itype >= descriptions().size()) {
            current.state = {};
        } else {
            current.state.apply(unpack(predecessor));
        }

        if (parent.merged) {
            parent.state.intersect(current.state);
        } else {
            parent.state = current.state;
            parent.merged = true;
        }
    }

    return nodes[0].state;
}

bool Processor::emulate(const insn_t& insn) const {
    const auto core = unpack(insn);
    const auto& description = descriptions()[core.form];
    const auto flow = description.flow;
    bool falls_through = flow == Flow::next || flow == Flow::branch || flow == Flow::call;
    const auto flags = get_flags(insn.ea);

    for (Byte i = 0; i < core.count; ++i) {
        const auto& op = insn.ops[i];
        const auto& value = core.operands[i];

        if (op.type == o_imm) {
            set_immd(insn.ea);
            if (op_adds_xrefs(flags, i) && !is_forced_operand(insn.ea, i)) {
                insn.add_off_drefs(op, dr_O, OOFW_32 | (op.specval ? OOF_SIGNED : 0));
            }
        } else if (op.type == o_displ) {
            const auto state = value.base == Register::sp ? Constants{} : incoming(insn.ea);
            data_reference(insn, value, op, state, description.access(i) == Access::write);
        } else if (op.type == o_near || (i == 0 && description.indirect)) {
            const auto logical = description.indirect ? incoming(insn.ea).get(value.base)
                                                      : Constants::Value{value.value};
            if (!logical) {
                continue;
            }

            const auto target =
                description.indirect ? code_origin(insn) + *logical : to_ea(insn.cs, op.addr);
            const auto target_flags = get_flags(target);
            if (!is_loaded(target) || is_tail(target_flags) || is_data(target_flags)) {
                continue;
            }

            const bool call = flow == Flow::call;
            insn.add_cref(target, op.offb, call ? fl_CN : fl_JN);
            if (call && !func_does_return(target)) {
                falls_through = false;
            }
        }
    }

    if (falls_through && insn.ea + insn.size < segment_limit(insn.ea)) {
        insn.add_cref(insn.ea + insn.size, 0, fl_F);
        trace_stack(insn, effects(core, profile_.revision));
    }

    return true;
}

bool Processor::frame(ea_t entry) const {
    ushort saved = 0;
    sval_t locals = 0;
    auto cursor = entry;

    for (unsigned i = 0; i < 16; ++i) {
        insn_t insn;
        if (decode_insn(&insn, cursor) <= 0) {
            break;
        }

        const auto core = unpack(insn);
        if (core.op == Operation::push || core.op == Operation::mpush) {
            const auto delta = effects(core, profile_.revision).stack_delta;
            saved = static_cast<ushort>(saved - delta.value_or(0));
        } else if (core.op == Operation::add && core.operands[0].base == Register::sp) {
            const auto delta = effects(core, profile_.revision).stack_delta;
            if (delta && *delta < 0) {
                locals = -sval_t(*delta);
            }
            break;
        } else {
            break;
        }

        cursor += insn.size;
    }

#if IDA_SDK_VERSION >= 940
    return add_frame_ea(entry, locals, saved, 0);
#else
    return add_frame(get_func(entry), locals, saved, 0);
#endif
}

} // namespace falcon::ida
