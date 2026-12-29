#include "module.hpp"

namespace falcon::ida {
namespace {

// A bound only protects the indexed load if no other edge can bypass it.
bool fallthrough_predecessor(ea_t ea, insn_t& previous) {
    const auto from = get_first_cref_to(ea);
    if (from == BADADDR || get_next_cref_to(ea, from) != BADADDR || !is_flow(get_flags(ea))) {
        return false;
    }

    return decode_insn(&previous, from) > 0 && from + previous.size == ea;
}

bool valid_destination(ea_t target) {
    insn_t insn;
    const auto flags = get_flags(target);

    return is_loaded(target) && !is_data(flags) && !is_tail(flags) &&
           decode_insn(&insn, target) > 0;
}

} // namespace

bool Processor::recognize_switch(switch_info_t& info, const insn_t& jump) const {
    const auto& description = descriptions()[jump.itype];
    if (!description.indirect || description.flow != Flow::jump) {
        return false;
    }

    // cmpu.b32 index, last / bra a, default / ld.b32 dst, D[base+index*4] / bra dst
    insn_t load, guard, compare;
    if (!fallthrough_predecessor(jump.ea, load) || !fallthrough_predecessor(load.ea, guard) ||
        !fallthrough_predecessor(guard.ea, compare)) {
        return false;
    }

    const auto read = unpack(load);
    const auto& memory = read.operands[1];
    if (read.op != Operation::ld || read.width != 4 || load.ops[0].reg != jump.ops[0].reg ||
        memory.index == Register::none || memory.base == memory.index) {
        return false;
    }

    const auto branch = unpack(guard);
    const auto bound = unpack(compare);
    const auto& limit = bound.operands[1];
    if (branch.op != Operation::bra || branch.width != 0 || branch.condition != 12 ||
        bound.op != Operation::cmpu || bound.width != 4 || bound.operands[0].base != memory.index ||
        limit.kind != Kind::immediate || limit.value == 0 || limit.value >= 4096) {
        return false;
    }

    const auto base = incoming(compare.ea).get(memory.base);
    if (!base || (*base & 3) != 0) {
        return false;
    }

    const auto count = limit.value + 1;
    const auto table = data_address(Space::data, *base, count * 4);
    const auto fallback = to_ea(guard.cs, branch.operands[0].value);
    if (table == BADADDR || !valid_destination(fallback)) {
        return false;
    }

    for (unsigned i = 0; i < count; ++i) {
        const auto entry = table + ea_t{4} * i;
        for (unsigned j = 0; j < 4; ++j) {
            if (!is_loaded(entry + j) || is_code(get_flags(entry + j))) {
                return false;
            }
        }

        if (!valid_destination(code_origin(jump) + get_dword(entry))) {
            return false;
        }
    }

    info.startea = compare.ea;
    info.defjump = fallback;
    info.jumps = table;
    info.ncases = static_cast<ushort>(count);
    info.lowcase = 0;
    info.set_elbase(code_origin(jump));
    info.set_jtable_element_size(4);
    info.set_expr(std::to_underlying(memory.index), dt_dword);

    return true;
}

} // namespace falcon::ida
