#include "module.hpp"

#include <algorithm>
#include <charconv>

namespace falcon::ida {
namespace {

void pack(op_t& out, const Operand& op, Byte width) {
    out.dtype = dt_dword;
    out.offb = static_cast<char>(op.offset);
    out.specflag1 = static_cast<char>(op.kind);
    out.specflag2 = static_cast<char>(op.index);
    out.specflag3 = static_cast<char>(op.scale);
    out.specflag4 = static_cast<char>(op.space);
    out.specval = op.signed_value;
    out.reg = std::to_underlying(op.base);

    switch (op.kind) {
    case Kind::reg:
        out.type = o_reg;
        if (op.base >= Register::c0) {
            out.dtype = dt_byte16;
        }
        break;

    case Kind::target:
        out.type = o_near;
        out.addr = op.value;
        out.dtype = dt_code;
        break;

    case Kind::memory:
        out.type = o_displ;
        out.addr = op.value;
        out.dtype = width == 1 ? dt_byte : width == 2 ? dt_word : dt_dword;
        break;

    case Kind::immediate:
    case Kind::bitfield:
    case Kind::flag:
        out.type = o_imm;
        out.value = op.value;
        break;

    case Kind::none:
        out.type = o_void;
        break;
    }
}

} // namespace

int Processor::analyze(insn_t& output) const {
    std::array<Byte, 6> bytes;
    const auto available = std::min<ea_t>(bytes.size(), segment_limit(output.ea) - output.ea);
    const auto count = get_bytes(bytes.data(), static_cast<ssize_t>(available), output.ea);
    if (count < 2) {
        return 0;
    }

    const auto origin = code_origin(output);
    const auto pc = static_cast<Address>(output.ea - origin);
    const auto result = decode(std::span(bytes).first(count), pc, profile_);
    if (!result) {
        return 0;
    }

    output.itype = result->form;
    output.size = result->length;
    output.auxpref = result->width;
    output.insnpref = static_cast<char>(result->condition);

    for (unsigned i = 0; i < result->count; ++i) {
        pack(output.ops[i], result->operands[i], result->width);
        if (output.ops[i].type == o_near) {
            output.ops[i].addr += origin - to_ea(output.cs, 0);
        }
    }

    return output.size;
}

Instruction unpack(const insn_t& insn) {
    const auto& description = descriptions()[insn.itype];
    Instruction result{insn.itype, description.op, static_cast<Byte>(insn.size)};
    result.width = static_cast<Byte>(insn.auxpref);
    result.condition = static_cast<Byte>(insn.insnpref);
    result.count = description.count;

    for (unsigned i = 0; i < result.count; ++i) {
        const auto& op = insn.ops[i];
        auto& dst = result.operands[i];

        dst.kind = static_cast<Kind>(op.specflag1);
        dst.base = static_cast<Register>(op.reg);
        dst.index = static_cast<Register>(op.specflag2);
        dst.space = static_cast<Space>(op.specflag4);
        dst.scale = static_cast<Byte>(op.specflag3);
        dst.value = static_cast<Address>(op.type == o_imm ? op.value : op.addr);
        dst.offset = static_cast<Byte>(op.offb);
        dst.signed_value = op.specval != 0;
    }

    return result;
}

// Named segments survive rebases and do not require a separate mapping database.
// DMEM_F800, for example, maps its first byte to Falcon data address 0xf800.
ea_t data_address(Space space, Address logical, unsigned width) {
    const std::string_view prefix = space == Space::data ? "DMEM" : "IO";
    ea_t found = BADADDR;

    const auto segments = get_segm_qty();
    for (int i = 0; i < segments; ++i) {
#if IDA_SDK_VERSION >= 940
        segment_info_t info;
        if (!get_segment_info_by_num(&info, i, GSI_NAME)) {
            continue;
        }

        const std::string_view name = info.get_name();
#else
        const auto* segment = getnseg(i);
        if (!segment) {
            continue;
        }

        const range_t info = *segment;
        qstring buffer;
        get_segm_name(&buffer, segment);
        const std::string_view name = buffer.c_str();
#endif
        if (!name.starts_with(prefix)) {
            continue;
        }

        Address origin = 0;
        if (name.size() != prefix.size()) {
            if (name[prefix.size()] != '_') {
                continue;
            }

            const auto* end = name.data() + name.size();
            const auto parsed = std::from_chars(name.data() + prefix.size() + 1, end, origin, 16);
            if (parsed.ec != std::errc{} || parsed.ptr != end) {
                continue;
            }
        }

        if (logical < origin || ea_t(logical - origin) + width > info.size()) {
            continue;
        }
        if (found != BADADDR) {
            return BADADDR;
        }

        found = info.start_ea + (logical - origin);
    }

    return found;
}

} // namespace falcon::ida
