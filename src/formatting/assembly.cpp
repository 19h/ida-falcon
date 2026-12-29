#include "falcon/formatting.hpp"

#include <charconv>

namespace falcon {
namespace {

void number(std::string& out, Address value, bool signed_value = false) {
    if (signed_value && static_cast<std::int32_t>(value) < 0) {
        out += '-';
        value = 0u - value;
    }

    char buffer[8];
    const auto end = std::to_chars(buffer, buffer + sizeof(buffer), value, 16).ptr;
    out += "0x";
    out.append(buffer, end);
}

void render(std::string& out, const Operand& op, Profile profile) {
    switch (op.kind) {
    case Kind::reg:
        out += register_name(op.base, profile);
        break;

    case Kind::flag:
        out += flag_names[op.value];
        break;

    case Kind::memory:
        out += op.space == Space::data ? "D[" : "I[";
        out += register_name(op.base, profile);
        if (op.index != Register::none) {
            out += '+';
            out += register_name(op.index, profile);
            if (op.scale > 1) {
                out += '*';
                number(out, op.scale);
            }
        } else if (op.value != 0) {
            out += '+';
            number(out, op.value);
        }
        out += ']';
        break;

    case Kind::bitfield:
        number(out, op.value & 31);
        out += ':';
        number(out, (op.value & 31) + (op.value >> 5));
        break;

    case Kind::immediate:
    case Kind::target:
        number(out, op.value, op.signed_value);
        break;

    case Kind::none:
        break;
    }
}

} // namespace

std::string assembly(const Instruction& insn, Profile profile) {
    std::string out{mnemonic(insn.op)};
    out += size_suffix(insn.width);

    for (unsigned i = 0; i < insn.count; ++i) {
        out += i == 0 ? " " : ", ";
        if (insn.condition != always && i + 1 == insn.count) {
            out += condition_names[insn.condition];
            out += ", ";
        }

        render(out, insn.operands[i], profile);
    }

    return out;
}

} // namespace falcon
