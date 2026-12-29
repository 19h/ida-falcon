#include "falcon/analysis.hpp"

namespace falcon {

Constants::Value Constants::get(Register reg) const noexcept {
    if (reg > Register::r15) {
        return std::nullopt;
    }

    return values_[std::to_underlying(reg)];
}

Constants::Value Constants::address(const Operand& memory) const noexcept {
    if (memory.kind != Kind::memory) {
        return std::nullopt;
    }

    const auto base = get(memory.base);
    if (!base) {
        return std::nullopt;
    }
    Address displacement = memory.value;
    if (memory.index != Register::none) {
        const auto index = get(memory.index);
        if (!index) {
            return std::nullopt;
        }

        displacement = *index * memory.scale;
    }

    // Both LD and ST touch the aligned DMEM unit, even for an unaligned base.
    const Address address = *base + displacement;
    if (memory.space == Space::data) {
        return address & ~(Address{memory.scale} - 1);
    }

    return address;
}

bool Constants::intersect(const Constants& incoming) noexcept {
    bool changed = false;
    for (unsigned i = 0; i < values_.size(); ++i) {
        if (values_[i] && values_[i] != incoming.values_[i]) {
            values_[i].reset();
            changed = true;
        }
    }

    return changed;
}

Constants::Value Constants::evaluate(const Instruction& insn) const noexcept {
    using enum Operation;

    const auto source = [&](unsigned i) -> Value {
        const auto& operand = insn.operands[i];
        if (operand.kind == Kind::immediate) {
            return operand.value;
        }

        return operand.kind == Kind::reg ? get(operand.base) : std::nullopt;
    };

    if (insn.op == clear) {
        return 0;
    }

    const auto rhs = source(insn.count - 1);
    if (!rhs) {
        return std::nullopt;
    }

    switch (insn.op) {
    case mov:
    case movf:
        return rhs;
    case neg:
        return 0u - *rhs;
    case bit_not:
        return ~*rhs;
    default:
        break;
    }

    const auto lhs = source(insn.count == 3 ? 1 : 0);
    if (!lhs) {
        return std::nullopt;
    }

    switch (insn.op) {
    case sethi:
        return (*lhs & 0xffff) | *rhs;
    case add:
        return *lhs + *rhs;
    case sub:
        return *lhs - *rhs;
    case bit_or:
        return *lhs | *rhs;
    case bit_and:
        return *lhs & *rhs;
    case bit_xor:
        return *lhs ^ *rhs;
    case shl:
        return *lhs << (*rhs & (insn.width * 8 - 1));
    case shr: {
        const auto mask = 0xffffffffu >> (32 - insn.width * 8);

        return (*lhs & mask) >> (*rhs & (insn.width * 8 - 1));
    }
    default:
        return std::nullopt;
    }
}

void Constants::apply(const Instruction& insn) noexcept {
    const auto& description = descriptions()[insn.form];
    if (description.flow == Flow::call || insn.op == Operation::trap) {
        values_ = {};
        return;
    }

    const auto& destination = insn.operands[0];
    if (destination.kind != Kind::reg || destination.base > Register::r15 ||
        (description.first != Access::write && description.first != Access::modify)) {
        return;
    }

    const auto index = std::to_underlying(destination.base);
    if (insn.op >= Operation::mpop && insn.op <= Operation::mpopaddret) {
        for (unsigned i = 0; i <= index; ++i) {
            values_[i].reset();
        }
        return;
    }

    auto value = evaluate(insn);
    if (value && insn.width > 0 && insn.width < 4) {
        const auto mask = (1u << (insn.width * 8)) - 1;
        const auto previous = values_[index];
        if (!previous) {
            value.reset();
        } else {
            value = (*previous & ~mask) | (*value & mask);
        }
    }

    values_[index] = value;
}

} // namespace falcon
