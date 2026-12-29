#pragma once

#include "falcon/decoder.hpp"

#include <optional>

namespace falcon {

struct RegisterUse {
    Register reg;
    Access access;
    Byte operand;
    Byte offset;
    Byte bits;
};

struct Effects {
    std::array<RegisterUse, 24> registers{};
    Byte count = 0;
    std::optional<std::int32_t> stack_delta = 0;

    void record(
        Register reg,
        Access access,
        Byte operand = 0xff,
        Byte offset = 0,
        Byte bits = 32) noexcept;
};

[[nodiscard]] Effects effects(const Instruction& insn, Revision revision) noexcept;

// A missing value is the top element. A join can only discard constants.
class Constants {
public:
    using Value = std::optional<Address>;

    [[nodiscard]] Value get(Register reg) const noexcept;
    [[nodiscard]] Value address(const Operand& memory) const noexcept;
    void apply(const Instruction& insn) noexcept;
    bool intersect(const Constants& incoming) noexcept;

private:
    std::array<Value, 16> values_{};

    [[nodiscard]] Value evaluate(const Instruction& insn) const noexcept;
};

} // namespace falcon
