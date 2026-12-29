#pragma once

#include "falcon/architecture.hpp"

#include <expected>
#include <span>

namespace falcon {

enum class DecodeError : Byte {
    truncated,
    reserved,
    unsupported
};

struct Description {
    Operation op;
    Flow flow;
    Access first;
    Byte count;
    bool indirect;

    constexpr Access access(unsigned index) const noexcept {
        if (index >= count) {
            return Access::none;
        }

        return index == 0 ? first : Access::read;
    }
};

// Form zero is reserved for IDA's null instruction.
inline constexpr std::size_t form_capacity = 416;
std::span<const Description> descriptions() noexcept;

using Result = std::expected<Instruction, DecodeError>;

[[nodiscard]] Result decode(std::span<const Byte> input, Address pc, Profile profile = {}) noexcept;

} // namespace falcon
