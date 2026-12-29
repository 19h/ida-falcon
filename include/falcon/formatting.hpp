#pragma once

#include "falcon/architecture.hpp"

#include <string>

namespace falcon {

std::string assembly(const Instruction& insn, Profile profile);

constexpr const char* size_suffix(Byte width) noexcept {
    switch (width) {
    case 1:
        return ".b8";
    case 2:
        return ".b16";
    case 4:
        return ".b32";
    default:
        return "";
    }
}

} // namespace falcon
