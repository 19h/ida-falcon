#pragma once

#include "catalogue.hpp"

namespace falcon::detail {

using Access::modify;
using Access::read;
using Access::write;

#include "sized.inc"
#include "unsized.inc"

inline constexpr Catalogue catalogue = []() consteval {
    Builder builder;
    builder.sized_alu();
    builder.sized_memory();
    builder.unsized_alu();
    builder.control();
    builder.system();
    builder.commands();

    return static_cast<Catalogue>(builder);
}();

// Produce a flat view for auditing and benchmarking. This is intentionally
// outside the hot path. Each key identifies the bits consumed by dispatch.
struct Pattern {
    std::uint64_t mask;
    std::uint64_t value;
    FormId id;
};

template <typename Visit>
void visit_patterns(Revision revision, Visit visit) {
    const auto& table = catalogue.tables[std::to_underlying(revision)];
    for (unsigned opcode = 0; opcode < table.primary.size(); ++opcode) {
        const auto dispatch = table.primary[opcode];
        for (unsigned selector = 0; selector <= dispatch.mask; ++selector) {
            const auto id = table.secondary[dispatch.start + selector];
            if (id == 0) {
                continue;
            }

            std::uint64_t mask = 0xff;
            std::uint64_t value = opcode;
            if (opcode == indirect_command) {
                mask = 0x0fff;
                value = 0x0cf2;
            } else if (opcode == direct_command) {
                mask = 0x80003fff;
                value = 0x80003cf5;
            } else if (opcode == 0xf5 && selector == 60) {
                mask |= 0x80000000;
            }

            mask |= std::uint64_t{dispatch.mask} << dispatch.shift;
            value |= std::uint64_t{selector} << dispatch.shift;
            visit(Pattern{mask, value, id});
        }
    }
}

} // namespace falcon::detail
