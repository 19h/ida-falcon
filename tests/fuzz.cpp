#include "falcon/analysis.hpp"
#include "falcon/discovery.hpp"
#include "falcon/formatting.hpp"

#include <algorithm>
#include <cstdlib>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    using namespace falcon;

    if (size == 0) {
        return 0;
    }

    const Profile profile{revisions[data[0] % revisions.size()], (data[0] & 8) != 0};
    auto input = std::span(data, size).subspan(1);
    Address pc = 0xfffffffc;
    Constants constants;

    const auto entry = pc + static_cast<Address>(data[0] % size);
    const auto starts = discover_functions(input, pc, entry, profile);
    if (!std::ranges::is_sorted(starts) || std::ranges::adjacent_find(starts) != starts.end()) {
        std::abort();
    }

    for (const auto offset : starts) {
        if (offset >= input.size() || pc + offset == entry ||
            !decode(input.subspan(offset), pc + offset, profile)) {
            std::abort();
        }
    }

    while (!input.empty()) {
        const auto result = decode(input, pc, profile);
        if (!result) {
            input = input.subspan(1);
            ++pc;
            continue;
        }

        const auto& insn = *result;
        if (insn.length < 2 || insn.length > input.size() || insn.count > insn.operands.size() ||
            insn.form >= descriptions().size() || assembly(insn, profile).empty()) {
            std::abort();
        }

        const auto exact = decode(input.first(insn.length), pc, profile);
        if (!exact || exact->form != insn.form ||
            decode(input.first(insn.length - 1), pc, profile) ||
            !std::equal(input.begin(), input.begin() + insn.length, insn.encoding.begin())) {
            std::abort();
        }

        const auto usage = effects(insn, profile.revision);
        if (usage.count > usage.registers.size()) {
            std::abort();
        }

        constants.apply(insn);
        input = input.subspan(insn.length);
        pc += insn.length;
    }

    return 0;
}
