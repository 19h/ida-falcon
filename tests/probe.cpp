#include "falcon/analysis.hpp"
#include "falcon/formatting.hpp"

#include <algorithm>
#include <fstream>
#include <iostream>
#include <vector>

using namespace falcon;

namespace {

void trace(
    const std::vector<Byte>& image,
    Profile profile,
    Address base,
    Address entry,
    bool list) {
    std::vector<Address> pending{entry};
    std::vector<bool> visited(image.size());
    std::vector<bool> covered(image.size());
    std::array<unsigned, 256> histogram{};
    unsigned decoded = 0;
    unsigned invalid = 0;
    unsigned external = 0;
    unsigned overlap = 0;

    while (!pending.empty()) {
        const auto pc = pending.back();
        pending.pop_back();

        const auto offset = pc - base;
        if (offset >= image.size()) {
            ++external;
            continue;
        }
        if (visited[offset]) {
            continue;
        }
        visited[offset] = true;

        const auto insn = decode(std::span(image).subspan(offset), pc, profile);
        if (!insn) {
            ++invalid;
            continue;
        }

        for (unsigned i = 0; i < insn->length; ++i) {
            overlap += covered[offset + i];
            covered[offset + i] = true;
        }

        ++decoded;
        ++histogram[std::to_underlying(insn->op)];
        if (list) {
            std::cout << std::hex << pc << ' ' << unsigned(insn->length) << ' '
                      << assembly(*insn, profile) << '\n';
        }

        const auto flow = descriptions()[insn->form].flow;
        if (flow == Flow::next || flow == Flow::call || flow == Flow::branch) {
            pending.push_back(pc + insn->length);
        }

        for (const auto& operand : insn->operands) {
            if (operand.kind == Kind::target) {
                pending.push_back(operand.value);
            }
        }
    }

    if (list) {
        return;
    }

    std::cout << decoded << ' ' << invalid << ' ' << external << ' ' << overlap;
    for (unsigned i = 0; i < histogram.size(); ++i) {
        if (histogram[i] != 0) {
            std::cout << ' ' << mnemonic(static_cast<Operation>(i)) << '=' << histogram[i];
        }
    }
    std::cout << '\n';
}

} // namespace

int main(int argc, char** argv) {
    if (argc != 3 && argc != 5 && argc != 6) {
        return 2;
    }

    const auto found = std::ranges::find(revision_names, std::string_view(argv[1]));
    if (found == revision_names.end()) {
        return 2;
    }

    const Profile profile{revisions[found - revision_names.begin()], true};
    std::ifstream input(argv[2], std::ios::binary);
    if (!input) {
        return 2;
    }
    std::ios::sync_with_stdio(false);

    if (argc >= 5) {
        std::vector<Byte> image(std::istreambuf_iterator<char>{input}, {});
        trace(
            image,
            profile,
            std::stoul(argv[3], nullptr, 0),
            std::stoul(argv[4], nullptr, 0),
            argc == 6);
        return 0;
    }

    std::array<Byte, 8> slot;
    Address pc = 0;
    while (input.read(reinterpret_cast<char*>(slot.data()), slot.size())) {
        const auto insn = decode(slot, pc, profile);
        if (insn) {
            std::cout << unsigned(insn->length) << ' ' << assembly(*insn, profile) << '\n';
        } else {
            std::cout << "0\n";
        }

        pc += slot.size();
    }

    return input.eof() && input.gcount() == 0 ? 0 : 1;
}
