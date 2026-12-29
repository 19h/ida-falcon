#include "tables.hpp"

#include <algorithm>
#include <bit>
#include <chrono>
#include <fstream>
#include <iostream>
#include <random>
#include <vector>

using namespace falcon;

namespace {

using Clock = std::chrono::steady_clock;
using Slot = std::array<Byte, 8>;
using Samples = std::vector<Slot>;

template <typename Function>
void measure(std::string_view name, const Samples& data, Function function) {
    std::array<double, 9> timings{};
    std::uint64_t checksum = 0;
    const auto cycles = 1 + 100000 / data.size();

    for (auto& sample : timings) {
        const auto start = Clock::now();
        for (std::size_t iteration = 0; iteration < cycles; ++iteration) {
            for (const auto& slot : data) {
                checksum += function(slot);
            }
        }

        const std::chrono::duration<double, std::nano> duration = Clock::now() - start;
        sample = duration.count() / (cycles * data.size());
    }

    std::ranges::sort(timings);
    std::cout << name << "   " << timings[4] << " ns median, " << timings.back()
              << " ns worst batch, " << 1000 / timings[4] << " M/s, checksum " << checksum << '\n';
}

Samples firmware(const char* path) {
    std::ifstream input(path, std::ios::binary);
    std::vector<Byte> bytes(std::istreambuf_iterator<char>{input}, {});
    Samples result;

    for (std::size_t offset = 0; offset < bytes.size();) {
        const auto tail = std::span(bytes).subspan(offset);
        const auto insn = decode(tail, static_cast<Address>(offset), {Revision::v5, true});
        if (!insn) {
            ++offset;
            continue;
        }

        Slot slot{};
        std::ranges::copy(tail.first(insn->length), slot.begin());
        result.push_back(slot);
        offset += insn->length;
    }

    return result;
}

} // namespace

int main(int argc, char** argv) {
    using namespace falcon::detail;

    std::vector<Pattern> patterns;
    visit_patterns(Revision::v5, [&](Pattern pattern) { patterns.push_back(pattern); });

    Samples random(65536);
    std::mt19937 generator(985);
    for (auto& slot : random) {
        for (auto& byte : slot) {
            byte = static_cast<Byte>(generator());
        }
    }

    const auto linear = [&](const Slot& slot) -> FormId {
        const auto raw = std::bit_cast<std::uint64_t>(slot);
        for (const auto& pattern : patterns) {
            if ((raw & pattern.mask) == pattern.value) {
                const auto& fields = catalogue.formats[pattern.id].fields;
                if (std::ranges::find(fields, Field::flag) != fields.end()) {
                    const auto* name = flag_names[slot[2] & 31];
                    if (!name || !*name) {
                        return 0;
                    }
                }

                return pattern.id;
            }
        }

        return 0;
    };

    const auto full = [](const Slot& slot) -> FormId {
        const auto result = decode(slot, 0, {Revision::v5, true});

        return result ? result->form : 0;
    };

    for (const auto& slot : random) {
        if (linear(slot) != full(slot)) {
            std::cerr << "Dispatch and linear classifier disagree\n";
            return 1;
        }
    }

    // Classification alone gives a lower bound for the sequential mask decoder.
    measure("linear classify", random, linear);
    measure("random decode", random, full);
    if (argc > 1) {
        const auto samples = firmware(argv[1]);
        if (samples.empty()) {
            return 1;
        }
        measure("firmware decode", samples, full);
    }
}
