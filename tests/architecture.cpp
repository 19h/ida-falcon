#include "falcon/analysis.hpp"
#include "falcon/discovery.hpp"
#include "falcon/formatting.hpp"

#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <random>
#include <source_location>
#include <vector>

using namespace falcon;

namespace {

void check(bool value, std::source_location where = std::source_location::current()) {
    if (!value) {
        std::cerr << where.file_name() << '(' << where.line() << ") failed\n";
        std::exit(1);
    }
}

Instruction example(
    std::initializer_list<Byte> bytes,
    std::string_view expected,
    Profile profile = {}) {
    const auto insn = decode(bytes, 0x100, profile);

    check(insn.has_value());
    check(insn->length == bytes.size());
    const auto text = assembly(*insn, profile);
    if (text != expected) {
        std::cerr << text << " != " << expected << '\n';
        std::exit(1);
    }

    for (unsigned length = 0; length < bytes.size(); ++length) {
        const auto cut = decode(std::span(bytes).first(length), 0x100, profile);
        check(!cut && cut.error() == DecodeError::truncated);
    }

    return *insn;
}

void golden() {
    example({0x01, 0x80}, "mov r1, -0x80");
    example({0x42, 0x00, 0x80}, "mov r2, -0x8000");
    example({0x83, 0, 0, 0x80}, "mov r3, -0x800000");
    example({0xd4, 0x78, 0x56, 0x34, 0x12}, "mov r4, 0x12345678");
    example({0x98, 0x12, 0xff}, "ld.b32 r2, D[r1+0x3fc]");
    example({0xbc, 0x12, 0x39}, "st.b32 D[r1+r3*0x4], r2");
    example({0x74, 0x20, 0x02}, "ld.b16 r2, D[sp+0x4]");
    example({0xf4, 0x1b, 0xfc}, "bra ne, 0xfc");
    example({0xb3, 0x1f, 0x34, 0x12, 0xfe, 0xff}, "bra.b32 r1, 0x1234, ne, 0xfe");
    example({0x7e, 0x78, 0x56, 0x34}, "lcall 0x345678");
    example({0xb8, 0x12, 0x34, 0x12, 2}, "sub.b32 r2, r1, 0x1234");
    example({0x00, 0x12, 0x80}, "st.b8 D[r1+0x80], r2", {Revision::v0});
    example({0xb9, 0x12, 0x02}, "movf.b32 r2, r1", {Revision::v0});
    example({0xb9, 0x12, 0x02}, "mov.b32 r2, r1", {Revision::v3});
    example({0xf5, 0x21, 0x20, 0x01}, "call 0x120", {Revision::v4});
    example({0xfe, 0xe2, 1}, "mov r2, xcbase1", {Revision::v6});
    example({0xf5, 0x3c, 0x12, 0x84}, "cmov c2, c1", {Revision::v5, true});

    check(!decode(std::array<Byte, 4>{0xf5, 0x3c, 0x12, 0x84}, 0));
    check(!decode(std::array<Byte, 3>{0xf4, 0x0f, 0}, 0));
    check(!decode(std::array<Byte, 3>{0xf4, 0x28, 18}, 0, {Revision::v3}));
    check(!decode(std::array<Byte, 4>{0x7e, 0, 0, 0}, 0, {Revision::v3}));
}

void analysis() {
    const auto push = example({0xf9, 0x32}, "mpush r3");
    check(effects(push, Revision::v5).stack_delta == -16);
    const auto pop = example({0xfb, 0x35, 0xf8}, "mpopaddret r3, -0x8");
    check(effects(pop, Revision::v5).stack_delta == 8);
    check(descriptions()[pop.form].flow == Flow::returns);

    Constants state;
    state.apply(example({1, 0xff}, "mov r1, -0x1"));
    state.apply(example({0xf1, 0x13, 0x34, 0x12}, "sethi r1, 0x12340000"));
    check(state.get(Register::r1) == 0x1234ffff);
    const auto unaligned = example({0xbf, 0x12}, "ld.b32 r2, D[r1]");
    check(state.address(unaligned.operands[1]) == 0x1234fffc);
    state.apply(example({0x3d, 0x14}, "clear.b8 r1"));
    check(state.get(Register::r1) == 0x1234ff00);
    const auto load = example({0x98, 0x12, 0x03}, "ld.b32 r2, D[r1+0xc]");
    check(state.address(load.operands[1]) == 0x1234ff0c);
    auto other = state;
    check(!other.intersect(state));
    other.apply(example({0xf3, 0x20, 0x01}, "call 0x120"));
    check(state.intersect(other));
    check(!state.get(Register::r1));
}

void flag_effects() {
    const auto adc = example({0x91, 0x12, 0x80}, "adc.b32 r2, r1, 0x80");
    const auto usage = effects(adc, Revision::v5);
    check(usage.count == 4);
    check(usage.registers[0].reg == Register::r2 && usage.registers[0].access == Access::write);
    check(usage.registers[1].reg == Register::r1 && usage.registers[1].access == Access::read);
    check(usage.registers[2].reg == Register::flags && usage.registers[2].bits == 1);
    check(usage.registers[3].access == Access::write && usage.registers[3].bits == 4);

    const auto logic = example({0xc4, 0x12, 0xff}, "and r2, r1, 0xff");
    check(effects(logic, Revision::v0).count == 2);
    check(effects(logic, Revision::v3).count == 3);

    const auto shift = example({0x36, 0x14, 0x01}, "shl.b8 r1, 0x1");
    check(effects(shift, Revision::v0).registers[1].bits == 1);
    check(effects(shift, Revision::v5).registers[1].bits == 4);

    const auto branch = example({0xf4, 0x16, 0}, "bra !p6, 0x100");
    const auto predicate = effects(branch, Revision::v4).registers[1];
    check(predicate.reg == Register::flags && predicate.offset == 6 && predicate.bits == 1);

    const auto indirect = example({0xf9, 0x21}, "add sp, r2");
    check(!effects(indirect, Revision::v6).stack_delta);
    const auto adjust = example({0xf4, 0x30, 0xff}, "add sp, -0x1");
    check(effects(adjust, Revision::v5).stack_delta == -4);

    const auto trap = example({0xf8, 0x09}, "trap 0x1");
    check(effects(trap, Revision::v3).count == 5);
    check(effects(trap, Revision::v5).count == 7);
    const auto iret = example({0xf8, 1}, "iret");
    const auto restore = effects(iret, Revision::v6);
    check(restore.registers[1].offset == 20 && restore.registers[1].bits == 3);
    check(restore.registers[2].offset == 16 && restore.registers[2].access == Access::write);
}

void discovery() {
    // The startup exit leaves a leaf, a caller and its callee unreachable.
    // The final unreferenced sequence has no supporting routine after it.
    constexpr Byte packed[]{
        0xf8, 0x02,       // exit
        0x01, 0x2a,       // mov r1, 0x2a
        0xf8, 0x00,       // ret
        0xf9, 0x12,       // mpush r1
        0xf3, 0x0d, 0x08, // call 0x80d
        0xfb, 0x11,       // mpopret r1
        0x02, 0x10,       // mov r2, 0x10
        0xf8, 0x00,       // ret
        0x03, 0x10,       // mov r3, 0x10
        0xf8, 0x00,       // ret
    };

    const auto starts = discover_functions(packed, 0x800, 0x800, {});
    check(starts == std::vector<Address>{2, 6, 13});
    check(discover_functions(packed, 0, 0, {}).empty());
    check(discover_functions(packed, 0x800, 0x900, {}).empty());

    constexpr DataRange caller[]{{6, 13}};
    constexpr DataRange operand[]{{9, 11}};
    constexpr DataRange callee[]{{13, 17}};
    check(discover_functions(packed, 0x800, 0x800, {}, caller).empty());
    check(discover_functions(packed, 0x800, 0x800, {}, operand).empty());
    check(discover_functions(packed, 0x800, 0x800, {}, callee).empty());

    // A branch target after a jump still belongs to the enclosing caller.
    // clang-format off
    constexpr Byte branch[]{
        0xf8, 0x02,             // exit
        0xf4, 0x0b, 0x07,       // bra e, 9
        0x3e, 0x0c, 0x00, 0x00, // lbra 12
        0xf3, 0x0e, 0x00,       // call 14
        0xf8, 0x00,             // ret
        0xf8, 0x00,             // ret
    };
    // clang-format on

    check(discover_functions(branch, 0, 0, {}) == std::vector<Address>{2, 14});

    constexpr Byte vector[]{0x01, 7, 0xfe, 0x10, 0, 0xf8, 2, 0xf8, 1};
    check(discover_functions(vector, 0, 0, {}) == std::vector<Address>{7});

    constexpr Byte legacy[]{0xf8, 2, 0xf5, 0x21, 8, 0, 0xf8, 0, 0xf8, 0};
    const auto v4 = discover_functions(legacy, 0, 0, {Revision::v4});
    check(v4 == std::vector<Address>{2, 8});

    // An apparent call in an immediate, a target inside another instruction,
    // or a caller ending in a truncated instruction must not seed a function.
    constexpr Byte immediate[]{0xd1, 0xf3, 7, 0, 0, 0xf8, 2, 0xf8, 0};
    constexpr Byte interior[]{0xf8, 2, 0xf3, 8, 0, 0xf8, 0, 0x01, 0x10, 0xf8, 0};
    constexpr Byte truncated[]{0xf8, 2, 0xf8, 0, 0xf3, 2, 0, 0x7e};
    check(discover_functions(immediate, 0, 0, {}).empty());
    check(discover_functions(interior, 0, 0, {}).empty());
    check(discover_functions(truncated, 0, 0, {}).empty());

    // clang-format off
    constexpr Byte separated[]{
        0xf8, 2,                // exit
        0x01, 1, 0xf8, 0,       // unreferenced routine before padding
        0, 0, 0, 0, 0, 0, 0, 0, // padding
        0xf3, 19, 0, 0xf8, 0,   // caller after padding
        0xf8, 0,                // ret
    };
    // clang-format on

    check(discover_functions(separated, 0, 0, {}) == std::vector<Address>{14, 19});
}

void sweep() {
    std::vector<bool> seen(descriptions().size());
    seen[0] = true;
    std::mt19937 generator(1234);

    for (auto revision : revisions) {
        const Profile profile{revision, true};
        for (unsigned key = 0; key < 65536; ++key) {
            for (unsigned tail = 0; tail < 32; ++tail) {
                const auto random = generator();
                const std::array<Byte, 6> bytes{
                    Byte(key),
                    Byte(key >> 8),
                    Byte(tail),
                    Byte(random),
                    Byte(tail),
                    Byte(random >> 8)};
                const auto insn = decode(bytes, random, profile);
                if (!insn) {
                    continue;
                }

                check(insn->count <= 3 && insn->length <= 6);
                if (!seen[insn->form]) {
                    for (unsigned length = 0; length < insn->length; ++length) {
                        check(!decode(std::span(bytes).first(length), random, profile));
                    }
                    seen[insn->form] = true;
                }
                check(effects(*insn, revision).count <= 24);
            }
        }
    }

    std::cout << std::ranges::count(seen, true) - 1 << " of " << seen.size() - 1
              << " encoding forms reached\n";
    check(std::ranges::find(seen, false) == seen.end());
}

} // namespace

int main() {
    golden();
    analysis();
    flag_effects();
    discovery();
    sweep();
}
