#pragma once

#include "falcon/decoder.hpp"

namespace falcon::detail {

// Register numbering follows the Falcon encoding diagrams. The first source
// register occupies the high nibble of byte one, the second the low nibble.
enum class Field : Byte {
    none,
    r0,
    r1,
    r2,
    r3,
    sr1,
    sr2,
    sp,
    flags,
    flag,
    trap_number,
    data_base,
    data_offset,
    data_index,
    data_alt,
    stack_offset,
    stack_index,
    io_base,
    io_offset,
    io_index,
    imm,
    signed_imm,
    high,
    bits,
    compact,
    absolute,
    long_address,
    relative,
    compare,
    crypto_a,
    crypto_b,
    crypto_immediate,
    stream
};

struct Format {
    Byte length;
    std::array<Field, 3> fields{};
    Byte condition = always;
    bool sized = false;
    bool coprocessor = false;
};

struct Dispatch {
    FormId start = 0;
    Byte shift = 0;
    Byte mask = 0;
};

inline constexpr unsigned indirect_command = 256;
inline constexpr unsigned direct_command = 257;

struct Table {
    std::array<Dispatch, 258> primary{};
    std::array<FormId, 1152> secondary{};
    unsigned used = 1;

    constexpr void insert(unsigned opcode, unsigned selector, Dispatch key, FormId id) {
        auto& entry = primary[opcode];
        if (entry.start == 0) {
            entry = key;
            entry.start = static_cast<FormId>(used);
            used += key.mask + 1;
            if (used > secondary.size()) {
                throw "Falcon secondary dispatch table is full";
            }
        }

        if (entry.shift != key.shift || entry.mask != key.mask || selector > entry.mask ||
            secondary[entry.start + selector] != 0) {
            throw "overlapping Falcon encodings";
        }

        secondary[entry.start + selector] = id;
    }
};

struct Catalogue {
    std::array<Table, revisions.size()> tables{};
    std::array<Description, form_capacity> descriptions{};
    std::array<Format, form_capacity> formats{};
    FormId size = 1;
};

enum Profiles : Byte {
    original = 1 << std::to_underlying(Revision::v0),
    version3 = 1 << std::to_underlying(Revision::v3),
    version4 = 1 << std::to_underlying(Revision::v4),
    version5 = 1 << std::to_underlying(Revision::v5),
    version6 = 1 << std::to_underlying(Revision::v6),
    intermediate = version3 | version4,
    legacy = original | intermediate,
    modern = version5 | version6,
    since_v4 = version4 | modern,
    since_v3 = version3 | since_v4,
    all = legacy | modern
};

struct Encoding {
    unsigned opcode;
    unsigned selector = 0;
    Dispatch key{};
};

constexpr Encoding second(unsigned opcode, unsigned selector, Byte mask = 15) {
    return {opcode, selector, {0, 8, mask}};
}

constexpr Encoding third(unsigned opcode, unsigned selector) {
    return {opcode, selector, {0, 16, 15}};
}

constexpr unsigned required_bytes(Field source) {
    using enum Field;

    switch (source) {
    case r3:
    case flag:
    case data_alt:
    case data_offset:
    case io_offset:
    case stack_offset:
    case imm:
    case signed_imm:
    case high:
    case bits:
    case absolute:
    case long_address:
    case relative:
    case stream:
        return 3;
    case compare:
    case crypto_a:
    case crypto_b:
    case crypto_immediate:
        return 4;
    default:
        return 2;
    }
}

struct Builder : Catalogue {
    constexpr void define(
        unsigned profiles,
        Encoding encoding,
        Operation op,
        Byte length,
        Access access,
        Field first = Field::none,
        Field next = Field::none,
        Field last = Field::none,
        Flow flow = Flow::next,
        Byte condition = always,
        bool coprocessor = false) {
        if (size >= form_capacity || profiles == 0 || (profiles & ~all) != 0 || length < 2 ||
            length > 6 || encoding.key.shift >= length * 8 || required_bytes(first) > length ||
            required_bytes(next) > length || required_bytes(last) > length ||
            condition >= condition_names.size() || op == Operation::invalid ||
            (first == Field::none) != (access == Access::none) ||
            (next != Field::none && first == Field::none) ||
            (last != Field::none && next == Field::none)) {
            throw "invalid Falcon format";
        }

        const auto id = size++;
        const auto count = static_cast<Byte>(
            (first != Field::none) + (next != Field::none) + (last != Field::none));
        const bool indirect = (flow == Flow::jump || flow == Flow::call) && first == Field::r1;
        const bool sized =
            encoding.opcode < 0x40 && encoding.opcode != 0x3e && next != Field::compact;

        descriptions[id] = {op, flow, access, count, indirect};
        formats[id] = {length, {first, next, last}, condition, sized, coprocessor};

        for (unsigned index = 0; index < tables.size(); ++index) {
            if ((profiles & (1u << index)) == 0) {
                continue;
            }

            auto& table = tables[index];
            for (unsigned width = 0; width < (sized ? 3u : 1u); ++width) {
                table.insert(encoding.opcode | (width << 6), encoding.selector, encoding.key, id);
            }
        }
    }

    constexpr void sized_alu();
    constexpr void sized_memory();
    constexpr void unsized_alu();
    constexpr void control();
    constexpr void system();
    constexpr void commands();
};

} // namespace falcon::detail
