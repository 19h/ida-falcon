#include "tables.hpp"

#include <algorithm>
#include <bit>
#include <cstring>

namespace falcon::detail {

constexpr Address sign_extend(Address value, unsigned bytes) noexcept {
    const Address top = 1u << (bytes * 8 - 1);

    return (value ^ top) - top;
}

struct Bits {
    std::uint64_t data;

    [[nodiscard]] constexpr Address get(unsigned offset, unsigned count) const noexcept {
        return static_cast<Address>((data >> offset) & ((1ULL << count) - 1));
    }

    [[nodiscard]] constexpr Register reg(unsigned offset) const noexcept {
        return static_cast<Register>(get(offset, 4));
    }
};

inline Operand memory(Field field, Bits word, Byte width) noexcept {
    using enum Field;

    const bool io = field >= io_base;
    const bool stack = field == stack_offset || field == stack_index;
    const auto scale = io ? Byte{4} : width;
    Operand result{Kind::memory, stack ? Register::sp : word.reg(12)};

    result.space = io ? Space::io : Space::data;
    result.scale = scale;

    if (field == data_offset || field == io_offset || field == stack_offset) {
        result.offset = 2;
        result.value = word.get(16, 8) * scale;
    } else if (
        field == data_index || field == data_alt || field == stack_index || field == io_index) {
        result.index = word.reg(field == data_alt ? 20 : 8);
    }

    return result;
}

inline Operand extract(
    Field field,
    Bits word,
    const Format& format,
    Byte width,
    Address pc) noexcept {
    using enum Field;

    const auto length = format.length;
    const auto constant = [](Address value, Byte offset, bool negative = false) {
        Operand result{Kind::immediate};
        result.value = value;
        result.offset = offset;
        result.signed_value = negative;

        return result;
    };

    switch (field) {
    case r0:
        return {Kind::reg, word.reg(0)};
    case r1:
        return {Kind::reg, word.reg(12)};
    case r2:
        return {Kind::reg, word.reg(8)};
    case r3:
        return {Kind::reg, word.reg(20)};
    case sr1:
        return {Kind::reg, static_cast<Register>(16 + word.get(12, 4))};
    case sr2:
        return {Kind::reg, static_cast<Register>(16 + word.get(8, 4))};
    case sp:
        return {Kind::reg, Register::sp};
    case flags:
        return {Kind::reg, Register::flags};
    case flag:
        return {Kind::flag, Register::flags, Register::none, Space::data, word.get(16, 5), 2};
    case trap_number:
        return constant(word.get(8, 2), 1);
    case crypto_a:
        return {Kind::reg, static_cast<Register>(32 + word.get(16, 3))};
    case crypto_b:
        return {Kind::reg, static_cast<Register>(32 + word.get(20, 3))};
    case crypto_immediate:
        return constant(word.get(20, 6), 2);
    case stream:
        return constant(word.get(16, 8), 2);
    case high:
        return constant(word.get(16, (length - 2) * 8) << 16, 2);
    case signed_imm:
        return constant(sign_extend(word.get(16, (length - 2) * 8), length - 2), 2, true);
    case imm:
        return constant(word.get(16, length == 3 ? 8 : 16), 2);
    case compact:
        return constant(sign_extend(word.get(8, (length - 1) * 8), length - 1), 1, length < 5);
    case compare:
        return constant(word.get(16, word.get(9, 1) ? 16 : 8), 2);
    case bits: {
        auto result = constant(word.get(16, length == 3 ? 8 : 10), 2);
        result.kind = Kind::bitfield;

        return result;
    }
    case relative:
    case absolute:
    case long_address: {
        Operand result{Kind::target};
        result.offset = field == long_address ? 1 : 2;
        if (field == relative && format.sized) {
            result.offset = static_cast<Byte>(3 + word.get(9, 1));
        }

        const auto bytes = length - result.offset;
        const auto encoded = word.get(result.offset * 8, bytes * 8);
        result.value = field == relative ? pc + sign_extend(encoded, bytes) : encoded;

        return result;
    }
    case none:
        return {};
    default:
        return memory(field, word, width);
    }
}

inline unsigned primary(Bits word) noexcept {
    const auto opcode = word.get(0, 8);
    if (opcode == 0xf2 && word.get(8, 4) == 12) {
        return indirect_command;
    }
    if (opcode == 0xf5 && word.get(8, 6) == 60 && word.get(31, 1)) {
        return direct_command;
    }

    return opcode;
}

} // namespace falcon::detail

namespace falcon {

std::span<const Description> descriptions() noexcept {
    return {detail::catalogue.descriptions.data(), detail::catalogue.size};
}

Result decode(std::span<const Byte> input, Address pc, Profile profile) noexcept {
    using namespace detail;

    if (input.size() < 2) {
        return std::unexpected(DecodeError::truncated);
    }
    if (profile.revision > Revision::v6) {
        return std::unexpected(DecodeError::unsupported);
    }

    std::uint64_t raw = 0;
    if (input.size() >= sizeof(raw)) {
        std::memcpy(&raw, input.data(), sizeof(raw));
    } else {
        std::memcpy(&raw, input.data(), std::min(input.size(), std::size_t{6}));
    }
    if constexpr (std::endian::native == std::endian::big) {
        raw = std::byteswap(raw);
    }

    const Bits word{raw};
    const auto key = primary(word);
    const auto& table = catalogue.tables[std::to_underlying(profile.revision)];
    const auto dispatch = table.primary[key];
    if (input.size() <= dispatch.shift / 8) {
        return std::unexpected(DecodeError::truncated);
    }

    const auto selector = (raw >> dispatch.shift) & dispatch.mask;
    const auto id = table.secondary[dispatch.start + selector];
    if (id == 0) {
        for (const auto& other : catalogue.tables) {
            const auto entry = other.primary[key];
            if (other.secondary[entry.start + ((raw >> entry.shift) & entry.mask)] != 0) {
                return std::unexpected(DecodeError::unsupported);
            }
        }

        return std::unexpected(DecodeError::reserved);
    }

    const auto& format = catalogue.formats[id];
    if (input.size() < format.length) {
        return std::unexpected(DecodeError::truncated);
    }
    if (format.coprocessor && !profile.coprocessor) {
        return std::unexpected(DecodeError::unsupported);
    }

    const auto& description = catalogue.descriptions[id];
    Instruction insn{id, description.op, format.length};
    insn.width = format.sized ? static_cast<Byte>(1u << (input[0] >> 6)) : 0;
    insn.condition = format.condition;
    insn.count = description.count;
    std::memcpy(insn.encoding.data(), input.data(), format.length);

    for (unsigned i = 0; i < insn.count; ++i) {
        const auto operand = extract(format.fields[i], word, format, insn.width, pc);
        if (operand.kind == Kind::flag) {
            const auto bit = operand.value;
            if (flag_names[bit] == nullptr || *flag_names[bit] == 0) {
                return std::unexpected(DecodeError::reserved);
            }
            if ((bit == 18 || bit == 22) && profile.revision < Revision::v4) {
                return std::unexpected(DecodeError::unsupported);
            }
        }

        insn.operands[i] = operand;
    }

    return insn;
}

} // namespace falcon
