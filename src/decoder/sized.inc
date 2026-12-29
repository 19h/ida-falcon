// Included once inside falcon::detail, as part of constant evaluation.
constexpr void Builder::sized_alu() {
    using enum Field;
    using enum Operation;

    constexpr std::array arithmetic{
        Operation::add,
        adc,
        sub,
        sbb,
        shl,
        shr,
        invalid,
        sar,
        invalid,
        invalid,
        invalid,
        invalid,
        shlc,
        shrc};

    for (unsigned i = 0; i < arithmetic.size(); ++i) {
        const auto op = arithmetic[i];
        if (op == invalid) {
            continue;
        }

        define(all, {0x10 + i}, op, 3, write, r2, r1, imm);
        define(all, second(0x36, i), op, 3, modify, r1, imm);
        define(all, third(0x3b, i), op, 3, modify, r1, r2);
        define(all, third(0x3c, i), op, 3, write, r3, r1, r2);

        if (i < 4) {
            define(legacy, {0x20 + i}, op, 4, write, r2, r1, imm);
            define(modern, {0x38, i, {0, 32, 15}}, op, 5, write, r2, r1, imm);
            define(all, second(0x37, i), op, 4, modify, r1, imm);
        }
    }

    constexpr std::array comparisons{cmpu, cmps, cmp};
    for (unsigned i = 0; i < comparisons.size(); ++i) {
        const auto op = comparisons[i];
        const auto source = op == cmpu ? imm : signed_imm;
        const auto available = op == cmp ? since_v3 : all;

        define(available, second(0x30, i + 4), op, 3, read, r1, source);
        define(available, second(0x31, i + 4), op, 4, read, r1, source);
        define(available & legacy, third(0x38, i + 4), op, 3, read, r1, r2);
        define(modern, {0x24 + i}, op, 2, read, r1, r2);
    }

    constexpr std::array unary{bit_not, neg, invalid, hswap};
    for (unsigned i = 0; i < unary.size(); ++i) {
        if (unary[i] != invalid) {
            define(all, third(0x39, i), unary[i], 3, write, r2, r1);
            define(all, second(0x3d, i), unary[i], 2, modify, r1);
        }
    }

    define(original, third(0x39, 2), movf, 3, write, r2, r1);
    define(intermediate, third(0x39, 2), mov, 3, write, r2, r1);
    define(original, second(0x3d, 2), movf, 2, modify, r1);
    define(since_v3, second(0x3d, 2), mov, 2, modify, r1);
    define(all, second(0x3d, 4), clear, 2, write, r1);
    define(since_v3, second(0x3d, 5), setf, 2, read, r1);
    define(modern, {0x32}, mov, 2, write, r2, r1);
}

constexpr void Builder::sized_memory() {
    using enum Field;
    using enum Operation;

    define(legacy, {0x00}, st, 3, write, data_offset, r2);
    define(legacy, third(0x38, 0), st, 3, write, data_base, r2);
    define(legacy, third(0x38, 1), st, 3, write, stack_index, r1);

    define(modern, {0x20}, st, 2, write, data_base, r2);
    define(modern, {0x21}, st, 2, write, stack_index, r1);
    define(modern, {0x35}, st, 3, write, data_offset, r2);
    define(modern, third(0x3c, 9), st, 3, write, data_alt, r2);
    define(modern, {0x3f}, ld, 2, write, r2, data_base);

    define(all, {0x18}, ld, 3, write, r2, data_offset);
    define(all, second(0x30, 1), st, 3, write, stack_offset, r1);
    define(all, second(0x34, 0), ld, 3, write, r1, stack_offset);
    define(all, third(0x3a, 0), ld, 3, write, r1, stack_index);
    define(all, third(0x3c, 8), ld, 3, write, r3, data_index);

    for (unsigned reg = 0; reg < 16; ++reg) {
        define(modern, {reg}, mov, 2, write, r0, compact);
        define(modern, {0x40 + reg}, mov, 3, write, r0, compact);
        define(modern, {0x80 + reg}, mov, 4, write, r0, compact);
        define(modern, {0xd0 + reg}, mov, 5, write, r0, compact);
    }
}
