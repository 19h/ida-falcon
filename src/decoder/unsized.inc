constexpr void Builder::unsized_alu() {
    using enum Field;
    using enum Operation;

    constexpr std::array operators{
        mulu,
        muls,
        sext,
        extrs,
        bit_and,
        bit_or,
        bit_xor,
        extr,
        xbit,
        invalid,
        invalid,
        ins,
        div,
        mod};

    for (unsigned i = 0; i < operators.size(); ++i) {
        const auto op = operators[i];
        if (op == invalid) {
            continue;
        }

        const bool bit_range = op == extr || op == extrs || op == ins;
        const auto available = bit_range || op == div || op == mod ? since_v3 : all;
        const auto source = bit_range ? bits : op == muls ? signed_imm : imm;
        const auto destination = op == ins ? modify : write;

        define(available, {0xc0 + i}, op, 3, destination, r2, r1, source);
        if (op != sext && op != xbit) {
            define(available, {0xe0 + i}, op, 4, destination, r2, r1, source);
        }

        if (op != ins) {
            define(available, third(0xff, i), op, 3, write, r3, r1, r2);
        }

        if (i <= 6 && i != 3) {
            define(all, third(0xfd, i), op, 3, modify, r1, r2);
            define(all, second(0xf0, i), op, 3, modify, r1, source);
            if (op != sext) {
                define(all, second(0xf1, i), op, 4, modify, r1, source);
            }
        }
    }

    define(all, second(0xf0, 3), sethi, 3, modify, r1, high);
    define(all, second(0xf1, 3), sethi, 4, modify, r1, high);
    define(legacy, second(0xf0, 7), mov, 3, write, r1, signed_imm);
    define(legacy, second(0xf1, 7), mov, 4, write, r1, signed_imm);

    constexpr std::array changes{bset, bclr, btgl};
    for (unsigned i = 0; i < changes.size(); ++i) {
        define(all, second(0xf0, 9 + i), changes[i], 3, modify, r1, imm);
        define(all, third(0xfd, 9 + i), changes[i], 3, modify, r1, r2);
        define(all, second(0xf9, 9 + i), changes[i], 2, modify, flags, r1);
        define(all, second(0xf4, 0x31 + i, 63), changes[i], 3, modify, flags, flag);
    }

    define(all, second(0xf0, 12), xbit, 3, write, r1, flags, flag);
    define(all, third(0xfe, 12), xbit, 3, write, r2, flags, r1);
    define(all, second(0xf2, 8), setp, 3, write, flag, r1);
    define(all, third(0xfa, 8), setp, 3, read, r2, r1);
    define(all, third(0xfe, 0), mov, 3, write, sr2, r1);
    define(all, third(0xfe, 1), mov, 3, write, r2, sr1);
}

constexpr void Builder::control() {
    using enum Field;
    using enum Operation;

    for (unsigned opcode : {0xf4u, 0xf5u}) {
        const Byte length = opcode == 0xf4 ? 3 : 4;
        for (Byte cc = 0; cc < 32; ++cc) {
            if (cc == 15) {
                continue;
            }

            const auto flow = cc == always ? Flow::jump : Flow::branch;
            define(
                cc >= 28 ? since_v3 : all,
                second(opcode, cc, 63),
                bra,
                length,
                read,
                relative,
                none,
                none,
                flow,
                cc);
        }

        define(all, second(opcode, 32, 63), bra, length, read, absolute, none, none, Flow::jump);
        define(
            opcode == 0xf4 ? all : legacy,
            second(opcode, 33, 63),
            call,
            length,
            read,
            absolute,
            none,
            none,
            Flow::call);
        define(all, second(opcode, 48, 63), add, length, modify, sp, signed_imm);
    }

    for (unsigned subcode : {0u, 4u, 9u, 10u, 11u, 13u, 14u, 15u}) {
        const auto length = static_cast<Byte>(4 + ((subcode >> 1) & 1) + (subcode & 1));
        const Byte cc = (subcode & 4) == 0 ? 11 : 27;

        define(
            modern,
            second(0x33, subcode),
            bra,
            length,
            read,
            r1,
            compare,
            relative,
            Flow::branch,
            cc);
    }

    define(since_v4, {0x3e}, lbra, 4, read, long_address, none, none, Flow::jump);
    define(since_v4, {0x7e}, lcall, 4, read, long_address, none, none, Flow::call);
    define(modern, {0xf3}, call, 3, read, long_address, none, none, Flow::call);
    define(all, second(0xf9, 4), bra, 2, read, r1, none, none, Flow::jump);
    define(all, second(0xf9, 5), call, 2, read, r1, none, none, Flow::call);

    define(all, second(0xf8, 0), ret, 2, Access::none, none, none, none, Flow::returns);
    define(all, second(0xf8, 1), iret, 2, Access::none, none, none, none, Flow::returns);
    define(all, second(0xf8, 2), exit, 2, Access::none, none, none, none, Flow::stop);

    define(all, second(0xf9, 0), push, 2, read, r1);
    define(all, second(0xf9, 1), add, 2, modify, sp, r1);
    define(modern, second(0xf9, 2), mpush, 2, read, r1);
    define(all, second(0xfc, 0), pop, 2, write, r1);

    define(modern, second(0xfb, 0, 7), mpop, 2, write, r1);
    define(modern, second(0xfb, 1, 7), mpopret, 2, write, r1, none, none, Flow::returns);

    for (unsigned subcode : {2u, 4u}) {
        const Byte length = subcode == 2 ? 4 : 3;

        define(modern, second(0xfb, subcode, 7), mpopadd, length, write, r1, signed_imm);
        define(
            modern,
            second(0xfb, subcode + 1, 7),
            mpopaddret,
            length,
            write,
            r1,
            signed_imm,
            none,
            Flow::returns);
    }
}

constexpr void Builder::system() {
    using enum Field;
    using enum Operation;

    define(all, {0xce}, iords, 3, write, r2, io_offset);
    define(all, {0xcf}, iord, 3, write, r2, io_offset);
    define(all, third(0xff, 14), iords, 3, write, r3, io_index);
    define(all, third(0xff, 15), iord, 3, write, r3, io_index);
    define(legacy, {0xd0}, iowr, 3, write, io_offset, r2);
    define(intermediate, {0xd1}, iowrs, 3, write, io_offset, r2);
    define(modern, {0xf6}, iowr, 3, write, io_offset, r2);
    define(modern, {0xf7}, iowrs, 3, write, io_offset, r2);
    define(all, third(0xfa, 0), iowr, 3, write, io_base, r2);
    define(since_v3, third(0xfa, 1), iowrs, 3, write, io_base, r2);

    define(all, second(0xf4, 40, 63), sleep, 3, read, flag);
    define(all, second(0xf8, 3), xdwait, 2, Access::none);
    define(all, second(0xf8, 6), xdfence, 2, Access::none);
    define(all, second(0xf8, 7), xcwait, 2, Access::none);

    for (unsigned vector = 0; vector < 4; ++vector) {
        define(all, second(0xf8, 8 + vector), trap, 2, read, trap_number);
    }

    define(since_v3, second(0xf9, 8), itlb, 2, read, r1);
    define(since_v3, third(0xfe, 2), ptlb, 3, write, r2, r1);
    define(since_v3, third(0xfe, 3), vtlb, 3, write, r2, r1);
    define(all, third(0xfa, 4), xcld, 3, read, r1, r2);
    define(all, third(0xfa, 5), xdld, 3, read, r1, r2);
    define(all, third(0xfa, 6), xdst, 3, read, r1, r2);
}

constexpr void Builder::commands() {
    using enum Field;
    using enum Operation;

    // Recognition only. The command unit has its own register file.
    constexpr std::array direct{invalid,  cmov,    cxsin,   cxsout,  crnd,  cs0begin, cs0exec,
                                cs1begin, cs1exec, invalid, cchmod,  cxor,  cadd,     cand,
                                crev,     cgfmul,  csecret, ckeyreg, ckexp, ckrexp,   cenc,
                                cdec,     csigcmp, csigenc, csigclr};
    constexpr std::array indirect{
        invalid, cimov,   cixsin, cixsout, cirnd,    cis0begin, cis0exec, cis1begin, cis1exec,
        invalid, cichmod, cixor,  ciadd,   ciand,    cirev,     cigfmul,  cisecret,  cikeyreg,
        cikexp,  cikrexp, cienc,  cidec,   cisigcmp, cisigenc,  cisigclr};

    define(all, second(0xf4, 60, 63), cxset, 3, read, stream, none, none, Flow::next, always, true);
    define(all, second(0xf5, 60, 63), cxset, 4, read, stream, none, none, Flow::next, always, true);

    for (unsigned i = 1; i < direct.size(); ++i) {
        const auto op = direct[i];
        if (op == invalid) {
            continue;
        }

        define(
            all,
            {indirect_command, i, {0, 16, 31}},
            indirect[i],
            3,
            read,
            r1,
            none,
            none,
            Flow::next,
            always,
            true);

        const bool immediate = i >= 5 && i <= 8;
        const bool single = i == 2 || i == 3 || i == 4 || i == 17;
        const bool mixed = i == 10 || i == 12 || i == 16;
        const auto first = op == csigclr ? none : immediate ? crypto_immediate : crypto_a;
        const auto source = immediate || single || first == none ? none
                            : mixed                              ? crypto_immediate
                                                                 : crypto_b;
        const auto access = first == none ? Access::none
                            : immediate || op == cxsout || op == ckeyreg || op == csigcmp ? read
                            : op == cchmod || op == cxor || op == cadd || op == cand      ? modify
                                                                                          : write;

        define(
            all,
            {direct_command, i, {0, 26, 31}},
            op,
            4,
            access,
            first,
            source,
            none,
            Flow::next,
            always,
            true);
    }
}
