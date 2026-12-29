#pragma once

#include <array>
#include <cstdint>
#include <string_view>
#include <utility>

namespace falcon {

using Byte = std::uint8_t;
using Address = std::uint32_t;
using FormId = std::uint16_t;

enum class Revision : Byte {
    v0,
    v3,
    v4,
    v5,
    v6
};

inline constexpr std::array
    revisions{Revision::v0, Revision::v3, Revision::v4, Revision::v5, Revision::v6};
inline constexpr std::array revision_names{"fuc0", "fuc3", "fuc4", "fuc5", "fuc6"};

struct Profile {
    Revision revision = Revision::v5;
    bool coprocessor = false;
};

enum class Operation : Byte {
    invalid,
    add,
    adc,
    sub,
    sbb,
    shl,
    shr,
    sar,
    shlc,
    shrc,
    ld,
    st,
    cmpu,
    cmps,
    cmp,
    mov,
    movf,
    hswap,
    clear,
    setf,
    bit_not,
    neg,
    bra,
    lbra,
    call,
    lcall,
    mulu,
    muls,
    sext,
    extrs,
    sethi,
    bit_and,
    bit_or,
    bit_xor,
    extr,
    xbit,
    ins,
    div,
    mod,
    iords,
    iord,
    iowr,
    iowrs,
    bset,
    bclr,
    btgl,
    setp,
    sleep,
    ret,
    iret,
    exit,
    xdwait,
    xdfence,
    xcwait,
    trap,
    push,
    pop,
    mpush,
    mpop,
    mpopret,
    mpopadd,
    mpopaddret,
    itlb,
    ptlb,
    vtlb,
    xcld,
    xdld,
    xdst,
    cxset,
    cmov,
    cxsin,
    cxsout,
    crnd,
    cs0begin,
    cs0exec,
    cs1begin,
    cs1exec,
    cchmod,
    cxor,
    cadd,
    cand,
    crev,
    cgfmul,
    csecret,
    ckeyreg,
    ckexp,
    ckrexp,
    cenc,
    cdec,
    csigcmp,
    csigenc,
    csigclr,
    cimov,
    cixsin,
    cixsout,
    cirnd,
    cis0begin,
    cis0exec,
    cis1begin,
    cis1exec,
    cichmod,
    cixor,
    ciadd,
    ciand,
    cirev,
    cigfmul,
    cisecret,
    cikeyreg,
    cikexp,
    cikrexp,
    cienc,
    cidec,
    cisigcmp,
    cisigenc,
    cisigclr
};

constexpr const char* mnemonic(Operation op) noexcept {
    constexpr std::array names{
        "invalid",   "add",      "adc",      "sub",      "sbb",     "shl",        "shr",
        "sar",       "shlc",     "shrc",     "ld",       "st",      "cmpu",       "cmps",
        "cmp",       "mov",      "movf",     "hswap",    "clear",   "setf",       "not",
        "neg",       "bra",      "lbra",     "call",     "lcall",   "mulu",       "muls",
        "sext",      "extrs",    "sethi",    "and",      "or",      "xor",        "extr",
        "xbit",      "ins",      "div",      "mod",      "iords",   "iord",       "iowr",
        "iowrs",     "bset",     "bclr",     "btgl",     "setp",    "sleep",      "ret",
        "iret",      "exit",     "xdwait",   "xdfence",  "xcwait",  "trap",       "push",
        "pop",       "mpush",    "mpop",     "mpopret",  "mpopadd", "mpopaddret", "itlb",
        "ptlb",      "vtlb",     "xcld",     "xdld",     "xdst",    "cxset",      "cmov",
        "cxsin",     "cxsout",   "crnd",     "cs0begin", "cs0exec", "cs1begin",   "cs1exec",
        "cchmod",    "cxor",     "cadd",     "cand",     "crev",    "cgfmul",     "csecret",
        "ckeyreg",   "ckexp",    "ckrexp",   "cenc",     "cdec",    "csigcmp",    "csigenc",
        "csigclr",   "cimov",    "cixsin",   "cixsout",  "cirnd",   "cis0begin",  "cis0exec",
        "cis1begin", "cis1exec", "cichmod",  "cixor",    "ciadd",   "ciand",      "cirev",
        "cigfmul",   "cisecret", "cikeyreg", "cikexp",   "cikrexp", "cienc",      "cidec",
        "cisigcmp",  "cisigenc", "cisigclr"};
    static_assert(names.size() == std::to_underlying(Operation::cisigclr) + 1);

    return names[std::to_underlying(op)];
}

// Keep register numbers independent of the selected silicon revision.
enum class Register : Byte {
    r0,
    r1,
    r2,
    r3,
    r4,
    r5,
    r6,
    r7,
    r8,
    r9,
    r10,
    r11,
    r12,
    r13,
    r14,
    r15,
    iv0,
    iv1,
    sr2,
    tv,
    sp,
    pc,
    xcbase,
    xdbase,
    flags,
    cx,
    cauth,
    xtargets,
    tstatus,
    cauth1,
    xcbase1,
    xdbase1,
    c0,
    c1,
    c2,
    c3,
    c4,
    c5,
    c6,
    c7,
    cs,
    ds,
    none
};

inline constexpr std::array register_names{
    "r0",       "r1",      "r2",     "r3",      "r4",      "r5",     "r6",    "r7",  "r8",
    "r9",       "r10",     "r11",    "r12",     "r13",     "r14",    "r15",   "iv0", "iv1",
    "sr2",      "tv",      "sp",     "pc",      "xcbase",  "xdbase", "flags", "cx",  "cauth",
    "xtargets", "tstatus", "cauth1", "xcbase1", "xdbase1", "c0",     "c1",    "c2",  "c3",
    "c4",       "c5",      "c6",     "c7",      "cs",      "ds"};
static_assert(register_names.size() == std::to_underlying(Register::none));

inline constexpr std::array<const char*, 32> flag_names{
    "p0", "p1", "p2", "p3",  "p4",  "p5",  "p6", "p7",  "c",   "o",   "s", "z", "",
    "",   "",   "",   "ie0", "ie1", "ie2", "",   "is0", "is1", "is2", "",  "ta"};

inline constexpr std::array condition_names{"p0",  "p1",  "p2",  "p3",  "p4",  "p5",  "p6",  "p7",
                                            "b",   "o",   "s",   "e",   "a",   "be",  "",    "",
                                            "!p0", "!p1", "!p2", "!p3", "!p4", "!p5", "!p6", "!p7",
                                            "ae",  "no",  "ns",  "ne",  "g",   "le",  "l",   "ge"};

inline constexpr Byte always = 14;

constexpr const char* register_name(Register reg, Profile profile) noexcept {
    constexpr std::array generic{"sr9", "sr10", "sr11", "sr12", "sr13", "sr14", "sr15"};

    if (((reg == Register::cx || reg == Register::cauth || reg == Register::cauth1) &&
         !profile.coprocessor) ||
        (reg == Register::tstatus && profile.revision == Revision::v0) ||
        (reg >= Register::cauth1 && reg <= Register::xdbase1 && profile.revision < Revision::v6)) {
        return generic[std::to_underlying(reg) - std::to_underlying(Register::cx)];
    }

    return reg == Register::none ? "" : register_names[std::to_underlying(reg)];
}

enum class Flow : Byte {
    next,
    branch,
    jump,
    call,
    returns,
    stop
};
enum class Access : Byte {
    none,
    read,
    write,
    modify
};
enum class Kind : Byte {
    none,
    reg,
    immediate,
    target,
    memory,
    flag,
    bitfield
};
enum class Space : Byte {
    data,
    io
};

struct Operand {
    Kind kind = Kind::none;
    Register base = Register::none;
    Register index = Register::none;
    Space space = Space::data;
    Address value = 0;
    Byte offset = 0;
    Byte scale = 1;
    bool signed_value = false;
};

struct Instruction {
    FormId form = 0;
    Operation op = Operation::invalid;
    Byte length = 0;
    Byte width = 0; // Sized operand width in bytes. Zero denotes an unsized instruction.
    Byte condition = always;
    Byte count = 0;
    std::array<Operand, 3> operands{};
    std::array<Byte, 6> encoding{};
};

} // namespace falcon
