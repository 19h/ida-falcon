#include "tables.hpp"

#include <iostream>

using namespace falcon;

int main() {
    using namespace falcon::detail;

    constexpr std::array fields{"-",           "reg0",       "reg1",         "reg2",
                                "reg3",        "sr1",        "sr2",          "sp",
                                "flags",       "flag",       "trap_number",  "data_base",
                                "data_offset", "data_index", "data_alt",     "stack_offset",
                                "stack_index", "io_base",    "io_offset",    "io_index",
                                "imm",         "signed_imm", "high",         "bits",
                                "compact",     "absolute",   "long_address", "relative",
                                "compare",     "crypto_a",   "crypto_b",     "crypto_immediate",
                                "stream"};
    constexpr std::array flow{"next", "branch", "jump", "call", "return", "stop"};
    constexpr std::array access{"-", "read", "write", "modify"};
    static_assert(fields.size() == std::to_underlying(Field::stream) + 1);

    std::cout << "revision,form,mask,value,bytes,mnemonic,condition,unit,flow,first_access,"
                 "operand0,operand1,operand2\n";
    for (const auto revision : revisions) {
        visit_patterns(revision, [&](Pattern pattern) {
            const auto& format = catalogue.formats[pattern.id];
            const auto& description = catalogue.descriptions[pattern.id];

            std::cout << revision_names[std::to_underlying(revision)] << ',' << pattern.id << ",0x"
                      << std::hex << pattern.mask << ",0x" << pattern.value << std::dec << ','
                      << unsigned(format.length) << ',' << mnemonic(description.op) << ','
                      << condition_names[format.condition] << ','
                      << (format.coprocessor ? "optional" : "core") << ','
                      << flow[std::to_underlying(description.flow)] << ','
                      << access[std::to_underlying(description.first)];

            for (const auto field : format.fields) {
                std::cout << ',' << fields[std::to_underlying(field)];
            }
            std::cout << '\n';
        });
    }
}
