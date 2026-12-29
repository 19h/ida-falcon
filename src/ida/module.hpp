#pragma once

// Keep the architecture headers free of SDK compatibility macros.
#include "falcon/analysis.hpp"
#include "falcon/formatting.hpp"

#include <ida.hpp>
#include <idp.hpp>
#include <loader.hpp>
#include <auto.hpp>
#include <bytes.hpp>
#include <frame.hpp>
#include <funcs.hpp>
#include <segment.hpp>
#include <kernwin.hpp>

namespace falcon::ida {

class Processor final : public procmod_t {
public:
    ssize_t idaapi on_event(ssize_t event, va_list args) override;

private:
    Profile profile_{Revision::v5, true};
    bool configured_ = false;

    void select(int index);
    void restore();
    ssize_t configure(
        const char* key,
        int type,
        const void* value,
        const char** error,
        bool loaded);

    int analyze(insn_t& output) const;
    bool emulate(const insn_t& insn) const;
    void render(outctx_t& ctx) const;
    bool operand(outctx_t& ctx, const op_t& op) const;
    bool frame(ea_t entry) const;
    bool recognize_switch(switch_info_t& info, const insn_t& jump) const;

    Constants incoming(ea_t ea) const;
};

Instruction unpack(const insn_t& insn);
void schedule_initial_analysis(Profile profile);
void discover_imem_functions(Profile profile);
ea_t data_address(Space space, Address logical, unsigned width);
void segment_header(outctx_t& ctx, ea_t start);

// Binary loader locations are offsets in IMEM. A flat IDB rebase moves
// the image base while leaving CS zero and the encoded addresses intact.
inline ea_t code_origin(const insn_t& insn) {
    return insn.cs == 0 ? get_imagebase() : to_ea(insn.cs, 0);
}

inline ea_t function_start(ea_t ea) {
#if IDA_SDK_VERSION >= 940
    return get_func_start(ea);
#else
    const auto* function = get_func(ea);

    return function ? function->start_ea : BADADDR;
#endif
}

inline ea_t segment_limit(ea_t ea) {
#if IDA_SDK_VERSION >= 940
    segment_info_t info;

    return get_segment_info(&info, ea) ? info.end_ea : ea;
#else
    const auto* segment = getseg(ea);

    return segment ? segment->end_ea : ea;
#endif
}

} // namespace falcon::ida
