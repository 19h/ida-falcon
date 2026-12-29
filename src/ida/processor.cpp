#include "module.hpp"

#include <array>
#include <cstring>

namespace falcon::ida {
namespace {

constexpr char options_node[] = "$ falcon.options";
constexpr char options_form[] = "NVIDIA Falcon processor options\n"
                                "\n"
                                "<Recognize ~c~oprocessor instructions:C>\n"
                                "<~D~iscover additional IMEM functions now:C>>\n";

constexpr std::array profiles{Revision::v5, Revision::v0, Revision::v3, Revision::v4, Revision::v6};

constexpr const char* short_names[] =
    {"falcon", "falcon0", "falcon3", "falcon4", "falcon6", nullptr};
constexpr const char* long_names[] = {
    "NVIDIA Falcon:NVIDIA Falcon v5",
    "NVIDIA Falcon v0",
    "NVIDIA Falcon v3",
    "NVIDIA Falcon v4",
    "NVIDIA Falcon v6",
    nullptr};

uint32 features(const Description& entry) {
    uint32 flags = 0;
    for (unsigned i = 0; i < entry.count; ++i) {
        const auto access = entry.access(i);
        if (access == Access::modify || access == Access::write) {
            flags |= CF_CHG1 << i;
        }
        if (access == Access::modify || access == Access::read) {
            flags |= CF_USE1 << i;
        }
    }

    switch (entry.flow) {
    case Flow::returns:
    case Flow::jump:
    case Flow::stop:
        flags |= CF_STOP;
        break;
    case Flow::call:
        flags |= CF_CALL;
        break;
    default:
        break;
    }
    if (entry.indirect && entry.flow == Flow::jump) {
        flags |= CF_JUMP;
    }
    if (entry.op >= Operation::shl && entry.op <= Operation::shrc) {
        flags |= CF_SHFT;
    }

    return flags;
}

const auto instructions = [] {
    std::array<instruc_t, form_capacity> entries{};
    const auto forms = descriptions();
    entries[0] = {"", 0};
    for (unsigned i = 1; i < forms.size(); ++i) {
        entries[i] = {mnemonic(forms[i].op), features(forms[i])};
    }

    return entries;
}();

const auto assembler = [] {
    asm_t info{};
    info.flag = AS_COLON | ASH_HEXF3 | AS_N2CHR;
    info.name = "NVIDIA Falcon assembly";
    info.origin = ".org";
    info.end = ".end";
    info.cmnt = ";";
    info.ascsep = '"';
    info.accsep = '\'';
    info.esccodes = "\\\"'";
    info.a_ascii = ".ascii";
    info.a_byte = ".byte";
    info.a_word = ".short";
    info.a_dword = ".long";
    info.a_qword = ".quad";
    info.a_bss = ".space %s";
    info.a_equ = ".equ";
    info.a_curip = ".";
    info.a_align = ".align";
    info.lbrace = '(';
    info.rbrace = ')';
    info.a_mod = "%";
    info.a_band = "&";
    info.a_bor = "|";
    info.a_xor = "^";
    info.a_bnot = "~";
    info.a_shl = "<<";
    info.a_shr = ">>";

    return info;
}();

const asm_t* const assemblers[] = {&assembler, nullptr};

ssize_t idaapi notify(void*, int event, va_list) {
    if (event == processor_t::ev_get_procmod) {
        return reinterpret_cast<ssize_t>(new Processor);
    }

    return 0;
}

void register_accesses(reg_accesses_t& output, const Effects& usage) {
    for (unsigned i = 0; i < usage.count; ++i) {
        const auto& item = usage.registers[i];
        auto& dst = output.push_back();

        dst.regnum = std::to_underlying(item.reg);
        dst.range = bitrange_t(item.offset, item.bits);
        dst.opnum = item.operand;
        dst.access_type = item.access == Access::write  ? WRITE_ACCESS
                          : item.access == Access::read ? READ_ACCESS
                                                        : RW_ACCESS;
    }
}

} // namespace

void Processor::select(int index) {
    if (index >= 0 && static_cast<unsigned>(index) < profiles.size()) {
        profile_.revision = profiles[index];
        if (!configured_) {
            profile_.coprocessor = profile_.revision >= Revision::v5;
        }
    }
}

void Processor::restore() {
    const netnode options(options_node);
    const auto setting = options == BADNODE ? 0 : options.altval(0);
    configured_ = setting != 0;
    profile_.coprocessor = setting == 2;
    select(ph.get_proc_index());
}

ssize_t Processor::configure(
    const char* key,
    int type,
    const void* value,
    const char** error,
    bool loaded) {
    const bool previous = profile_.coprocessor;
    bool discover = false;

    if (key == nullptr && loaded && inf_get_filetype() == f_BIN) {
        ushort choices = profile_.coprocessor ? 1 : 0;
        if (ask_form(options_form, &choices) != ASKBTN_YES) {
            return 1;
        }

        profile_.coprocessor = (choices & 1) != 0;
        discover = (choices & 2) != 0;
    } else if (key == nullptr) {
        const int choice = ask_yn(
            profile_.coprocessor ? ASKBTN_YES : ASKBTN_NO,
            "Recognize Falcon coprocessor instructions?");
        if (choice == ASKBTN_CANCEL) {
            return 1;
        }
        profile_.coprocessor = choice == ASKBTN_YES;
    } else if (loaded && std::strcmp(key, "FALCON_DISCOVER") == 0 && type == IDPOPT_BIT && value) {
        discover = *static_cast<const int*>(value) != 0;
        if (!discover) {
            return 1;
        }
    } else if (std::strcmp(key, "FALCON_COPROCESSOR") == 0 && type == IDPOPT_BIT && value) {
        profile_.coprocessor = *static_cast<const int*>(value) != 0;
    } else {
        if (error) {
            *error = "Expected FALCON_COPROCESSOR or FALCON_DISCOVER with a boolean value";
        }
        return -1;
    }

    if (discover) {
        discover_imem_functions(profile_);
        if (profile_.coprocessor == previous) {
            return 1;
        }
    }

    configured_ = true;
    if (loaded) {
        netnode(options_node, 0, true).altset(0, profile_.coprocessor ? 2 : 1);
        plan_range(inf_get_min_ea(), inf_get_max_ea());
    }

    return 1;
}

ssize_t idaapi Processor::on_event(ssize_t event, va_list args) {
    using P = processor_t;

    switch (event) {
    case P::ev_newprc:
        select(va_arg(args, int));
        return 1;

    case P::ev_newfile:
        if (configured_) {
            netnode(options_node, 0, true).altset(0, profile_.coprocessor ? 2 : 1);
        }

        schedule_initial_analysis(profile_);
        return 1;

    case P::ev_oldfile:
    case P::ev_ending_undo:
        restore();
        return 1;

    case P::ev_set_idp_options: {
        const auto* key = va_arg(args, const char*);
        const auto type = va_arg(args, int);
        const auto* value = va_arg(args, const void*);
        auto** error = va_arg(args, const char**);

        return configure(key, type, value, error, va_arg(args, int) != 0);
    }

    case P::ev_ana_insn:
        return analyze(*va_arg(args, insn_t*));
    case P::ev_emu_insn:
        return emulate(*va_arg(args, const insn_t*)) ? 1 : -1;
    case P::ev_out_insn:
        render(*va_arg(args, outctx_t*));
        return 1;
    case P::ev_out_operand: {
        auto& ctx = *va_arg(args, outctx_t*);

        return operand(ctx, *va_arg(args, const op_t*)) ? 1 : -1;
    }

    case P::ev_out_header:
        va_arg(args, outctx_t*)->gen_header();
        return 1;
    case P::ev_out_footer:
        va_arg(args, outctx_t*)->gen_printf(0, COLSTR(".end", SCOLOR_ASMDIR));
        return 1;

#if IDA_SDK_VERSION >= 940
    case P::ev_out_segment_start: {
        auto& ctx = *va_arg(args, outctx_t*);
        segment_header(ctx, va_arg(args, ea_t));
        return 1;
    }
    case P::ev_create_function_frame:
        return frame(va_arg(args, ea_t));
    case P::ev_get_function_retsize:
#else
    case P::ev_out_segstart: {
        auto& ctx = *va_arg(args, outctx_t*);
        segment_header(ctx, va_arg(args, segment_t*)->start_ea);
        return 1;
    }
    case P::ev_create_func_frame:
        return frame(va_arg(args, func_t*)->start_ea);
    case P::ev_get_frame_retsize:
#endif
        *va_arg(args, int*) = 4;
        return 1;

    case P::ev_is_sp_based:
        *va_arg(args, int*) = OP_SP_BASED | OP_SP_ADD;
        return 1;
    case P::ev_calc_spdelta: {
        auto* output = va_arg(args, sval_t*);
        const auto core = unpack(*va_arg(args, const insn_t*));
        const auto delta = effects(core, profile_.revision).stack_delta;
        if (!delta) {
            return 0;
        }

        *output = *delta;
        return 1;
    }

    case P::ev_get_reg_accesses: {
        auto* output = va_arg(args, reg_accesses_t*);
        if (!output) {
            return -1;
        }

        const auto core = unpack(*va_arg(args, const insn_t*));
        register_accesses(*output, effects(core, profile_.revision));
        return 1;
    }

    case P::ev_is_switch: {
        auto* info = va_arg(args, switch_info_t*);
        const auto* jump = va_arg(args, const insn_t*);

        return info && recognize_switch(*info, *jump) ? 1 : 0;
    }

    case P::ev_may_be_func: {
        const auto& insn = *va_arg(args, const insn_t*);
        const auto op = descriptions()[insn.itype].op;
        if (op == Operation::mpush || op == Operation::push) {
            return 70;
        }

        return 0;
    }

    case P::ev_is_sane_insn: {
        const auto& insn = *va_arg(args, const insn_t*);
        const bool speculative = va_arg(args, int) != 0;
        if (speculative && get_byte(insn.ea) == 0 && get_byte(insn.ea + 1) == 0) {
            return -1;
        }

        return 1;
    }

    case P::ev_is_call_insn:
    case P::ev_is_ret_insn:
    case P::ev_is_cond_insn:
    case P::ev_is_basic_block_end: {
        const auto& insn = *va_arg(args, const insn_t*);
        const auto flow = descriptions()[insn.itype].flow;
        if (event == P::ev_is_call_insn) {
            return flow == Flow::call ? 1 : -1;
        }
        if (event == P::ev_is_ret_insn) {
            return flow == Flow::returns ? 1 : -1;
        }
        if (event == P::ev_is_cond_insn) {
            return flow == Flow::branch ? 1 : -1;
        }

        const bool stop_on_call = va_arg(args, int) != 0;

        return flow == Flow::next || (flow == Flow::call && !stop_on_call) ? -1 : 1;
    }
    default:
        return 0;
    }
}

processor_t descriptor() {
    processor_t info{};
    info.version = IDP_INTERFACE_VERSION;
    info.id = 0xfa1c;
    info.flag = PR_USE32 | PR_DEFSEG32 | PRN_HEX | PR_CNDINSNS;
    info.flag2 = PR2_IDP_OPTS;
    info.cnbits = 8;
    info.dnbits = 8;
    info.psnames = short_names;
    info.plnames = long_names;
    info.assemblers = assemblers;
    info._notify = notify;
    info.reg_names = register_names.data();
    info.regs_num = static_cast<int>(register_names.size());
    info.reg_first_sreg = info.reg_code_sreg = std::to_underlying(Register::cs);
    info.reg_last_sreg = info.reg_data_sreg = std::to_underlying(Register::ds);
    info.instruc_start = 0;
    info.instruc_end = static_cast<int>(descriptions().size());
    info.instruc = instructions.data();

    return info;
}

} // namespace falcon::ida

extern "C" {
#if defined(_WIN32)
__declspec(dllexport)
#else
__attribute__((visibility("default")))
#endif
processor_t LPH = falcon::ida::descriptor();
}
