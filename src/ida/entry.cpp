#include "module.hpp"

#include <entry.hpp>
#include <nalt.hpp>
#include <parsejson.hpp>

#include <array>
#include <charconv>
#include <limits>
#include <optional>
#include <string_view>

namespace falcon::ida {
namespace {

std::optional<Address> read_address(const jobj_t& object, const char* key) {
    const auto* field = object.get_value(key);
    if (!field) {
        return std::nullopt;
    }

    if (field->type() == JT_NUM) {
        const auto value = field->num();
        if (value >= 0 && value <= std::numeric_limits<Address>::max()) {
            return static_cast<Address>(value);
        }

        return std::nullopt;
    }

    if (field->type() != JT_STR) {
        return std::nullopt;
    }

    std::string_view text(field->str(), field->qstr().length());
    const bool hex = text.starts_with("0x") || text.starts_with("0X");
    if (hex) {
        text.remove_prefix(2);
    }

    Address value = 0;
    const auto* end = text.data() + text.size();
    const auto result = std::from_chars(text.data(), end, value, hex ? 16 : 10);
    if (result.ec != std::errc{} || result.ptr != end) {
        return std::nullopt;
    }

    return value;
}

bool matches_input(const jobj_t& object) {
    const auto* field = object.get_value("imem_sha256");
    if (!field) {
        return true;
    }

    std::array<Byte, 32> digest{};
    if (field->type() != JT_STR || field->qstr().length() != 2 * digest.size() ||
        !retrieve_input_file_sha256(digest.data())) {
        return false;
    }

    const char* cursor = field->str();
    for (const auto actual : digest) {
        Byte expected = 0;
        const auto result = std::from_chars(cursor, cursor + 2, expected, 16);
        if (result.ec != std::errc{} || result.ptr != cursor + 2 || expected != actual) {
            return false;
        }

        cursor += 2;
    }

    return true;
}

ea_t binary_entry() {
    const auto first = inf_get_min_ea();
    char input[QMAXPATH];
    if (get_input_file_path(input, sizeof(input)) <= 0 ||
        std::string_view(qbasename(input)) != "imem.bin") {
        return first;
    }

    char directory[QMAXPATH];
    if (!qdirname(directory, sizeof(directory), input)) {
        return first;
    }

    char path[QMAXPATH];
    qmakepath(path, sizeof(path), directory, "info.json", nullptr);
    if (!qfileexist(path)) {
        return first;
    }

    constexpr uint64 max_metadata_size = 64 * 1024;
    jvalue_t metadata;
    if (qfilesize(path) > max_metadata_size || parse_json_file(&metadata, path) != eOk ||
        metadata.type() != JT_OBJ || !matches_input(metadata.obj())) {
        return first;
    }

    const auto base = read_address(metadata.obj(), "imem_base");
    const auto entry = read_address(metadata.obj(), "entry");
    if (!base || !entry) {
        return first;
    }

    // Translate through the loader's file mapping, including any skipped input bytes.
    // An entry in a different overlay must not turn the first page into a function.
    const auto ea = *entry >= *base ? get_fileregion_ea(*entry - *base) : BADADDR;
    if (ea == BADADDR) {
        msg("Falcon: IMEM entry 0x%x is outside the loaded image.\n", *entry);
    }

    return ea;
}

} // namespace

void schedule_initial_analysis() {
    if (inf_get_filetype() != f_BIN || !inf_is_auto_enabled() || get_entry_qty() != 0) {
        return;
    }

    const auto start = inf_get_start_ea();
    const auto ea = start == BADADDR ? binary_entry() : start;
    if (ea == BADADDR || !is_loaded(ea)) {
        return;
    }

    const auto flags = get_flags(ea);
    insn_t insn;
    if (is_data(flags) || is_tail(flags) || decode_insn(&insn, ea) <= 0) {
        return;
    }

    if (start == BADADDR) {
        inf_set_start_ea(ea);
        inf_set_start_ip(insn.ip);
    }

    auto_make_proc(ea);
}

} // namespace falcon::ida
