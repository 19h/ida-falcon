#include "falcon/discovery.hpp"

#include "falcon/analysis.hpp"

#include <optional>

namespace falcon {
namespace {

// Indexed by byte offset. Keep gaps and instruction interiors distinct so that
// an immediate containing a call opcode cannot supply a second instruction.
struct Site {
    bool head : 1;
    bool boundary : 1;
    bool branch_target : 1;
    bool supported : 1;
    bool complete : 1;
    bool returning : 1;
    bool gap : 1;

    [[nodiscard]] bool candidate() const {
        return boundary && !branch_target;
    }
};

struct Link {
    Address source;
    Address target;
};

struct Image {
    std::span<const Byte> bytes;
    Address base;
    Address entry;
    Profile profile;

    [[nodiscard]] Result instruction(Address offset) const {
        return decode(bytes.subspan(offset), base + offset, profile);
    }
};

// Both zeroes and erased flash can decode indefinitely on modern profiles.
// Treat a full run longer than an instruction as a break in the layout.
size_t padding(std::span<const Byte> bytes) {
    constexpr size_t minimum = 8;
    const auto value = bytes.front();
    if ((value != 0 && value != 0xff) || bytes.size() < minimum) {
        return 0;
    }

    size_t count = 1;
    while (count < bytes.size() && bytes[count] == value) {
        ++count;
    }

    return count >= minimum ? count : 0;
}

bool ends_block(Flow flow) {
    return flow == Flow::returns || flow == Flow::stop || flow == Flow::jump;
}

void index_layout(const Image& image, std::span<Site> sites, Address begin, Address end) {
    bool boundary = true;
    Address offset = begin;

    while (offset < end) {
        auto& site = sites[offset];
        const auto input = image.bytes.subspan(offset, end - offset);
        const auto fill = padding(input);
        if (fill != 0) {
            site.gap = true;
            boundary = true;
            offset += static_cast<Address>(fill);
            continue;
        }

        const auto insn = decode(input, image.base + offset, image.profile);
        if (!insn) {
            site.gap = true;
            boundary = false;
            ++offset;
            continue;
        }

        site.head = true;
        site.boundary = boundary;

        const auto& form = descriptions()[insn->form];
        if (form.flow == Flow::branch || (form.flow == Flow::jump && !form.indirect)) {
            const auto target = insn->operands[insn->count - 1].value - image.base;
            if (target < sites.size()) {
                sites[target].branch_target = true;
            }
        }

        boundary = ends_block(form.flow);
        offset += insn->length;
    }
}

bool is_vector(Register reg) {
    return reg == Register::iv0 || reg == Register::iv1 || reg == Register::tv;
}

// A branch can resume after an unconditional jump or an early return. Keep
// those blocks together, but discard constants at each control-flow join.
void validate_blocks(const Image& image, std::span<Site> sites) {
    std::vector<Link> links;
    std::optional<Address> start;
    Constants constants;
    bool valid = false;

    for (Address offset = 0; offset < sites.size(); ++offset) {
        auto& site = sites[offset];
        if (site.gap) {
            start.reset();
            continue;
        }
        if (!site.head) {
            continue;
        }

        if (offset == image.entry || site.candidate()) {
            start = offset;
            valid = true;
        }
        if (!start) {
            continue;
        }
        if (site.boundary || site.branch_target) {
            constants = {};
        }

        const auto decoded = image.instruction(offset);
        const auto& insn = *decoded;
        const auto flow = descriptions()[insn.form].flow;
        const auto& first = insn.operands[0];
        auto& block = sites[*start];

        if (insn.count != 0 && insn.operands[insn.count - 1].kind == Kind::target) {
            const auto target = insn.operands[insn.count - 1].value - image.base;
            if (target >= sites.size() || !sites[target].head) {
                valid = false;
            } else if (flow == Flow::call && target != *start && sites[target].candidate()) {
                links.push_back({*start, target});
            }
        }

        if (insn.op == Operation::mov && is_vector(first.base)) {
            const auto address = constants.get(insn.operands[1].base);
            if (address && *address - image.base < sites.size()) {
                links.push_back({*start, *address - image.base});
            }
        }

        if (flow == Flow::next) {
            constants.apply(insn);
        } else {
            constants = {};
        }

        block.complete = valid && ends_block(flow);
        block.returning = offset != *start && flow == Flow::returns;
    }

    // A transfer in a truncated or inconsistent sequence proves neither end.
    for (const auto& [source, target] : links) {
        if (sites[source].complete && sites[target].complete) {
            sites[source].supported = true;
            sites[target].supported = true;
        }
    }
}

std::vector<Address> select_entries(std::span<const Site> sites, Address entry) {
    std::vector<Address> functions;
    size_t confirmed = 0;
    bool anchored = false;

    // Keep unreferenced returning routines only between independently supported
    // starts in one uninterrupted run. A gap discards the speculative suffix.
    for (Address offset = 0; offset < sites.size(); ++offset) {
        const auto& site = sites[offset];
        if (site.gap || (site.candidate() && !site.complete)) {
            functions.resize(confirmed);
            anchored = false;
            continue;
        }
        if (!site.candidate()) {
            continue;
        }

        if (site.supported || offset == entry) {
            if (offset != entry) {
                functions.push_back(offset);
            }
            confirmed = functions.size();
            anchored = true;
        } else if (anchored && site.returning) {
            functions.push_back(offset);
        }
    }

    functions.resize(confirmed);
    return functions;
}

} // namespace

std::vector<Address> discover_functions(
    std::span<const Byte> image,
    Address base,
    Address entry,
    Profile profile,
    std::span<const DataRange> data) {
    const auto offset = entry - base;
    if (offset >= image.size() || image.size() > UINT32_MAX) {
        return {};
    }

    const Image view{image, base, offset, profile};
    std::vector<Site> sites(image.size());

    // Neither padding nor an instruction before the known PC may consume it.
    const auto index = [&](Address begin, Address end) {
        if (begin < offset && offset < end) {
            index_layout(view, sites, begin, offset);
            begin = offset;
        }

        index_layout(view, sites, begin, end);
    };

    Address cursor = 0;
    for (const auto& range : data) {
        if (range.begin < cursor || range.end <= range.begin || range.end > image.size()) {
            return {};
        }

        index(cursor, range.begin);
        sites[range.begin].gap = true;
        cursor = range.end;
    }

    index(cursor, static_cast<Address>(image.size()));
    if (!sites[offset].head) {
        return {};
    }

    validate_blocks(view, sites);

    return select_entries(sites, offset);
}

} // namespace falcon
