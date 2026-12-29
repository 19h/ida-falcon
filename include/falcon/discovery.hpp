#pragma once

#include "falcon/decoder.hpp"

#include <vector>

namespace falcon {

struct DataRange {
    Address begin;
    Address end;
};

// Return offsets into a contiguous IMEM image, excluding the existing entry.
// Base and entry are logical PCs. Data ranges are sorted, disjoint half-open
// file offsets and cannot provide instructions or control-flow evidence.
[[nodiscard]] std::vector<Address> discover_functions(
    std::span<const Byte> image,
    Address base,
    Address entry,
    Profile profile,
    std::span<const DataRange> data = {});

} // namespace falcon
