#pragma once

#include <cstdint>
#include <span>
#include <string>

namespace framecheck {

/// Lower-case hex SHA-256, used to pin manifests to exact capture contents.
std::string sha256_hex(std::span<const std::uint8_t> bytes);

}  // namespace framecheck
