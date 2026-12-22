#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace framecheck {

inline constexpr std::size_t kMaxPayload = 64;

/// One decoded capture record. `record` is the 1-based position in the capture
/// (line number for candump logs, packet ordinal for serial), counting bad
/// records too, so a manifest range always points back at the original file.
struct Frame {
  std::uint64_t record = 0;
  std::int64_t host_ns = 0;
  std::uint32_t id = 0;
  std::uint8_t len = 0;
  std::array<std::uint8_t, kMaxPayload> data{};

  [[nodiscard]] std::span<const std::uint8_t> payload() const { return {data.data(), len}; }
};

}  // namespace framecheck
