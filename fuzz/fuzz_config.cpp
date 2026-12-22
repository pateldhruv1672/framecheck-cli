#include <stdexcept>

#include "framecheck/config.hpp"

// Bad input may only surface as std::runtime_error.
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  const std::string_view text(reinterpret_cast<const char*>(data), size);
  try {
    framecheck::parse_config(text);
  } catch (const std::runtime_error&) {  // NOLINT(bugprone-empty-catch)
  }
  try {
    framecheck::parse_calibrations(text);
  } catch (const std::runtime_error&) {  // NOLINT(bugprone-empty-catch)
  }
  return 0;
}
