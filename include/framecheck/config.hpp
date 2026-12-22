#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace framecheck {

enum class FieldType {
  kU8,
  kI8,
  kU16le,
  kU16be,
  kI16le,
  kI16be,
  kU32le,
  kU32be,
  kI32le,
  kI32be,
  kF32le
};

std::size_t field_size(FieldType type);
bool is_unsigned(FieldType type);
/// nullopt when the payload is too short or an f32 is not finite.
std::optional<double> read_field(std::span<const std::uint8_t> payload, std::size_t offset,
                                 FieldType type);

struct FieldRef {
  std::size_t offset = 0;
  FieldType type = FieldType::kU8;
};

struct ChannelConfig {
  std::string name;
  FieldRef field;
  double raw_min = 0;
  double raw_max = 0;
  bool require_calibration = true;
};

struct StreamConfig {
  std::string name;
  std::uint32_t id = 0;
  std::string sensor_serial;
  double rate_hz = 0;
  std::optional<FieldRef> sequence;
  std::optional<FieldRef> clock;
  double clock_tick_s = 0;
  std::optional<FieldRef> status;
  std::uint32_t uncalibrated_mask = 0;
  std::vector<ChannelConfig> channels;
};

struct Thresholds {
  double max_skew_ppm = 200;
  double min_skew_window_s = 2;
  double max_clock_jump_ms = 20;
  double max_rate_error = 0.05;
  std::uint64_t min_clip_run = 3;
};

enum class Severity { kIgnore, kWarning, kError };

struct Config {
  std::vector<StreamConfig> streams;
  Thresholds thresholds;
  std::map<std::string, Severity, std::less<>> severity;
};

struct Calibration {
  std::string stream;
  std::string channel;
  std::string sensor_serial;
  double bias = 0;
  double gain = 1;
  std::string unit;
  std::int64_t valid_until_ns = 0;
};

/// Both throw std::runtime_error naming the offending key.
Config parse_config(std::string_view json_text);
std::vector<Calibration> parse_calibrations(std::string_view json_text);

/// `YYYY-MM-DDTHH:MM:SSZ` to nanoseconds since the Unix epoch.
std::optional<std::int64_t> parse_utc(std::string_view text);

}  // namespace framecheck
