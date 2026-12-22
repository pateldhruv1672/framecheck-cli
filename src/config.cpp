#include "framecheck/config.hpp"

#include <algorithm>
#include <bit>
#include <charconv>
#include <chrono>
#include <cmath>
#include <nlohmann/json.hpp>
#include <set>
#include <stdexcept>
#include <utility>

#include "framecheck/analyzer.hpp"
#include "framecheck/frame.hpp"

namespace framecheck {
namespace {

using nlohmann::json;

[[noreturn]] void bad(const std::string& where, const std::string& why) {
  throw std::runtime_error(where + ": " + why);
}

/// Rejects unknown keys: a misspelt threshold must not silently use a default.
void check_keys(const json& node, const std::string& where, const std::set<std::string>& allowed) {
  if (!node.is_object()) {
    bad(where, "expected an object");
  }
  for (const auto& item : node.items()) {
    if (!allowed.contains(item.key())) {
      bad(where, "unknown key '" + item.key() + "'");
    }
  }
}

const json& need(const json& node, std::string_view where, const char* key) {
  const auto it = node.find(key);
  if (it == node.end()) {
    bad(std::string(where), std::string("missing key '") + key + "'");
  }
  return *it;
}

std::string text(const json& node, const std::string& where, const char* key) {
  const auto& value = need(node, where, key);
  if (!value.is_string() || value.get_ref<const std::string&>().empty()) {
    bad(where + "." + key, "expected a non-empty string");
  }
  return value.get<std::string>();
}

double number(const json& value, const std::string& where) {
  if (!value.is_number()) {
    bad(where, "expected a number");
  }
  return value.get<double>();
}

double positive(const json& value, const std::string& where) {
  const double result = number(value, where);
  if (!(result > 0)) {
    bad(where, "must be greater than zero");
  }
  return result;
}

std::uint32_t unsigned_int(const json& value, const std::string& where) {
  if (value.is_number_unsigned() && value.get<std::uint64_t>() <= 0xFFFFFFFFULL) {
    return value.get<std::uint32_t>();
  }
  if (value.is_string()) {
    const auto& str = value.get_ref<const std::string&>();
    if (str.starts_with("0x") && str.size() > 2) {
      std::uint32_t out = 0;
      const auto* end = str.data() + str.size();
      const auto res = std::from_chars(str.data() + 2, end, out, 16);
      if (res.ec == std::errc{} && res.ptr == end) {
        return out;
      }
    }
  }
  bad(where, "expected an unsigned integer or \"0x..\" string");
}

struct TypeInfo {
  const char* name;
  FieldType type;
  std::size_t size;
  double min;
  double max;
};

constexpr std::array<TypeInfo, 11> kTypes{{
    {"u8", FieldType::kU8, 1, 0, 255},
    {"i8", FieldType::kI8, 1, -128, 127},
    {"u16le", FieldType::kU16le, 2, 0, 65535},
    {"u16be", FieldType::kU16be, 2, 0, 65535},
    {"i16le", FieldType::kI16le, 2, -32768, 32767},
    {"i16be", FieldType::kI16be, 2, -32768, 32767},
    {"u32le", FieldType::kU32le, 4, 0, 4294967295.0},
    {"u32be", FieldType::kU32be, 4, 0, 4294967295.0},
    {"i32le", FieldType::kI32le, 4, -2147483648.0, 2147483647.0},
    {"i32be", FieldType::kI32be, 4, -2147483648.0, 2147483647.0},
    {"f32le", FieldType::kF32le, 4, 0, 0},
}};

const TypeInfo& info(FieldType type) { return kTypes[static_cast<std::size_t>(type)]; }

FieldRef field(const json& node, const std::string& where) {
  FieldRef out;
  out.offset = unsigned_int(need(node, where, "offset"), where + ".offset");
  const auto name = text(node, where, "type");
  const auto* const found =
      std::ranges::find_if(kTypes, [&](const TypeInfo& t) { return name == t.name; });
  if (found == kTypes.end()) {
    bad(where + ".type", "unknown type '" + name + "'");
  }
  out.type = found->type;
  if (out.offset + found->size > kMaxPayload) {
    bad(where, "field ends past the 64-byte payload limit");
  }
  return out;
}

FieldRef counter_field(const json& node, const std::string& where) {
  const auto out = field(node, where);
  if (!is_unsigned(out.type)) {
    bad(where + ".type", "must be an unsigned type");
  }
  return out;
}

ChannelConfig channel(const json& node, const std::string& where) {
  check_keys(node, where, {"name", "offset", "type", "raw_min", "raw_max", "require_calibration"});
  ChannelConfig out;
  out.name = text(node, where, "name");
  out.field = field(node, where);
  if (out.field.type == FieldType::kF32le &&
      (!node.contains("raw_min") || !node.contains("raw_max"))) {
    bad(where, "f32le channels need raw_min and raw_max");
  }
  out.raw_min = node.contains("raw_min") ? number(node["raw_min"], where + ".raw_min")
                                         : info(out.field.type).min;
  out.raw_max = node.contains("raw_max") ? number(node["raw_max"], where + ".raw_max")
                                         : info(out.field.type).max;
  if (!(out.raw_min < out.raw_max)) {
    bad(where, "raw_min must be below raw_max");
  }
  if (const auto it = node.find("require_calibration"); it != node.end()) {
    if (!it->is_boolean()) {
      bad(where + ".require_calibration", "expected true or false");
    }
    out.require_calibration = it->get<bool>();
  }
  return out;
}

StreamConfig stream(const json& node, const std::string& where) {
  check_keys(node, where,
             {"name", "id", "sensor_serial", "rate_hz", "sequence", "clock", "status", "channels"});
  StreamConfig out;
  out.name = text(node, where, "name");
  out.id = unsigned_int(need(node, where, "id"), where + ".id");
  if (node.contains("sensor_serial")) {
    out.sensor_serial = text(node, where, "sensor_serial");
  }
  if (node.contains("rate_hz")) {
    out.rate_hz = positive(node["rate_hz"], where + ".rate_hz");
  }
  if (const auto it = node.find("sequence"); it != node.end()) {
    check_keys(*it, where + ".sequence", {"offset", "type"});
    out.sequence = counter_field(*it, where + ".sequence");
  }
  if (const auto it = node.find("clock"); it != node.end()) {
    check_keys(*it, where + ".clock", {"offset", "type", "tick_s"});
    out.clock = counter_field(*it, where + ".clock");
    out.clock_tick_s = positive(need(*it, where + ".clock", "tick_s"), where + ".clock.tick_s");
  }
  if (const auto it = node.find("status"); it != node.end()) {
    check_keys(*it, where + ".status", {"offset", "type", "uncalibrated_mask"});
    out.status = counter_field(*it, where + ".status");
    out.uncalibrated_mask = unsigned_int(need(*it, where + ".status", "uncalibrated_mask"),
                                         where + ".status.uncalibrated_mask");
  }
  const auto& channels = need(node, where, "channels");
  if (!channels.is_array()) {
    bad(where + ".channels", "expected an array");
  }
  std::set<std::string> names;
  for (std::size_t i = 0; i < channels.size(); ++i) {
    const auto at = where + ".channels[" + std::to_string(i) + "]";
    out.channels.push_back(channel(channels[i], at));
    if (!names.insert(out.channels.back().name).second) {
      bad(at, "duplicate channel name");
    }
  }
  return out;
}

Thresholds thresholds(const json& node) {
  const std::string where = "thresholds";
  check_keys(
      node, where,
      {"max_skew_ppm", "min_skew_window_s", "max_clock_jump_ms", "max_rate_error", "min_clip_run"});
  Thresholds out;
  const auto set = [&](const char* key, double& target) {
    if (node.contains(key)) {
      target = positive(node[key], where + "." + key);
    }
  };
  set("max_skew_ppm", out.max_skew_ppm);
  set("min_skew_window_s", out.min_skew_window_s);
  set("max_clock_jump_ms", out.max_clock_jump_ms);
  set("max_rate_error", out.max_rate_error);
  if (node.contains("min_clip_run")) {
    out.min_clip_run = unsigned_int(node["min_clip_run"], where + ".min_clip_run");
    if (out.min_clip_run == 0) {
      bad(where + ".min_clip_run", "must be at least 1");
    }
  }
  return out;
}

json parse_document(std::string_view source, const std::string& where) {
  auto root = json::parse(source, nullptr, false);
  if (root.is_discarded()) {
    bad(where, "not valid JSON");
  }
  if (!root.is_object() || !root.contains("schema_version") || root["schema_version"] != 1) {
    bad(where, "schema_version must be 1");
  }
  return root;
}

}  // namespace

std::size_t field_size(FieldType type) { return info(type).size; }

bool is_unsigned(FieldType type) { return type != FieldType::kF32le && info(type).min == 0; }

std::optional<double> read_field(std::span<const std::uint8_t> payload, std::size_t offset,
                                 FieldType type) {
  const auto size = field_size(type);
  if (offset > payload.size() || size > payload.size() - offset) {
    return std::nullopt;
  }
  const bool big = type == FieldType::kU16be || type == FieldType::kI16be ||
                   type == FieldType::kU32be || type == FieldType::kI32be;
  std::uint32_t raw = 0;
  for (std::size_t i = 0; i < size; ++i) {
    const auto byte = payload[offset + (big ? i : size - 1 - i)];
    raw = (raw << 8U) | byte;
  }
  switch (type) {
    case FieldType::kI8:
      return static_cast<std::int8_t>(raw);
    case FieldType::kI16le:
    case FieldType::kI16be:
      return static_cast<std::int16_t>(raw);
    case FieldType::kI32le:
    case FieldType::kI32be:
      return static_cast<std::int32_t>(raw);
    case FieldType::kF32le: {
      const auto value = std::bit_cast<float>(raw);
      return std::isfinite(value) ? std::optional<double>(value) : std::nullopt;
    }
    default:
      return raw;
  }
}

Config parse_config(std::string_view json_text) {
  const auto root = parse_document(json_text, "config");
  check_keys(root, "config", {"$schema", "schema_version", "streams", "thresholds", "severity"});
  Config out;
  const auto& streams = need(root, "config", "streams");
  if (!streams.is_array() || streams.empty()) {
    bad("streams", "expected a non-empty array");
  }
  std::set<std::string> names;
  std::set<std::uint32_t> ids;
  for (std::size_t i = 0; i < streams.size(); ++i) {
    const auto at = "streams[" + std::to_string(i) + "]";
    out.streams.push_back(stream(streams[i], at));
    if (!names.insert(out.streams.back().name).second ||
        !ids.insert(out.streams.back().id).second) {
      bad(at, "duplicate stream name or id");
    }
  }
  if (root.contains("thresholds")) {
    out.thresholds = thresholds(root["thresholds"]);
  }
  if (root.contains("severity")) {
    if (!root["severity"].is_object()) {
      bad("severity", "expected an object");
    }
    for (const auto& item : root["severity"].items()) {
      const auto where = "severity." + item.key();
      if (!is_issue_kind(item.key())) {
        bad(where, "unknown issue kind");
      }
      const auto level = item.value().is_string() ? item.value().get<std::string>() : "";
      if (level == "ignore") {
        out.severity[item.key()] = Severity::kIgnore;
      } else if (level == "warning") {
        out.severity[item.key()] = Severity::kWarning;
      } else if (level == "error") {
        out.severity[item.key()] = Severity::kError;
      } else {
        bad(where, "expected ignore, warning or error");
      }
    }
  }
  return out;
}

std::vector<Calibration> parse_calibrations(std::string_view json_text) {
  const auto root = parse_document(json_text, "calibration");
  check_keys(root, "calibration", {"$schema", "schema_version", "calibrations"});
  const auto& entries = need(root, "calibration", "calibrations");
  if (!entries.is_array()) {
    bad("calibrations", "expected an array");
  }
  std::vector<Calibration> out;
  std::set<std::pair<std::string, std::string>> seen;
  for (std::size_t i = 0; i < entries.size(); ++i) {
    const auto where = "calibrations[" + std::to_string(i) + "]";
    const auto& node = entries[i];
    check_keys(node, where,
               {"stream", "channel", "sensor_serial", "bias", "gain", "unit", "created_at",
                "valid_until", "residual_rms", "points"});
    Calibration cal;
    cal.stream = text(node, where, "stream");
    cal.channel = text(node, where, "channel");
    cal.sensor_serial = text(node, where, "sensor_serial");
    cal.bias = number(need(node, where, "bias"), where + ".bias");
    cal.gain = number(need(node, where, "gain"), where + ".gain");
    if (cal.gain == 0) {
      bad(where + ".gain", "must not be zero");
    }
    cal.unit = text(node, where, "unit");
    const auto until = parse_utc(text(node, where, "valid_until"));
    if (!until) {
      bad(where + ".valid_until", "expected YYYY-MM-DDTHH:MM:SSZ");
    }
    cal.valid_until_ns = *until;
    if (!seen.emplace(cal.stream, cal.channel).second) {
      bad(where, "duplicate stream/channel");
    }
    out.push_back(std::move(cal));
  }
  return out;
}

std::optional<std::int64_t> parse_utc(std::string_view text) {
  constexpr std::string_view kShape = "dddd-dd-ddTdd:dd:ddZ";
  if (text.size() != kShape.size()) {
    return std::nullopt;
  }
  for (std::size_t i = 0; i < text.size(); ++i) {
    const bool digit = text[i] >= '0' && text[i] <= '9';
    if (kShape[i] == 'd' ? !digit : text[i] != kShape[i]) {
      return std::nullopt;
    }
  }
  const auto part = [&](std::size_t pos, std::size_t len) {
    int value = 0;
    for (const char c : text.substr(pos, len)) {
      value = value * 10 + (c - '0');
    }
    return value;
  };
  const std::chrono::year_month_day date{std::chrono::year(part(0, 4)),
                                         std::chrono::month(static_cast<unsigned>(part(5, 2))),
                                         std::chrono::day(static_cast<unsigned>(part(8, 2)))};
  const int hour = part(11, 2);
  const int minute = part(14, 2);
  const int second = part(17, 2);
  // int64 nanoseconds cover 1678..2261.
  if (!date.ok() || part(0, 4) < 1970 || part(0, 4) > 2261 || hour > 23 || minute > 59 ||
      second > 59) {
    return std::nullopt;
  }
  const auto days = std::chrono::sys_days(date).time_since_epoch().count();
  const auto minutes = static_cast<std::int64_t>(hour) * 60 + minute;
  const std::int64_t seconds = static_cast<std::int64_t>(days) * 86400 + minutes * 60 + second;
  return seconds * 1'000'000'000;
}

}  // namespace framecheck
