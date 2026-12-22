#include "framecheck/reader.hpp"

#include <algorithm>
#include <charconv>
#include <cstring>
#include <limits>

namespace framecheck {
namespace {

constexpr std::int64_t kNsPerSec = 1'000'000'000;
constexpr std::int64_t kMaxSeconds = std::numeric_limits<std::int64_t>::max() / kNsPerSec - 1;
constexpr std::size_t kSerialHeader = 10;  // id + host timestamp
constexpr std::size_t kCrcSize = 2;
constexpr std::size_t kMaxPacket = kSerialHeader + kMaxPayload + kCrcSize;

constexpr std::array<std::int8_t, 256> make_hex_table() {
  std::array<std::int8_t, 256> table{};
  table.fill(-1);
  constexpr std::string_view kLower = "0123456789abcdef";
  constexpr std::string_view kUpper = "0123456789ABCDEF";
  for (std::size_t i = 0; i < kLower.size(); ++i) {
    table.at(static_cast<unsigned char>(kLower[i])) = static_cast<std::int8_t>(i);
    table.at(static_cast<unsigned char>(kUpper[i])) = static_cast<std::int8_t>(i);
  }
  return table;
}
constexpr auto kHex = make_hex_table();

int hex_digit(char c) { return kHex[static_cast<unsigned char>(c)]; }

constexpr std::array<std::uint16_t, 256> make_crc_table() {
  std::array<std::uint16_t, 256> table{};
  for (std::size_t i = 0; i < table.size(); ++i) {
    std::uint32_t crc = static_cast<std::uint32_t>(i) << 8U;
    for (int bit = 0; bit < 8; ++bit) {
      crc = (crc & 0x8000U) != 0 ? (crc << 1U) ^ 0x1021U : crc << 1U;
    }
    table.at(i) = static_cast<std::uint16_t>(crc & 0xFFFFU);
  }
  return table;
}
constexpr auto kCrc = make_crc_table();

bool parse_timestamp(std::string_view text, std::int64_t& ns) {
  const auto dot = text.find('.');
  if (dot == std::string_view::npos || dot == 0) {
    return false;
  }
  const auto whole = text.substr(0, dot);
  const auto frac = text.substr(dot + 1);
  if (frac.empty() || frac.size() > 9) {
    return false;
  }
  std::uint64_t sec = 0;
  std::uint32_t sub = 0;
  const auto sec_end = std::from_chars(whole.data(), whole.data() + whole.size(), sec);
  const auto sub_end = std::from_chars(frac.data(), frac.data() + frac.size(), sub);
  if (sec_end.ec != std::errc{} || sec_end.ptr != whole.data() + whole.size() ||
      sub_end.ec != std::errc{} || sub_end.ptr != frac.data() + frac.size() ||
      sec > static_cast<std::uint64_t>(kMaxSeconds)) {
    return false;
  }
  for (std::size_t i = frac.size(); i < 9; ++i) {
    sub *= 10;
  }
  ns = static_cast<std::int64_t>(sec) * kNsPerSec + sub;
  return true;
}

bool parse_hex_bytes(std::string_view hex, std::size_t max_len, Frame& out) {
  if (hex.size() % 2 != 0 || hex.size() / 2 > max_len) {
    return false;
  }
  for (std::size_t i = 0; i < hex.size(); i += 2) {
    const int hi = hex_digit(hex[i]);
    const int lo = hex_digit(hex[i + 1]);
    if (hi < 0 || lo < 0) {
      return false;
    }
    out.data[i / 2] = static_cast<std::uint8_t>(hi * 16 + lo);
  }
  out.len = static_cast<std::uint8_t>(hex.size() / 2);
  return true;
}

}  // namespace

void Reader::fail(std::string_view reason) {
  ++bad_;
  if (!errors_.empty() && errors_.back().last_record + 1 == record_ &&
      errors_.back().reason == reason) {
    errors_.back().last_record = record_;
    return;
  }
  const auto t = last_good_ns_.value_or(0);
  errors_.push_back({record_, record_, t, t, std::string(reason)});
  ++open_errors_;
}

void Reader::accept(Frame& frame) {
  frame.record = record_;
  for (; open_errors_ > 0; --open_errors_) {
    auto& error = errors_[errors_.size() - open_errors_];
    error.t_end_ns = frame.host_ns;
    if (!last_good_ns_) {
      error.t_start_ns = frame.host_ns;
    }
  }
  last_good_ns_ = frame.host_ns;
}

const char* parse_candump_line(std::string_view line, Frame& out) {
  if (line.empty() || line.front() != '(') {
    return "missing timestamp";
  }
  const auto close = line.find(')');
  if (close == std::string_view::npos || !parse_timestamp(line.substr(1, close - 1), out.host_ns)) {
    return "bad timestamp";
  }
  line.remove_prefix(close + 1);
  const auto iface_start = line.find_first_not_of(' ');
  if (iface_start == std::string_view::npos || iface_start == 0) {
    return "missing interface";
  }
  line.remove_prefix(iface_start);
  const auto iface_end = line.find(' ');
  if (iface_end == std::string_view::npos) {
    return "missing frame";
  }
  line.remove_prefix(iface_end);
  const auto frame_start = line.find_first_not_of(' ');
  if (frame_start == std::string_view::npos) {
    return "missing frame";
  }
  line.remove_prefix(frame_start);
  const auto frame_end = line.find(' ');
  if (frame_end != std::string_view::npos) {
    const auto tail = line.substr(frame_end + 1);
    if (tail != "R" && tail != "T") {
      return "trailing data";
    }
    line = line.substr(0, frame_end);
  }

  const auto hash = line.find('#');
  if (hash != 3 && hash != 8) {
    return "bad CAN id";
  }
  std::uint32_t id = 0;
  for (const char c : line.substr(0, hash)) {
    const int digit = hex_digit(c);
    if (digit < 0) {
      return "bad CAN id";
    }
    id = (id << 4U) | static_cast<std::uint32_t>(digit);
  }
  if ((hash == 3 && id > 0x7FFU) || (hash == 8 && (id & 0xE0000000U) != 0)) {
    return "error or reserved CAN id";
  }
  out.id = id;
  auto body = line.substr(hash + 1);
  std::size_t max_len = 8;
  if (!body.empty() && body.front() == '#') {
    if (body.size() < 2 || hex_digit(body[1]) < 0) {
      return "bad CAN FD flags";
    }
    body.remove_prefix(2);
    max_len = kMaxPayload;
  } else if (!body.empty() && (body.front() == 'R' || body.front() == 'r')) {
    return "remote frame";
  }
  return parse_hex_bytes(body, max_len, out) ? nullptr : "bad payload";
}

bool CandumpReader::next(Frame& out) {
  while (!rest_.empty()) {
    const auto newline = rest_.find('\n');
    auto line = rest_.substr(0, newline);
    rest_.remove_prefix(newline == std::string_view::npos ? rest_.size() : newline + 1);
    ++record_;
    if (!line.empty() && line.back() == '\r') {
      line.remove_suffix(1);
    }
    if (line.empty()) {
      continue;
    }
    if (const char* reason = parse_candump_line(line, out); reason != nullptr) {
      fail(reason);
      continue;
    }
    accept(out);
    return true;
  }
  return false;
}

std::uint16_t crc16_ccitt(std::span<const std::uint8_t> bytes) {
  std::uint32_t crc = 0xFFFFU;
  for (const auto byte : bytes) {
    crc = ((crc << 8U) ^ kCrc[((crc >> 8U) ^ byte) & 0xFFU]) & 0xFFFFU;
  }
  return static_cast<std::uint16_t>(crc);
}

std::optional<std::size_t> cobs_decode(std::span<const std::uint8_t> in,
                                       std::span<std::uint8_t> out) {
  std::size_t read = 0;
  std::size_t written = 0;
  while (read < in.size()) {
    const std::size_t code = in[read++];
    const std::size_t copy = code - 1;
    if (code == 0 || copy > in.size() - read || copy > out.size() - written) {
      return std::nullopt;
    }
    for (std::size_t i = 0; i < copy; ++i) {
      if (in[read] == 0) {
        return std::nullopt;
      }
      out[written++] = in[read++];
    }
    if (code != 0xFF && read < in.size()) {
      if (written == out.size()) {
        return std::nullopt;
      }
      out[written++] = 0;
    }
  }
  return written;
}

bool SerialReader::next(Frame& out) {
  std::array<std::uint8_t, kMaxPacket> packet{};
  while (!rest_.empty()) {
    const auto delimiter = std::ranges::find(rest_, std::uint8_t{0});
    const auto size = static_cast<std::size_t>(delimiter - rest_.begin());
    const auto encoded = rest_.first(size);
    const bool terminated = delimiter != rest_.end();
    rest_ = rest_.subspan(terminated ? size + 1 : size);
    if (encoded.empty()) {
      continue;  // idle delimiters between packets are legal
    }
    ++record_;
    if (!terminated) {
      fail("truncated packet");
      continue;
    }
    const auto decoded = cobs_decode(encoded, packet);
    if (!decoded) {
      fail("bad COBS framing");
      continue;
    }
    if (*decoded < kSerialHeader + kCrcSize) {
      fail("short packet");
      continue;
    }
    const auto body = std::span<const std::uint8_t>(packet).first(*decoded - kCrcSize);
    const auto expected =
        static_cast<std::uint16_t>(packet[body.size()] | (packet[body.size() + 1] << 8));
    if (crc16_ccitt(body) != expected) {
      fail("CRC mismatch");
      continue;
    }
    std::uint64_t host_us = 0;
    for (std::size_t i = 0; i < 8; ++i) {
      host_us |= static_cast<std::uint64_t>(body[2 + i]) << (8 * i);
    }
    if (host_us > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max() / 1000)) {
      fail("timestamp out of range");
      continue;
    }
    out.host_ns = static_cast<std::int64_t>(host_us) * 1000;
    out.id = static_cast<std::uint32_t>(body[0] | (body[1] << 8));
    const auto payload = body.subspan(kSerialHeader);
    out.len = static_cast<std::uint8_t>(payload.size());
    std::ranges::copy(payload, out.data.begin());
    accept(out);
    return true;
  }
  return false;
}

std::optional<CaptureFormat> parse_format(std::string_view name) {
  if (name == "candump") {
    return CaptureFormat::kCandump;
  }
  if (name == "serial") {
    return CaptureFormat::kSerial;
  }
  return std::nullopt;
}

std::string_view format_name(CaptureFormat format) {
  return format == CaptureFormat::kCandump ? "candump" : "serial";
}

CaptureFormat detect_format(std::span<const std::uint8_t> bytes) {
  return !bytes.empty() && bytes.front() == '(' ? CaptureFormat::kCandump : CaptureFormat::kSerial;
}

std::unique_ptr<Reader> make_reader(CaptureFormat format, std::span<const std::uint8_t> bytes) {
  if (format == CaptureFormat::kCandump) {
    // char and uint8_t may alias; this only reinterprets the mapped text.
    return std::make_unique<CandumpReader>(
        std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
  }
  return std::make_unique<SerialReader>(bytes);
}

}  // namespace framecheck
