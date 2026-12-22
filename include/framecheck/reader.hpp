#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "framecheck/frame.hpp"

namespace framecheck {

/// A run of adjacent records that failed for the same reason.
struct ParseError {
  std::uint64_t first_record = 0;
  std::uint64_t last_record = 0;
  /// Host times of the nearest good records on either side.
  std::int64_t t_start_ns = 0;
  std::int64_t t_end_ns = 0;
  std::string reason;
};

/// Pull-style reader. Bad records are noted in errors() and skipped; a damaged
/// capture never stops the read.
class Reader {
 public:
  Reader() = default;
  Reader(const Reader&) = delete;
  Reader& operator=(const Reader&) = delete;
  Reader(Reader&&) = delete;
  Reader& operator=(Reader&&) = delete;
  virtual ~Reader() = default;

  virtual bool next(Frame& out) = 0;

  [[nodiscard]] const std::vector<ParseError>& errors() const { return errors_; }
  [[nodiscard]] std::uint64_t records() const { return record_; }
  [[nodiscard]] std::uint64_t bad_records() const { return bad_; }

 protected:
  void fail(std::string_view reason);
  void accept(Frame& frame);
  std::uint64_t record_ = 0;

 private:
  std::uint64_t bad_ = 0;
  std::optional<std::int64_t> last_good_ns_;
  std::size_t open_errors_ = 0;  // trailing errors_ still waiting for t_end_ns
  std::vector<ParseError> errors_;
};

/// SocketCAN `candump -l` text: `(1700000000.000001) can0 123#DEADBEEF`,
/// CAN FD `123##1DEADBEEF`, extended ids, optional trailing R/T direction.
class CandumpReader final : public Reader {
 public:
  explicit CandumpReader(std::string_view text) : rest_(text) {}
  bool next(Frame& out) override;

 private:
  std::string_view rest_;
};

/// Zero-delimited COBS packets: id u16le | host_us u64le | payload | crc16le.
/// The CRC is CRC-16/CCITT-FALSE over everything before it.
class SerialReader final : public Reader {
 public:
  explicit SerialReader(std::span<const std::uint8_t> bytes) : rest_(bytes) {}
  bool next(Frame& out) override;

 private:
  std::span<const std::uint8_t> rest_;
};

enum class CaptureFormat { kCandump, kSerial };

std::optional<CaptureFormat> parse_format(std::string_view name);
std::string_view format_name(CaptureFormat format);
/// Chooses by content: candump logs start with '('.
CaptureFormat detect_format(std::span<const std::uint8_t> bytes);
std::unique_ptr<Reader> make_reader(CaptureFormat format, std::span<const std::uint8_t> bytes);

/// Parses one candump line; returns nullptr on success, else a static reason.
const char* parse_candump_line(std::string_view line, Frame& out);

std::uint16_t crc16_ccitt(std::span<const std::uint8_t> bytes);
/// Decodes COBS (without the delimiter). Returns the decoded size, or nullopt
/// if the input is malformed or does not fit in `out`.
std::optional<std::size_t> cobs_decode(std::span<const std::uint8_t> in,
                                       std::span<std::uint8_t> out);

}  // namespace framecheck
