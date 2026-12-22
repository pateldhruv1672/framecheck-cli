#include <cstdlib>

#include "framecheck/analyzer.hpp"

// Any byte string must be readable as either format without crashing, and the
// result must keep its basic invariants.
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  static const auto config = framecheck::parse_config(R"({"schema_version":1,"streams":[
    {"name":"a","id":1,"rate_hz":1000,"sequence":{"offset":0,"type":"u8"},
     "clock":{"offset":1,"type":"u16le","tick_s":0.0001},
     "status":{"offset":3,"type":"u8","uncalibrated_mask":1},
     "channels":[{"name":"x","offset":4,"type":"i16le"},
                 {"name":"y","offset":4,"type":"f32le","raw_min":-1,"raw_max":1}]}]})");
  const std::span<const std::uint8_t> bytes(data, size);
  for (const auto format :
       {framecheck::CaptureFormat::kCandump, framecheck::CaptureFormat::kSerial}) {
    const auto reader = framecheck::make_reader(format, bytes);
    const auto result = framecheck::analyze(*reader, config, {});
    if (result.bad_records > result.records) {
      std::abort();
    }
    std::uint64_t last = 0;
    std::string stream;
    for (const auto& range : result.quarantine) {
      if (range.stream != stream) {
        last = 0;
        stream = range.stream;
      }
      if (range.first_record <= last || range.last_record < range.first_record ||
          range.last_record > result.records || range.t_end_ns < range.t_start_ns) {
        std::abort();
      }
      last = range.last_record;
    }
  }
  return 0;
}
