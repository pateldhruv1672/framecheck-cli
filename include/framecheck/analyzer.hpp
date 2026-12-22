#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "framecheck/config.hpp"
#include "framecheck/frame.hpp"
#include "framecheck/reader.hpp"

namespace framecheck {

bool is_issue_kind(std::string_view kind);

struct Issue {
  std::string kind;
  Severity severity = Severity::kError;
  std::string stream;   // empty for capture-wide issues
  std::string channel;  // empty unless channel-specific
  std::uint64_t first_record = 0;
  std::uint64_t last_record = 0;
  std::int64_t t_start_ns = 0;
  std::int64_t t_end_ns = 0;
  std::uint64_t count = 0;
  std::string detail;
};

/// A merged span of records that must not reach training or tuning.
struct QuarantineRange {
  std::string stream;  // empty: applies to every stream
  std::uint64_t first_record = 0;
  std::uint64_t last_record = 0;
  std::int64_t t_start_ns = 0;
  std::int64_t t_end_ns = 0;
  std::vector<std::string> reasons;
};

struct ChannelStats {
  std::string name;
  std::uint64_t samples = 0;
  double min = 0;
  double max = 0;
  double mean = 0;
  double stddev = 0;
  std::uint64_t clipped = 0;
};

struct StreamStats {
  std::string name;
  std::uint64_t frames = 0;
  std::uint64_t dropped = 0;
  std::uint64_t duplicates = 0;
  std::uint64_t reordered = 0;
  double observed_rate_hz = 0;
  std::optional<double> skew_ppm;
  std::optional<double> skew_stderr_ppm;
  std::vector<ChannelStats> channels;
};

struct Analysis {
  std::uint64_t records = 0;
  std::uint64_t bad_records = 0;
  std::uint64_t unmatched_frames = 0;  // valid frames with an id no stream claims
  std::int64_t t_start_ns = 0;
  std::int64_t t_end_ns = 0;
  std::vector<StreamStats> streams;
  std::vector<Issue> issues;
  std::vector<QuarantineRange> quarantine;

  /// "pass", "warn" or "quarantine".
  [[nodiscard]] std::string_view verdict() const;
};

class StreamAnalyzer;

/// Feeds every frame to its stream's checks. Memory use depends on the number
/// of issues, not on the capture length.
class Analyzer {
 public:
  Analyzer(const Config& config, const std::vector<Calibration>& calibrations);
  Analyzer(const Analyzer&) = delete;
  Analyzer& operator=(const Analyzer&) = delete;
  Analyzer(Analyzer&&) = delete;
  Analyzer& operator=(Analyzer&&) = delete;
  ~Analyzer();

  void push(const Frame& frame);
  Analysis finish(const Reader& reader);

 private:
  const Config& config_;
  Analysis analysis_;
  bool any_ = false;
  std::vector<std::unique_ptr<StreamAnalyzer>> streams_;
  std::unordered_map<std::uint32_t, StreamAnalyzer*> by_id_;
};

Analysis analyze(Reader& reader, const Config& config,
                 const std::vector<Calibration>& calibrations);

}  // namespace framecheck
