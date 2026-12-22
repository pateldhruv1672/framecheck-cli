#include "framecheck/analyzer.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <iterator>
#include <limits>
#include <tuple>
#include <utility>

namespace framecheck {
namespace {

struct KindInfo {
  std::string_view name;
  Severity severity;
};

constexpr std::array<KindInfo, 15> kKinds{{
    {"parse_error", Severity::kError},
    {"stream_missing", Severity::kError},
    {"short_frame", Severity::kError},
    {"sequence_gap", Severity::kError},
    {"sequence_duplicate", Severity::kError},
    {"sequence_reorder", Severity::kError},
    {"sequence_reset", Severity::kError},
    {"timing_gap", Severity::kError},
    {"host_time_regression", Severity::kError},
    {"clock_jump", Severity::kError},
    {"clock_skew", Severity::kError},
    {"rate_mismatch", Severity::kWarning},
    {"clipping", Severity::kError},
    {"uncalibrated", Severity::kError},
    {"calibration_invalid", Severity::kError},
}};

std::string fmt(const char* format, double a, double b = 0) {
  std::array<char, 160> buffer{};
  const int n = std::snprintf(buffer.data(), buffer.size(), format, a, b);
  return {buffer.data(), static_cast<std::size_t>(std::clamp(n, 0, 159))};
}

double seconds(std::int64_t ns) { return static_cast<double>(ns) * 1e-9; }

/// For fields the caller already knows fit in the payload.
double field_value(std::span<const std::uint8_t> payload, const FieldRef& ref) {
  return read_field(payload, ref.offset, ref.type).value_or(0);
}

/// Welford mean/variance.
struct Running {
  std::uint64_t n = 0;
  double mean = 0;
  double m2 = 0;
  double min = std::numeric_limits<double>::infinity();
  double max = -std::numeric_limits<double>::infinity();

  void add(double x) {
    ++n;
    const double delta = x - mean;
    mean += delta / static_cast<double>(n);
    m2 += delta * (x - mean);
    min = std::min(min, x);
    max = std::max(max, x);
  }
};

/// Streaming least squares of (host - device) offset against device time.
struct Regression {
  double n = 0;
  double mean_x = 0;
  double mean_y = 0;
  double sxx = 0;
  double sxy = 0;
  double syy = 0;
  double first_x = 0;
  double last_x = 0;

  void add(double x, double y) {
    if (n == 0) {
      first_x = x;
    }
    last_x = x;
    n += 1;
    const double dx = x - mean_x;
    const double dy = y - mean_y;
    mean_x += dx / n;
    mean_y += dy / n;
    sxx += dx * (x - mean_x);
    sxy += dx * (y - mean_y);
    syy += dy * (y - mean_y);
  }
  [[nodiscard]] double span() const { return last_x - first_x; }
  [[nodiscard]] double slope() const { return sxy / sxx; }
  [[nodiscard]] double slope_stderr() const {
    const double residual = std::max(0.0, syy - sxy * sxy / sxx);
    return std::sqrt(residual / (n - 2) / sxx);
  }
};

struct Position {
  std::uint64_t record = 0;
  std::int64_t t_ns = 0;
};

/// An open run of consecutive affected frames.
struct Run {
  Position first;
  Position last;
  std::uint64_t count = 0;

  void extend(const Position& at) {
    if (count == 0) {
      first = at;
    }
    last = at;
    ++count;
  }
};

}  // namespace

bool is_issue_kind(std::string_view kind) {
  return std::ranges::any_of(kKinds, [&](const KindInfo& k) { return k.name == kind; });
}

class StreamAnalyzer {
 public:
  StreamAnalyzer(const StreamConfig& config, const Thresholds& thresholds,
                 const std::vector<Calibration>& calibrations)
      : config_(config), thresholds_(thresholds), calibrations_(calibrations) {
    stats_.name = config.name;
    channels_.resize(config.channels.size());
    for (const auto& ch : config.channels) {
      min_len_ = std::max(min_len_, ch.field.offset + field_size(ch.field.type));
    }
    for (const auto& ref : {config.sequence, config.clock, config.status}) {
      if (ref) {
        min_len_ = std::max(min_len_, ref->offset + field_size(ref->type));
      }
    }
  }

  void push(const Frame& frame) {
    const Position at{frame.record, frame.host_ns};
    if (stats_.frames++ == 0) {
      first_ = at;
      prev_ = at;
    }
    last_ = at;
    if (at.t_ns < prev_.t_ns) {
      add("host_time_regression", "", prev_, at, 1,
          fmt("host clock stepped back %.3f ms", seconds(prev_.t_ns - at.t_ns) * 1e3));
    }
    if (frame.len < min_len_) {
      short_.extend(at);
      prev_ = at;
      return;
    }
    close_short();
    const auto payload = frame.payload();
    const bool in_order = check_sequence(payload, at);
    if (in_order) {
      check_clock(payload, at);
    }
    check_status(payload, at);
    check_channels(payload, at);
    prev_ = at;
  }

  StreamStats finish(std::vector<Issue>& out) {
    close_short();
    close_status();
    for (std::size_t i = 0; i < channels_.size(); ++i) {
      close_clip(i);
    }
    if (stats_.frames == 0) {
      add("stream_missing", "", {}, {}, 0, "no frames with this id in the capture");
    } else {
      finish_clock();
      finish_rate();
      finish_calibration();
    }
    for (std::size_t i = 0; i < channels_.size(); ++i) {
      const auto& run = channels_[i].values;
      ChannelStats ch;
      ch.name = config_.channels[i].name;
      ch.samples = run.n;
      ch.clipped = channels_[i].clipped;
      if (run.n > 0) {
        ch.min = run.min;
        ch.max = run.max;
        ch.mean = run.mean;
        ch.stddev = run.n > 1 ? std::sqrt(run.m2 / static_cast<double>(run.n - 1)) : 0;
      }
      stats_.channels.push_back(std::move(ch));
    }
    std::ranges::move(issues_, std::back_inserter(out));
    return std::move(stats_);
  }

 private:
  struct ChannelState {
    Running values;
    Run clip;
    int rail = 0;
    std::uint64_t clipped = 0;
  };

  void add(std::string_view kind, const std::string& channel, const Position& first,
           const Position& last, std::uint64_t count, std::string detail) {
    Issue issue;
    issue.kind = kind;
    issue.stream = config_.name;
    issue.channel = channel;
    issue.first_record = first.record;
    issue.last_record = last.record;
    issue.t_start_ns = std::min(first.t_ns, last.t_ns);
    issue.t_end_ns = std::max(first.t_ns, last.t_ns);
    issue.count = count;
    issue.detail = std::move(detail);
    issues_.push_back(std::move(issue));
  }

  /// Returns false when the frame is a duplicate or arrived late, in which
  /// case its device timestamp must not feed the clock model.
  bool check_sequence(std::span<const std::uint8_t> payload, const Position& at) {
    if (!config_.sequence) {
      return true;
    }
    const auto seq = static_cast<std::int64_t>(field_value(payload, *config_.sequence));
    if (!have_seq_) {
      have_seq_ = true;
      accept(seq, at);
      return true;
    }
    const std::int64_t modulus = std::int64_t{1} << (8 * field_size(config_.sequence->type));
    const std::int64_t delta = ((seq - seq_) % modulus + modulus) % modulus;

    // A narrow counter can wrap during one outage, so pick the wrap count that
    // best explains the elapsed host time.
    std::int64_t advance = delta > modulus / 2 ? delta - modulus : delta;
    double expected = 0;
    if (config_.rate_hz > 0) {
      expected = std::max(0.0, seconds(at.t_ns - seq_at_.t_ns) * config_.rate_hz);
      const double wraps =
          std::round((expected - static_cast<double>(delta)) / static_cast<double>(modulus));
      advance = delta + modulus * static_cast<std::int64_t>(std::max(-1.0, wraps));
      if (delta == 1 && advance > 1) {
        // The counter did not skip: the device paused, or lost an exact
        // multiple of the counter range. Either way there is a hole.
        add("timing_gap", "", seq_at_, at, 1,
            fmt("%.1f ms without data, sequence continuous",
                seconds(at.t_ns - seq_at_.t_ns) * 1e3));
        accept(seq, at);
        return true;
      }
    }
    if (advance == 1) {
      accept(seq, at);
      return true;
    }
    if (advance == 0) {
      ++stats_.duplicates;
      add("sequence_duplicate", "", at, at, 1, "sequence id repeated");
      return false;
    }
    if (advance < 0) {
      if (late_seq_ && (*late_seq_ + 1) % modulus == seq) {
        // Two consecutive ids behind the newest one: the counter restarted.
        issues_.erase(issues_.begin() + static_cast<std::ptrdiff_t>(late_issue_));
        --stats_.reordered;
        stats_.dropped += late_refund_;
        reset(seq, late_at_, at);
        return true;
      }
      ++stats_.reordered;
      // It was counted as missing when the gap was seen.
      late_refund_ = std::min<std::uint64_t>(stats_.dropped, 1);
      stats_.dropped -= late_refund_;
      late_issue_ = issues_.size();
      late_seq_ = seq;
      late_at_ = at;
      add("sequence_reorder", "", at, at, 1,
          fmt("arrived %.0f frames late", static_cast<double>(-advance)));
      return false;
    }
    if (config_.rate_hz > 0 && static_cast<double>(advance) > 16 + 2 * expected) {
      reset(seq, seq_at_, at);  // far more ids skipped than time allows
      return true;
    }
    const auto missing = static_cast<std::uint64_t>(advance - 1);
    stats_.dropped += missing;
    add("sequence_gap", "", seq_at_, at, missing,
        fmt(missing == 1 ? "%.0f frame missing" : "%.0f frames missing",
            static_cast<double>(missing)));
    accept(seq, at);
    return true;
  }

  void reset(std::int64_t seq, const Position& from, const Position& at) {
    add("sequence_reset", "", from, at, 1, "sequence counter restarted");
    accept(seq, at);
  }

  void accept(std::int64_t seq, const Position& at) {
    seq_ = seq;
    seq_at_ = at;
    late_seq_.reset();
  }

  void check_clock(std::span<const std::uint8_t> payload, const Position& at) {
    if (!config_.clock) {
      return;
    }
    const double raw = field_value(payload, *config_.clock);
    if (!have_clock_) {
      have_clock_ = true;
      clock_raw_ = raw;
      clock_at_ = at;
      segment_origin_ = at;
      segment_.add(0, 0);
      return;
    }
    const double modulus = std::ldexp(1.0, static_cast<int>(8 * field_size(config_.clock->type)));
    const double host_step = seconds(at.t_ns - clock_at_.t_ns);
    double ticks = raw - clock_raw_;
    ticks += modulus * std::round((host_step / config_.clock_tick_s - ticks) / modulus);
    const double device_step = ticks * config_.clock_tick_s;
    const double jump = host_step - device_step;
    if (std::abs(jump) * 1e3 > thresholds_.max_clock_jump_ms) {
      add("clock_jump", "", clock_at_, at, 1,
          fmt("host and device clocks moved apart by %.3f ms in one step", jump * 1e3));
      keep_longest_segment();
      segment_ = {};
      device_s_ = 0;
      segment_origin_ = at;
      segment_.add(0, 0);
    } else {
      device_s_ += device_step;
      segment_.add(device_s_, seconds(at.t_ns - segment_origin_.t_ns) - device_s_);
    }
    clock_raw_ = raw;
    clock_at_ = at;
  }

  void keep_longest_segment() {
    if (segment_.span() > best_segment_.span()) {
      best_segment_ = segment_;
    }
  }

  void finish_clock() {
    keep_longest_segment();
    if (best_segment_.n < 10 || best_segment_.span() < thresholds_.min_skew_window_s) {
      return;
    }
    const double ppm = best_segment_.slope() * 1e6;
    const double err = best_segment_.slope_stderr() * 1e6;
    stats_.skew_ppm = ppm;
    stats_.skew_stderr_ppm = err;
    // Only flag skew the data can support: jitter over a short capture can
    // otherwise look like hundreds of ppm.
    if (std::abs(ppm) - 3 * err > thresholds_.max_skew_ppm) {
      add("clock_skew", "", first_, last_, stats_.frames,
          fmt("device clock off by %.0f ppm (stderr %.1f)", ppm, err));
    }
  }

  void finish_rate() {
    const double span = seconds(last_.t_ns - first_.t_ns);
    if (stats_.frames < 2 || span <= 0) {
      return;
    }
    stats_.observed_rate_hz = static_cast<double>(stats_.frames - 1) / span;
    if (config_.rate_hz > 0 &&
        std::abs(stats_.observed_rate_hz / config_.rate_hz - 1) > thresholds_.max_rate_error) {
      add("rate_mismatch", "", first_, last_, stats_.frames,
          fmt("%.1f Hz observed, %.1f Hz configured", stats_.observed_rate_hz, config_.rate_hz));
    }
  }

  void finish_calibration() {
    for (const auto& ch : config_.channels) {
      if (!ch.require_calibration) {
        continue;
      }
      const auto found = std::ranges::find_if(calibrations_, [&](const Calibration& c) {
        return c.stream == config_.name && c.channel == ch.name;
      });
      std::string why;
      if (found == calibrations_.end()) {
        why = "no calibration entry";
      } else if (!config_.sensor_serial.empty() && found->sensor_serial != config_.sensor_serial) {
        why = "calibration belongs to sensor " + found->sensor_serial;
      } else if (found->valid_until_ns < last_.t_ns) {
        // Compared with capture time, so re-verifying an old capture is stable.
        why = "calibration expired before the capture ended";
      } else {
        continue;
      }
      add("calibration_invalid", ch.name, first_, last_, stats_.frames, why);
    }
  }

  void check_status(std::span<const std::uint8_t> payload, const Position& at) {
    if (!config_.status) {
      return;
    }
    const auto bits = static_cast<std::uint32_t>(field_value(payload, *config_.status));
    if ((bits & config_.uncalibrated_mask) != 0) {
      uncalibrated_.extend(at);
    } else {
      close_status();
    }
  }

  void close_status() {
    if (uncalibrated_.count > 0) {
      add("uncalibrated", "", uncalibrated_.first, uncalibrated_.last, uncalibrated_.count,
          "sensor reported itself uncalibrated");
      uncalibrated_ = {};
    }
  }

  void close_short() {
    if (short_.count > 0) {
      add("short_frame", "", short_.first, short_.last, short_.count,
          "payload shorter than the configured fields");
      short_ = {};
    }
  }

  void check_channels(std::span<const std::uint8_t> payload, const Position& at) {
    for (std::size_t i = 0; i < channels_.size(); ++i) {
      const auto& ch = config_.channels[i];
      auto& state = channels_[i];
      const auto value = read_field(payload, ch.field.offset, ch.field.type);
      int rail = 0;
      if (!value) {
        rail = 2;  // NaN or infinity: treated like a saturated reading
      } else {
        state.values.add(*value);
        if (*value >= ch.raw_max) {
          rail = 1;
        } else if (*value <= ch.raw_min) {
          rail = -1;
        }
      }
      if (rail != state.rail) {
        close_clip(i);
        state.rail = rail;
      }
      if (rail != 0) {
        state.clip.extend(at);
      }
    }
  }

  void close_clip(std::size_t i) {
    auto& state = channels_[i];
    if (state.clip.count > 0 && (state.clip.count >= thresholds_.min_clip_run || state.rail == 2)) {
      state.clipped += state.clip.count;
      std::string detail = "held at raw_max";
      if (state.rail == -1) {
        detail = "held at raw_min";
      } else if (state.rail == 2) {
        detail = "not a finite number";
      }
      add("clipping", config_.channels[i].name, state.clip.first, state.clip.last, state.clip.count,
          std::move(detail));
    }
    state.clip = {};
  }

  const StreamConfig& config_;
  const Thresholds& thresholds_;
  const std::vector<Calibration>& calibrations_;
  std::size_t min_len_ = 0;
  StreamStats stats_;
  std::vector<Issue> issues_;
  Position first_;
  Position last_;
  Position prev_;

  bool have_seq_ = false;
  std::int64_t seq_ = 0;
  Position seq_at_;
  std::optional<std::int64_t> late_seq_;
  Position late_at_;
  std::size_t late_issue_ = 0;
  std::uint64_t late_refund_ = 0;

  bool have_clock_ = false;
  double clock_raw_ = 0;
  Position clock_at_;
  Position segment_origin_;
  double device_s_ = 0;
  Regression segment_;
  Regression best_segment_;

  Run short_;
  Run uncalibrated_;
  std::vector<ChannelState> channels_;
};

namespace {

void build_quarantine(Analysis& analysis) {
  std::vector<const Issue*> errors;
  for (const auto& issue : analysis.issues) {
    if (issue.severity == Severity::kError && issue.first_record > 0) {
      errors.push_back(&issue);
    }
  }
  std::ranges::sort(errors, [](const Issue* a, const Issue* b) {
    return std::tie(a->stream, a->first_record, a->last_record) <
           std::tie(b->stream, b->first_record, b->last_record);
  });
  auto& out = analysis.quarantine;
  for (const auto* issue : errors) {
    if (out.empty() || out.back().stream != issue->stream ||
        issue->first_record > out.back().last_record + 1) {
      out.push_back({issue->stream,
                     issue->first_record,
                     issue->last_record,
                     issue->t_start_ns,
                     issue->t_end_ns,
                     {}});
    }
    auto& range = out.back();
    range.last_record = std::max(range.last_record, issue->last_record);
    range.t_start_ns = std::min(range.t_start_ns, issue->t_start_ns);
    range.t_end_ns = std::max(range.t_end_ns, issue->t_end_ns);
    if (std::ranges::find(range.reasons, issue->kind) == range.reasons.end()) {
      range.reasons.push_back(issue->kind);
    }
  }
}

}  // namespace

std::string_view Analysis::verdict() const {
  std::string_view result = "pass";
  for (const auto& issue : issues) {
    if (issue.severity == Severity::kError) {
      return "quarantine";
    }
    result = "warn";
  }
  return result;
}

Analyzer::Analyzer(const Config& config, const std::vector<Calibration>& calibrations)
    : config_(config) {
  for (const auto& stream : config.streams) {
    streams_.push_back(std::make_unique<StreamAnalyzer>(stream, config.thresholds, calibrations));
    by_id_.emplace(stream.id, streams_.back().get());
  }
}

Analyzer::~Analyzer() = default;

void Analyzer::push(const Frame& frame) {
  if (!any_) {
    any_ = true;
    analysis_.t_start_ns = frame.host_ns;
    analysis_.t_end_ns = frame.host_ns;
  }
  analysis_.t_start_ns = std::min(analysis_.t_start_ns, frame.host_ns);
  analysis_.t_end_ns = std::max(analysis_.t_end_ns, frame.host_ns);
  const auto it = by_id_.find(frame.id);
  if (it == by_id_.end()) {
    ++analysis_.unmatched_frames;
    return;
  }
  it->second->push(frame);
}

Analysis Analyzer::finish(const Reader& reader) {
  analysis_.records = reader.records();
  analysis_.bad_records = reader.bad_records();
  for (const auto& error : reader.errors()) {
    Issue issue;
    issue.kind = "parse_error";
    issue.first_record = error.first_record;
    issue.last_record = error.last_record;
    issue.t_start_ns = std::min(error.t_start_ns, error.t_end_ns);
    issue.t_end_ns = std::max(error.t_start_ns, error.t_end_ns);
    issue.count = error.last_record - error.first_record + 1;
    issue.detail = error.reason;
    analysis_.issues.push_back(std::move(issue));
  }
  for (const auto& stream : streams_) {
    analysis_.streams.push_back(stream->finish(analysis_.issues));
  }
  for (auto& issue : analysis_.issues) {
    const auto override_it = config_.severity.find(issue.kind);
    if (override_it != config_.severity.end()) {
      issue.severity = override_it->second;
      continue;
    }
    const auto* const kind =
        std::ranges::find_if(kKinds, [&](const KindInfo& k) { return k.name == issue.kind; });
    issue.severity = kind->severity;
  }
  std::erase_if(analysis_.issues, [](const Issue& i) { return i.severity == Severity::kIgnore; });
  std::ranges::stable_sort(analysis_.issues, {}, &Issue::first_record);
  build_quarantine(analysis_);
  return std::move(analysis_);
}

Analysis analyze(Reader& reader, const Config& config,
                 const std::vector<Calibration>& calibrations) {
  Analyzer analyzer(config, calibrations);
  Frame frame;
  while (reader.next(frame)) {
    analyzer.push(frame);
  }
  return analyzer.finish(reader);
}

}  // namespace framecheck
