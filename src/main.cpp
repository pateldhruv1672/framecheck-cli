#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <nlohmann/json.hpp>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>

#include "framecheck/analyzer.hpp"
#include "framecheck/config.hpp"
#include "framecheck/reader.hpp"
#include "framecheck/sha256.hpp"

namespace {

using nlohmann::ordered_json;

constexpr int kExitPass = 0;
constexpr int kExitQuarantine = 1;
constexpr int kExitUsage = 2;

constexpr const char* kUsage =
    "framecheck-core " FRAMECHECK_VERSION
    "\n"
    "usage:\n"
    "  framecheck-core verify --config FILE [--calibration FILE] [--format candump|serial]\n"
    "                         [--out FILE] [--plot FILE] CAPTURE\n"
    "  framecheck-core decode --config FILE --stream NAME [--calibration FILE]\n"
    "                         [--format candump|serial] [--out FILE] CAPTURE\n"
    "exit status: 0 pass or warn, 1 quarantine, 2 usage or input error\n";

/// Read-only memory map, so capture size is not limited by RAM.
class MappedFile {
 public:
  explicit MappedFile(const std::string& path) {
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
      throw std::runtime_error(path + ": " + std::system_category().message(errno));
    }
    struct stat info{};
    if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode)) {
      ::close(fd);
      throw std::runtime_error(path + ": not a regular file");
    }
    size_ = static_cast<std::size_t>(info.st_size);
    if (size_ > 0) {
      map_ = ::mmap(nullptr, size_, PROT_READ, MAP_PRIVATE, fd, 0);
    }
    ::close(fd);
    if (map_ == MAP_FAILED) {
      throw std::runtime_error(path + ": cannot map file");
    }
  }
  MappedFile(const MappedFile&) = delete;
  MappedFile& operator=(const MappedFile&) = delete;
  MappedFile(MappedFile&&) = delete;
  MappedFile& operator=(MappedFile&&) = delete;
  ~MappedFile() {
    if (map_ != nullptr && map_ != MAP_FAILED) {
      ::munmap(map_, size_);
    }
  }
  [[nodiscard]] std::span<const std::uint8_t> bytes() const {
    return {static_cast<const std::uint8_t*>(map_), size_};
  }

 private:
  void* map_ = nullptr;
  std::size_t size_ = 0;
};

struct Options {
  std::string command;
  std::string capture;
  std::map<std::string, std::string> values;

  [[nodiscard]] std::string get(const std::string& key) const {
    const auto it = values.find(key);
    return it == values.end() ? "" : it->second;
  }
};

struct UsageError : std::runtime_error {
  using std::runtime_error::runtime_error;
};

Options parse_args(const std::vector<std::string>& args) {
  Options out;
  if (args.empty()) {
    throw UsageError("missing command");
  }
  out.command = args[0];
  std::vector<std::string> allowed = {"--config", "--calibration", "--format", "--out"};
  if (out.command == "verify") {
    allowed.emplace_back("--plot");
  } else if (out.command == "decode") {
    allowed.emplace_back("--stream");
  } else {
    throw UsageError("unknown command '" + out.command + "'");
  }
  for (std::size_t i = 1; i < args.size(); ++i) {
    if (args[i].starts_with("--")) {
      if (std::ranges::find(allowed, args[i]) == allowed.end()) {
        throw UsageError("unknown option " + args[i]);
      }
      if (i + 1 == args.size()) {
        throw UsageError(args[i] + " needs a value");
      }
      out.values[args[i]] = args[i + 1];
      ++i;
    } else if (out.capture.empty()) {
      out.capture = args[i];
    } else {
      throw UsageError("only one capture can be given");
    }
  }
  if (out.capture.empty() || out.get("--config").empty()) {
    throw UsageError("a capture and --config are required");
  }
  if (out.command == "decode" && out.get("--stream").empty()) {
    throw UsageError("decode needs --stream");
  }
  return out;
}

std::string read_text(const std::string& path) {
  const MappedFile file(path);
  const auto bytes = file.bytes();
  return {bytes.begin(), bytes.end()};
}

void write_output(const std::string& path, const std::string& content) {
  if (path.empty()) {
    std::cout << content;
    std::cout.flush();
    if (!std::cout) {
      throw std::runtime_error("cannot write to standard output");
    }
    return;
  }
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  out << content;
  out.close();
  if (!out) {
    throw std::runtime_error(path + ": write failed");
  }
}

ordered_json optional_number(const std::optional<double>& value) {
  return value ? ordered_json(*value) : ordered_json(nullptr);
}

ordered_json to_json(const framecheck::StreamStats& stream) {
  ordered_json channels = ordered_json::array();
  for (const auto& ch : stream.channels) {
    channels.push_back({{"name", ch.name},
                        {"samples", ch.samples},
                        {"raw_min", ch.min},
                        {"raw_max", ch.max},
                        {"raw_mean", ch.mean},
                        {"raw_stddev", ch.stddev},
                        {"clipped", ch.clipped}});
  }
  return {{"name", stream.name},
          {"frames", stream.frames},
          {"dropped", stream.dropped},
          {"duplicates", stream.duplicates},
          {"reordered", stream.reordered},
          {"observed_rate_hz", stream.observed_rate_hz},
          {"clock_skew_ppm", optional_number(stream.skew_ppm)},
          {"clock_skew_stderr_ppm", optional_number(stream.skew_stderr_ppm)},
          {"channels", std::move(channels)}};
}

ordered_json to_json(const framecheck::Issue& issue) {
  return {{"kind", issue.kind},
          {"severity", issue.severity == framecheck::Severity::kError ? "error" : "warning"},
          {"stream", issue.stream.empty() ? ordered_json(nullptr) : ordered_json(issue.stream)},
          {"channel", issue.channel.empty() ? ordered_json(nullptr) : ordered_json(issue.channel)},
          {"first_record", issue.first_record},
          {"last_record", issue.last_record},
          {"t_start_ns", issue.t_start_ns},
          {"t_end_ns", issue.t_end_ns},
          {"count", issue.count},
          {"detail", issue.detail}};
}

ordered_json to_json(const framecheck::QuarantineRange& range) {
  return {{"stream", range.stream.empty() ? ordered_json(nullptr) : ordered_json(range.stream)},
          {"first_record", range.first_record},
          {"last_record", range.last_record},
          {"t_start_ns", range.t_start_ns},
          {"t_end_ns", range.t_end_ns},
          {"reasons", range.reasons}};
}

template <typename T>
ordered_json list(const std::vector<T>& items) {
  ordered_json out = ordered_json::array();
  for (const auto& item : items) {
    out.push_back(to_json(item));
  }
  return out;
}

struct Inputs {
  std::string config_text;
  std::string calibration_text;
  framecheck::Config config;
  std::vector<framecheck::Calibration> calibrations;
  framecheck::CaptureFormat format;
};

Inputs load_inputs(const Options& options, std::span<const std::uint8_t> bytes) {
  Inputs in;
  in.config_text = read_text(options.get("--config"));
  in.config = framecheck::parse_config(in.config_text);
  if (const auto path = options.get("--calibration"); !path.empty()) {
    in.calibration_text = read_text(path);
    in.calibrations = framecheck::parse_calibrations(in.calibration_text);
  }
  if (const auto name = options.get("--format"); !name.empty()) {
    const auto format = framecheck::parse_format(name);
    if (!format) {
      throw UsageError("--format must be candump or serial");
    }
    in.format = *format;
  } else {
    in.format = framecheck::detect_format(bytes);
  }
  return in;
}

std::string hash_text(const std::string& text) {
  return framecheck::sha256_hex({reinterpret_cast<const std::uint8_t*>(text.data()), text.size()});
}

/// Min/max per time bucket and channel, so spikes survive the downsampling.
ordered_json plot_data(const Inputs& in, std::span<const std::uint8_t> bytes,
                       const framecheck::Analysis& analysis) {
  constexpr std::size_t kBuckets = 600;
  const double span = std::max(1.0, static_cast<double>(analysis.t_end_ns - analysis.t_start_ns));
  struct Trace {
    std::vector<ordered_json> lo = std::vector<ordered_json>(kBuckets);
    std::vector<ordered_json> hi = std::vector<ordered_json>(kBuckets);
  };
  std::map<std::uint32_t, std::pair<const framecheck::StreamConfig*, std::vector<Trace>>> streams;
  for (const auto& stream : in.config.streams) {
    streams[stream.id] = {&stream, std::vector<Trace>(stream.channels.size())};
  }
  const auto reader = framecheck::make_reader(in.format, bytes);
  framecheck::Frame frame;
  while (reader->next(frame)) {
    const auto it = streams.find(frame.id);
    if (it == streams.end()) {
      continue;
    }
    const double position = static_cast<double>(frame.host_ns - analysis.t_start_ns) / span;
    const auto bucket =
        std::min(kBuckets - 1, static_cast<std::size_t>(position * static_cast<double>(kBuckets)));
    auto& [stream, traces] = it->second;
    for (std::size_t i = 0; i < traces.size(); ++i) {
      const auto& field = stream->channels[i].field;
      const auto value = framecheck::read_field(frame.payload(), field.offset, field.type);
      if (!value) {
        continue;
      }
      auto& lo = traces[i].lo[bucket];
      auto& hi = traces[i].hi[bucket];
      if (lo.is_null() || *value < lo.get<double>()) {
        lo = *value;
      }
      if (hi.is_null() || *value > hi.get<double>()) {
        hi = *value;
      }
    }
  }
  ordered_json out = ordered_json::array();
  for (const auto& stream : in.config.streams) {
    const auto& traces = streams.at(stream.id).second;
    for (std::size_t i = 0; i < traces.size(); ++i) {
      out.push_back({{"stream", stream.name},
                     {"channel", stream.channels[i].name},
                     {"min", traces[i].lo},
                     {"max", traces[i].hi}});
    }
  }
  return {{"t_start_ns", analysis.t_start_ns}, {"t_end_ns", analysis.t_end_ns}, {"traces", out}};
}

int verify(const Options& options) {
  const MappedFile capture(options.capture);
  const auto bytes = capture.bytes();
  const auto in = load_inputs(options, bytes);
  const auto reader = framecheck::make_reader(in.format, bytes);
  const auto analysis = framecheck::analyze(*reader, in.config, in.calibrations);

  const auto slash = options.capture.find_last_of('/');
  const ordered_json manifest = {
      {"schema_version", 1},
      {"tool", {{"name", "framecheck"}, {"version", FRAMECHECK_VERSION}}},
      {"verdict", analysis.verdict()},
      {"capture",
       {{"file", slash == std::string::npos ? options.capture : options.capture.substr(slash + 1)},
        {"sha256", framecheck::sha256_hex(bytes)},
        {"bytes", bytes.size()},
        {"format", framecheck::format_name(in.format)},
        {"records", analysis.records},
        {"bad_records", analysis.bad_records},
        {"unmatched_frames", analysis.unmatched_frames},
        {"t_start_ns", analysis.t_start_ns},
        {"t_end_ns", analysis.t_end_ns}}},
      {"config_sha256", hash_text(in.config_text)},
      {"calibration_sha256", in.calibration_text.empty()
                                 ? ordered_json(nullptr)
                                 : ordered_json(hash_text(in.calibration_text))},
      {"streams", list(analysis.streams)},
      {"issues", list(analysis.issues)},
      {"quarantine", list(analysis.quarantine)}};
  constexpr auto kReplace = ordered_json::error_handler_t::replace;
  write_output(options.get("--out"), manifest.dump(2, ' ', false, kReplace) + "\n");
  if (const auto path = options.get("--plot"); !path.empty()) {
    write_output(path, plot_data(in, bytes, analysis).dump() + "\n");
  }
  return analysis.verdict() == "quarantine" ? kExitQuarantine : kExitPass;
}

void append_number(std::string& out, double value) {
  std::array<char, 32> buffer{};
  const int n = std::snprintf(buffer.data(), buffer.size(), "%.10g", value);
  out.append(buffer.data(), static_cast<std::size_t>(n));
}

int decode(const Options& options) {
  const MappedFile capture(options.capture);
  const auto in = load_inputs(options, capture.bytes());
  const auto name = options.get("--stream");
  const auto stream = std::ranges::find(in.config.streams, name, &framecheck::StreamConfig::name);
  if (stream == in.config.streams.end()) {
    throw UsageError("no stream named '" + name + "' in the config");
  }
  const auto checked = framecheck::make_reader(in.format, capture.bytes());
  const auto analysis = framecheck::analyze(*checked, in.config, in.calibrations);
  std::vector<framecheck::QuarantineRange> ranges;
  std::ranges::copy_if(analysis.quarantine, std::back_inserter(ranges),
                       [&](const auto& r) { return r.stream == name; });

  std::vector<const framecheck::Calibration*> calibrations;
  std::string out = "record,host_ns";
  for (const auto& ch : stream->channels) {
    const auto cal = std::ranges::find_if(
        in.calibrations, [&](const auto& c) { return c.stream == name && c.channel == ch.name; });
    calibrations.push_back(cal == in.calibrations.end() ? nullptr : &*cal);
    // A raw column says so in its name; it can never pass for calibrated data.
    out += "," + ch.name + "_" + (calibrations.back() == nullptr ? "raw" : cal->unit);
  }
  out += ",ok\n";

  const auto reader = framecheck::make_reader(in.format, capture.bytes());
  framecheck::Frame frame;
  auto range = ranges.begin();
  while (reader->next(frame)) {
    if (frame.id != stream->id) {
      continue;
    }
    while (range != ranges.end() && range->last_record < frame.record) {
      ++range;
    }
    const bool ok = range == ranges.end() || frame.record < range->first_record;
    out += std::to_string(frame.record) + "," + std::to_string(frame.host_ns);
    for (std::size_t i = 0; i < stream->channels.size(); ++i) {
      const auto& field = stream->channels[i].field;
      out += ',';
      const auto raw = framecheck::read_field(frame.payload(), field.offset, field.type);
      if (raw) {
        const auto* cal = calibrations[i];
        append_number(out, cal == nullptr ? *raw : (*raw - cal->bias) * cal->gain);
      }
    }
    out += ok ? ",1\n" : ",0\n";
  }
  write_output(options.get("--out"), out);
  return analysis.verdict() == "quarantine" ? kExitQuarantine : kExitPass;
}

}  // namespace

int main(int argc, char** argv) {
  try {
    const std::vector<std::string> args(argv + 1, argv + argc);
    if (!args.empty() && (args[0] == "--help" || args[0] == "-h")) {
      std::cout << kUsage;
      return kExitPass;
    }
    if (!args.empty() && args[0] == "--version") {
      std::cout << "framecheck-core " FRAMECHECK_VERSION "\n";
      return kExitPass;
    }
    const auto options = parse_args(args);
    return options.command == "verify" ? verify(options) : decode(options);
  } catch (const UsageError& error) {
    std::cerr << "framecheck-core: " << error.what() << "\n" << kUsage;
  } catch (const std::exception& error) {
    std::cerr << "framecheck-core: " << error.what() << "\n";
  }
  return kExitUsage;
}
