#include <cmath>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

#include "framecheck/analyzer.hpp"
#include "framecheck/config.hpp"
#include "framecheck/reader.hpp"
#include "framecheck/sha256.hpp"

namespace {

using framecheck::Frame;

void expect(bool ok, const std::string& what) {
  if (!ok) {
    throw std::runtime_error(what);
  }
}

template <typename A, typename B>
void expect_eq(const A& a, const B& b, const std::string& what) {
  if (!(a == b)) {
    std::cerr << "  got " << a << ", want " << b << "\n";
    throw std::runtime_error(what);
  }
}

std::span<const std::uint8_t> bytes(const std::string& text) {
  return {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()};
}

constexpr const char* kConfig = R"({"schema_version":1,"streams":[{"name":"s","id":"0x10",
  "rate_hz":1000,"sequence":{"offset":0,"type":"u8"},
  "clock":{"offset":1,"type":"u16le","tick_s":0.0001},
  "channels":[{"name":"x","offset":3,"type":"i16le","require_calibration":false}]}]})";

struct Sample {
  double t_s;
  unsigned seq;
  double device_s;
  int x = 0;
};

framecheck::Analysis run(const std::vector<Sample>& samples, const char* config_text = kConfig) {
  const auto config = framecheck::parse_config(config_text);
  const std::vector<framecheck::Calibration> none;
  framecheck::Analyzer analyzer(config, none);
  std::uint64_t record = 0;
  for (const auto& s : samples) {
    Frame f;
    f.record = ++record;
    f.host_ns = static_cast<std::int64_t>(std::llround(s.t_s * 1e9));
    f.id = 0x10;
    f.len = 5;
    const auto ticks = static_cast<unsigned>(std::llround(s.device_s * 1e4)) & 0xFFFFU;
    const auto x = static_cast<unsigned>(s.x) & 0xFFFFU;
    f.data = {static_cast<std::uint8_t>(s.seq & 0xFFU), static_cast<std::uint8_t>(ticks & 0xFFU),
              static_cast<std::uint8_t>(ticks >> 8U), static_cast<std::uint8_t>(x & 0xFFU),
              static_cast<std::uint8_t>(x >> 8U)};
    analyzer.push(f);
  }
  framecheck::CandumpReader empty("");
  return analyzer.finish(empty);
}

std::vector<Sample> clean(unsigned n) {
  std::vector<Sample> out;
  for (unsigned i = 0; i < n; ++i) {
    out.push_back({i * 1e-3, i, i * 1e-3});
  }
  return out;
}

std::string kinds(const framecheck::Analysis& a) {
  std::string out;
  for (const auto& issue : a.issues) {
    out += (out.empty() ? "" : ",") + issue.kind;
  }
  return out;
}

void candump_variants() {
  Frame f;
  expect(framecheck::parse_candump_line("(1700000000.123456) can0 123#DEADbeef", f) == nullptr,
         "plain");
  expect_eq(f.host_ns, 1700000000123456000LL, "timestamp");
  expect_eq(f.id, 0x123U, "id");
  expect_eq(int{f.len}, 4, "length");
  expect_eq(int{f.data[3]}, 0xEF, "payload");
  expect(framecheck::parse_candump_line("(1.5) can0 1ABCDEF0#", f) == nullptr, "extended, empty");
  expect_eq(f.id, 0x1ABCDEF0U, "extended id");
  expect(framecheck::parse_candump_line("(1.5) can0 123##1" + std::string(128, 'A'), f) == nullptr,
         "fd");
  expect_eq(int{f.len}, 64, "fd length");
  expect(framecheck::parse_candump_line("(1.5) can0 123#00 T", f) == nullptr, "direction");
  for (const char* line :
       {"", "can0 123#00", "(1) can0 123#00", "(1.0) can0", "(1.0) can0 12#00", "(1.0) can0 800#00",
        "(1.0) can0 123#0", "(1.0) can0 123#0G", "(1.0) can0 123#R", "(1.0) can0 123##",
        "(1.0) can0 123#001122334455667788", "(1.0) can0 123#00 junk",
        "(99999999999.0) can0 123#00", "(1.0) can0 2000000F#00"}) {
    expect(framecheck::parse_candump_line(line, f) != nullptr,
           std::string("should reject: ") + line);
  }
}

void reader_errors_coalesce() {
  const std::string text = "(1.0) c 123#00\nbad\nbad\n(2.0) c 123#00\n\n(3.0) c 123#00";
  framecheck::CandumpReader reader(text);
  Frame f;
  std::vector<std::uint64_t> records;
  while (reader.next(f)) {
    records.push_back(f.record);
  }
  expect(records == std::vector<std::uint64_t>{1, 4, 6}, "record numbers match file lines");
  expect_eq(reader.errors().size(), 1U, "adjacent errors merge");
  expect_eq(reader.errors()[0].last_record, 3U, "error range");
  expect_eq(reader.errors()[0].t_start_ns, 1000000000LL, "error start time");
  expect_eq(reader.errors()[0].t_end_ns, 2000000000LL, "error end time");
}

void checksums() {
  expect_eq(framecheck::crc16_ccitt(bytes("123456789")), 0x29B1, "crc check value");
  expect_eq(framecheck::sha256_hex(bytes("abc")),
            std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
            "sha abc");
  expect_eq(framecheck::sha256_hex({}),
            std::string("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            "sha empty");
}

void sequence_checks() {
  expect_eq(kinds(run(clean(3000))), std::string(), "clean run across counter wraps");

  auto gap = clean(100);
  gap.erase(gap.begin() + 50, gap.begin() + 53);
  auto a = run(gap);
  expect_eq(kinds(a), std::string("sequence_gap"), "gap");
  expect_eq(a.streams[0].dropped, 3U, "gap size");

  auto wrapped = clean(2000);  // 600 lost frames wrap an 8-bit counter twice
  wrapped.erase(wrapped.begin() + 500, wrapped.begin() + 1100);
  a = run(wrapped);
  expect_eq(a.streams[0].dropped, 600U, "gap longer than the counter range");

  auto dup = clean(100);
  dup.insert(dup.begin() + 10, dup[9]);
  expect_eq(kinds(run(dup)), std::string("sequence_duplicate"), "duplicate");

  auto swapped = clean(100);
  std::swap(swapped[40].seq, swapped[41].seq);
  std::swap(swapped[40].device_s, swapped[41].device_s);
  a = run(swapped);
  expect_eq(kinds(a), std::string("sequence_gap,sequence_reorder"), "swap");
  expect_eq(a.streams[0].dropped, 0U, "a late frame is not a dropped one");
  expect_eq(a.streams[0].reordered, 1U, "reorder count");

  auto restart = clean(200);
  for (unsigned i = 100; i < 200; ++i) {
    restart[i].seq = i - 100;
  }
  a = run(restart);
  expect_eq(kinds(a), std::string("sequence_reset"), "counter restart");
  expect_eq(a.streams[0].dropped, 0U, "restart drops nothing");

  auto pause = clean(1000);
  for (unsigned i = 500; i < 1000; ++i) {
    pause[i].t_s += 1;
    pause[i].device_s += 1;
  }
  expect(kinds(run(pause)).find("timing_gap") != std::string::npos,
         "pause with continuous counter");
}

void clock_checks() {
  auto skewed = clean(10000);
  for (auto& s : skewed) {
    s.t_s *= 1 + 500e-6;
  }
  auto a = run(skewed);
  expect_eq(kinds(a), std::string("clock_skew"), "skew");
  expect(std::abs(*a.streams[0].skew_ppm - 500) < 10, "skew estimate");

  auto jumped = clean(1000);
  for (unsigned i = 600; i < 1000; ++i) {
    jumped[i].device_s += 0.5;
  }
  expect_eq(kinds(run(jumped)), std::string("clock_jump"), "device clock step");

  auto noisy = clean(3000);
  for (unsigned i = 0; i < noisy.size(); ++i) {
    noisy[i].t_s += 0.0004 * std::sin(i * 12.9898);
  }
  expect(kinds(run(noisy)).find("clock_skew") == std::string::npos, "jitter is not skew");
}

void clipping_checks() {
  auto samples = clean(100);
  samples[10].x = 32767;
  samples[11].x = 32767;  // two samples: below min_clip_run
  for (unsigned i = 40; i < 45; ++i) {
    samples[i].x = -32768;
  }
  const auto a = run(samples);
  expect_eq(kinds(a), std::string("clipping"), "one clipping run");
  expect_eq(a.issues[0].first_record, 41U, "run start");
  expect_eq(a.issues[0].last_record, 45U, "run end");
  expect_eq(a.quarantine.size(), 1U, "quarantined");
  expect_eq(a.verdict(), std::string_view("quarantine"), "verdict");
}

void config_rejects() {
  for (
      const char* text :
      {"", "[]", "{}", R"({"schema_version":2})", R"({"schema_version":1,"streams":[]})",
       R"({"schema_version":1,"streams":[{"name":"a","id":1,"channels":[],"typo":1}]})",
       R"({"schema_version":1,"streams":[{"name":"a","id":-1,"channels":[]}]})",
       R"({"schema_version":1,"streams":[{"name":"a","id":1,"channels":[{"name":"x","offset":63,"type":"i16le"}]}]})",
       R"({"schema_version":1,"streams":[{"name":"a","id":1,"channels":[]}],"severity":{"nope":"error"}})"}) {
    bool threw = false;
    try {
      framecheck::parse_config(text);
    } catch (const std::runtime_error&) {
      threw = true;
    }
    expect(threw, std::string("should reject: ") + text);
  }
  expect_eq(*framecheck::parse_utc("2023-11-14T22:13:20Z"), 1700000000000000000LL, "utc");
  expect(!framecheck::parse_utc("2023-02-30T00:00:00Z"), "impossible date");
}

}  // namespace

int main() {
  const std::vector<std::pair<const char*, std::function<void()>>> tests = {
      {"candump_variants", candump_variants},
      {"reader_errors_coalesce", reader_errors_coalesce},
      {"checksums", checksums},
      {"sequence_checks", sequence_checks},
      {"clock_checks", clock_checks},
      {"clipping_checks", clipping_checks},
      {"config_rejects", config_rejects}};
  int failed = 0;
  for (const auto& [name, test] : tests) {
    try {
      test();
      std::cout << "ok   " << name << "\n";
    } catch (const std::exception& error) {
      ++failed;
      std::cout << "FAIL " << name << ": " << error.what() << "\n";
    }
  }
  return failed == 0 ? 0 : 1;
}
