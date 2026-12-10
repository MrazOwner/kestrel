#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "capture/capture_annotate.h"
#include "capture/capture_pcapng.h"
#include "capture/capture_policy.h"
#include "capture/capture_ring.h"
#include "engine/engine_explain.h"
#include "test_framework.h"

namespace {

std::filesystem::path temp_path(const std::string& suffix) {
  const auto name = "kestrel-capture-test-" + suffix;
  return std::filesystem::temp_directory_path() / name;
}

std::vector<std::uint8_t> read_file(const std::filesystem::path& path) {
  std::ifstream file(path, std::ios::binary);
  return std::vector<std::uint8_t>(std::istreambuf_iterator<char>(file),
                                   std::istreambuf_iterator<char>());
}

kestrel::engine::Explanation decision() {
  kestrel::engine::Explanation explanation;
  explanation.reason = kestrel::engine::Reason::strategy_applied;
  explanation.flow = "10.0.0.1:50000 -> 10.0.0.2:443 tcp";
  explanation.host = "example.com";
  explanation.strategy = "default";
  explanation.emissions = 3;
  explanation.detail = "split@63 parts=2";
  return explanation;
}

}  // namespace

TEST(capture_pcapng_writes_section_interface_and_packets) {
  const auto path = temp_path("writer.pcapng");
  {
    kestrel::capture::PcapngWriter writer(path.string());
    CHECK(writer.open().has_value());
    const std::vector<std::uint8_t> packet = {0x45, 0, 0, 20, 0, 0, 0, 0, 64, 6};
    CHECK(writer.write_packet(packet, 1'000'000, "reason=strategy_applied host=example.com")
              .has_value());
    CHECK(writer.write_packet(packet, 1'000'100, "reason=hold").has_value());
    CHECK_EQ(writer.packets_written(), 2u);
    CHECK(writer.flush().has_value());
  }
  const auto bytes = read_file(path);
  CHECK(bytes.size() > 100);
  CHECK_EQ(bytes[0], 0x0A);
  CHECK_EQ(bytes[1], 0x0D);
  CHECK_EQ(bytes[2], 0x0D);
  CHECK_EQ(bytes[3], 0x0A);
  const std::string text(reinterpret_cast<const char*>(bytes.data()), bytes.size());
  CHECK(text.find("reason=strategy_applied") != std::string::npos);
  CHECK(text.find("reason=hold") != std::string::npos);
  std::filesystem::remove(path);
}

TEST(capture_ring_bounds_capacity_and_serializes_jsonl) {
  kestrel::capture::CaptureRing ring(2);
  kestrel::capture::CaptureEvent first;
  first.decision = decision();
  first.has_decision = true;
  first.decision.host = "one.example";
  ring.push(first);

  kestrel::capture::CaptureEvent second = first;
  second.decision.host = "two.example";
  ring.push(second);
  ring.push(second);

  CHECK_EQ(ring.size(), 2u);
  const auto recent = ring.recent(5);
  CHECK_EQ(recent.size(), 2u);
  const std::string jsonl = ring.to_jsonl(0);
  CHECK(jsonl.find("\"host\":\"two.example\"") != std::string::npos);
  CHECK(jsonl.find("\"reason\":\"strategy_applied\"") != std::string::npos);
  CHECK_EQ(jsonl.find("one.example"), std::string::npos);  // evicted
}

TEST(capture_policy_filters_direction_and_decisions) {
  kestrel::capture::CapturePolicy policy;
  CHECK(policy.should_record(true, false));
  CHECK(policy.should_record(false, true));

  policy.capture_ingress = false;
  CHECK(!policy.should_record(false, true));
  CHECK(policy.should_record(true, true));

  kestrel::capture::CapturePolicy decisions_only;
  decisions_only.only_decisions = true;
  CHECK(decisions_only.should_record(true, true));
  CHECK(!decisions_only.should_record(true, false));
}

TEST(capture_annotation_contains_decision_context) {
  const std::string text = kestrel::capture::annotate(true, decision());
  CHECK(text.find("dir=out") != std::string::npos);
  CHECK(text.find("reason=strategy_applied") != std::string::npos);
  CHECK(text.find("host=example.com") != std::string::npos);
  CHECK(text.find("strategy=default") != std::string::npos);
  CHECK(text.find("emissions=3") != std::string::npos);
}
