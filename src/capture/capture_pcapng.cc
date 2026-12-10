#include "capture/capture_pcapng.h"

#include <cstddef>
#include <cstdint>
#include <fstream>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace kestrel::capture {

namespace {

constexpr std::uint32_t k_block_shb = 0x0A0D0D0A;
constexpr std::uint32_t k_block_idb = 0x00000001;
constexpr std::uint32_t k_block_epb = 0x00000006;
constexpr std::uint16_t k_linktype_raw = 101;
constexpr std::uint16_t k_opt_comment = 1;
constexpr std::uint16_t k_opt_end = 0;

void append_u16(std::vector<std::uint8_t>& out, std::uint16_t value) {
  const auto wide = static_cast<std::uint32_t>(value);
  out.push_back(static_cast<std::uint8_t>(wide & 0xFFu));
  out.push_back(static_cast<std::uint8_t>((wide >> 8u) & 0xFFu));
}

void append_u32(std::vector<std::uint8_t>& out, std::uint32_t value) {
  for (unsigned i = 0; i < 4; ++i) {
    out.push_back(static_cast<std::uint8_t>((value >> (i * 8u)) & 0xFFu));
  }
}

void append_u64(std::vector<std::uint8_t>& out, std::uint64_t value) {
  for (unsigned i = 0; i < 8; ++i) {
    out.push_back(static_cast<std::uint8_t>((value >> (i * 8u)) & 0xFFu));
  }
}

void pad_to_4(std::vector<std::uint8_t>& out) {
  while (out.size() % 4 != 0) {
    out.push_back(0);
  }
}

void append_option(std::vector<std::uint8_t>& out, std::uint16_t code,
                   std::span<const std::uint8_t> value) {
  append_u16(out, code);
  append_u16(out, static_cast<std::uint16_t>(value.size()));
  out.insert(out.end(), value.begin(), value.end());
  pad_to_4(out);
}

void patch_block_length(std::vector<std::uint8_t>& out, std::size_t block_start) {
  const auto size = static_cast<std::uint32_t>(out.size() - block_start);
  for (unsigned i = 0; i < 4; ++i) {
    out[block_start + 4 + i] = static_cast<std::uint8_t>((size >> (i * 8u)) & 0xFFu);
  }
  append_u32(out, size);
}

}  // namespace

PcapngWriter::PcapngWriter(std::string path, std::size_t flush_threshold)
    : path_(std::move(path)), flush_threshold_(flush_threshold == 0 ? 1 : flush_threshold) {
  buffer_.reserve(flush_threshold_ + 4096);
}

PcapngWriter::PcapngWriter(PcapngWriter&& other) noexcept
    : path_(std::move(other.path_)),
      flush_threshold_(other.flush_threshold_),
      file_(std::move(other.file_)),
      buffer_(std::move(other.buffer_)),
      packets_written_(other.packets_written_) {
  other.packets_written_ = 0;
}

PcapngWriter& PcapngWriter::operator=(PcapngWriter&& other) noexcept {
  if (this != &other) {
    if (file_.is_open()) {
      [[maybe_unused]] const Result<void> flushed = flush();
    }
    path_ = std::move(other.path_);
    flush_threshold_ = other.flush_threshold_;
    file_ = std::move(other.file_);
    buffer_ = std::move(other.buffer_);
    packets_written_ = other.packets_written_;
    other.packets_written_ = 0;
  }
  return *this;
}

PcapngWriter::~PcapngWriter() {
  if (file_.is_open()) {
    [[maybe_unused]] const Result<void> flushed = flush();
  }
}

Result<void> PcapngWriter::open() {
  if (file_.is_open()) {
    return {};
  }
  file_.open(path_, std::ios::binary | std::ios::trunc);
  if (!file_.is_open()) {
    return fail(Err::io, "capture: cannot open " + path_);
  }
  buffer_.clear();

  // Section Header Block.
  append_u32(buffer_, k_block_shb);
  append_u32(buffer_, 0);           // patched below
  append_u32(buffer_, 0x1A2B3C4D);  // byte-order magic
  append_u16(buffer_, 1);           // version major
  append_u16(buffer_, 0);           // version minor
  append_u64(buffer_, 0xFFFFFFFFFFFFFFFFULL);
  const std::string application = "kestrel";
  append_option(buffer_, 4,
                std::span<const std::uint8_t>(
                    reinterpret_cast<const std::uint8_t*>(application.data()), application.size()));
  append_u16(buffer_, k_opt_end);
  append_u16(buffer_, 0);
  patch_block_length(buffer_, 0);

  // Interface Description Block.
  const std::size_t idb_start = buffer_.size();
  append_u32(buffer_, k_block_idb);
  append_u32(buffer_, 0);
  append_u16(buffer_, k_linktype_raw);
  append_u16(buffer_, 0);       // reserved
  append_u32(buffer_, 262144);  // snaplen
  append_u16(buffer_, k_opt_end);
  append_u16(buffer_, 0);
  patch_block_length(buffer_, idb_start);

  return flush();
}

Result<void> PcapngWriter::write_packet(std::span<const std::uint8_t> packet,
                                        std::uint64_t timestamp_us, std::string_view comment) {
  if (!file_.is_open()) {
    return fail(Err::io, "capture: file is not open");
  }

  const std::size_t epb_start = buffer_.size();
  append_u32(buffer_, k_block_epb);
  append_u32(buffer_, 0);  // patched below
  append_u32(buffer_, 0);  // interface id
  append_u32(buffer_, static_cast<std::uint32_t>(timestamp_us >> 32u));
  append_u32(buffer_, static_cast<std::uint32_t>(timestamp_us & 0xFFFFFFFFu));
  append_u32(buffer_, static_cast<std::uint32_t>(packet.size()));
  append_u32(buffer_, static_cast<std::uint32_t>(packet.size()));
  buffer_.insert(buffer_.end(), packet.begin(), packet.end());
  pad_to_4(buffer_);
  append_option(buffer_, k_opt_comment,
                std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(comment.data()),
                                              comment.size()));
  append_u16(buffer_, k_opt_end);
  append_u16(buffer_, 0);
  patch_block_length(buffer_, epb_start);

  ++packets_written_;
  if (buffer_.size() >= flush_threshold_) {
    return flush();
  }
  return {};
}

Result<void> PcapngWriter::flush() {
  if (!file_.is_open() || buffer_.empty()) {
    return {};
  }
  file_.write(reinterpret_cast<const char*>(buffer_.data()),
              static_cast<std::streamsize>(buffer_.size()));
  if (!file_) {
    return fail(Err::io, "capture: short write to " + path_);
  }
  file_.flush();
  buffer_.clear();
  return {};
}

}  // namespace kestrel::capture
