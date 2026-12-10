#include <cstddef>
#include <cstdint>
#include <vector>

#include "packets/pkt.h"
#include "packets/pkt_ipv4.h"
#include "split/split.h"
#include "util/bytes.h"
#include "util/checksum.h"

namespace kestrel::split {

namespace {

constexpr std::size_t k_ipv4_header = 20;
constexpr std::uint16_t k_flag_more_fragments = 0x2000;

void fix_header_checksum(std::span<std::uint8_t> fragment) {
  bytes::store_be16(fragment.data() + 10, 0);
  bytes::store_be16(fragment.data() + 10, checksum::internet_checksum(std::span<const std::uint8_t>(
                                              fragment.data(), k_ipv4_header)));
}

}  // namespace

Result<Plan> plan_ip_fragments(const pkt::PktView& view, std::size_t split_offset, Order order) {
  if (view.version != pkt::IpVersion::v4) {
    return fail(Err::runtime, "ipfrag: IPv6 fragmentation is planned for a later phase");
  }
  const auto header = pkt::ipv4_parse(view.bytes);
  if (!header) {
    return std::unexpected(header.error());
  }
  if (header->fragmented()) {
    return fail(Err::runtime, "ipfrag: packet is already fragmented");
  }
  if (header->header_len != k_ipv4_header) {
    return fail(Err::runtime, "ipfrag: IPv4 options are not supported");
  }
  if (view.l4 != pkt::L4Proto::tcp) {
    return fail(Err::runtime, "ipfrag: packet is not TCP");
  }
  if (split_offset == 0 || split_offset >= view.payload_len) {
    return fail(Err::runtime, "ipfrag: offset is outside the payload");
  }

  // Fragment offsets are 8-byte aligned and measured from the IP payload start
  // (after the IPv4 header), while `split_offset` is relative to the TCP payload.
  const std::size_t aligned_split = (split_offset / 8u) * 8u;
  if (aligned_split == 0 || aligned_split >= view.payload_len) {
    return fail(Err::runtime, "ipfrag: cannot align the split point");
  }
  const std::size_t boundary = view.l4_offset + aligned_split;  // absolute byte in the packet
  const std::size_t second_len = view.l3_len - boundary;
  const std::span<const std::uint8_t> bytes = view.bytes;

  std::vector<std::uint8_t> first(bytes.begin(),
                                  bytes.begin() + static_cast<std::ptrdiff_t>(boundary));
  std::vector<std::uint8_t> second(k_ipv4_header + second_len, 0);
  std::copy(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(k_ipv4_header),
            second.begin());
  std::copy(bytes.begin() + static_cast<std::ptrdiff_t>(boundary),
            bytes.begin() + static_cast<std::ptrdiff_t>(view.l3_len),
            second.begin() + static_cast<std::ptrdiff_t>(k_ipv4_header));

  bytes::store_be16(first.data() + 2, static_cast<std::uint16_t>(first.size()));
  bytes::store_be16(second.data() + 2, static_cast<std::uint16_t>(second.size()));
  bytes::store_be16(first.data() + 6, k_flag_more_fragments);
  bytes::store_be16(second.data() + 6, static_cast<std::uint16_t>((aligned_split / 8u) & 0x1FFFu));

  fix_header_checksum(first);
  fix_header_checksum(second);

  Plan plan;
  plan.order = order;
  plan.split_offset = split_offset;
  plan.payload_len = view.payload_len;
  if (order == Order::forward) {
    plan.emissions.push_back(Emission{std::move(first)});
    plan.emissions.push_back(Emission{std::move(second)});
  } else {
    plan.emissions.push_back(Emission{std::move(second)});
    plan.emissions.push_back(Emission{std::move(first)});
  }
  return plan;
}

}  // namespace kestrel::split
