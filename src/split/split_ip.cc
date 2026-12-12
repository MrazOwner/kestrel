#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <vector>

#include <span>
#include <utility>
#include "packets/pkt.h"
#include "packets/pkt_ipv4.h"
#include "packets/pkt_ipv6.h"
#include "split/split.h"
#include "util/bytes.h"
#include "util/checksum.h"

namespace kestrel::split {

namespace {

constexpr std::size_t k_ipv4_header = 20;
constexpr std::uint16_t k_flag_more_fragments = 0x2000;

constexpr std::size_t k_ipv6_header = 40;
constexpr std::size_t k_ipv6_fragment_header = 8;
constexpr std::uint8_t k_ipv6_next_fragment = 44;
constexpr std::uint8_t k_next_tcp = 6;

void fix_ipv4_header_checksum(std::span<std::uint8_t> fragment) {
  bytes::store_be16(fragment.data() + 10, 0);
  bytes::store_be16(fragment.data() + 10, checksum::internet_checksum(std::span<const std::uint8_t>(
                                              fragment.data(), k_ipv4_header)));
}

Result<Plan> plan_ipv4_fragments(const pkt::PktView& view, std::size_t split_offset, Order order) {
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
  if (view.l4_offset != k_ipv4_header) {
    return fail(Err::runtime, "ipfrag: unexpected IPv4 header length");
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

  fix_ipv4_header_checksum(first);
  fix_ipv4_header_checksum(second);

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

Result<Plan> plan_ipv6_fragments(const pkt::PktView& view, std::size_t split_offset, Order order) {
  const auto header = pkt::ipv6_parse(view.bytes);
  if (!header) {
    return std::unexpected(header.error());
  }
  if (view.l4_offset != k_ipv6_header) {
    return fail(Err::runtime, "ipfrag: IPv6 extension headers in the original are unsupported");
  }

  // Fragmentable part starts right after the fixed IPv6 header, so a TCP-payload
  // offset is already an offset inside it.
  const std::size_t aligned_split = (split_offset / 8u) * 8u;
  if (aligned_split == 0 || aligned_split >= view.payload_len) {
    return fail(Err::runtime, "ipfrag: cannot align the split point");
  }
  const std::size_t second_len = view.l3_len - k_ipv6_header - aligned_split;
  const std::span<const std::uint8_t> bytes = view.bytes;
  // Deterministic but non-zero identification derived from the flow label.
  const std::uint32_t identification = bytes::load_be32(bytes.data()) ^ 0x4B1D0000u;

  const auto make_fragment = [&](std::size_t data_start, std::size_t data_len, bool more,
                                 std::uint16_t offset_units) {
    std::vector<std::uint8_t> fragment(k_ipv6_header + k_ipv6_fragment_header + data_len, 0);
    std::copy(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(k_ipv6_header),
              fragment.begin());
    bytes::store_be16(fragment.data() + 4,
                      static_cast<std::uint16_t>(k_ipv6_fragment_header + data_len));
    fragment[6] = k_ipv6_next_fragment;
    fragment[k_ipv6_header] = k_next_tcp;
    fragment[k_ipv6_header + 1] = 0;
    const auto wide_offset = static_cast<std::uint32_t>(offset_units);
    const std::uint16_t flags = static_cast<std::uint16_t>((wide_offset << 3u) | (more ? 1u : 0u));
    bytes::store_be16(fragment.data() + k_ipv6_header + 2, flags);
    bytes::store_be32(fragment.data() + k_ipv6_header + 4, identification);
    std::copy(
        bytes.begin() + static_cast<std::ptrdiff_t>(data_start),
        bytes.begin() + static_cast<std::ptrdiff_t>(data_start + data_len),
        fragment.begin() + static_cast<std::ptrdiff_t>(k_ipv6_header + k_ipv6_fragment_header));
    return fragment;
  };

  const auto offset_units = static_cast<std::uint16_t>(aligned_split / 8u);
  std::vector<std::uint8_t> first = make_fragment(k_ipv6_header, aligned_split, true, 0);
  std::vector<std::uint8_t> second =
      make_fragment(k_ipv6_header + aligned_split, second_len, false, offset_units);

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

}  // namespace

Result<Plan> plan_ip_fragments(const pkt::PktView& view, std::size_t split_offset, Order order) {
  if (view.l4 == pkt::L4Proto::other) {
    return fail(Err::runtime, "ipfrag: packet has no TCP/UDP header");
  }
  if (split_offset == 0 || split_offset >= view.payload_len) {
    return fail(Err::runtime, "ipfrag: offset is outside the payload");
  }
  if (view.version == pkt::IpVersion::v4) {
    return plan_ipv4_fragments(view, split_offset, order);
  }
  return plan_ipv6_fragments(view, split_offset, order);
}

}  // namespace kestrel::split
