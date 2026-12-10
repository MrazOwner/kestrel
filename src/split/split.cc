#include "split/split.h"

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace kestrel::split {

std::string_view to_string(Order order) {
  return order == Order::disorder ? "disorder" : "split";
}

std::string_view to_string(Technique technique) {
  switch (technique) {
    case Technique::tcp_split:
      return "split";
    case Technique::tcp_disorder:
      return "disorder";
    case Technique::ip_fragments:
      return "ipfrag";
  }
  return "unknown";
}

Result<Plan> plan(const pkt::PktView& view, Technique technique, std::size_t split_offset,
                  Order order) {
  switch (technique) {
    case Technique::tcp_split:
    case Technique::tcp_disorder:
      return plan_tcp_split(view, split_offset, order);
    case Technique::ip_fragments:
      return plan_ip_fragments(view, split_offset, order);
  }
  return fail(Err::runtime, "split: unknown technique");
}

}  // namespace kestrel::split
