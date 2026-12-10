#include <cstddef>
#include <vector>

#include "split/split.h"

namespace kestrel::split {

std::vector<Chunk> order_chunks(const std::vector<Chunk>& first, const std::vector<Chunk>& second,
                                Order order) {
  std::vector<Chunk> ordered;
  ordered.reserve(first.size() + second.size());
  const auto append = [&ordered](const std::vector<Chunk>& chunks) {
    ordered.insert(ordered.end(), chunks.begin(), chunks.end());
  };
  if (order == Order::forward) {
    append(first);
    append(second);
  } else {
    append(second);
    append(first);
  }
  return ordered;
}

}  // namespace kestrel::split
