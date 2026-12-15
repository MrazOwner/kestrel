#pragma once

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace kestrel::app::autotool {

std::string detect_active_rtc_endpoint();
std::string json_escape(std::string_view value);
std::size_t filter_resolvable_hosts(std::vector<std::string>& hosts);

}  // namespace kestrel::app::autotool
