#pragma once

#include <string>
#include <string_view>

namespace kestrel::app::autotool {

std::string detect_active_rtc_endpoint();
std::string json_escape(std::string_view value);

}  // namespace kestrel::app::autotool
