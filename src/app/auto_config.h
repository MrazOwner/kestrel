#pragma once

#include <string>

namespace kestrel::app::autotool {

bool get_target_do(const std::string& text, const std::string& target, std::string& out,
                   std::string& error);
bool replace_target_do(std::string& text, const std::string& target, const std::string& new_do,
                       std::string& error);
bool write_file(const std::string& path, const std::string& text, std::string& error);

}  // namespace kestrel::app::autotool
