#pragma once

#include <cctype>
#include <cstddef>
#include <cstdlib>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace kestrel::app::autotool {

// Minimal JSON reader for examples/strategy/*.json (no external dependency).
// ---------------------------------------------------------------------------
struct Json {
  enum class Type { null, boolean, number, string, array, object };
  Type type{Type::null};
  bool boolean{false};
  double number{0.0};
  std::string string;
  std::vector<Json> array;
  std::map<std::string, Json> object;

  const Json* at(std::string_view key) const {
    if (type != Type::object) {
      return nullptr;
    }
    const auto it = object.find(std::string(key));
    return it == object.end() ? nullptr : &it->second;
  }
};

class JsonReader {
 public:
  explicit JsonReader(std::string_view text) : text_(text) {}

  std::optional<Json> parse() {
    skip();
    auto value = read_value();
    skip();
    if (!value || error_.empty() == false || pos_ != text_.size()) {
      return std::nullopt;
    }
    return value;
  }

  const std::string& error() const {
    return error_;
  }

 private:
  void skip() {
    while (pos_ < text_.size() && std::isspace(static_cast<unsigned char>(text_[pos_]))) {
      ++pos_;
    }
  }

  bool fail(const std::string& message) {
    if (error_.empty()) {
      error_ = message;
    }
    return false;
  }

  bool consume(char expected) {
    skip();
    if (pos_ >= text_.size() || text_[pos_] != expected) {
      return fail(std::string("expected '") + expected + "'");
    }
    ++pos_;
    return true;
  }

  std::optional<Json> read_value() {
    skip();
    if (pos_ >= text_.size()) {
      fail("unexpected end of JSON");
      return std::nullopt;
    }
    const char c = text_[pos_];
    if (c == '{') {
      return read_object();
    }
    if (c == '[') {
      return read_array();
    }
    if (c == '"') {
      Json value;
      value.type = Json::Type::string;
      if (!read_string(value.string)) {
        return std::nullopt;
      }
      return value;
    }
    if (c == 't' && text_.substr(pos_, 4) == "true") {
      pos_ += 4;
      Json value;
      value.type = Json::Type::boolean;
      value.boolean = true;
      return value;
    }
    if (c == 'f' && text_.substr(pos_, 5) == "false") {
      pos_ += 5;
      Json value;
      value.type = Json::Type::boolean;
      value.boolean = false;
      return value;
    }
    if (c == 'n' && text_.substr(pos_, 4) == "null") {
      pos_ += 4;
      return Json{};
    }
    return read_number();
  }

  std::optional<Json> read_object() {
    Json value;
    value.type = Json::Type::object;
    ++pos_;
    skip();
    if (pos_ < text_.size() && text_[pos_] == '}') {
      ++pos_;
      return value;
    }
    for (;;) {
      skip();
      std::string key;
      if (pos_ >= text_.size() || text_[pos_] != '"' || !read_string(key)) {
        fail("expected object key");
        return std::nullopt;
      }
      if (!consume(':')) {
        return std::nullopt;
      }
      auto member = read_value();
      if (!member) {
        return std::nullopt;
      }
      value.object.emplace(std::move(key), std::move(*member));
      skip();
      if (pos_ < text_.size() && text_[pos_] == ',') {
        ++pos_;
        continue;
      }
      if (!consume('}')) {
        return std::nullopt;
      }
      return value;
    }
  }

  std::optional<Json> read_array() {
    Json value;
    value.type = Json::Type::array;
    ++pos_;
    skip();
    if (pos_ < text_.size() && text_[pos_] == ']') {
      ++pos_;
      return value;
    }
    for (;;) {
      auto item = read_value();
      if (!item) {
        return std::nullopt;
      }
      value.array.push_back(std::move(*item));
      skip();
      if (pos_ < text_.size() && text_[pos_] == ',') {
        ++pos_;
        continue;
      }
      if (!consume(']')) {
        return std::nullopt;
      }
      return value;
    }
  }

  bool read_string(std::string& out) {
    if (pos_ >= text_.size() || text_[pos_] != '"') {
      return fail("expected string");
    }
    ++pos_;
    while (pos_ < text_.size()) {
      const char c = text_[pos_++];
      if (c == '"') {
        return true;
      }
      if (c == '\\') {
        if (pos_ >= text_.size()) {
          return fail("unterminated escape");
        }
        const char e = text_[pos_++];
        switch (e) {
          case '"':
            out.push_back('"');
            break;
          case '\\':
            out.push_back('\\');
            break;
          case '/':
            out.push_back('/');
            break;
          case 'b':
            out.push_back('\b');
            break;
          case 'f':
            out.push_back('\f');
            break;
          case 'n':
            out.push_back('\n');
            break;
          case 'r':
            out.push_back('\r');
            break;
          case 't':
            out.push_back('\t');
            break;
          default:
            return fail("unsupported JSON escape");
        }
        continue;
      }
      out.push_back(c);
    }
    return fail("unterminated string");
  }

  std::optional<Json> read_number() {
    const std::size_t start = pos_;
    if (pos_ < text_.size() && text_[pos_] == '-') {
      ++pos_;
    }
    while (pos_ < text_.size() && std::isdigit(static_cast<unsigned char>(text_[pos_]))) {
      ++pos_;
    }
    if (pos_ < text_.size() && text_[pos_] == '.') {
      ++pos_;
      while (pos_ < text_.size() && std::isdigit(static_cast<unsigned char>(text_[pos_]))) {
        ++pos_;
      }
    }
    if (pos_ == start) {
      fail("expected value");
      return std::nullopt;
    }
    const std::string token(text_.substr(start, pos_ - start));
    Json value;
    value.type = Json::Type::number;
    value.number = std::strtod(token.c_str(), nullptr);
    return value;
  }

  std::string_view text_;
  std::size_t pos_{0};
  std::string error_;
};

}  // namespace kestrel::app::autotool
