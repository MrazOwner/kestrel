#pragma once

#include <cstdio>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

// Minimal test framework: no external dependencies, usable under -fno-exceptions.
// A test is a function registered at static-initialization time.

namespace kestrel::test {

using TestFn = void (*)();

struct Case {
  std::string_view name{};
  TestFn fn{};
};

inline std::vector<Case>& registry() {
  static std::vector<Case> cases;
  return cases;
}

inline int& failure_count() {
  static int count = 0;
  return count;
}

inline void report_failure(const char* file, int line, std::string_view expression,
                           std::string_view detail) {
  ++failure_count();
  std::fprintf(stderr, "  %s:%d: %s\n", file, line, std::string(expression).c_str());
  if (!detail.empty()) {
    std::fprintf(stderr, "    %s\n", std::string(detail).c_str());
  }
}

struct Registrar {
  Registrar(std::string_view name, TestFn fn) {
    registry().push_back(Case{name, fn});
  }
};

template <class T>
std::string debug_string(const T& value) {
  if constexpr (requires { std::to_string(value); }) {
    return std::to_string(value);
  } else if constexpr (std::is_convertible_v<const T&, std::string_view>) {
    return std::string(std::string_view(value));
  } else {
    return "<value>";
  }
}

inline int run_all() {
  int executed = 0;
  for (const Case& test_case : registry()) {
    const int before = failure_count();
    test_case.fn();
    ++executed;
    if (failure_count() == before) {
      std::printf("[ ok ] %s\n", std::string(test_case.name).c_str());
    } else {
      std::printf("[FAIL] %s\n", std::string(test_case.name).c_str());
    }
  }
  std::printf("\nunit: %d tests, %d failures\n", executed, failure_count());
  return failure_count() == 0 ? 0 : 1;
}

}  // namespace kestrel::test

#define TEST(name)                                                               \
  static void test_##name();                                                     \
  static const ::kestrel::test::Registrar registrar_##name(#name, &test_##name); \
  static void test_##name()

#define CHECK(expression)                                                              \
  do {                                                                                 \
    if (!(expression)) {                                                               \
      ::kestrel::test::report_failure(__FILE__, __LINE__, #expression, std::string()); \
    }                                                                                  \
  } while (false)

#define CHECK_EQ(lhs, rhs)                                                                      \
  do {                                                                                          \
    const auto& left_value = (lhs);                                                             \
    const auto& right_value = (rhs);                                                            \
    if (!(left_value == right_value)) {                                                         \
      ::kestrel::test::report_failure(__FILE__, __LINE__, "CHECK_EQ(" #lhs ", " #rhs ")",       \
                                      ::kestrel::test::debug_string(left_value) +               \
                                          " != " + ::kestrel::test::debug_string(right_value)); \
    }                                                                                           \
  } while (false)
