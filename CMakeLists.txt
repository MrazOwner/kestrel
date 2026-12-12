cmake_minimum_required(VERSION 3.25)
project(kestrel VERSION 0.24.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Debug CACHE STRING "Build type" FORCE)
endif()

option(KESTREL_SANITIZE "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
if(KESTREL_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -g)
  add_link_options(-fsanitize=address,undefined)
endif()

add_compile_options(
  -Wall
  -Wextra
  -Wpedantic
  -Werror
  -fno-exceptions
  -fno-rtti
)

# GCC 16 at -O3 reports a false-positive stringop-overflow on vector::insert
# paths; suppress it only for Release builds.
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
  add_compile_options($<$<CONFIG:Release>:-Wno-stringop-overflow>)
  add_compile_options($<$<CONFIG:Release>:-Wno-array-bounds>)
endif()

# Runtime dependencies: nftables (rules), nfqueue (packet interception).
find_package(PkgConfig REQUIRED)
pkg_check_modules(NFTABLES REQUIRED IMPORTED_TARGET libnftables)
pkg_check_modules(NFQUEUE REQUIRED IMPORTED_TARGET libnetfilter_queue)
pkg_check_modules(MNL REQUIRED IMPORTED_TARGET libmnl)

# Embed version and git revision.
find_package(Git QUIET)
set(KESTREL_GIT_HASH "unknown")
if(GIT_FOUND)
  execute_process(
    COMMAND ${GIT_EXECUTABLE} rev-parse --short=12 HEAD
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    OUTPUT_VARIABLE _kestrel_git_hash
    OUTPUT_STRIP_TRAILING_WHITESPACE
    ERROR_QUIET
    RESULT_VARIABLE _kestrel_git_rc
  )
  if(_kestrel_git_rc EQUAL 0 AND _kestrel_git_hash)
    set(KESTREL_GIT_HASH "${_kestrel_git_hash}")
  endif()
endif()
configure_file(
  ${CMAKE_SOURCE_DIR}/cmake/version.h.in
  ${CMAKE_BINARY_DIR}/gen/kestrel/version.h
  @ONLY
)

enable_testing()

add_subdirectory(src)
add_subdirectory(tests)
