add_library(
  kestrel_core STATIC
  util/str.cc
  util/time.cc
  log/log_level.cc
  log/log_event.cc
  log/log_fmt.cc
  log/log_sink.cc
  log/log.cc
  configs/cfg_model.cc
  configs/cfg_defaults.cc
  configs/cfg_layers.cc
  configs/cfg_cli.cc
  configs/cfg_dump.cc
  configs/cfg_compile.cc
  app/cli_global.cc
  app/cli_dispatch.cc
  app/app.cc
  app/cmd_run.cc
  app/cmd_config.cc
  app/cmd_version.cc
)

target_include_directories(
  kestrel_core
  PUBLIC ${CMAKE_SOURCE_DIR}/src ${CMAKE_BINARY_DIR}/gen
)

add_executable(kestrel main.cc)
target_link_libraries(kestrel PRIVATE kestrel_core)

# Keep the binary at build/<preset>/kestrel so scripts and packaging have a
# stable path regardless of the source subdirectory layout.
set_target_properties(kestrel PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})

install(TARGETS kestrel RUNTIME DESTINATION bin)
