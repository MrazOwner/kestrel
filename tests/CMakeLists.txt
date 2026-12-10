add_executable(
  kestrel_unit
  unit/test_main.cc
  unit/test_bytes.cc
  unit/test_str.cc
  unit/test_log_fmt.cc
  unit/test_cfg.cc
)

target_link_libraries(kestrel_unit PRIVATE kestrel_core)

add_test(NAME unit COMMAND kestrel_unit)

add_test(
  NAME cli
  COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/integration/cli_test.sh $<TARGET_FILE:kestrel>
)
set_tests_properties(cli PROPERTIES WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
