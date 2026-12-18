add_executable(
  kestrel_unit
  unit/test_main.cc
  unit/test_bytes.cc
  unit/test_str.cc
  unit/test_log_fmt.cc
  unit/test_config_toml.cc
  unit/test_cfg.cc
  unit/test_nft_rules.cc
  unit/test_checksum.cc
  unit/test_pkt_parse.cc
  unit/test_pkt_build.cc
  unit/test_pkt_rewrite.cc
  unit/test_pkt_flow.cc
  unit/test_l7_tls.cc
  unit/test_l7_tls_build.cc
  unit/test_l7_tls_rec.cc
  unit/test_l7_reasm.cc
  unit/test_engine_match.cc
  unit/test_engine_flow.cc
  unit/test_engine_pipeline.cc
  unit/test_split.cc
  unit/test_fake_guard.cc
  unit/test_engine_shield.cc
  unit/test_crypto.cc
  unit/test_l7_udp.cc
  unit/test_quic.cc
  unit/test_engine_auto_ttl.cc
  unit/test_engine_steps.cc
  unit/test_engine_strategy.cc
  unit/test_engine_fallback.cc
  unit/test_engine_watch.cc
  unit/test_engine_explain.cc
  unit/test_capture.cc
)

target_link_libraries(kestrel_unit PRIVATE kestrel_core)

add_test(NAME unit COMMAND kestrel_unit)
set_tests_properties(unit PROPERTIES WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})

add_executable(golden_runner golden/golden_runner.cc)
target_link_libraries(golden_runner PRIVATE kestrel_core)
add_test(
  NAME golden
  COMMAND golden_runner ${CMAKE_CURRENT_SOURCE_DIR}/golden/cases
)

add_test(
  NAME cli
  COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/integration/cli_test.sh $<TARGET_FILE:kestrel>
)
set_tests_properties(cli PROPERTIES WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})

add_test(
  NAME netns_passthrough
  COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/netns/passthrough.sh $<TARGET_FILE:kestrel>
)
set_tests_properties(
  netns_passthrough
  PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    SKIP_RETURN_CODE 77
    TIMEOUT 120
)

add_test(
  NAME netns_gso_probe
  COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/netns/gso-probe.sh $<TARGET_FILE:kestrel>
)
set_tests_properties(
  netns_gso_probe
  PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    SKIP_RETURN_CODE 77
    TIMEOUT 120
)

add_test(
  NAME netns_tls_reassembly
  COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/netns/tls-reassembly.sh $<TARGET_FILE:kestrel>
)
set_tests_properties(
  netns_tls_reassembly
  PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    SKIP_RETURN_CODE 77
    TIMEOUT 120
)

add_test(
  NAME netns_split
  COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/netns/split.sh $<TARGET_FILE:kestrel>
)
set_tests_properties(
  netns_split
  PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    SKIP_RETURN_CODE 77
    TIMEOUT 120
)

add_test(
  NAME netns_fake_not_delivered
  COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/netns/fake-not-delivered.sh $<TARGET_FILE:kestrel>
)
set_tests_properties(
  netns_fake_not_delivered
  PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    SKIP_RETURN_CODE 77
    TIMEOUT 180
)

add_test(
  NAME netns_fake_real_ch
  COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/netns/fake-real-ch.sh $<TARGET_FILE:kestrel>
)
set_tests_properties(
  netns_fake_real_ch
  PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    SKIP_RETURN_CODE 77
    TIMEOUT 180
)

add_test(
  NAME netns_quic
  COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/netns/quic.sh $<TARGET_FILE:kestrel>
)
set_tests_properties(
  netns_quic
  PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    SKIP_RETURN_CODE 77
    TIMEOUT 180
)

add_test(
  NAME netns_techniques
  COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/netns/techniques.sh $<TARGET_FILE:kestrel>
)
set_tests_properties(
  netns_techniques
  PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    SKIP_RETURN_CODE 77
    TIMEOUT 180
)

add_test(
  NAME netns_ctl
  COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/netns/ctl.sh $<TARGET_FILE:kestrel>
)
set_tests_properties(
  netns_ctl
  PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    SKIP_RETURN_CODE 77
    TIMEOUT 180
)

add_test(
  NAME netns_crash_cleanup
  COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/netns/crash-cleanup.sh $<TARGET_FILE:kestrel>
)
set_tests_properties(
  netns_crash_cleanup
  PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    SKIP_RETURN_CODE 77
    TIMEOUT 120
)

# Test-only lab tools: a DPI simulator and a QUIC probe. They are never installed.
add_executable(lab_dpi_sim lab/dpi_sim.cc)
target_link_libraries(lab_dpi_sim PRIVATE kestrel_core PkgConfig::NFQUEUE PkgConfig::MNL)
set_target_properties(lab_dpi_sim PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(lab_quic_probe lab/quic_probe.cc)
target_link_libraries(lab_quic_probe PRIVATE kestrel_core)
set_target_properties(lab_quic_probe PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})
