set(KESTREL_CORE_SOURCES
  util/str.cc
  util/time.cc
  util/checksum.cc
  util/rand.cc
  crypto/sha256.cc
  crypto/hkdf.cc
  crypto/aes_gcm.cc
  quic/quic.cc
  quic/quic_client_hello.cc
  quic/quic_crypto.cc
  log/log_level.cc
  log/log_event.cc
  log/log_fmt.cc
  log/log_sink.cc
  log/log.cc
  configs/cfg_model.cc
  configs/cfg_defaults.cc
  configs/cfg_layers.cc
  configs/cfg_cli.cc
  configs/cfg_do.cc
  configs/cfg_toml.cc
  configs/cfg_match.cc
  configs/cfg_dump.cc
  configs/cfg_compile.cc
  packets/pkt_parse.cc
  packets/pkt_ipv4.cc
  packets/pkt_ipv6.cc
  packets/pkt_tcp.cc
  packets/pkt_udp.cc
  packets/pkt_flow.cc
  packets/pkt_build.cc
  packets/pkt_rewrite.cc
  l7/l7.cc
  l7/l7_udp.cc
  l7/l7_tls.cc
  l7/l7_tls_ch.cc
  l7/l7_tls_build.cc
  l7/l7_tls_rec.cc
  l7/l7_http.cc
  l7/l7_reasm.cc
  split/split.cc
  split/split_offsets.cc
  split/split_tcp.cc
  split/split_disorder.cc
  split/split_ip.cc
  desync/desync_blob.cc
  desync/desync_ttl.cc
  desync/desync_seq.cc
  desync/desync_checksum.cc
  desync/desync_md5.cc
  desync/desync_ipopt.cc
  desync/desync_dup.cc
  desync/desync_seqovl.cc
  desync/desync_fake.cc
  desync/fake_guard.cc
  engine/engine_auto_ttl.cc
  engine/engine_flow.cc
  engine/engine_match.cc
  engine/engine_pipeline.cc
  engine/engine_steps.cc
  engine/engine_shield.cc
  engine/reason.cc
  engine/engine_stats.cc
  engine/engine_strategy.cc
  engine/engine_fallback.cc
  engine/engine_watch.cc
  engine/engine_explain.cc
  app/cli_global.cc
  app/cli_dispatch.cc
  app/cmd_run.cc
  app/cmd_config.cc
  app/cmd_version.cc
  app/cmd_explain.cc
  app/cmd_probe.cc
  app/cmd_test.cc
  app/cmd_auto.cc
  app/auto_config.cc
  app/auto_db.cc
  app/auto_rtc.cc
)

if(WIN32)
  # Windows replaces nftables/NFQUEUE with WinDivert and the systemd daemon
  # with a foreground administrator process. The engine is shared unchanged.
  list(APPEND KESTREL_CORE_SOURCES
    windows/win_app.cc
    windows/win_divert.cc
    windows/win_commands.cc
  )
else()
  list(APPEND KESTREL_CORE_SOURCES
    nfqueue/nft_rules.cc
    nfqueue/nft.cc
    capture/capture_annotate.cc
    capture/capture_pcapng.cc
    capture/capture_ring.cc
    capture/capture_policy.cc
    capture/capture.cc
    nfqueue/conntrack.cc
    nfqueue/nfq.cc
    nfqueue/nfq_loop.cc
    nfqueue/nfq_verdict.cc
    nfqueue/nfq_queue_stats.cc
    nfqueue/raw_emit.cc
    app/caps.cc
    app/signals.cc
    app/sdnotify.cc
    app/app.cc
    app/daemon.cc
    app/doctor.cc
    app/selftest.cc
    app/cmd_doctor.cc
    app/cmd_selftest.cc
    app/ctl.cc
    app/cmd_status.cc
    app/cmd_dump.cc
  )
endif()

add_library(kestrel_core STATIC ${KESTREL_CORE_SOURCES})

target_include_directories(
  kestrel_core
  PUBLIC ${CMAKE_SOURCE_DIR}/src ${CMAKE_BINARY_DIR}/gen
)

if(WIN32)
  target_include_directories(kestrel_core PUBLIC ${WINDIVERT_INCLUDE_DIR})
  target_link_libraries(kestrel_core PUBLIC ${WINDIVERT_LIBRARY} advapi32 ws2_32)
  target_compile_definitions(kestrel_core PRIVATE KESTREL_WINDOWS=1)
else()
  target_link_libraries(
    kestrel_core
    PUBLIC PkgConfig::NFTABLES PkgConfig::NFQUEUE PkgConfig::MNL
  )
  target_compile_definitions(
    kestrel_core
    PRIVATE
      KESTREL_LIBNFTABLES_VERSION="${NFTABLES_VERSION}"
      KESTREL_LIBNFQUEUE_VERSION="${NFQUEUE_VERSION}"
      KESTREL_LIBMNL_VERSION="${MNL_VERSION}"
  )
endif()

add_executable(kestrel main.cc)
target_link_libraries(kestrel PRIVATE kestrel_core)

# Keep the binary at build/<preset>/kestrel so scripts and packaging have a
# stable path regardless of the source subdirectory layout.
set_target_properties(kestrel PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})

install(TARGETS kestrel RUNTIME DESTINATION bin)
