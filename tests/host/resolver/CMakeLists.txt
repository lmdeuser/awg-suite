add_executable(awg_test_vendor_unbound_smoke test_vendor_unbound_smoke.cpp)
target_compile_features(awg_test_vendor_unbound_smoke PRIVATE cxx_std_20)
target_link_libraries(awg_test_vendor_unbound_smoke PRIVATE
    awg_resolver
    awg_ports
    GTest::gtest_main
)
add_test(NAME vendor_unbound_smoke COMMAND awg_test_vendor_unbound_smoke)

add_executable(awg_test_learn test_learn.cpp)
target_compile_features(awg_test_learn PRIVATE cxx_std_20)
target_link_libraries(awg_test_learn PRIVATE awg_resolver GTest::gtest_main rapidcheck rapidcheck_gtest)
add_test(NAME resolver_learn COMMAND awg_test_learn)

add_executable(awg_test_forward test_forward.cpp)
target_compile_features(awg_test_forward PRIVATE cxx_std_20)
target_link_libraries(awg_test_forward PRIVATE awg_resolver GTest::gtest_main)
add_test(NAME resolver_forward COMMAND awg_test_forward)

add_executable(awg_test_unbound_ctx test_unbound_ctx.cpp)
target_compile_features(awg_test_unbound_ctx PRIVATE cxx_std_20)
target_link_libraries(awg_test_unbound_ctx PRIVATE awg_resolver awg_ports GTest::gtest_main)
add_test(NAME resolver_unbound_ctx COMMAND awg_test_unbound_ctx)

add_executable(awg_test_unbound_event_facade test_unbound_event_facade.cpp)
target_compile_features(awg_test_unbound_event_facade PRIVATE cxx_std_20)
target_link_libraries(awg_test_unbound_event_facade PRIVATE awg_resolver awg_bootstrap awg_netstack awg_net awg_ports awg::event_core GTest::gtest_main)
add_test(NAME resolver_unbound_event_facade COMMAND awg_test_unbound_event_facade)

add_executable(awg_test_split_dns test_split_dns.cpp)
target_compile_features(awg_test_split_dns PRIVATE cxx_std_20)
target_compile_definitions(awg_test_split_dns PRIVATE AWG_SPLIT_DNS_VECTORS_PATH="${CMAKE_SOURCE_DIR}/tests/parity/m1/split_dns_vectors.json")
target_link_libraries(awg_test_split_dns PRIVATE awg_resolver GTest::gtest_main)
add_test(NAME resolver_split_dns COMMAND awg_test_split_dns)

add_executable(awg_test_dot_stub_test test_dot_stub.cpp)
target_compile_features(awg_test_dot_stub_test PRIVATE cxx_std_20)
target_link_libraries(awg_test_dot_stub_test PRIVATE awg_test_dot_stub awg::ssl awg::crypto awg::event_core GTest::gtest_main)
add_test(NAME resolver_dot_stub COMMAND awg_test_dot_stub_test)

add_executable(awg_test_tls_pinning test_tls_pinning.cpp)
target_compile_features(awg_test_tls_pinning PRIVATE cxx_std_20)
target_link_libraries(awg_test_tls_pinning PRIVATE awg_test_dot_stub awg_resolver awg::event_core GTest::gtest_main)
add_test(NAME resolver_tls_pinning COMMAND awg_test_tls_pinning)

add_executable(awg_test_root_key test_root_key.cpp)
target_compile_features(awg_test_root_key PRIVATE cxx_std_20)
target_include_directories(awg_test_root_key PRIVATE "${CMAKE_SOURCE_DIR}/tests/host/fakes")
target_compile_definitions(awg_test_root_key PRIVATE AWG_ROOT_KEY_ASSET_PATH="${CMAKE_SOURCE_DIR}/app/app/src/main/assets/root.key")
target_link_libraries(awg_test_root_key PRIVATE awg_resolver awg_ports GTest::gtest_main)
add_test(NAME resolver_root_key COMMAND awg_test_root_key)

add_executable(awg_test_doh_list test_doh_list.cpp)
target_compile_features(awg_test_doh_list PRIVATE cxx_std_20)
target_compile_definitions(awg_test_doh_list PRIVATE AWG_DOH_VECTORS_PATH="${CMAKE_SOURCE_DIR}/tests/parity/m1/doh_endpoints_vectors.json")
target_link_libraries(awg_test_doh_list PRIVATE awg_resolver GTest::gtest_main)
add_test(NAME resolver_doh_list COMMAND awg_test_doh_list)

add_executable(awg_test_guards test_guards.cpp)
target_compile_features(awg_test_guards PRIVATE cxx_std_20)
target_link_libraries(awg_test_guards PRIVATE awg_test_dot_stub awg_resolver awg::event_core GTest::gtest_main)
add_test(NAME resolver_guards COMMAND awg_test_guards)
