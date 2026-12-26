add_executable(awg_test_ipv6_guard test_ipv6_guard.cpp)
target_compile_features(awg_test_ipv6_guard PRIVATE cxx_std_20)
target_link_libraries(awg_test_ipv6_guard PRIVATE awg_net GTest::gtest_main)
add_test(NAME net_ipv6_guard COMMAND awg_test_ipv6_guard)

add_executable(awg_test_mss test_mss.cpp)
target_compile_features(awg_test_mss PRIVATE cxx_std_20)
target_link_libraries(awg_test_mss PRIVATE awg_net GTest::gtest_main)
add_test(NAME net_mss COMMAND awg_test_mss)

add_executable(awg_test_latency_probe test_latency_probe.cpp)
target_compile_features(awg_test_latency_probe PRIVATE cxx_std_20)
target_link_libraries(awg_test_latency_probe PRIVATE awg_net GTest::gtest_main)
add_test(NAME net_latency_probe COMMAND awg_test_latency_probe)

add_executable(awg_test_tether test_tether.cpp)
target_compile_features(awg_test_tether PRIVATE cxx_std_20)
target_link_libraries(awg_test_tether PRIVATE awg_net GTest::gtest_main)
add_test(NAME net_tether COMMAND awg_test_tether)
