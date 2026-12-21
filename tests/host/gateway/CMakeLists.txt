add_executable(awg_test_x25519 test_x25519.cpp)
target_compile_features(awg_test_x25519 PRIVATE cxx_std_20)
target_link_libraries(awg_test_x25519 PRIVATE awg_gateway awg::sodium GTest::gtest_main)
add_test(NAME gateway_x25519 COMMAND awg_test_x25519)
