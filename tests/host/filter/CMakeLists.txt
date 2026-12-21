add_executable(awg_test_filter test_filter.cpp)
target_compile_features(awg_test_filter PRIVATE cxx_std_20)
target_compile_definitions(awg_test_filter PRIVATE
    AWG_ADBLOCK_DEFAULT_PATH="${CMAKE_SOURCE_DIR}/app/app/src/main/assets/adblock-default.txt")
target_link_libraries(awg_test_filter PRIVATE awg_filter awg_feed awg_ports GTest::gtest_main)
add_test(NAME filter_dns COMMAND awg_test_filter)
