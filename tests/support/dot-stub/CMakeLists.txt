add_library(awg_test_dot_stub STATIC src/dot_stub.cpp)
awg_apply_core_flags(awg_test_dot_stub)
target_include_directories(awg_test_dot_stub PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(awg_test_dot_stub PUBLIC awg_resolver PRIVATE awg::ssl awg::crypto awg::event_core)
