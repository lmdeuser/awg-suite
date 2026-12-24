add_library(awg_gateway STATIC src/gateway.cpp src/x25519.cpp)
awg_apply_core_flags(awg_gateway)
target_include_directories(awg_gateway PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(awg_gateway PUBLIC awg_ports awg::sodium)
