add_library(awg_horizon STATIC src/horizon.cpp)
awg_apply_core_flags(awg_horizon)
target_include_directories(awg_horizon PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(awg_horizon PUBLIC awg_ports)
