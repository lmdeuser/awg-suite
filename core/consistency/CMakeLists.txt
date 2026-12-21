add_library(awg_consistency STATIC src/consistency.cpp)
awg_apply_core_flags(awg_consistency)
target_include_directories(awg_consistency PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(awg_consistency PUBLIC awg_ports)
