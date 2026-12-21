add_library(awg_policy STATIC src/policy.cpp)
awg_apply_core_flags(awg_policy)
target_include_directories(awg_policy PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(awg_policy PUBLIC awg_ports)
