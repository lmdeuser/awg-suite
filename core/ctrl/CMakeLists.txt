add_library(awg_ctrl STATIC src/ctrl.cpp src/explain.cpp)
awg_apply_core_flags(awg_ctrl)
target_include_directories(awg_ctrl PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(awg_ctrl PUBLIC awg_ports awg_policy)
