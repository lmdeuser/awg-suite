add_library(awg_jni STATIC src/jni.cpp)
awg_apply_core_flags(awg_jni)
target_include_directories(awg_jni PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(awg_jni PUBLIC awg_ports)
