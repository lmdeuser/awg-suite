cmake_minimum_required(VERSION 3.24)
add_library(awg_ports INTERFACE)
target_include_directories(awg_ports INTERFACE "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_compile_features(awg_ports INTERFACE cxx_std_20)

foreach(_awg_mod IN ITEMS
    jni net awg resolver filter netstack
    policy horizon feed consistency bootstrap gateway
    service ctrl
)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/${_awg_mod}/CMakeLists.txt")
        add_subdirectory("${_awg_mod}")
    endif()
endforeach()
