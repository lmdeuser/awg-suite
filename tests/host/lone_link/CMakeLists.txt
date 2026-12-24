foreach(_awg_mod IN ITEMS
    jni net awg resolver filter netstack
    policy horizon feed consistency bootstrap gateway
    service ctrl
)
    set(_t "lone_link_${_awg_mod}")
    add_executable("${_t}" test_lone_link.cpp)
    target_compile_features("${_t}" PRIVATE cxx_std_20)
    target_compile_definitions("${_t}" PRIVATE "AWG_LONE_MOD_${_awg_mod}=1")
    target_include_directories("${_t}" PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../fakes")
    target_link_libraries("${_t}" PRIVATE "awg_${_awg_mod}" awg_ports GTest::gtest_main)
    add_test(NAME "${_t}" COMMAND "${_t}")
endforeach()
