include(FetchContent)

if(POLICY CMP0135)
    cmake_policy(SET CMP0135 NEW)
endif()

set(FETCHCONTENT_UPDATES_DISCONNECTED ON)

set(_awg_gtest_tgz "${AWG_VENDOR_CACHE}/googletest-1.18.0-v1.18.0.tar.gz")
set(_awg_rc_tgz "${AWG_VENDOR_CACHE}/rapidcheck-2c3c4365aca2-2c3c4365aca21ef4e612768fdc95b1ce8b39a651.tar.gz")

if(NOT EXISTS "${_awg_gtest_tgz}")
    message(FATAL_ERROR "Missing offline GoogleTest tarball: ${_awg_gtest_tgz}")
endif()
if(NOT EXISTS "${_awg_rc_tgz}")
    message(FATAL_ERROR "Missing offline RapidCheck tarball: ${_awg_rc_tgz}")
endif()

set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
set(BUILD_GMOCK ON CACHE BOOL "" FORCE)
FetchContent_Declare(
    googletest
    URL "file://${_awg_gtest_tgz}"
    URL_HASH SHA256=6e3191c1455468b3fc35a417fb565c1c5071aee1b7e7f85e30cf48a98d37d8b5
)

set(RC_ENABLE_TESTS OFF CACHE BOOL "" FORCE)
set(RC_ENABLE_EXAMPLES OFF CACHE BOOL "" FORCE)
set(RC_ENABLE_GTEST ON CACHE BOOL "" FORCE)
FetchContent_Declare(
    rapidcheck
    URL "file://${_awg_rc_tgz}"
    URL_HASH SHA256=d7c87d2a728b9cd7adec09aed44f34938cd1b0928b373f9b490c5b2f6d5ab9dc
)

FetchContent_MakeAvailable(googletest rapidcheck)

add_executable(awg_host_smoke test_harness_smoke.cpp)
target_compile_features(awg_host_smoke PRIVATE cxx_std_20)
target_link_libraries(awg_host_smoke PRIVATE
    GTest::gtest_main
    rapidcheck
    rapidcheck_gtest
)
add_test(NAME host_smoke COMMAND awg_host_smoke)
add_subdirectory(lone_link)
add_subdirectory(policy)
add_subdirectory(ctrl)
add_subdirectory(horizon)
add_subdirectory(feed)
add_subdirectory(net)
add_subdirectory(netstack)
add_subdirectory(awg)
add_subdirectory(filter)
add_subdirectory(gateway)
add_subdirectory(service)
if(AWG_ENABLE_RESOLVER)
    add_subdirectory(../support/dot-stub dot_stub)
    add_subdirectory(resolver)
    add_subdirectory(bootstrap)
endif()

if(AWG_BUILD_FUZZERS)
    add_subdirectory(fuzz)
endif()

add_executable(awg_t29 test_t29.cpp)
set(t29_target awg_t29)
include(../parity/t29.cmake)
add_test(NAME policy_t29 COMMAND awg_t29)
