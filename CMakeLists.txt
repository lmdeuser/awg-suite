cmake_minimum_required(VERSION 3.24)
project(awgcore LANGUAGES C CXX)

if(ANDROID)
    set(_awg_default_host_tests OFF)
else()
    set(_awg_default_host_tests ON)
endif()

option(AWG_BUILD_HOST_TESTS "Build host unit and property tests" ${_awg_default_host_tests})
option(AWG_BUILD_FUZZERS "Build libFuzzer targets" OFF)
option(AWG_ENABLE_COVERAGE "Enable Clang source-based coverage" OFF)
option(AWG_ENABLE_RESOLVER "Enable libunbound/OpenSSL/libevent DNS resolver stack" ON)
option(AWG_ANDROID_ASAN "Enable ASan+UBSan on Android native targets" OFF)
option(AWG_ANDROID_HWASAN "Enable HWASan on Android native targets" OFF)

if(DEFINED ENV{AWG_VENDOR_CACHE} AND NOT "$ENV{AWG_VENDOR_CACHE}" STREQUAL "")
    set(_awg_default_vendor_cache "$ENV{AWG_VENDOR_CACHE}")
else()
    set(_awg_default_vendor_cache "/srv/ssd/Android/vendor-cache")
endif()
set(AWG_VENDOR_CACHE "${_awg_default_vendor_cache}" CACHE PATH "Offline vendor tarball cache")

if(DEFINED ENV{AWG_SCRATCH} AND NOT "$ENV{AWG_SCRATCH}" STREQUAL "")
    set(_awg_scratch "$ENV{AWG_SCRATCH}")
else()
    set(_awg_scratch "/var/tmp")
endif()
get_filename_component(_awg_scratch_real "${_awg_scratch}" REALPATH)

function(awg_apply_core_flags target)
    target_compile_options(${target} PRIVATE
        $<$<COMPILE_LANGUAGE:CXX>:-std=c++20>
        -fvisibility=hidden
        $<$<COMPILE_LANGUAGE:CXX>:-fno-exceptions>
        $<$<COMPILE_LANGUAGE:CXX>:-fno-rtti>
        -ffile-prefix-map=${CMAKE_SOURCE_DIR}=awg-suite
        -ffile-prefix-map=${_awg_scratch}=/scratch
        -ffile-prefix-map=${_awg_scratch_real}=/scratch
        -Wall
        -Wextra
        -Wpedantic
    )
    if(ANDROID)
        target_compile_options(${target} PRIVATE
            -O2
            -fstack-protector-strong
            -U_FORTIFY_SOURCE
            -D_FORTIFY_SOURCE=3
        )
        if(AWG_ANDROID_ASAN)
            target_compile_options(${target} PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
        elseif(AWG_ANDROID_HWASAN)
            target_compile_options(${target} PRIVATE -fsanitize=hwaddress -fno-omit-frame-pointer)
        endif()
        target_link_options(${target} PRIVATE
            -Wl,--gc-sections
            -Wl,-z,relro
            -Wl,-z,now
        )
        if(NOT ANDROID_ABI STREQUAL "armeabi-v7a")
            target_link_options(${target} PRIVATE -Wl,-z,max-page-size=16384)
        endif()
    endif()
endfunction()

if(AWG_ENABLE_COVERAGE AND CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    add_compile_options(-fprofile-instr-generate -fcoverage-mapping)
    add_link_options(-fprofile-instr-generate -fcoverage-mapping)
endif()

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
find_package(ZLIB REQUIRED)
include(VendorLwip)
awg_ensure_vendor_lwip()
include(VendorQuirc)
awg_ensure_vendor_quirc()
include(VendorSodium)
awg_ensure_vendor_sodium()
include(VendorDnsLibs)
awg_ensure_vendor_dnslibs()
if(AWG_ENABLE_RESOLVER)
    include(VendorDns)
    awg_ensure_vendor_dns()
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/core/CMakeLists.txt")
    add_subdirectory(core)
endif()

if(ANDROID AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/app/jni/CMakeLists.txt")
    add_subdirectory(app/jni)
endif()

if(NOT ANDROID AND AWG_BUILD_HOST_TESTS)
    enable_testing()
    add_subdirectory(tests/host)
endif()
