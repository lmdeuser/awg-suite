function(awg_ensure_vendor_lwip)
    if(TARGET awg::lwip)
        return()
    endif()
    set(_lwip_port_dir "${CMAKE_SOURCE_DIR}/core/netstack/src/lwip_port")
    if(NOT EXISTS "${_lwip_port_dir}/lwipopts.h")
        return()
    endif()
    find_package(Python3 REQUIRED COMPONENTS Interpreter)

    set(_vlwip_args --vendor-cache "${AWG_VENDOR_CACHE}" --port-dir "${_lwip_port_dir}")
    set(_vlwip_cflags "")
    set(_vlwip_env "PYTHONDONTWRITEBYTECODE=1")
    if(ANDROID)
        if(ANDROID_ABI STREQUAL "armeabi-v7a")
            list(APPEND _vlwip_args --target android-armv7)
        else()
            list(APPEND _vlwip_args --target android-arm64)
        endif()
        if(DEFINED CMAKE_ANDROID_NDK AND NOT "${CMAKE_ANDROID_NDK}" STREQUAL "")
            list(APPEND _vlwip_args --ndk-root "${CMAKE_ANDROID_NDK}")
        elseif(DEFINED ANDROID_NDK AND NOT "${ANDROID_NDK}" STREQUAL "")
            list(APPEND _vlwip_args --ndk-root "${ANDROID_NDK}")
        endif()
        if(DEFINED ANDROID_PLATFORM_LEVEL AND NOT "${ANDROID_PLATFORM_LEVEL}" STREQUAL "")
            list(APPEND _vlwip_args --android-api "${ANDROID_PLATFORM_LEVEL}")
        endif()
        if(AWG_ANDROID_ASAN)
            set(_vlwip_cflags "-fsanitize=address,undefined -fno-omit-frame-pointer")
        elseif(AWG_ANDROID_HWASAN)
            set(_vlwip_cflags "-fsanitize=hwaddress -fno-omit-frame-pointer")
        endif()
    else()
        list(APPEND _vlwip_args --target host)
        if(CMAKE_C_COMPILER)
            list(APPEND _vlwip_env "CC=${CMAKE_C_COMPILER}")
        endif()
        if(CMAKE_C_FLAGS MATCHES "(-fsanitize=[^ ]+)")
            set(_vlwip_cflags "${CMAKE_MATCH_1} -fno-omit-frame-pointer")
        endif()
    endif()
    if(NOT "${_vlwip_cflags}" STREQUAL "")
        list(APPEND _vlwip_args --cflags "${_vlwip_cflags}")
    endif()

    execute_process(
        COMMAND "${CMAKE_COMMAND}" -E env ${_vlwip_env}
            "${Python3_EXECUTABLE}" -B "${CMAKE_SOURCE_DIR}/tools/build_vendor_lwip.py"
            ${_vlwip_args}
        OUTPUT_VARIABLE _vlwip_stage
        OUTPUT_STRIP_TRAILING_WHITESPACE
        RESULT_VARIABLE _vlwip_rc
    )
    if(NOT _vlwip_rc EQUAL 0 OR NOT EXISTS "${_vlwip_stage}/lib/liblwipcore.a")
        message(FATAL_ERROR "build_vendor_lwip.py failed (rc=${_vlwip_rc}, stage=${_vlwip_stage})")
    endif()

    set(AWG_VENDOR_LWIP_STAGE "${_vlwip_stage}" CACHE INTERNAL "Staged lwIP prefix")
    add_library(awg::lwip STATIC IMPORTED GLOBAL)
    set_target_properties(awg::lwip PROPERTIES
        IMPORTED_LOCATION "${_vlwip_stage}/lib/liblwipcore.a"
        INTERFACE_INCLUDE_DIRECTORIES "${_vlwip_stage}/src/src/include"
    )
endfunction()
