function(awg_ensure_vendor_quirc)
    if(TARGET awg::quirc)
        return()
    endif()
    find_package(Python3 REQUIRED COMPONENTS Interpreter)

    set(_vquirc_args --vendor-cache "${AWG_VENDOR_CACHE}")
    set(_vquirc_cflags "")
    set(_vquirc_env "PYTHONDONTWRITEBYTECODE=1")
    if(ANDROID)
        if(ANDROID_ABI STREQUAL "armeabi-v7a")
            list(APPEND _vquirc_args --target android-armv7)
        else()
            list(APPEND _vquirc_args --target android-arm64)
        endif()
        if(DEFINED CMAKE_ANDROID_NDK AND NOT "${CMAKE_ANDROID_NDK}" STREQUAL "")
            list(APPEND _vquirc_args --ndk-root "${CMAKE_ANDROID_NDK}")
        elseif(DEFINED ANDROID_NDK AND NOT "${ANDROID_NDK}" STREQUAL "")
            list(APPEND _vquirc_args --ndk-root "${ANDROID_NDK}")
        endif()
        if(DEFINED ANDROID_PLATFORM_LEVEL AND NOT "${ANDROID_PLATFORM_LEVEL}" STREQUAL "")
            list(APPEND _vquirc_args --android-api "${ANDROID_PLATFORM_LEVEL}")
        endif()
        if(AWG_ANDROID_ASAN)
            set(_vquirc_cflags "-fsanitize=address,undefined -fno-omit-frame-pointer")
        elseif(AWG_ANDROID_HWASAN)
            set(_vquirc_cflags "-fsanitize=hwaddress -fno-omit-frame-pointer")
        endif()
    else()
        list(APPEND _vquirc_args --target host)
        if(CMAKE_C_COMPILER)
            list(APPEND _vquirc_env "CC=${CMAKE_C_COMPILER}")
        endif()
        if(CMAKE_C_FLAGS MATCHES "(-fsanitize=[^ ]+)")
            set(_vquirc_cflags "${CMAKE_MATCH_1} -fno-omit-frame-pointer")
        endif()
    endif()
    if(NOT "${_vquirc_cflags}" STREQUAL "")
        list(APPEND _vquirc_args --cflags "${_vquirc_cflags}")
    endif()

    execute_process(
        COMMAND "${CMAKE_COMMAND}" -E env ${_vquirc_env}
            "${Python3_EXECUTABLE}" -B "${CMAKE_SOURCE_DIR}/tools/build_vendor_quirc.py"
            ${_vquirc_args}
        OUTPUT_VARIABLE _vquirc_stage
        OUTPUT_STRIP_TRAILING_WHITESPACE
        RESULT_VARIABLE _vquirc_rc
    )
    if(NOT _vquirc_rc EQUAL 0 OR NOT EXISTS "${_vquirc_stage}/lib/libquirc.a")
        message(FATAL_ERROR "build_vendor_quirc.py failed (rc=${_vquirc_rc}, stage=${_vquirc_stage})")
    endif()

    set(AWG_VENDOR_QUIRC_STAGE "${_vquirc_stage}" CACHE INTERNAL "Staged quirc prefix")
    add_library(awg::quirc STATIC IMPORTED GLOBAL)
    set_target_properties(awg::quirc PROPERTIES
        IMPORTED_LOCATION "${_vquirc_stage}/lib/libquirc.a"
        INTERFACE_INCLUDE_DIRECTORIES "${_vquirc_stage}/include"
        INTERFACE_LINK_LIBRARIES "m"
    )
endfunction()
