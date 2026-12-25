function(awg_ensure_vendor_sodium)
    if(TARGET awg::sodium)
        return()
    endif()
    find_package(Python3 REQUIRED COMPONENTS Interpreter)

    set(_vs_args --vendor-cache "${AWG_VENDOR_CACHE}")
    set(_vs_cflags "")
    set(_vs_env "PYTHONDONTWRITEBYTECODE=1")
    if(ANDROID)
        if(ANDROID_ABI STREQUAL "armeabi-v7a")
            list(APPEND _vs_args --target android-armv7)
        else()
            list(APPEND _vs_args --target android-arm64)
        endif()
        if(DEFINED CMAKE_ANDROID_NDK AND NOT "${CMAKE_ANDROID_NDK}" STREQUAL "")
            list(APPEND _vs_args --ndk-root "${CMAKE_ANDROID_NDK}")
        elseif(DEFINED ANDROID_NDK AND NOT "${ANDROID_NDK}" STREQUAL "")
            list(APPEND _vs_args --ndk-root "${ANDROID_NDK}")
        endif()
        if(DEFINED ANDROID_PLATFORM_LEVEL AND NOT "${ANDROID_PLATFORM_LEVEL}" STREQUAL "")
            list(APPEND _vs_args --android-api "${ANDROID_PLATFORM_LEVEL}")
        endif()
        if(AWG_ANDROID_ASAN)
            set(_vs_cflags "-fsanitize=address,undefined -fno-omit-frame-pointer")
        elseif(AWG_ANDROID_HWASAN)
            set(_vs_cflags "-fsanitize=hwaddress -fno-omit-frame-pointer")
        endif()
    else()
        list(APPEND _vs_args --target host)
        if(CMAKE_C_COMPILER)
            list(APPEND _vs_env "CC=${CMAKE_C_COMPILER}")
        endif()
        if(CMAKE_C_FLAGS MATCHES "(-fsanitize=[^ ]+)")
            set(_vs_cflags "${CMAKE_MATCH_1} -fno-omit-frame-pointer")
        endif()
    endif()
    if(NOT "${_vs_cflags}" STREQUAL "")
        list(APPEND _vs_args --cflags "${_vs_cflags}")
    endif()

    execute_process(
        COMMAND "${CMAKE_COMMAND}" -E env ${_vs_env}
            "${Python3_EXECUTABLE}" -B "${CMAKE_SOURCE_DIR}/tools/build_vendor_sodium.py"
            ${_vs_args}
        OUTPUT_VARIABLE _vs_stage
        OUTPUT_STRIP_TRAILING_WHITESPACE
        RESULT_VARIABLE _vs_rc
    )
    if(NOT _vs_rc EQUAL 0 OR NOT EXISTS "${_vs_stage}/lib/libsodium.a")
        message(FATAL_ERROR "build_vendor_sodium.py failed (rc=${_vs_rc}, stage=${_vs_stage})")
    endif()

    set(AWG_VENDOR_SODIUM_STAGE "${_vs_stage}" CACHE INTERNAL "Staged libsodium prefix")
    add_library(awg::sodium STATIC IMPORTED GLOBAL)
    set_target_properties(awg::sodium PROPERTIES
        IMPORTED_LOCATION "${_vs_stage}/lib/libsodium.a"
        INTERFACE_INCLUDE_DIRECTORIES "${_vs_stage}/include"
    )
endfunction()
