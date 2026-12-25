function(awg_ensure_vendor_dns)
    if(TARGET awg::unbound)
        return()
    endif()
    find_package(Python3 REQUIRED COMPONENTS Interpreter)
    find_package(Threads REQUIRED)

    set(_vdns_args --vendor-cache "${AWG_VENDOR_CACHE}")
    set(_vdns_cflags "")
    set(_vdns_env "PYTHONDONTWRITEBYTECODE=1")
    if(ANDROID)
        if(ANDROID_ABI STREQUAL "armeabi-v7a")
            list(APPEND _vdns_args --target android-armv7)
        else()
            list(APPEND _vdns_args --target android-arm64)
        endif()
        if(DEFINED CMAKE_ANDROID_NDK AND NOT "${CMAKE_ANDROID_NDK}" STREQUAL "")
            list(APPEND _vdns_args --ndk-root "${CMAKE_ANDROID_NDK}")
        elseif(DEFINED ANDROID_NDK AND NOT "${ANDROID_NDK}" STREQUAL "")
            list(APPEND _vdns_args --ndk-root "${ANDROID_NDK}")
        endif()
        if(DEFINED ANDROID_PLATFORM_LEVEL AND NOT "${ANDROID_PLATFORM_LEVEL}" STREQUAL "")
            list(APPEND _vdns_args --android-api "${ANDROID_PLATFORM_LEVEL}")
        endif()
        if(AWG_ANDROID_ASAN)
            set(_vdns_cflags "-fsanitize=address,undefined -fno-omit-frame-pointer")
        elseif(AWG_ANDROID_HWASAN)
            set(_vdns_cflags "-fsanitize=hwaddress -fno-omit-frame-pointer")
        endif()
    else()
        list(APPEND _vdns_args --target host)
        if(CMAKE_C_COMPILER)
            list(APPEND _vdns_env "CC=${CMAKE_C_COMPILER}")
        endif()
        if(CMAKE_C_FLAGS MATCHES "(-fsanitize=[^ ]+)")
            set(_vdns_cflags "${CMAKE_MATCH_1} -fno-omit-frame-pointer")
        endif()
    endif()
    if(NOT "${_vdns_cflags}" STREQUAL "")
        list(APPEND _vdns_args --cflags "${_vdns_cflags}")
    endif()
    if(AWG_VENDOR_DNS_STAGE_DIR AND NOT "${AWG_VENDOR_DNS_STAGE_DIR}" STREQUAL "")
        list(APPEND _vdns_args --stage-dir "${AWG_VENDOR_DNS_STAGE_DIR}")
    endif()

    execute_process(
        COMMAND "${CMAKE_COMMAND}" -E env ${_vdns_env}
            "${Python3_EXECUTABLE}" -B "${CMAKE_SOURCE_DIR}/tools/build_vendor_dns.py"
            ${_vdns_args}
        OUTPUT_VARIABLE _vdns_stage
        OUTPUT_STRIP_TRAILING_WHITESPACE
        RESULT_VARIABLE _vdns_rc
    )
    if(NOT _vdns_rc EQUAL 0 OR NOT EXISTS "${_vdns_stage}/lib/libunbound.a")
        message(FATAL_ERROR "build_vendor_dns.py failed (rc=${_vdns_rc}, stage=${_vdns_stage})")
    endif()

    set(AWG_VENDOR_DNS_STAGE "${_vdns_stage}" PARENT_SCOPE)
    set(AWG_VENDOR_DNS_STAGE "${_vdns_stage}" CACHE INTERNAL "Staged OpenSSL/libevent/libunbound prefix")

    foreach(_pair IN ITEMS "crypto;libcrypto.a" "ssl;libssl.a" "event_core;libevent_core.a" "unbound;libunbound.a")
        list(GET _pair 0 _name)
        list(GET _pair 1 _lib)
        add_library("awg::${_name}" STATIC IMPORTED GLOBAL)
        set_target_properties("awg::${_name}" PROPERTIES
            IMPORTED_LOCATION "${_vdns_stage}/lib/${_lib}"
            INTERFACE_INCLUDE_DIRECTORIES "${_vdns_stage}/include"
        )
    endforeach()

    set_property(TARGET awg::ssl APPEND PROPERTY INTERFACE_LINK_LIBRARIES awg::crypto)
    set_property(TARGET awg::unbound APPEND PROPERTY INTERFACE_LINK_LIBRARIES
        awg::event_core awg::ssl awg::crypto Threads::Threads $<$<NOT:$<BOOL:${ANDROID}>>:${CMAKE_DL_LIBS}>
    )
endfunction()
