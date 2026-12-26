cmake_minimum_required(VERSION 3.24)

find_program(AWG_GO_BIN go REQUIRED)
find_program(AWG_PY_BIN python3 REQUIRED)
find_library(ANDROID_LOG_LIB log REQUIRED)
find_library(ANDROID_SYS_LIB android REQUIRED)

set(AWG_GO_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../go/awgbridge")
set(AWG_GO_OUT_DIR "${CMAKE_CURRENT_BINARY_DIR}/awgbridge")
set(AWG_GO_HDR_SO "${AWG_GO_OUT_DIR}/libawgbridge.so")
set(AWG_GO_HEADER "${AWG_GO_OUT_DIR}/libawgbridge.h")
file(GLOB AWG_GO_SOURCES CONFIGURE_DEPENDS "${AWG_GO_DIR}/*.go")
list(FILTER AWG_GO_SOURCES EXCLUDE REGEX "_test\\.go$")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/../../vendor/MANIFEST"
    "${AWG_GO_DIR}/go.mod"
    "${AWG_GO_DIR}/go.sum"
)

execute_process(
    COMMAND "${AWG_PY_BIN}" -B "${CMAKE_CURRENT_SOURCE_DIR}/../../tools/build_vendor_go.py"
        --vendor-cache "${AWG_VENDOR_CACHE}" --print-gowork
    OUTPUT_VARIABLE AWG_GO_WORK
    OUTPUT_STRIP_TRAILING_WHITESPACE
    RESULT_VARIABLE AWG_GO_WORK_RC
)
if(NOT AWG_GO_WORK_RC EQUAL 0 OR NOT EXISTS "${AWG_GO_WORK}")
    message(FATAL_ERROR "Failed to stage offline Go workspace via build_vendor_go.py")
endif()

if(DEFINED ENV{GOTMPDIR} AND NOT "$ENV{GOTMPDIR}" STREQUAL "")
    set(AWG_GOTMPDIR "$ENV{GOTMPDIR}")
elseif(DEFINED ENV{TMPDIR} AND NOT "$ENV{TMPDIR}" STREQUAL "")
    set(AWG_GOTMPDIR "$ENV{TMPDIR}")
else()
    set(AWG_GOTMPDIR "${_awg_scratch}/awg-suite-gotmp")
endif()
if(DEFINED ENV{GOCACHE} AND NOT "$ENV{GOCACHE}" STREQUAL "")
    set(AWG_GOCACHE "$ENV{GOCACHE}")
else()
    set(AWG_GOCACHE "${_awg_scratch}/awg-suite-gocache")
endif()
if(DEFINED ENV{GOPATH} AND NOT "$ENV{GOPATH}" STREQUAL "")
    set(AWG_GOPATH "$ENV{GOPATH}")
else()
    set(AWG_GOPATH "${_awg_scratch}/awg-suite-gopath")
endif()

if(ANDROID_ABI STREQUAL "armeabi-v7a")
    set(AWG_CGO_TRIPLE "armv7a-linux-androideabi")
    set(AWG_GOARCH "arm")
    set(AWG_GOARM_ENV "GOARM=7")
    set(AWG_PAGE_LDFLAG "")
else()
    set(AWG_CGO_TRIPLE "aarch64-linux-android")
    set(AWG_GOARCH "arm64")
    set(AWG_GOARM_ENV "GOARM=")
    set(AWG_PAGE_LDFLAG "-Wl,-z,max-page-size=16384")
endif()
set(AWG_CGO_CC "${ANDROID_TOOLCHAIN_ROOT}/bin/${AWG_CGO_TRIPLE}${ANDROID_PLATFORM_LEVEL}-clang")
set(AWG_CGO_CXX "${ANDROID_TOOLCHAIN_ROOT}/bin/${AWG_CGO_TRIPLE}${ANDROID_PLATFORM_LEVEL}-clang++")
if(NOT EXISTS "${AWG_CGO_CC}" OR NOT EXISTS "${AWG_CGO_CXX}")
    message(FATAL_ERROR "Missing NDK cgo compiler: ${AWG_CGO_CC}")
endif()

add_custom_command(
    OUTPUT "${AWG_GO_HDR_SO}" "${AWG_GO_HEADER}"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${AWG_GO_OUT_DIR}" "${AWG_GOTMPDIR}" "${AWG_GOCACHE}" "${AWG_GOPATH}"
    COMMAND "${CMAKE_COMMAND}" -E env
        "CGO_ENABLED=1"
        "GOOS=android"
        "GOARCH=${AWG_GOARCH}"
        "${AWG_GOARM_ENV}"
        "CC=${AWG_CGO_CC}"
        "CGO_LDFLAGS=${AWG_PAGE_LDFLAG}"
        "GOTMPDIR=${AWG_GOTMPDIR}"
        "TMPDIR=${AWG_GOTMPDIR}"
        "GOCACHE=${AWG_GOCACHE}"
        "GOPATH=${AWG_GOPATH}"
        "GOWORK=${AWG_GO_WORK}"
        "GOPROXY=off"
        "GOSUMDB=off"
        "GOFLAGS=-buildvcs=false"
        "${AWG_GO_BIN}" build -buildmode=c-shared -trimpath -o "${AWG_GO_HDR_SO}" .
    DEPENDS "${AWG_GO_DIR}/go.mod" "${AWG_GO_DIR}/go.sum" ${AWG_GO_SOURCES}
    WORKING_DIRECTORY "${AWG_GO_DIR}"
    COMMENT "Generating Go c-shared header libawgbridge.h (android/${AWG_GOARCH})"
    VERBATIM
)
add_custom_target(awgbridge_gen DEPENDS "${AWG_GO_HDR_SO}" "${AWG_GO_HEADER}")

add_library(awgcore_jni STATIC awgcore_jni.cpp tunnel_runtime.cpp)
add_dependencies(awgcore_jni awgbridge_gen)
awg_apply_core_flags(awgcore_jni)
target_include_directories(awgcore_jni PRIVATE "${AWG_GO_OUT_DIR}")
target_link_libraries(awgcore_jni PRIVATE awg_ctrl awg_service awg_filter awg_feed awg_horizon awg_awg awg_netstack awg_net awg_policy awg_gateway awg_resolver awg_ports)
if(AWG_ENABLE_RESOLVER)
    target_compile_definitions(awgcore_jni PRIVATE AWG_HAS_RESOLVER=1)
    target_link_libraries(awgcore_jni PRIVATE awg_bootstrap awg_resolver awg_ports)
endif()

set(AWG_SAN_FLAG "")
if(AWG_ANDROID_ASAN)
    set(t29_target awgcore_jni)
    include(../../tests/parity/t29.cmake)
    target_compile_definitions(awgcore_jni PRIVATE AWG_POLICY_REPLAY=1)
    set(AWG_SAN_FLAG "-fsanitize=address,undefined")
elseif(AWG_ANDROID_HWASAN)
    set(AWG_SAN_FLAG "-fsanitize=hwaddress")
endif()

set(AWG_STUB_C "${CMAKE_CURRENT_BINARY_DIR}/awgcore_stub.c")
if(NOT EXISTS "${AWG_STUB_C}")
    file(WRITE "${AWG_STUB_C}" "void awgcore_cmake_stub(void) {}\n")
endif()
add_library(awgcore SHARED "${AWG_STUB_C}")
if(AWG_ENABLE_RESOLVER)
    add_dependencies(awgcore awgcore_jni awgbridge_gen awg_awg awg_netstack awg_net awg_bootstrap awg_resolver)
    set_target_properties(awgcore PROPERTIES LINK_DEPENDS "$<TARGET_FILE:awgcore_jni>;${AWG_GO_HEADER};${AWG_GO_HDR_SO};$<TARGET_FILE:awg_awg>;$<TARGET_FILE:awg_netstack>;$<TARGET_FILE:awg_net>;$<TARGET_FILE:awg_bootstrap>;$<TARGET_FILE:awg_resolver>;$<TARGET_PROPERTY:awg::lwip,IMPORTED_LOCATION>;$<TARGET_PROPERTY:awg::unbound,IMPORTED_LOCATION>;$<TARGET_PROPERTY:awg::event_core,IMPORTED_LOCATION>;$<TARGET_PROPERTY:awg::ssl,IMPORTED_LOCATION>;$<TARGET_PROPERTY:awg::crypto,IMPORTED_LOCATION>")
    set(AWG_RESOLVER_EXTLIBS "$<TARGET_FILE:awg_bootstrap> $<TARGET_FILE:awg_resolver> $<TARGET_PROPERTY:awg::unbound,IMPORTED_LOCATION> $<TARGET_PROPERTY:awg::event_core,IMPORTED_LOCATION> $<TARGET_PROPERTY:awg::ssl,IMPORTED_LOCATION> $<TARGET_PROPERTY:awg::crypto,IMPORTED_LOCATION>")
else()
    add_dependencies(awgcore awgcore_jni awgbridge_gen awg_awg awg_netstack awg_net awg_resolver)
    set_target_properties(awgcore PROPERTIES LINK_DEPENDS "$<TARGET_FILE:awgcore_jni>;${AWG_GO_HEADER};${AWG_GO_HDR_SO};$<TARGET_FILE:awg_awg>;$<TARGET_FILE:awg_netstack>;$<TARGET_FILE:awg_net>;$<TARGET_FILE:awg_resolver>;$<TARGET_PROPERTY:awg::lwip,IMPORTED_LOCATION>")
    set(AWG_RESOLVER_EXTLIBS "$<TARGET_FILE:awg_resolver>")
endif()

add_dependencies(awgcore awg_ctrl awg_service awg_filter awg_feed awg_horizon awg_policy awg_gateway awg_resolver)
set_property(TARGET awgcore APPEND PROPERTY LINK_DEPENDS "$<TARGET_FILE:awg_ctrl>" "$<TARGET_FILE:awg_service>" "$<TARGET_FILE:awg_filter>" "$<TARGET_PROPERTY:awg::dnsfilter,IMPORTED_LOCATION>" "$<TARGET_PROPERTY:awg::ag_common,IMPORTED_LOCATION>" "$<TARGET_PROPERTY:awg::tldregistry,IMPORTED_LOCATION>" "$<TARGET_PROPERTY:awg::ldns,IMPORTED_LOCATION>" "$<TARGET_PROPERTY:awg::pcre2,IMPORTED_LOCATION>" "$<TARGET_FILE:awg_feed>" "$<TARGET_FILE:awg_horizon>" "$<TARGET_FILE:awg_policy>" "$<TARGET_FILE:awg_gateway>" "$<TARGET_PROPERTY:awg::quirc,IMPORTED_LOCATION>" "$<TARGET_PROPERTY:awg::sodium,IMPORTED_LOCATION>")
set(AWG_EXTLDFLAGS "-Wl,-soname,libawgcore.so ${AWG_SAN_FLAG} -static-libstdc++ -Wl,--whole-archive $<TARGET_FILE:awgcore_jni> -Wl,--no-whole-archive $<TARGET_FILE:awg_ctrl> $<TARGET_FILE:awg_service> $<TARGET_FILE:awg_filter> $<TARGET_PROPERTY:awg::dnsfilter,IMPORTED_LOCATION> $<TARGET_PROPERTY:awg::ag_common,IMPORTED_LOCATION> $<TARGET_PROPERTY:awg::tldregistry,IMPORTED_LOCATION> $<TARGET_PROPERTY:awg::ldns,IMPORTED_LOCATION> $<TARGET_PROPERTY:awg::pcre2,IMPORTED_LOCATION> $<TARGET_FILE:awg_feed> $<TARGET_FILE:awg_horizon> $<TARGET_FILE:awg_policy> $<TARGET_FILE:awg_gateway> $<TARGET_PROPERTY:awg::sodium,IMPORTED_LOCATION> $<TARGET_FILE:awg_awg> $<TARGET_PROPERTY:awg::quirc,IMPORTED_LOCATION> -lz -lm $<TARGET_FILE:awg_netstack> $<TARGET_FILE:awg_net> $<TARGET_PROPERTY:awg::lwip,IMPORTED_LOCATION> ${AWG_RESOLVER_EXTLIBS} ${ANDROID_LOG_LIB} ${ANDROID_SYS_LIB} -Wl,--gc-sections -Wl,-z,relro -Wl,-z,now ${AWG_PAGE_LDFLAG}")
add_custom_command(
    TARGET awgcore POST_BUILD
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${AWG_GOTMPDIR}" "${AWG_GOCACHE}" "${AWG_GOPATH}"
    COMMAND "${CMAKE_COMMAND}" -E env
        "CGO_ENABLED=1"
        "GOOS=android"
        "GOARCH=${AWG_GOARCH}"
        "${AWG_GOARM_ENV}"
        "CC=${AWG_CGO_CC}"
        "GOTMPDIR=${AWG_GOTMPDIR}"
        "TMPDIR=${AWG_GOTMPDIR}"
        "GOCACHE=${AWG_GOCACHE}"
        "GOPATH=${AWG_GOPATH}"
        "GOWORK=${AWG_GO_WORK}"
        "GOPROXY=off"
        "GOSUMDB=off"
        "GOFLAGS=-buildvcs=false"
        "${AWG_GO_BIN}" build -buildmode=c-shared -trimpath
        "-ldflags=-extld=${AWG_CGO_CXX} -extldflags '${AWG_EXTLDFLAGS}'"
        -o "$<TARGET_FILE:awgcore>" .
    WORKING_DIRECTORY "${AWG_GO_DIR}"
    COMMENT "Linking single libawgcore.so via GOOS=android c-shared (${AWG_GOARCH})"
    VERBATIM
)
