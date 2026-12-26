add_library(awg_filter STATIC
    src/filter.cpp
    src/dns_wire_reply.cpp
    src/https_ca_util.cpp
    src/https_ca.cpp
    src/https_policy.cpp
    src/https_cosmetic.cpp
    src/https_http1.cpp
    src/https_proxy.cpp
    src/https_mitm_origin.cpp
    src/https_mitm_selftest.cpp)
awg_apply_core_flags(awg_filter)
target_include_directories(awg_filter PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_compile_definitions(awg_filter PRIVATE $<$<BOOL:${AWG_ENABLE_RESOLVER}>:AWG_FILTER_HAS_OPENSSL=1>)
target_link_libraries(awg_filter PUBLIC awg_ports PRIVATE awg::dnsfilter $<$<BOOL:${AWG_ENABLE_RESOLVER}>:awg::ssl awg::crypto>)
