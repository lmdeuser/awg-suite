add_library(awg_filter STATIC src/filter.cpp src/dns_wire_reply.cpp)
awg_apply_core_flags(awg_filter)
target_include_directories(awg_filter PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(awg_filter PUBLIC awg_ports PRIVATE awg::dnsfilter)
