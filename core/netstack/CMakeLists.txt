add_library(awg_netstack STATIC
    src/netstack.cpp
    src/pkt_utils.cpp
    src/tun_bridge.cpp
    src/lwip_bridge.cpp
    src/tun_stream.cpp
    src/direct_nat.cpp
    src/direct_udp_icmp.cpp
    src/lwip_port/lwip_sys.c
)
awg_apply_core_flags(awg_netstack)
target_include_directories(awg_netstack
    PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include"
    PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src/lwip_port"
)
target_link_libraries(awg_netstack
    PUBLIC awg_ports
    PRIVATE awg::lwip
)
