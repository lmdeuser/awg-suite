add_library(awg_net STATIC src/net.cpp src/ipv6.cpp src/mss.cpp src/latency_probe.cpp src/tether.cpp src/tether_root.cpp)
awg_apply_core_flags(awg_net)
target_include_directories(awg_net PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(awg_net PUBLIC awg_ports)
