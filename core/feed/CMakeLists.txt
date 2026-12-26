add_library(awg_feed STATIC src/feed.cpp src/ru_feed.cpp src/ru_publish.cpp src/adblock_probe.cpp)
awg_apply_core_flags(awg_feed)
target_include_directories(awg_feed PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(awg_feed PUBLIC awg_ports PRIVATE awg::sodium)
