add_library(awg_awg STATIC src/awg.cpp src/uapi.cpp src/iface_go.cpp src/send_payload.cpp src/watchdog.cpp src/profile_tags.cpp src/profile_validate.cpp src/profile.cpp src/codec_json.cpp src/codec_uri.cpp src/codec_vpn.cpp src/codec.cpp src/qr_decoder.cpp src/phase2_codec.cpp src/phase2_sub.cpp src/phase2_xray_json.cpp src/double_vpn.cpp)
awg_apply_core_flags(awg_awg)
target_include_directories(awg_awg PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(awg_awg PUBLIC awg_ports PRIVATE awg::quirc ZLIB::ZLIB)
