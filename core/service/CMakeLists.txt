add_library(awg_service STATIC src/service.cpp src/server_deployer.cpp src/peer_registry.cpp src/selfhosted_json.cpp src/filter_resolver.cpp src/policy_files.cpp)
awg_apply_core_flags(awg_service)
target_include_directories(awg_service PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(awg_service PUBLIC awg_awg awg_gateway awg_filter awg_resolver awg_policy awg_ports)
