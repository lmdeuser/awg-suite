find_program(T29_PYTHON python3 REQUIRED)
set(t29_dir "${CMAKE_CURRENT_LIST_DIR}")
file(GLOB t29_inputs CONFIGURE_DEPENDS "${t29_dir}/vectors/*.json")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${t29_dir}/embed_t29.py" "${CMAKE_SOURCE_DIR}/tools/vectors.py"
    "${CMAKE_SOURCE_DIR}/tools/sync_check.py" "${CMAKE_SOURCE_DIR}/sync.lock.json" ${t29_inputs})
execute_process(COMMAND "${T29_PYTHON}" -B "${t29_dir}/embed_t29.py"
    OUTPUT_FILE "${CMAKE_CURRENT_BINARY_DIR}/t29.inc" COMMAND_ERROR_IS_FATAL ANY)
target_include_directories(${t29_target} PRIVATE "${CMAKE_CURRENT_BINARY_DIR}" "${t29_dir}")
target_sources(${t29_target} PRIVATE "${t29_dir}/t29.cpp")
target_link_libraries(${t29_target} PRIVATE awg_policy)
