function(awg_add_fuzzer name source corpus_dir)
    add_executable(${name} ${source})
    target_compile_features(${name} PRIVATE cxx_std_20)
    target_compile_options(${name} PRIVATE
        -fsanitize=fuzzer,address,undefined
        -fno-omit-frame-pointer
        -Wall
        -Wextra
        -Wpedantic
    )
    target_link_options(${name} PRIVATE
        -fsanitize=fuzzer,address,undefined
    )
    add_test(
        NAME ${name}
        COMMAND ${name} -runs=1 "${CMAKE_CURRENT_SOURCE_DIR}/${corpus_dir}"
    )
endfunction()

awg_add_fuzzer(fuzz_dns_wire fuzz_dns_wire.cpp corpora/dns_wire)
awg_add_fuzzer(fuzz_config_codec fuzz_config_codec.cpp corpora/config_codec)
target_link_libraries(fuzz_config_codec PRIVATE awg_awg awg_ports)
awg_add_fuzzer(fuzz_list_blob fuzz_list_blob.cpp corpora/list_blob)
awg_add_fuzzer(fuzz_gateway_json fuzz_gateway_json.cpp corpora/gateway_json)
