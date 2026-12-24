#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "libawgbridge.h"

#define CONFIG_LIMIT (64 * 1024)
#define PAYLOAD_LIMIT (4 * 1024 * 1024)

static int failures = 0;

static int protect_fd(void *ctx, int fd) {
    (void)ctx;
    return fd >= 0;
}

static void check(int condition, const char *name) {
    if (!condition) {
        fprintf(stderr, "FAIL %s\n", name);
        failures++;
    }
}

static char *repeat_string(size_t length) {
    char *out = malloc(length + 1);
    if (out) {
        memset(out, 'a', length);
        out[length] = '\0';
    }
    return out;
}

static char *make_config(size_t target) {
    const char *prefix = "{\"gateway_endpoint\":\"http://127.0.0.1:9\",\"public_key_pem\":\"x\",\"s3_primary_endpoints\":[";
    const char *suffix = "],\"is_dev_environment\":true}";
    const size_t base = strlen(prefix) + strlen(suffix) + 32 * 12 + 31;
    char *out = calloc(target + 1, 1);
    if (!out || target <= base) return NULL;
    const size_t pad = (target - base + 31) / 32;
    strcat(out, prefix);
    size_t used = strlen(out);
    for (int i = 0; i < 32; i++) {
        if (i) out[used++] = ',';
        out[used++] = '"';
        memcpy(out + used, "https://a/", 10);
        used += 10;
        size_t count = i == 31 ? target - used - 1 - strlen(suffix) : pad;
        memset(out + used, 'a', count);
        used += count;
        out[used++] = '"';
    }
    strcat(out, suffix);
    return out;
}

static char *make_wrapped(size_t target, const char *prefix, const char *suffix) {
    char *out = calloc(target + 1, 1);
    if (!out || target < strlen(prefix) + strlen(suffix)) return NULL;
    strcat(out, prefix);
    memset(out + strlen(out), 'a', target - strlen(prefix) - strlen(suffix));
    strcat(out, suffix);
    return out;
}

static void *close_worker(void *opaque) {
    int64_t handle = (int64_t)(uintptr_t)opaque;
    awgbridge_gateway_close(handle);
    return NULL;
}

static void check_code(char *json, int code, const char *name) {
    char expected[32];
    snprintf(expected, sizeof(expected), "\"code\":%d", code);
    check(json && strstr(json, expected), name);
    if (!json) fprintf(stderr, "NULL result for %s\n", name);
    awgbridge_free_str(json);
}

int main(void) {
    const char *short_config = "{\"gateway_endpoint\":\"http://127.0.0.1:9\",\"public_key_pem\":\"x\",\"is_dev_environment\":true}";
    int64_t handle = awgbridge_gateway_create((char *)short_config, (void *)protect_fd, NULL);
    check(handle != 0, "valid short create");
    if (handle == 0) return 1;

    check_code(awgbridge_gateway_post(handle, "v1/services", "{}", "{}"), 3, "valid short post");
    char *state = awgbridge_gateway_export_state(handle);
    check(state && strstr(state, "\"version\":1"), "valid short export state");
    check(awgbridge_gateway_import_state(handle, state) == 0, "valid short import state");
    awgbridge_free_str(state);

    char *config = make_config(CONFIG_LIMIT);
    check(config && strlen(config) == CONFIG_LIMIT, "exact config fixture length");
    int64_t bounded = awgbridge_gateway_create(config, (void *)protect_fd, NULL);
    check(bounded != 0, "exact config boundary accepted");
    awgbridge_gateway_close(bounded);
    free(config);
    config = make_config(CONFIG_LIMIT + 1);
    check(awgbridge_gateway_create(config, (void *)protect_fd, NULL) == 0, "oversized config rejected");
    free(config);

    char *endpoint = repeat_string(4096);
    check_code(awgbridge_gateway_post(handle, endpoint, "{}", "{}"), 3, "exact endpoint boundary accepted");
    endpoint[4095] = '\0';
    char *oversized = repeat_string(4097);
    check_code(awgbridge_gateway_post(handle, oversized, "{}", "{}"), 2, "oversized endpoint rejected");
    free(endpoint);
    free(oversized);

    char *payload = repeat_string(PAYLOAD_LIMIT);
    check_code(awgbridge_gateway_post(handle, "v1/services", payload, "{}"), 3, "exact payload boundary accepted");
    oversized = repeat_string(PAYLOAD_LIMIT + 1);
    check_code(awgbridge_gateway_post(handle, "v1/services", oversized, "{}"), 2, "oversized payload rejected");
    free(payload);
    free(oversized);

    char *options = make_wrapped(CONFIG_LIMIT, "{\"service_type\":\"", "\",\"user_country_code\":\"ru\"}");
    check(options && strlen(options) == CONFIG_LIMIT, "exact options fixture length");
    check_code(awgbridge_gateway_post(handle, "v1/services", "{}", options), 3, "exact options boundary accepted");
    free(options);
    options = make_wrapped(CONFIG_LIMIT + 1, "{\"service_type\":\"", "\",\"user_country_code\":\"ru\"}");
    check_code(awgbridge_gateway_post(handle, "v1/services", "{}", options), 2, "oversized options rejected");
    free(options);

    state = make_wrapped(PAYLOAD_LIMIT, "{\"version\":1,\"working_proxy\":\"", "\"}");
    check(state && strlen(state) == PAYLOAD_LIMIT, "exact state fixture length");
    check(awgbridge_gateway_import_state(handle, state) == 0, "exact state boundary accepted");
    free(state);
    state = make_wrapped(PAYLOAD_LIMIT + 1, "{\"version\":1,\"working_proxy\":\"", "\"}");
    check(awgbridge_gateway_import_state(handle, state) == 2, "oversized state rejected");
    free(state);

    int64_t concurrent = awgbridge_gateway_create((char *)short_config, (void *)protect_fd, NULL);
    check(concurrent != 0, "concurrent close fixture");
    pthread_t first, second;
    check(pthread_create(&first, NULL, close_worker, (void *)(uintptr_t)concurrent) == 0, "start first close");
    check(pthread_create(&second, NULL, close_worker, (void *)(uintptr_t)concurrent) == 0, "start second close");
    pthread_join(first, NULL);
    pthread_join(second, NULL);
    check_code(awgbridge_gateway_post(concurrent, "v1/services", "{}", "{}"), 2, "simultaneous closes are idempotent");

    awgbridge_gateway_close(handle);
    check_code(awgbridge_gateway_post(handle, "v1/services", "{}", "{}"), 2, "closed handle rejected");
    puts(failures ? "C ABI TESTS FAILED" : "C ABI TESTS PASS");
    return failures ? 1 : 0;
}
