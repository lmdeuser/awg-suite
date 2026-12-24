#include "awg/qr_decoder.hpp"
#include "awg/codec.hpp"
#include "quirc.h"
#include <algorithm>
#include <cstddef>
#include <cstring>
#include <memory>
#include <vector>

namespace awgcore::awg {
namespace {

struct QuircDeleter {
    void operator()(struct quirc* q) const noexcept {
        if (q != nullptr) quirc_destroy(q);
    }
};

Result<std::string> decode_quirc_buf(struct quirc* q, int width, int height) {
    quirc_end(q);
    const int count = quirc_count(q);
    if (count <= 0) return Result<std::string>::failure("No QR code found in image");
    (void)width;
    (void)height;

    auto code = std::make_unique<struct quirc_code>();
    auto data = std::make_unique<struct quirc_data>();
    std::string last_err = "Failed to decode QR code";

    for (int i = 0; i < count; ++i) {
        std::memset(code.get(), 0, sizeof(*code));
        std::memset(data.get(), 0, sizeof(*data));
        quirc_extract(q, i, code.get());
        quirc_decode_error_t err = quirc_decode(code.get(), data.get());
        if (err == QUIRC_ERROR_DATA_ECC) {
            quirc_flip(code.get());
            err = quirc_decode(code.get(), data.get());
        }
        if (err != QUIRC_SUCCESS) {
            last_err = quirc_strerror(err);
            continue;
        }
        if (data->payload_len <= 0 || data->payload_len > QUIRC_MAX_PAYLOAD) {
            last_err = "QR payload length out of range";
            continue;
        }
        std::string text(reinterpret_cast<const char*>(data->payload), static_cast<std::size_t>(data->payload_len));
        if (!is_valid_utf8(text)) {
            last_err = "QR payload is not valid UTF-8";
            continue;
        }
        return Result<std::string>::success(std::move(text));
    }
    return Result<std::string>::failure(std::move(last_err));
}

bool valid_dims(int width, int height, std::size_t bpp, std::size_t total_bytes) noexcept {
    if (width <= 0 || height <= 0 || width > kMaxQrImageDim || height > kMaxQrImageDim) return false;
    const std::size_t pixels = static_cast<std::size_t>(width) * static_cast<std::size_t>(height);
    return pixels <= (total_bytes / bpp) && pixels * bpp == total_bytes;
}

}  // namespace

Result<std::string> decode_qr_luma(std::span<const std::uint8_t> gray, int width, int height) {
    if (!valid_dims(width, height, 1U, gray.size())) {
        return Result<std::string>::failure("Invalid QR grayscale buffer dimensions");
    }
    std::unique_ptr<struct quirc, QuircDeleter> q(quirc_new());
    if (!q || quirc_resize(q.get(), width, height) < 0) {
        return Result<std::string>::failure("quirc allocation failed");
    }
    int qw = 0, qh = 0;
    std::uint8_t* dst = quirc_begin(q.get(), &qw, &qh);
    if (!dst || qw != width || qh != height) {
        return Result<std::string>::failure("quirc buffer mismatch");
    }
    std::memcpy(dst, gray.data(), gray.size());
    auto first = decode_quirc_buf(q.get(), width, height);
    if (first.ok) return first;

    dst = quirc_begin(q.get(), &qw, &qh);
    if (!dst || qw != width || qh != height) return first;
    for (std::size_t i = 0; i < gray.size(); ++i) {
        dst[i] = static_cast<std::uint8_t>(255U - gray[i]);
    }
    auto inverted = decode_quirc_buf(q.get(), width, height);
    return inverted.ok ? inverted : first;
}

Result<std::string> decode_qr_rgba(std::span<const std::uint8_t> rgba, int width, int height) {
    if (!valid_dims(width, height, 4U, rgba.size())) {
        return Result<std::string>::failure("Invalid QR RGBA buffer dimensions");
    }
    const std::size_t pixels = static_cast<std::size_t>(width) * static_cast<std::size_t>(height);
    std::vector<std::uint8_t> luma(pixels);
    for (std::size_t i = 0; i < pixels; ++i) {
        const std::uint32_t r = rgba[i * 4U + 0U];
        const std::uint32_t g = rgba[i * 4U + 1U];
        const std::uint32_t b = rgba[i * 4U + 2U];
        luma[i] = static_cast<std::uint8_t>((77U * r + 150U * g + 29U * b) >> 8U);
    }
    return decode_qr_luma(luma, width, height);
}

Result<AwgProfile> import_qr_luma(std::span<const std::uint8_t> gray, int width, int height, const ParseOptions& opts) {
    auto text = decode_qr_luma(gray, width, height);
    return text ? import_qr_payload(text.value, opts) : Result<AwgProfile>::failure(text.error);
}

Result<AwgProfile> import_qr_rgba(std::span<const std::uint8_t> rgba, int width, int height, const ParseOptions& opts) {
    auto text = decode_qr_rgba(rgba, width, height);
    return text ? import_qr_payload(text.value, opts) : Result<AwgProfile>::failure(text.error);
}

}  // namespace awgcore::awg
