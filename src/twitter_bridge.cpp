#include "twitter_steg.h"
#include "carrier_common.h"

#include <cstdlib>
#include <cstring>
#include <exception>
#include <new>
#include <span>
#include <stdexcept>
#include <utility>

namespace {

struct WipeOnExit {
    void* data;
    std::size_t size;
    WipeOnExit(void* d, std::size_t n) noexcept : data(d), size(n) {
        carrier_common::lockSecretMemory(data, size);
    }
    WipeOnExit(const WipeOnExit&) = delete;
    WipeOnExit& operator=(const WipeOnExit&) = delete;
    ~WipeOnExit() { sodium_memzero(data, size); }
};

struct PreparedHandle { TwitterPreparedCover cover; };

void clearError(char** data, std::size_t* size) noexcept {
    if (data) *data = nullptr;
    if (size) *size = 0;
}

void setError(const char* msg, char** data, std::size_t* size) noexcept {
    clearError(data, size);
    if (!data || !size || !msg) return;
    const std::size_t n = std::strlen(msg);
    if (n == 0) return;
    if (auto* copy = static_cast<char*>(std::malloc(n))) {
        std::memcpy(copy, msg, n);
        *data = copy;
        *size = n;
    }
}

void requireInput(const std::uint8_t* data, std::size_t size) {
    if (data == nullptr && size != 0) {
        throw std::runtime_error("Internal Error: X-Twitter bridge received an invalid input buffer.");
    }
}

void copyBytes(std::span<const Byte> in, std::uint8_t** out_data, std::size_t* out_size) {
    if (!out_data || !out_size) {
        throw std::runtime_error("Internal Error: X-Twitter bridge received invalid output pointers.");
    }
    *out_data = nullptr;
    *out_size = 0;
    if (in.empty()) return;
    auto* copy = static_cast<std::uint8_t*>(std::malloc(in.size()));
    if (!copy) throw std::bad_alloc();
    std::memcpy(copy, in.data(), in.size());
    *out_data = copy;
    *out_size = in.size();
}

template <typename Work>
int ffiCall(char** err_data, std::size_t* err_size, Work&& work) noexcept {
    clearError(err_data, err_size);
    try {
        work();
        return 1;
    } catch (const std::exception& e) {
        setError(e.what(), err_data, err_size);
    } catch (...) {
        setError("Unknown X-Twitter carrier error.", err_data, err_size);
    }
    return -1;
}

} // namespace

extern "C" int jdvrif_twitter_inspect(
    const std::uint8_t* input_data, std::size_t input_size,
    char** error_data, std::size_t* error_size) noexcept {
    return ffiCall(error_data, error_size, [&] {
        requireInput(input_data, input_size);
        inspectTwitterCover(std::span<const Byte>(input_data, input_size));
    });
}

extern "C" int jdvrif_twitter_prepare(
    const std::uint8_t* input_data, std::size_t input_size, void** prepared_handle,
    std::uint32_t* width, std::uint32_t* height, int* source_quality, int* carrier_quality,
    std::size_t* payload_capacity, std::size_t* prepared_jpeg_size,
    char** error_data, std::size_t* error_size) noexcept {
    if (prepared_handle) *prepared_handle = nullptr;
    return ffiCall(error_data, error_size, [&] {
        requireInput(input_data, input_size);
        if (!prepared_handle || !width || !height || !source_quality || !carrier_quality ||
            !payload_capacity || !prepared_jpeg_size) {
            throw std::runtime_error("Internal Error: X-Twitter bridge received invalid preparation pointers.");
        }
        auto* handle = new PreparedHandle{prepareTwitterCover(std::span<const Byte>(input_data, input_size))};
        *width = handle->cover.width;
        *height = handle->cover.height;
        *source_quality = handle->cover.source_quality;
        *carrier_quality = handle->cover.carrier_quality;
        *payload_capacity = handle->cover.payload_capacity;
        *prepared_jpeg_size = handle->cover.prepared_jpeg_size;
        *prepared_handle = handle;
    });
}

extern "C" int jdvrif_twitter_measure(
    const std::uint8_t* input_data, std::size_t input_size,
    std::uint32_t* width, std::uint32_t* height, int* source_quality, int* carrier_quality,
    std::size_t* payload_capacity, char** error_data, std::size_t* error_size) noexcept {
    return ffiCall(error_data, error_size, [&] {
        requireInput(input_data, input_size);
        if (!width || !height || !source_quality || !carrier_quality || !payload_capacity) {
            throw std::runtime_error("Internal Error: X-Twitter bridge received invalid measurement pointers.");
        }
        const TwitterPreparedCover cover = measureTwitterCover(std::span<const Byte>(input_data, input_size));
        *width = cover.width;
        *height = cover.height;
        *source_quality = cover.source_quality;
        *carrier_quality = cover.carrier_quality;
        *payload_capacity = cover.payload_capacity;
    });
}

extern "C" void jdvrif_twitter_prepared_free(void* prepared_handle) noexcept {
    delete static_cast<PreparedHandle*>(prepared_handle);
}

extern "C" int jdvrif_twitter_embed(
    void* prepared_handle, const std::uint8_t* carrier_key128,
    const std::uint8_t* payload_data, std::size_t payload_size,
    std::uint8_t** output_data, std::size_t* output_size,
    char** error_data, std::size_t* error_size) noexcept {
    if (output_data) *output_data = nullptr;
    if (output_size) *output_size = 0;
    return ffiCall(error_data, error_size, [&] {
        requireInput(payload_data, payload_size);
        if (!prepared_handle) throw std::runtime_error("Internal Error: X-Twitter bridge received an invalid prepared cover.");
        if (!carrier_key128) throw std::runtime_error("Internal Error: X-Twitter bridge received an invalid carrier key.");
        CarrierKey128 key{};
        WipeOnExit key_wipe{key.data(), key.size()};
        std::memcpy(key.data(), carrier_key128, key.size());
        const vBytes embedded = embedTwitterPayload(
            std::move(static_cast<PreparedHandle*>(prepared_handle)->cover),
            key, std::span<const Byte>(payload_data, payload_size));
        copyBytes(embedded, output_data, output_size);
    });
}

using AwaitCarrierKeyFromRust = const std::uint8_t* (*)(void* context) noexcept;

extern "C" int jdvrif_twitter_extract(
    const std::uint8_t* input_data, std::size_t input_size,
    AwaitCarrierKeyFromRust await_carrier_key, void* await_context,
    std::uint8_t** kdf_data, std::size_t* kdf_size,
    std::uint8_t** encrypted_data, std::size_t* encrypted_size,
    int* is_compressed, char** error_data, std::size_t* error_size) noexcept {
    if (kdf_data) *kdf_data = nullptr;
    if (kdf_size) *kdf_size = 0;
    if (encrypted_data) *encrypted_data = nullptr;
    if (encrypted_size) *encrypted_size = 0;
    if (is_compressed) *is_compressed = 0;
    clearError(error_data, error_size);

    try {
        requireInput(input_data, input_size);
        if (!kdf_data || !kdf_size || !encrypted_data || !encrypted_size || !is_compressed) {
            throw std::runtime_error("Internal Error: X-Twitter bridge received invalid extraction pointers.");
        }
        CarrierKey128 key{};
        WipeOnExit key_wipe{key.data(), key.size()};
        const auto envelope = extractTwitterEnvelope(
            std::span<const Byte>(input_data, input_size),
            AwaitCarrierKey([&]() -> const CarrierKey128& {
                const std::uint8_t* derived = await_carrier_key(await_context);
                if (!derived) throw std::runtime_error("KDF Error: Unable to derive carrier key.");
                std::memcpy(key.data(), derived, key.size());
                return key;
            }));
        if (!envelope) return 0;

        copyBytes(envelope->kdf_metadata, kdf_data, kdf_size);
        try {
            copyBytes(envelope->encrypted_data, encrypted_data, encrypted_size);
        } catch (...) {
            std::free(*kdf_data);
            *kdf_data = nullptr;
            *kdf_size = 0;
            throw;
        }
        *is_compressed = envelope->is_compressed ? 1 : 0;
        return 1;
    } catch (const std::exception& e) {
        setError(e.what(), error_data, error_size);
    } catch (...) {
        setError("Unknown X-Twitter carrier error.", error_data, error_size);
    }
    return -1;
}

extern "C" void jdvrif_twitter_buffer_free(void* buffer) noexcept { std::free(buffer); }
