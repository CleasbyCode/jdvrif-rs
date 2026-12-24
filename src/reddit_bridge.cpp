#include "reddit_steg.h"
#include "carrier_common.h"
#include "signal_utils.h"

#include <cstdlib>
#include <cstring>
#include <exception>
#include <new>
#include <span>
#include <stdexcept>
#include <utility>

extern "C" int jdvrif_rs_pending_signal() noexcept;
extern "C" void jdvrif_rs_note_lock_failure(int error_number) noexcept;

int pendingSignalCancellation() noexcept {
    return jdvrif_rs_pending_signal();
}

void throwIfSignalCancellationRequested() {
    if (const int signal_number = pendingSignalCancellation(); signal_number != 0) {
        throw SignalCancellation(signal_number);
    }
}

extern "C" void jdvrif_rs_enable_secret_memory_lock_reporting() noexcept;

namespace {

void forwardLockFailureToRust(int error_number) noexcept {
    jdvrif_rs_note_lock_failure(error_number);
}

// Locks and zeroes a key copy the bridge made, on every exit path (the Rust
// build's common.h has no WipePodGuard).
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

struct PreparedHandle {
    RedditPreparedCover cover;
};

void setError(
    const char* message,
    char** error_data,
    std::size_t* error_size) noexcept {

    if (error_data == nullptr || error_size == nullptr) return;
    *error_data = nullptr;
    *error_size = 0;
    if (message == nullptr) return;

    const std::size_t size = std::strlen(message);
    if (size == 0) return;
    auto* copy = static_cast<char*>(std::malloc(size));
    if (copy == nullptr) return;
    std::memcpy(copy, message, size);
    *error_data = copy;
    *error_size = size;
}

void clearError(char** error_data, std::size_t* error_size) noexcept {
    if (error_data != nullptr) *error_data = nullptr;
    if (error_size != nullptr) *error_size = 0;
}

void requireInput(const std::uint8_t* data, std::size_t size) {
    if (data == nullptr && size != 0) {
        throw std::runtime_error("Internal Error: Reddit bridge received an invalid input buffer.");
    }
}

void copyBytes(
    std::span<const Byte> input,
    std::uint8_t** output_data,
    std::size_t* output_size) {

    if (output_data == nullptr || output_size == nullptr) {
        throw std::runtime_error("Internal Error: Reddit bridge received invalid output pointers.");
    }
    *output_data = nullptr;
    *output_size = 0;
    if (input.empty()) return;

    auto* copy = static_cast<std::uint8_t*>(std::malloc(input.size()));
    if (copy == nullptr) throw std::bad_alloc();
    std::memcpy(copy, input.data(), input.size());
    *output_data = copy;
    *output_size = input.size();
}

template<typename Work>
int ffiCall(
    char** error_data,
    std::size_t* error_size,
    Work&& work) noexcept {

    clearError(error_data, error_size);
    try {
        work();
        return 1;
    } catch (const std::exception& error) {
        setError(error.what(), error_data, error_size);
    } catch (...) {
        setError("Unknown Reddit carrier error.", error_data, error_size);
    }
    return -1;
}

} // namespace

extern "C" int jdvrif_reddit_prepare(
    const std::uint8_t* input_data,
    std::size_t input_size,
    void** prepared_handle,
    std::uint32_t* width,
    std::uint32_t* height,
    std::size_t* payload_capacity,
    std::size_t* prepared_jpeg_size,
    char** error_data,
    std::size_t* error_size) noexcept {

    if (prepared_handle != nullptr) *prepared_handle = nullptr;
    return ffiCall(error_data, error_size, [&] {
        requireInput(input_data, input_size);
        if (prepared_handle == nullptr || width == nullptr || height == nullptr ||
            payload_capacity == nullptr ||
            prepared_jpeg_size == nullptr) {
            throw std::runtime_error("Internal Error: Reddit bridge received invalid preparation pointers.");
        }

        RedditPreparedCover cover = prepareRedditCover(
            std::span<const Byte>(input_data, input_size));
        auto* handle = new PreparedHandle{std::move(cover)};
        *width = handle->cover.width;
        *height = handle->cover.height;
        *payload_capacity = handle->cover.payload_capacity;
        *prepared_jpeg_size = handle->cover.jpeg.size();
        *prepared_handle = handle;
    });
}

// capsize: dimensions, theoretical C3 capacity, and tested local Q75/4:2:0
// pixel-recompression tolerance (see measureRedditCover).
extern "C" int jdvrif_reddit_measure(
    const std::uint8_t* input_data,
    std::size_t input_size,
    std::uint32_t* width,
    std::uint32_t* height,
    std::size_t* payload_capacity,
    std::size_t* recompression_capacity,
    char** error_data,
    std::size_t* error_size) noexcept {

    return ffiCall(error_data, error_size, [&] {
        requireInput(input_data, input_size);
        if (width == nullptr || height == nullptr || payload_capacity == nullptr ||
            recompression_capacity == nullptr) {
            throw std::runtime_error("Internal Error: Reddit bridge received invalid measurement pointers.");
        }
        const RedditPreparedCover cover = measureRedditCover(
            std::span<const Byte>(input_data, input_size));
        *width = cover.width;
        *height = cover.height;
        *payload_capacity = cover.payload_capacity;
        *recompression_capacity = cover.recompression_capacity;
    });
}

extern "C" void jdvrif_reddit_prepared_free(void* prepared_handle) noexcept {
    delete static_cast<PreparedHandle*>(prepared_handle);
}

// `carrier_key128` points at the 16-byte RQSTEG3 / JXSTEG4 key; the bridge
// copies it and wipes its copy.
extern "C" int jdvrif_reddit_embed(
    const void* prepared_handle,
    const std::uint8_t* carrier_key128,
    const std::uint8_t* payload_data,
    std::size_t payload_size,
    std::uint8_t** output_data,
    std::size_t* output_size,
    char** error_data,
    std::size_t* error_size) noexcept {

    if (output_data != nullptr) *output_data = nullptr;
    if (output_size != nullptr) *output_size = 0;
    return ffiCall(error_data, error_size, [&] {
        requireInput(payload_data, payload_size);
        if (prepared_handle == nullptr) {
            throw std::runtime_error("Internal Error: Reddit bridge received an invalid prepared cover.");
        }
        if (carrier_key128 == nullptr) {
            throw std::runtime_error("Internal Error: Reddit bridge received an invalid carrier key.");
        }
        const auto& handle = *static_cast<const PreparedHandle*>(prepared_handle);
        CarrierKey128 key{};
        WipeOnExit key_wipe{key.data(), key.size()};
        std::memcpy(key.data(), carrier_key128, key.size());
        const vBytes embedded = embedRedditPayload(
            handle.cover,
            key,
            std::span<const Byte>(payload_data, payload_size));
        copyBytes(embedded, output_data, output_size);
    });
}

// Returns the 16-byte RQSTEG3 / JXSTEG4 key, waiting for its derivation, or
// null when that failed. Called once the coefficients have been read, if at
// all; the key is copied, then the copy wiped. Never unwinds.
using AwaitCarrierKeyFromRust = const std::uint8_t* (*)(void* context) noexcept;

extern "C" int jdvrif_reddit_extract(
    const std::uint8_t* input_data,
    std::size_t input_size,
    AwaitCarrierKeyFromRust await_carrier_key,
    void* await_context,
    std::uint8_t** kdf_data,
    std::size_t* kdf_size,
    std::uint8_t** encrypted_data,
    std::size_t* encrypted_size,
    int* is_compressed,
    char** error_data,
    std::size_t* error_size) noexcept {

    if (kdf_data != nullptr) *kdf_data = nullptr;
    if (kdf_size != nullptr) *kdf_size = 0;
    if (encrypted_data != nullptr) *encrypted_data = nullptr;
    if (encrypted_size != nullptr) *encrypted_size = 0;
    if (is_compressed != nullptr) *is_compressed = 0;
    clearError(error_data, error_size);

    try {
        requireInput(input_data, input_size);
        if (kdf_data == nullptr || kdf_size == nullptr || encrypted_data == nullptr ||
            encrypted_size == nullptr || is_compressed == nullptr) {
            throw std::runtime_error("Internal Error: Reddit bridge received invalid extraction pointers.");
        }

        CarrierKey128 key{};
        WipeOnExit key_wipe{key.data(), key.size()};
        const AwaitCarrierKey await_key = [&]() -> const CarrierKey128& {
            const std::uint8_t* const derived = await_carrier_key(await_context);
            if (derived == nullptr) {
                throw std::runtime_error("KDF Error: Unable to derive carrier key.");
            }
            std::memcpy(key.data(), derived, key.size());
            return key;
        };
        const auto envelope = extractRedditEnvelope(
            std::span<const Byte>(input_data, input_size),
            await_key);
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
    } catch (const std::exception& error) {
        setError(error.what(), error_data, error_size);
    } catch (...) {
        setError("Unknown Reddit carrier error.", error_data, error_size);
    }
    return -1;
}

extern "C" void jdvrif_reddit_buffer_free(void* buffer) noexcept {
    std::free(buffer);
}

extern "C" void jdvrif_rs_enable_secret_memory_lock_reporting() noexcept {
    carrier_common::setSecretMemoryLockFailureHandler(&forwardLockFailureToRust);
}
