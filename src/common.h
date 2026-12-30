#pragma once

#include <sodium.h>

#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

using Byte = std::uint8_t;
using vBytes = std::vector<Byte>;

[[noreturn]] inline void throwError(std::string_view message) {
    throw std::runtime_error(std::string(message));
}

inline void throwIf(bool condition, std::string_view message) {
    if (condition) throwError(message);
}

inline constexpr std::size_t REDDIT_UPLOAD_SIZE_LIMIT = 20uz * 1024 * 1024;
inline constexpr std::size_t TWITTER_UPLOAD_SIZE_LIMIT = 5uz * 1024 * 1024;

struct CoverImageLimits {
    std::uint32_t max_dimension;
    std::uint64_t max_pixels;
};

inline constexpr CoverImageLimits DEFAULT_COVER_IMAGE_LIMITS{
    4'096,
    4'096ULL * 4'096ULL,
};
inline constexpr CoverImageLimits REDDIT_COVER_IMAGE_LIMITS{
    8'192,
    8'192ULL * 8'192ULL,
};
