#include "jpeg_codec_common.h"
#include "signal_utils.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <csetjmp>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <memory>
#include <new>
#include <span>
#include <stdexcept>
#include <vector>

namespace {

constexpr std::size_t LUT_GRID = 33;
constexpr float LUT_SCALE = static_cast<float>(LUT_GRID - 1) / 255.0f;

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

void copyBytes(
    std::span<const std::uint8_t> input,
    std::uint8_t** output_data,
    std::size_t* output_size) {

    if (output_data == nullptr || output_size == nullptr) {
        throw std::runtime_error(
            "Internal Error: Cover re-encode bridge received invalid output pointers.");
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

[[nodiscard]] std::array<std::uint8_t, 3> mapRgbLut(
    const float* rgb_lut33_flat,
    std::uint8_t r,
    std::uint8_t g,
    std::uint8_t b) noexcept {

    const float pr = static_cast<float>(r) * LUT_SCALE;
    const float pg = static_cast<float>(g) * LUT_SCALE;
    const float pb = static_cast<float>(b) * LUT_SCALE;
    const std::size_t r0 = static_cast<std::size_t>(pr);
    const std::size_t g0 = static_cast<std::size_t>(pg);
    const std::size_t b0 = static_cast<std::size_t>(pb);
    const std::size_t r1 = std::min(r0 + 1, LUT_GRID - 1);
    const std::size_t g1 = std::min(g0 + 1, LUT_GRID - 1);
    const std::size_t b1 = std::min(b0 + 1, LUT_GRID - 1);
    const float fr = pr - static_cast<float>(r0);
    const float fg = pg - static_cast<float>(g0);
    const float fb = pb - static_cast<float>(b0);

    const auto at = [rgb_lut33_flat](std::size_t ri, std::size_t gi, std::size_t bi) noexcept
        -> std::array<float, 3> {
        const std::size_t idx = ((ri * LUT_GRID + gi) * LUT_GRID + bi) * 3U;
        return {
            rgb_lut33_flat[idx],
            rgb_lut33_flat[idx + 1],
            rgb_lut33_flat[idx + 2],
        };
    };
    const auto lerp = [](const std::array<float, 3>& a, const std::array<float, 3>& bv, float t) noexcept {
        return std::array<float, 3>{
            a[0] + (bv[0] - a[0]) * t,
            a[1] + (bv[1] - a[1]) * t,
            a[2] + (bv[2] - a[2]) * t,
        };
    };

    const auto c00 = lerp(at(r0, g0, b0), at(r0, g0, b1), fb);
    const auto c01 = lerp(at(r0, g1, b0), at(r0, g1, b1), fb);
    const auto c10 = lerp(at(r1, g0, b0), at(r1, g0, b1), fb);
    const auto c11 = lerp(at(r1, g1, b0), at(r1, g1, b1), fb);
    const auto res = lerp(lerp(c00, c01, fg), lerp(c10, c11, fg), fr);
    return {
        static_cast<std::uint8_t>(std::clamp(static_cast<int>(std::lround(res[0])), 0, 255)),
        static_cast<std::uint8_t>(std::clamp(static_cast<int>(std::lround(res[1])), 0, 255)),
        static_cast<std::uint8_t>(std::clamp(static_cast<int>(std::lround(res[2])), 0, 255)),
    };
}

[[nodiscard]] std::vector<std::uint8_t> reencodeCoverWithLut(
    std::span<const std::uint8_t> input_jpeg,
    bool is_grayscale,
    bool is_progressive,
    bool enforce_quality_limit,
    int fallback_quality,
    const std::uint8_t* gray_lut256,
    const float* rgb_lut33_flat) {

    throwIfSignalCancellationRequested();
    jpeg_codec::requireMemorySource(input_jpeg);
    if (is_grayscale && gray_lut256 == nullptr) {
        throw std::runtime_error("Internal Error: Missing grayscale conversion LUT.");
    }
    if (!is_grayscale && rgb_lut33_flat == nullptr) {
        throw std::runtime_error("Internal Error: Missing RGB conversion LUT.");
    }

    struct ReencodePlan {
        bool preserve_subsampling{false};
        bool preserve_quant_tables{false};
        std::array<int, 3> h_samp{1, 1, 1};
        std::array<int, 3> v_samp{1, 1, 1};
        std::array<int, 3> q_slot{0, 1, 1};
        std::array<bool, NUM_QUANT_TBLS> has_q{};
        std::array<std::array<unsigned int, DCTSIZE2>, NUM_QUANT_TBLS> q_tables{};
    };

    const auto error = std::make_unique<jpeg_codec::ErrorManager>();
    const auto state = std::make_unique<jpeg_codec::CodecState>();
    const auto row = std::make_unique<std::vector<JSAMPLE>>();
    const auto plan = std::make_unique<ReencodePlan>();

    jpeg_codec::install(*error);
    jpeg_codec::rejectWarnings(*error);
    if (setjmp(error->jump) != 0) {
        jpeg_codec::throwAfterLongjmp(*error, *state, "Image Error: Failed converting cover ICC profile: ");
    }

    state->openSource(*error, input_jpeg);
    jpeg_read_header(&state->source, TRUE);

    const bool src_matches_target_cs = is_grayscale
        ? (state->source.num_components == 1)
        : (state->source.num_components == 3 && state->source.jpeg_color_space == JCS_YCbCr);
    if (src_matches_target_cs) {
        plan->preserve_subsampling = !is_grayscale;
        bool all_tables_ok = true;
        for (int c = 0; c < state->source.num_components; ++c) {
            const jpeg_component_info& ci = state->source.comp_info[c];
            plan->h_samp[static_cast<std::size_t>(c)] = ci.h_samp_factor;
            plan->v_samp[static_cast<std::size_t>(c)] = ci.v_samp_factor;
            const int slot = ci.quant_tbl_no;
            const JQUANT_TBL* tbl = jpeg_codec::componentQuantTable(state->source, c);
            if (tbl == nullptr || slot < 0 || slot >= NUM_QUANT_TBLS) {
                all_tables_ok = false;
                break;
            }
            plan->q_slot[static_cast<std::size_t>(c)] = slot;
            if (!plan->has_q[static_cast<std::size_t>(slot)]) {
                for (std::size_t i = 0; i < DCTSIZE2; ++i) {
                    if (tbl->quantval[i] == 0) {
                        all_tables_ok = false;
                        break;
                    }
                    plan->q_tables[static_cast<std::size_t>(slot)][i] = tbl->quantval[i];
                }
                plan->has_q[static_cast<std::size_t>(slot)] = true;
            }
            if (!all_tables_ok) break;
        }
        plan->preserve_quant_tables = all_tables_ok;
    }

    state->source.out_color_space = is_grayscale ? JCS_GRAYSCALE : JCS_RGB;
    state->source.dct_method = JDCT_ISLOW;
    jpeg_start_decompress(&state->source);

    state->openDestination(*error);
    state->destination.image_width = state->source.output_width;
    state->destination.image_height = state->source.output_height;
    state->destination.input_components = is_grayscale ? 1 : 3;
    state->destination.in_color_space = is_grayscale ? JCS_GRAYSCALE : JCS_RGB;
    jpeg_set_defaults(&state->destination);
    jpeg_set_colorspace(&state->destination, is_grayscale ? JCS_GRAYSCALE : JCS_YCbCr);

    if (!is_grayscale) {
        if (plan->preserve_subsampling) {
            for (std::size_t c = 0; c < 3; ++c) {
                state->destination.comp_info[c].h_samp_factor = plan->h_samp[c];
                state->destination.comp_info[c].v_samp_factor = plan->v_samp[c];
            }
        } else {
            for (std::size_t c = 0; c < 3; ++c) {
                state->destination.comp_info[c].h_samp_factor = 1;
                state->destination.comp_info[c].v_samp_factor = 1;
            }
        }
    }

    if (plan->preserve_quant_tables) {
        for (int slot = 0; slot < NUM_QUANT_TBLS; ++slot) {
            if (plan->has_q[static_cast<std::size_t>(slot)]) {
                jpeg_add_quant_table(
                    &state->destination,
                    slot,
                    plan->q_tables[static_cast<std::size_t>(slot)].data(),
                    100,
                    TRUE);
            }
        }
        for (int c = 0; c < state->destination.num_components; ++c) {
            state->destination.comp_info[c].quant_tbl_no = plan->q_slot[static_cast<std::size_t>(c)];
        }
    } else {
        const int target_q = std::clamp(fallback_quality, 1, enforce_quality_limit ? 97 : 100);
        jpeg_set_quality(&state->destination, target_q, TRUE);
    }

    state->destination.optimize_coding = TRUE;
    if (is_progressive) {
        jpeg_simple_progression(&state->destination);
    }

    jpeg_start_compress(&state->destination, TRUE);
    const std::size_t row_bytes =
        static_cast<std::size_t>(state->source.output_width) *
        static_cast<std::size_t>(state->source.output_components);
    row->resize(row_bytes);

    while (state->source.output_scanline < state->source.output_height) {
        throwIfSignalCancellationRequested();
        JSAMPROW scanline = row->data();
        jpeg_read_scanlines(&state->source, &scanline, 1);
        if (is_grayscale) {
            for (JSAMPLE& sample : *row) {
                sample = gray_lut256[static_cast<std::uint8_t>(sample)];
            }
        } else {
            for (std::size_t x = 0; x + 2 < row_bytes; x += 3) {
                const auto mapped = mapRgbLut(
                    rgb_lut33_flat,
                    static_cast<std::uint8_t>((*row)[x]),
                    static_cast<std::uint8_t>((*row)[x + 1]),
                    static_cast<std::uint8_t>((*row)[x + 2]));
                (*row)[x] = mapped[0];
                (*row)[x + 1] = mapped[1];
                (*row)[x + 2] = mapped[2];
            }
        }
        jpeg_write_scanlines(&state->destination, &scanline, 1);
    }

    jpeg_finish_compress(&state->destination);
    jpeg_finish_decompress(&state->source);
    return state->takeOutput();
}

} // namespace

extern "C" int jdvrif_reencode_cover_lut(
    const std::uint8_t* input_data,
    std::size_t input_size,
    int is_grayscale,
    int is_progressive,
    int enforce_quality_limit,
    int fallback_quality,
    const std::uint8_t* gray_lut256,
    const float* rgb_lut33_flat,
    std::uint8_t** output_data,
    std::size_t* output_size,
    char** error_data,
    std::size_t* error_size) noexcept {

    if (output_data != nullptr) *output_data = nullptr;
    if (output_size != nullptr) *output_size = 0;
    clearError(error_data, error_size);

    try {
        if (input_data == nullptr && input_size != 0) {
            throw std::runtime_error(
                "Internal Error: Cover re-encode bridge received an invalid input buffer.");
        }
        const std::vector<std::uint8_t> encoded = reencodeCoverWithLut(
            std::span<const std::uint8_t>(input_data, input_size),
            is_grayscale != 0,
            is_progressive != 0,
            enforce_quality_limit != 0,
            fallback_quality,
            gray_lut256,
            rgb_lut33_flat);
        copyBytes(encoded, output_data, output_size);
        return 1;
    } catch (const std::exception& error) {
        setError(error.what(), error_data, error_size);
    } catch (...) {
        setError("Image Error: Failed converting cover ICC profile.", error_data, error_size);
    }
    return -1;
}

extern "C" void jdvrif_cover_reencode_buffer_free(void* buffer) noexcept {
    std::free(buffer);
}
