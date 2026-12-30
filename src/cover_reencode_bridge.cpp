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

void copyBytes(std::span<const std::uint8_t> in, std::uint8_t** out_data, std::size_t* out_size) {
    if (!out_data || !out_size) {
        throw std::runtime_error("Internal Error: Cover re-encode bridge received invalid output pointers.");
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

[[nodiscard]] std::array<std::uint8_t, 3> mapRgbLut(
    const float* lut, std::uint8_t r, std::uint8_t g, std::uint8_t b) noexcept {
    const float pr = static_cast<float>(r) * LUT_SCALE;
    const float pg = static_cast<float>(g) * LUT_SCALE;
    const float pb = static_cast<float>(b) * LUT_SCALE;
    const std::size_t r0 = static_cast<std::size_t>(pr), r1 = std::min(r0 + 1, LUT_GRID - 1);
    const std::size_t g0 = static_cast<std::size_t>(pg), g1 = std::min(g0 + 1, LUT_GRID - 1);
    const std::size_t b0 = static_cast<std::size_t>(pb), b1 = std::min(b0 + 1, LUT_GRID - 1);
    const float fr = pr - static_cast<float>(r0), fg = pg - static_cast<float>(g0), fb = pb - static_cast<float>(b0);

    const auto at = [lut](std::size_t ri, std::size_t gi, std::size_t bi) noexcept -> std::array<float, 3> {
        const std::size_t i = ((ri * LUT_GRID + gi) * LUT_GRID + bi) * 3U;
        return {lut[i], lut[i + 1], lut[i + 2]};
    };
    const auto lerp = [](const std::array<float, 3>& a, const std::array<float, 3>& bv, float t) noexcept {
        return std::array<float, 3>{a[0] + (bv[0] - a[0]) * t, a[1] + (bv[1] - a[1]) * t, a[2] + (bv[2] - a[2]) * t};
    };
    const auto res = lerp(
        lerp(lerp(at(r0, g0, b0), at(r0, g0, b1), fb), lerp(at(r0, g1, b0), at(r0, g1, b1), fb), fg),
        lerp(lerp(at(r1, g0, b0), at(r1, g0, b1), fb), lerp(at(r1, g1, b0), at(r1, g1, b1), fb), fg),
        fr);
    return {
        static_cast<std::uint8_t>(std::clamp(static_cast<int>(std::lround(res[0])), 0, 255)),
        static_cast<std::uint8_t>(std::clamp(static_cast<int>(std::lround(res[1])), 0, 255)),
        static_cast<std::uint8_t>(std::clamp(static_cast<int>(std::lround(res[2])), 0, 255)),
    };
}

[[nodiscard]] std::vector<std::uint8_t> reencodeCoverWithLut(
    std::span<const std::uint8_t> input_jpeg, bool is_grayscale, bool is_progressive,
    int fallback_quality, const std::uint8_t* gray_lut256, const float* rgb_lut33_flat) {
    throwIfSignalCancellationRequested();
    jpeg_codec::requireMemorySource(input_jpeg);
    if (is_grayscale && !gray_lut256) throw std::runtime_error("Internal Error: Missing grayscale conversion LUT.");
    if (!is_grayscale && !rgb_lut33_flat) throw std::runtime_error("Internal Error: Missing RGB conversion LUT.");

    struct ReencodePlan {
        bool preserve_subsampling{false}, preserve_quant_tables{false};
        std::array<int, 3> h_samp{1, 1, 1}, v_samp{1, 1, 1}, q_slot{0, 1, 1};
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

    const bool src_matches = is_grayscale
        ? (state->source.num_components == 1)
        : (state->source.num_components == 3 && state->source.jpeg_color_space == JCS_YCbCr);
    if (src_matches) {
        plan->preserve_subsampling = !is_grayscale;
        bool ok = true;
        for (int c = 0; c < state->source.num_components && ok; ++c) {
            const auto& ci = state->source.comp_info[c];
            plan->h_samp[static_cast<std::size_t>(c)] = ci.h_samp_factor;
            plan->v_samp[static_cast<std::size_t>(c)] = ci.v_samp_factor;
            const int slot = ci.quant_tbl_no;
            const JQUANT_TBL* tbl = jpeg_codec::componentQuantTable(state->source, c);
            if (!tbl || slot < 0 || slot >= NUM_QUANT_TBLS) { ok = false; break; }
            plan->q_slot[static_cast<std::size_t>(c)] = slot;
            const auto s = static_cast<std::size_t>(slot);
            if (!plan->has_q[s]) {
                for (std::size_t i = 0; i < DCTSIZE2; ++i) {
                    if (tbl->quantval[i] == 0) { ok = false; break; }
                    plan->q_tables[s][i] = tbl->quantval[i];
                }
                plan->has_q[s] = true;
            }
        }
        plan->preserve_quant_tables = ok;
    }

    state->source.out_color_space = is_grayscale ? JCS_GRAYSCALE : JCS_RGB;
    state->source.dct_method = JDCT_ISLOW;
    jpeg_start_decompress(&state->source);

    state->openDestination(*error);
    auto& dst = state->destination;
    dst.image_width = state->source.output_width;
    dst.image_height = state->source.output_height;
    dst.input_components = is_grayscale ? 1 : 3;
    dst.in_color_space = is_grayscale ? JCS_GRAYSCALE : JCS_RGB;
    jpeg_set_defaults(&dst);
    jpeg_set_colorspace(&dst, is_grayscale ? JCS_GRAYSCALE : JCS_YCbCr);

    if (!is_grayscale) {
        for (std::size_t c = 0; c < 3; ++c) {
            dst.comp_info[c].h_samp_factor = plan->preserve_subsampling ? plan->h_samp[c] : 1;
            dst.comp_info[c].v_samp_factor = plan->preserve_subsampling ? plan->v_samp[c] : 1;
        }
    }
    if (plan->preserve_quant_tables) {
        for (int slot = 0; slot < NUM_QUANT_TBLS; ++slot) {
            if (plan->has_q[static_cast<std::size_t>(slot)]) {
                jpeg_add_quant_table(&dst, slot, plan->q_tables[static_cast<std::size_t>(slot)].data(), 100, TRUE);
            }
        }
        for (int c = 0; c < dst.num_components; ++c) {
            dst.comp_info[c].quant_tbl_no = plan->q_slot[static_cast<std::size_t>(c)];
        }
    } else {
        jpeg_set_quality(&dst, std::clamp(fallback_quality, 1, 97), TRUE);
    }

    dst.optimize_coding = TRUE;
    if (is_progressive) jpeg_simple_progression(&dst);
    jpeg_start_compress(&dst, TRUE);

    const std::size_t row_bytes =
        static_cast<std::size_t>(state->source.output_width) *
        static_cast<std::size_t>(state->source.output_components);
    row->resize(row_bytes);

    while (state->source.output_scanline < state->source.output_height) {
        throwIfSignalCancellationRequested();
        JSAMPROW scanline = row->data();
        jpeg_read_scanlines(&state->source, &scanline, 1);
        if (is_grayscale) {
            for (JSAMPLE& s : *row) s = gray_lut256[static_cast<std::uint8_t>(s)];
        } else {
            for (std::size_t x = 0; x + 2 < row_bytes; x += 3) {
                const auto m = mapRgbLut(rgb_lut33_flat, (*row)[x], (*row)[x + 1], (*row)[x + 2]);
                (*row)[x] = m[0];
                (*row)[x + 1] = m[1];
                (*row)[x + 2] = m[2];
            }
        }
        jpeg_write_scanlines(&dst, &scanline, 1);
    }

    jpeg_finish_compress(&dst);
    jpeg_finish_decompress(&state->source);
    return state->takeOutput();
}

} // namespace

extern "C" int jdvrif_reencode_cover_lut(
    const std::uint8_t* input_data, std::size_t input_size,
    int is_grayscale, int is_progressive, int fallback_quality,
    const std::uint8_t* gray_lut256, const float* rgb_lut33_flat,
    std::uint8_t** output_data, std::size_t* output_size,
    char** error_data, std::size_t* error_size) noexcept {
    if (output_data) *output_data = nullptr;
    if (output_size) *output_size = 0;
    clearError(error_data, error_size);

    try {
        if (!input_data && input_size != 0) {
            throw std::runtime_error("Internal Error: Cover re-encode bridge received an invalid input buffer.");
        }
        copyBytes(reencodeCoverWithLut(
            std::span<const std::uint8_t>(input_data, input_size),
            is_grayscale != 0, is_progressive != 0, fallback_quality,
            gray_lut256, rgb_lut33_flat), output_data, output_size);
        return 1;
    } catch (const std::exception& e) {
        setError(e.what(), error_data, error_size);
    } catch (...) {
        setError("Image Error: Failed converting cover ICC profile.", error_data, error_size);
    }
    return -1;
}

extern "C" void jdvrif_cover_reencode_buffer_free(void* buffer) noexcept { std::free(buffer); }
