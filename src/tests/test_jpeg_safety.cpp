#include "jpeg_codec_common.h"
#include "reddit_steg.h"
#include "signal_utils.h"
#include "twitter_jpeg_codec.h"
#include "luminance_reference.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <csignal>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <new>
#include <span>
#include <stdexcept>
#include <string_view>
#include <sys/wait.h>
#include <unistd.h>

extern "C" {
#include <jpeglib.h>
}

namespace {
int live_codecs = 0;
int cancel_at_codec_start = 0;
volatile std::sig_atomic_t pending_signal = 0;

extern "C" void requestTestCancellation(int signal_number) {
    pending_signal = signal_number;
}

void installTestSignalHandlers() {
    std::signal(SIGINT, requestTestCancellation);
    std::signal(SIGTERM, requestTestCancellation);
}

// When set, report SIGINT as pending as soon as the active encoder's write
// position has left the buffer it started in, i.e. once the destination has
// grown its output buffer.
bool cancel_after_growth = false;
j_compress_ptr active_encoder = nullptr;
std::uintptr_t first_buffer_begin = 0;
std::uintptr_t first_buffer_end = 0;

void noteEncoderStart(j_compress_ptr codec) {
    active_encoder = codec;
    first_buffer_begin = reinterpret_cast<std::uintptr_t>(codec->dest->next_output_byte);
    first_buffer_end = first_buffer_begin + codec->dest->free_in_buffer;
}

bool outputGrew() {
    if (active_encoder == nullptr) return false;
    const auto position = reinterpret_cast<std::uintptr_t>(active_encoder->dest->next_output_byte);
    return position < first_buffer_begin || position > first_buffer_end;
}

// Allocation failure after a stop: once the progress monitor has reported a
// cancellation, every operator new throws until the child catches the result,
// so building the error message before checking for the stop would surface
// std::bad_alloc instead of the cancellation.
bool fail_allocation_on_stop = false;
bool allocations_fail = false;

void armAllocationFailureIfStopped(int signal_number) noexcept {
    if (signal_number != 0 && fail_allocation_on_stop) allocations_fail = true;
}
}

void* operator new(std::size_t size) {
    if (allocations_fail) throw std::bad_alloc();
    if (void* block = std::malloc(size == 0 ? 1 : size)) return block;
    throw std::bad_alloc();
}
void operator delete(void* block) noexcept { std::free(block); }
void operator delete(void* block, std::size_t) noexcept { std::free(block); }

namespace {
}

// Observe ownership without allocator-dependent heap-size heuristics. Raising
// SIGINT at the C codec boundary deterministically exercises cancellation
// after the entry point's ordinary C++ cancellation check.
extern "C" {
// Supply the Rust callback while testing the real C++ FFI bridge standalone.
int jdvrif_rs_pending_signal() noexcept {
    const int signal_number = cancel_after_growth && outputGrew() ? SIGINT : pending_signal;
    armAllocationFailureIfStopped(signal_number);
    return signal_number;
}

void jdvrif_rs_note_lock_failure(int) noexcept {}

int jdvrif_reddit_prepare(
    const std::uint8_t*, std::size_t, void**, std::uint32_t*, std::uint32_t*,
    std::size_t*, std::size_t*, char**, std::size_t*) noexcept;
void jdvrif_reddit_buffer_free(void*) noexcept;

void __real_jpeg_CreateDecompress(j_decompress_ptr, int, std::size_t);
void __real_jpeg_CreateCompress(j_compress_ptr, int, std::size_t);
void __real_jpeg_destroy_decompress(j_decompress_ptr);
void __real_jpeg_destroy_compress(j_compress_ptr);
jvirt_barray_ptr* __real_jpeg_read_coefficients(j_decompress_ptr);
boolean __real_jpeg_start_decompress(j_decompress_ptr);
void __real_jpeg_start_compress(j_compress_ptr, boolean);
void __real_jpeg_write_coefficients(j_compress_ptr, jvirt_barray_ptr*);

void __wrap_jpeg_CreateDecompress(j_decompress_ptr codec, int version, std::size_t size) {
    ++live_codecs;
    __real_jpeg_CreateDecompress(codec, version, size);
}
void __wrap_jpeg_CreateCompress(j_compress_ptr codec, int version, std::size_t size) {
    ++live_codecs;
    __real_jpeg_CreateCompress(codec, version, size);
}
void __wrap_jpeg_destroy_decompress(j_decompress_ptr codec) {
    --live_codecs;
    __real_jpeg_destroy_decompress(codec);
}
void __wrap_jpeg_destroy_compress(j_compress_ptr codec) {
    --live_codecs;
    if (codec == active_encoder) active_encoder = nullptr;
    __real_jpeg_destroy_compress(codec);
}
void __wrap_jpeg_start_compress(j_compress_ptr codec, boolean write_all_tables) {
    __real_jpeg_start_compress(codec, write_all_tables);
    noteEncoderStart(codec);
}
void __wrap_jpeg_write_coefficients(j_compress_ptr codec, jvirt_barray_ptr* arrays) {
    if (cancel_at_codec_start != 0) std::raise(cancel_at_codec_start);
    __real_jpeg_write_coefficients(codec, arrays);
    noteEncoderStart(codec);
}
jvirt_barray_ptr* __wrap_jpeg_read_coefficients(j_decompress_ptr codec) {
    if (cancel_at_codec_start != 0) std::raise(cancel_at_codec_start);
    return __real_jpeg_read_coefficients(codec);
}
boolean __wrap_jpeg_start_decompress(j_decompress_ptr codec) {
    if (cancel_at_codec_start != 0) std::raise(cancel_at_codec_start);
    return __real_jpeg_start_decompress(codec);
}
}

namespace {
void require(bool condition, std::string_view message) {
    if (!condition) throw std::runtime_error(std::string(message));
}

// Noise rows make the encoder outgrow its first output buffer within a few
// scanlines; flat rows would compress to almost nothing.
void fillRow(std::span<JSAMPLE> row, bool noise, std::uint32_t& seed) {
    for (JSAMPLE& sample : row) {
        seed = seed * 1664525U + 1013904223U;
        sample = noise ? static_cast<JSAMPLE>(seed >> 24) : JSAMPLE{128};
    }
}

vBytes makeProgressiveJpeg(bool grayscale = false, bool noise = false) {
    jpeg_compress_struct codec{};
    jpeg_error_mgr error{};
    codec.err = jpeg_std_error(&error);
    jpeg_create_compress(&codec);
    unsigned char* buffer = nullptr;
    unsigned long size = 0;
    jpeg_mem_dest(&codec, &buffer, &size);
    codec.image_width = 512;
    codec.image_height = 512;
    codec.input_components = grayscale ? 1 : 3;
    codec.in_color_space = grayscale ? JCS_GRAYSCALE : JCS_RGB;
    jpeg_set_defaults(&codec);
    jpeg_set_quality(&codec, 75, TRUE);
    jpeg_simple_progression(&codec);
    jpeg_start_compress(&codec, TRUE);
    std::array<JSAMPLE, 1536> row{};
    std::uint32_t seed = 1;
    while (codec.next_scanline < codec.image_height) {
        fillRow(row, noise, seed);
        JSAMPROW pointer = row.data();
        jpeg_write_scanlines(&codec, &pointer, 1);
    }
    jpeg_finish_compress(&codec);
    vBytes result(buffer, buffer + size);
    std::free(buffer);
    jpeg_destroy_compress(&codec);
    return result;
}

// A well-formed progressive JPEG with more scans than MAX_INPUT_SCANS: a DC
// pair and a pair for every AC coefficient, each coefficient in its own
// first and refinement scans. Unlike repeatLastScan's output it raises no
// libjpeg warning, so cover preparation (which refuses warnings) still
// reaches the scan limit.
vBytes makeManyScanJpeg(bool grayscale) {
    jpeg_compress_struct codec{};
    jpeg_error_mgr error{};
    codec.err = jpeg_std_error(&error);
    jpeg_create_compress(&codec);
    unsigned char* buffer = nullptr;
    unsigned long size = 0;
    jpeg_mem_dest(&codec, &buffer, &size);
    codec.image_width = 512;
    codec.image_height = 512;
    codec.input_components = grayscale ? 1 : 3;
    codec.in_color_space = grayscale ? JCS_GRAYSCALE : JCS_RGB;
    jpeg_set_defaults(&codec);
    jpeg_set_quality(&codec, 75, TRUE);
    std::vector<jpeg_scan_info> scans;
    jpeg_scan_info dc{};
    dc.comps_in_scan = codec.num_components;
    for (int component = 0; component < codec.num_components; ++component) {
        dc.component_index[component] = component;
    }
    dc.Al = 1;
    scans.push_back(dc);
    dc.Ah = 1;
    dc.Al = 0;
    scans.push_back(dc);
    for (int pass = 0; pass < 2; ++pass) {
        for (int component = 0; component < codec.num_components; ++component) {
            for (int coefficient = 1; coefficient < DCTSIZE2; ++coefficient) {
                jpeg_scan_info ac{};
                ac.comps_in_scan = 1;
                ac.component_index[0] = component;
                ac.Ss = coefficient;
                ac.Se = coefficient;
                ac.Ah = pass == 0 ? 0 : 1;
                ac.Al = pass == 0 ? 1 : 0;
                scans.push_back(ac);
            }
        }
    }
    codec.scan_info = scans.data();
    codec.num_scans = static_cast<int>(scans.size());
    jpeg_start_compress(&codec, TRUE);
    std::array<JSAMPLE, 1536> row{};
    std::uint32_t seed = 1;
    while (codec.next_scanline < codec.image_height) {
        fillRow(row, true, seed);
        JSAMPROW pointer = row.data();
        jpeg_write_scanlines(&codec, &pointer, 1);
    }
    jpeg_finish_compress(&codec);
    vBytes result(buffer, buffer + size);
    std::free(buffer);
    jpeg_destroy_compress(&codec);
    return result;
}

// A cover whose first scan holds only Cb and Cr, with luminance's DQT slot
// redefined (to all ones, Q100) after that scan and before Y's first: Y's
// latched table then agrees with the slot, and only the header's (Q75, the
// one its quality was judged by) differs.
vBytes makeLumaTableRedefinedBeforeLumaScan() {
    jpeg_compress_struct codec{};
    jpeg_error_mgr error{};
    codec.err = jpeg_std_error(&error);
    jpeg_create_compress(&codec);
    unsigned char* buffer = nullptr;
    unsigned long size = 0;
    jpeg_mem_dest(&codec, &buffer, &size);
    codec.image_width = 512;
    codec.image_height = 512;
    codec.input_components = 3;
    codec.in_color_space = JCS_RGB;
    jpeg_set_defaults(&codec);
    jpeg_set_quality(&codec, 75, TRUE);
    require(codec.comp_info[0].quant_tbl_no == 0 && codec.comp_info[1].quant_tbl_no == 1 &&
            codec.comp_info[2].quant_tbl_no == 1, "expected separate luma and chroma tables");
    std::vector<jpeg_scan_info> scans;
    jpeg_scan_info chroma_dc{};
    chroma_dc.comps_in_scan = 2;
    chroma_dc.component_index[0] = 1;
    chroma_dc.component_index[1] = 2;
    scans.push_back(chroma_dc);
    jpeg_scan_info luma_dc{};
    luma_dc.comps_in_scan = 1;
    scans.push_back(luma_dc);
    for (int component = 0; component < 3; ++component) {
        jpeg_scan_info ac{};
        ac.comps_in_scan = 1;
        ac.component_index[0] = component;
        ac.Ss = 1;
        ac.Se = 63;
        scans.push_back(ac);
    }
    codec.scan_info = scans.data();
    codec.num_scans = static_cast<int>(scans.size());
    jpeg_start_compress(&codec, TRUE);
    std::array<JSAMPLE, 1536> row{};
    std::uint32_t seed = 1;
    while (codec.next_scanline < codec.image_height) {
        fillRow(row, true, seed);
        JSAMPROW pointer = row.data();
        jpeg_write_scanlines(&codec, &pointer, 1);
    }
    jpeg_finish_compress(&codec);
    vBytes jpeg(buffer, buffer + size);
    std::free(buffer);
    jpeg_destroy_compress(&codec);

    // Splice the DQT in front of the second SOS (Y's DC scan). Marker bytes
    // inside entropy data are stuffed, so FF DA only starts a scan header.
    std::size_t scans_seen = 0;
    std::size_t second_scan = 0;
    for (std::size_t index = 0; index + 1 < jpeg.size(); ++index) {
        if (jpeg[index] == 0xff && jpeg[index + 1] == 0xda && ++scans_seen == 2) {
            second_scan = index;
            break;
        }
    }
    require(second_scan != 0, "bad test JPEG");
    vBytes dqt{0xff, 0xdb, 0x00, 0x43, 0x00};
    dqt.insert(dqt.end(), DCTSIZE2, Byte{1});
    jpeg.insert(jpeg.begin() + static_cast<std::ptrdiff_t>(second_scan), dqt.begin(), dqt.end());
    return jpeg;
}

vBytes repeatLastScan(std::span<const Byte> jpeg) {
    std::size_t last_scan = 0;
    for (std::size_t index = 0; index + 1 < jpeg.size(); ++index) {
        if (jpeg[index] == 0xff && jpeg[index + 1] == 0xda) last_scan = index;
    }
    require(last_scan != 0 && jpeg[jpeg.size() - 1] == 0xd9, "bad test JPEG");
    vBytes result(jpeg.begin(), jpeg.end() - 2);
    for (int repetition = 0; repetition < 600; ++repetition) {
        result.insert(result.end(), jpeg.begin() + static_cast<std::ptrdiff_t>(last_scan), jpeg.end() - 2);
    }
    result.insert(result.end(), {0xff, 0xd9});
    return result;
}

template<class Function>
void expectRejection(Function&& action, std::string_view reason) {
    bool rejected = false;
    try {
        action();
    } catch (const std::runtime_error& error) {
        rejected = std::string_view(error.what()).find(reason) != std::string_view::npos;
        if (!rejected) std::cerr << "Unexpected rejection: " << error.what() << '\n';
    }
    require(rejected, "expected JPEG rejection was absent");
    require(live_codecs == 0, "JPEG codec leaked after rejection");
}

template<class Function>
void expectCancellation(Function&& action, int signal_number = SIGINT, bool after_output_growth = false,
                        bool fail_allocation_after_stop = false) {
    const pid_t child = fork();
    require(child >= 0, "fork failed");
    if (child == 0) {
        installTestSignalHandlers();
        cancel_at_codec_start = after_output_growth ? 0 : signal_number;
        cancel_after_growth = after_output_growth;
        fail_allocation_on_stop = fail_allocation_after_stop;
        try {
            action();
        } catch (const SignalCancellation& cancellation) {
            allocations_fail = false;
            std::_Exit(cancellation.signalNumber() == signal_number && live_codecs == 0 ? 0 : 3);
        } catch (const std::bad_alloc&) {
            std::_Exit(7);
        } catch (...) {
            std::_Exit(4);
        }
        std::_Exit(5);
    }
    int status = 0;
    require(waitpid(child, &status, 0) == child, "waitpid failed");
    require(WIFEXITED(status) && WEXITSTATUS(status) == 0, "codec cancellation failed or leaked a codec");
}

// An encoder error after the output buffer has grown must release the
// current buffer exactly once. Starting a second compression mid-image is a
// libjpeg state error, raised through error_exit like any encoder failure.
void checkEncoderErrorAfterGrowth() {
    auto error = std::make_unique<jpeg_codec::ErrorManager>();
    auto state = std::make_unique<jpeg_codec::CodecState>();
    auto failed = std::make_unique<bool>(false);
    jpeg_codec::install(*error);
    if (setjmp(error->jump) != 0) {
        state->cleanup();
        *failed = true;
    } else {
        state->openDestination(*error);
        state->destination.image_width = 512;
        state->destination.image_height = 512;
        state->destination.input_components = 3;
        state->destination.in_color_space = JCS_RGB;
        jpeg_set_defaults(&state->destination);
        jpeg_start_compress(&state->destination, TRUE);
        std::array<JSAMPLE, 1536> row{};
        std::uint32_t seed = 7;
        for (int line = 0; line < 256; ++line) {
            fillRow(row, true, seed);
            JSAMPROW pointer = row.data();
            jpeg_write_scanlines(&state->destination, &pointer, 1);
        }
        require(outputGrew(), "test image did not grow the encoder's output buffer");
        jpeg_start_compress(&state->destination, TRUE);
    }
    require(*failed, "encoder state error was not reported");
    require(live_codecs == 0, "JPEG codec leaked after an encoder error");
}
}

int main() {
    try {
        namespace codec = twitter_steg_internal;
        const vBytes image = makeProgressiveJpeg();
        const vBytes grayscale = makeProgressiveJpeg(true);
        codec::PreparedChromaPlanes chroma{};
        const auto coefficients = codec::readCoefficients(image, false, &chroma);
        require(chroma.valid, "missing chroma planes");
        require(codec::decodeLuminance(image).size() == 512U * 512U, "normal progressive decode failed");
        (void)codec::prepareProgressiveSourceQuality(grayscale);
        (void)prepareRedditCover(image);
        require(live_codecs == 0, "normal JPEG processing leaked a codec");

        // A luminance table redefined before Y's first scan: the cover is
        // refused, and outside cover use the reported quality is the one
        // the coefficients were quantized by, not the header's.
        {
            namespace codec = twitter_steg_internal;
            const vBytes redefined = makeLumaTableRedefinedBeforeLumaScan();
            expectRejection([&] { (void)codec::readCoefficients(redefined, true); },
                            "redefines a quantization table");
            const auto extracted = codec::readCoefficients(redefined);
            require(extracted.luminance_quantization[0] == 1 && extracted.info.estimated_quality == 100,
                    "quality not taken from the table the coefficients use");
            require(codec::readCoefficients(image, true).info.estimated_quality == 75,
                    "an ordinary cover's quality changed");
        }

        const vBytes excessive_scans = repeatLastScan(image);
        expectRejection([&] { (void)codec::readCoefficients(excessive_scans); }, "scan");
        expectRejection([&] { (void)codec::decodeLuminance(excessive_scans); }, "scan");
        // Cover preparation refuses libjpeg warnings, which repeatLastScan's
        // output raises before its 101st scan; these covers are well formed.
        const vBytes many_scans = makeManyScanJpeg(false);
        const vBytes many_scans_grayscale = makeManyScanJpeg(true);
        expectRejection([&] { (void)codec::prepareProgressiveSourceQuality(many_scans); }, "scan");
        expectRejection([&] { (void)codec::prepareProgressiveSourceQuality(many_scans_grayscale); }, "scan");
        expectRejection([&] {
            codec::PreparedChromaPlanes planes{};
            (void)codec::readCoefficients(excessive_scans, false, &planes);
        }, "scan");
        expectRejection([&] { (void)prepareRedditCover(many_scans); }, "scan");

        // A truncated cover is refused when a carrier prepares it, as
        // tjTransform refuses it on the normalizing path, though the lenient
        // recovery reader decodes what is there.
        const vBytes truncated(image.begin(), image.end() - 600);
        (void)codec::readCoefficients(truncated);
        expectRejection([&] { (void)codec::prepareProgressiveSourceQuality(truncated); }, "Premature end");
        expectRejection([&] { (void)prepareRedditCover(truncated); }, "Premature end");

        vBytes oversize = image;
        bool found_frame = false;
        for (std::size_t index = 0; index + 8 < oversize.size(); ++index) {
            if (oversize[index] == 0xff && oversize[index + 1] == 0xc2) {
                oversize[index + 7] = 0x10;
                oversize[index + 8] = 0x01; // 4097 pixels, rejected after allocation.
                found_frame = true;
                break;
            }
        }
        require(found_frame, "test JPEG has no progressive frame");
        for (int attempt = 0; attempt < 100; ++attempt) {
            expectRejection([&] { (void)codec::inspectJpeg(oversize); }, "dimensions");
            expectRejection([&] { (void)codec::decodeLuminance(oversize); }, "dimensions");
            expectRejection([&] { (void)codec::readCoefficients(oversize); }, "dimensions");
            expectRejection([&] {
                (void)codec::writeProgressiveFromPlanesReleasing(
                    coefficients.info, {}, codec::PreparedChromaPlanes(chroma));
            }, "coefficient-count mismatch");
        }

        expectCancellation([&] { (void)codec::readCoefficients(image); });
        expectCancellation([&] { (void)codec::decodeLuminance(image); });
        expectCancellation([&] { (void)codec::prepareProgressiveSourceQuality(grayscale); });
        expectCancellation([&] {
            (void)codec::writeProgressiveFromPlanesReleasing(
                coefficients.info, std::vector<std::int16_t>(coefficients.luminance),
                codec::PreparedChromaPlanes(chroma));
        });
        expectCancellation([&] { (void)prepareRedditCover(image); });
        expectCancellation([&] { (void)codec::readCoefficients(image); }, SIGTERM);

        // Cancel each encoder after its output buffer has grown: the baseline
        // Reddit transcode, and the Twitter pixel and coefficient writers,
        // which emit everything inside jpeg_finish_compress.
        const vBytes noisy = makeProgressiveJpeg(false, true);
        const vBytes noisy_grayscale = makeProgressiveJpeg(true, true);
        codec::PreparedChromaPlanes noisy_chroma{};
        const auto noisy_coefficients = codec::readCoefficients(noisy, false, &noisy_chroma);
        require(noisy_chroma.valid, "missing noisy chroma planes");
        const auto write_noisy = [&] {
            (void)codec::writeProgressiveFromPlanesReleasing(
                noisy_coefficients.info, std::vector<std::int16_t>(noisy_coefficients.luminance),
                codec::PreparedChromaPlanes(noisy_chroma));
        };
        expectCancellation([&] { (void)prepareRedditCover(noisy); }, SIGINT, true);
        expectCancellation([&] { (void)codec::prepareProgressiveSourceQuality(noisy_grayscale); }, SIGINT, true);
        expectCancellation(write_noisy, SIGINT, true);
        // The same stops with every allocation after the stop failing.
        expectCancellation([&] { (void)codec::readCoefficients(image); }, SIGINT, false, true);
        expectCancellation([&] { (void)prepareRedditCover(noisy); }, SIGINT, true, true);
        expectCancellation(write_noisy, SIGINT, true, true);
        checkEncoderErrorAfterGrowth();

        const pid_t child = fork();
        require(child >= 0, "fork failed");
        if (child == 0) {
            installTestSignalHandlers();
            cancel_at_codec_start = SIGTERM;
            void* handle = nullptr;
            std::uint32_t width = 0, height = 0;
            std::size_t capacity = 0, size = 0, error_size = 0;
            char* error = nullptr;
            const int rc = jdvrif_reddit_prepare(
                image.data(), image.size(), &handle, &width, &height,
                &capacity, &size, &error, &error_size);
            const bool stopped = rc == -1 && handle == nullptr && error != nullptr &&
                std::string_view(error, error_size) == "Operation interrupted by signal" &&
                jdvrif_rs_pending_signal() == SIGTERM && live_codecs == 0;
            jdvrif_reddit_buffer_free(error);
            std::_Exit(stopped ? 0 : 6);
        }
        int status = 0;
        require(waitpid(child, &status, 0) == child, "waitpid failed");
        require(WIFEXITED(status) && WEXITSTATUS(status) == 0,
                "FFI failed to contain cancellation and preserve the pending signal");
        std::cout << "JPEG scan limits, cancellation, and exception cleanup tests passed\n";
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
