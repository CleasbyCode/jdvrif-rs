fn main() {
    println!("cargo:rerun-if-changed=src/secret_memory.h");
    println!("cargo:rerun-if-changed=src/common.h");
    println!("cargo:rerun-if-changed=src/encryption_internal.h");
    println!("cargo:rerun-if-changed=src/signal_utils.h");
    println!("cargo:rerun-if-changed=src/jpeg_safety.h");
    println!("cargo:rerun-if-changed=src/carrier_common.h");
    println!("cargo:rerun-if-changed=src/carrier_common.cpp");
    println!("cargo:rerun-if-changed=src/carrier_parallel.h");
    println!("cargo:rerun-if-changed=src/worker_team.h");
    println!("cargo:rerun-if-changed=src/jpeg_codec_common.h");
    println!("cargo:rerun-if-changed=src/jpeg_header_info.h");
    println!("cargo:rerun-if-changed=src/reddit_steg.h");
    println!("cargo:rerun-if-changed=src/reddit_steg.cpp");
    println!("cargo:rerun-if-changed=src/reddit_bridge.cpp");
    println!("cargo:rerun-if-changed=src/twitter_jpeg_codec.h");
    println!("cargo:rerun-if-changed=src/twitter_jpeg_codec.cpp");
    println!("cargo:rerun-if-changed=src/twitter_juniward.h");
    println!("cargo:rerun-if-changed=src/twitter_juniward.cpp");
    println!("cargo:rerun-if-changed=src/twitter_stc.h");
    println!("cargo:rerun-if-changed=src/twitter_stc.cpp");
    println!("cargo:rerun-if-changed=src/twitter_steg.h");
    println!("cargo:rerun-if-changed=src/twitter_steg.cpp");
    println!("cargo:rerun-if-changed=src/twitter_bridge.cpp");
    println!("cargo:rerun-if-changed=src/cover_reencode_bridge.cpp");

    let mut build = cc::Build::new();
    build
        .cpp(true)
        .file("src/carrier_common.cpp")
        .file("src/reddit_steg.cpp")
        .file("src/reddit_bridge.cpp")
        .file("src/twitter_jpeg_codec.cpp")
        .file("src/twitter_juniward.cpp")
        .file("src/twitter_stc.cpp")
        .file("src/twitter_steg.cpp")
        .file("src/twitter_bridge.cpp")
        .file("src/cover_reencode_bridge.cpp")
        .include("src")
        .flag_if_supported("-std=c++23")
        .flag_if_supported("-Wall")
        .flag_if_supported("-Wextra")
        .flag_if_supported("-Wpedantic");

    // The carrier stages run on standard C++ threads, sized by the CPUs
    // available and OMP_NUM_THREADS / OMP_THREAD_LIMIT (carrier_parallel.h),
    // as in the native builds. JDVRIF_SERIAL_CARRIERS=ON at build time runs
    // them on the calling thread alone.
    build.flag("-pthread");

    // The same hardening the native release builds give this C++: libstdc++
    // bounds checks (an out-of-range index aborts; about 2% on the carrier
    // stages), zero-filled uninitialised locals, and the architecture's
    // control-flow protection (-fcf-protection is x86 only and an error
    // elsewhere; arm64 has PAC/BTI).
    build.define("_GLIBCXX_ASSERTIONS", None);
    build.flag_if_supported("-fno-strict-overflow");
    build.flag_if_supported("-ftrivial-auto-var-init=zero");
    match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("x86_64") => {
            build.flag_if_supported("-fcf-protection=full");
        }
        Ok("aarch64") => {
            build.flag_if_supported("-mbranch-protection=standard");
        }
        _ => {}
    }
    println!("cargo:rerun-if-env-changed=JDVRIF_SERIAL_CARRIERS");
    match std::env::var("JDVRIF_SERIAL_CARRIERS").as_deref() {
        Ok("ON") => {
            build.define("JDVRIF_SERIAL_CARRIERS", None);
        }
        Ok("OFF") | Err(_) => {}
        Ok(other) => panic!("JDVRIF_SERIAL_CARRIERS must be ON or OFF, not {other:?}"),
    }

    build.compile("jdvrif_carriers");

    println!("cargo:rustc-link-lib=jpeg");
    println!("cargo:rustc-link-arg-bins=-Wl,-z,relro,-z,now,-z,noexecstack");
}
