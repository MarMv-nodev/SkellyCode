use flate2::Compression;
use flate2::write::GzEncoder;
use sha2::{Digest, Sha256};
use std::env;
use std::fs;
use std::io::Write;
use std::path::PathBuf;

fn compress_asset(src_rel: &str, out_name: &str) -> Vec<u8> {
    println!("cargo:rerun-if-changed={src_rel}");
    let raw = fs::read(src_rel).unwrap_or_else(|e| panic!("failed to read {src_rel}: {e}"));
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(&raw).expect("gzip write failed");
    let compressed = encoder.finish().expect("gzip finish failed");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR missing"));
    fs::write(out_dir.join(out_name), &compressed).expect("failed writing compressed asset");
    raw
}

fn base64_encode(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for c in input.chunks(3) {
        let n = ((c[0] as u32) << 16)
            | ((*c.get(1).unwrap_or(&0) as u32) << 8)
            | (*c.get(2).unwrap_or(&0) as u32);
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(if c.len() > 1 { T[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if c.len() > 2 { T[(n & 63) as usize] as char } else { '=' });
    }
    out
}

fn main() {
    let js_raw = compress_asset("assets/viewer.bundle.js", "viewer.bundle.js.gz");
    let css_raw = compress_asset("assets/viewer.bundle.css", "viewer.bundle.css.gz");
    let _ = compress_asset("assets/elk-worker.min.js", "elk-worker.min.js.gz");

    // Compile-time HTML/script breakout invariant checks.
    let js_low = String::from_utf8_lossy(&js_raw).to_ascii_lowercase();
    assert!(!js_low.contains("</script"), "viewer.bundle.js must not contain </script");
    let css_low = String::from_utf8_lossy(&css_raw).to_ascii_lowercase();
    assert!(!css_low.contains("</style"), "viewer.bundle.css must not contain </style");

    let digest = Sha256::digest(&js_raw);
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR missing"));
    fs::write(out_dir.join("viewer.bundle.js.sha256"), base64_encode(&digest))
        .expect("failed writing viewer.bundle.js.sha256");
}
