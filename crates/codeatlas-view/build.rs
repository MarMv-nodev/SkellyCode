use flate2::Compression;
use flate2::write::GzEncoder;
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
    compressed
}

fn base64_encode(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for c in input.chunks(3) {
        let n = ((c[0] as u32) << 16) | ((*c.get(1).unwrap_or(&0) as u32) << 8) | (*c.get(2).unwrap_or(&0) as u32);
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(if c.len() > 1 { T[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if c.len() > 2 { T[(n & 63) as usize] as char } else { '=' });
    }
    out
}

fn main() {
    compress_asset("assets/viewer.bundle.js", "viewer.bundle.js.gz");
    compress_asset("assets/viewer.bundle.css", "viewer.bundle.css.gz");
    let worker_gz = compress_asset("assets/elk-worker.min.js", "elk-worker.min.js.gz");
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR missing"));
    fs::write(out_dir.join("elk-worker.min.js.gz.b64"), base64_encode(&worker_gz)).expect("failed writing b64 worker");
}
