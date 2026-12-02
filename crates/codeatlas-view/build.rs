use flate2::Compression;
use flate2::write::GzEncoder;
use std::env;
use std::fs;
use std::io::Write;
use std::path::PathBuf;

fn compress_asset(src_rel: &str, out_name: &str) {
    println!("cargo:rerun-if-changed={src_rel}");
    let raw = fs::read(src_rel).unwrap_or_else(|e| panic!("failed to read {src_rel}: {e}"));
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(&raw).expect("gzip write failed");
    let compressed = encoder.finish().expect("gzip finish failed");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR missing"));
    fs::write(out_dir.join(out_name), compressed).expect("failed writing compressed asset");
}

fn main() {
    compress_asset("assets/viewer.bundle.js", "viewer.bundle.js.gz");
    compress_asset("assets/viewer.bundle.css", "viewer.bundle.css.gz");
    compress_asset("assets/elk-worker.min.js", "elk-worker.min.js.gz");
}
