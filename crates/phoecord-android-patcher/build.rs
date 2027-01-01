use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=assets/veilcord-vpn.dex");
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let dex_src = manifest_dir.join("assets").join("veilcord-vpn.dex");
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let dex_dst = out_dir.join("veilcord-vpn.dex");
    if dex_src.is_file() {
        let bytes = fs::read(&dex_src).expect("read assets/veilcord-vpn.dex");
        fs::write(&dex_dst, bytes).expect("write OUT_DIR/veilcord-vpn.dex");
    } else {
        fs::write(&dex_dst, []).expect("write empty OUT_DIR/veilcord-vpn.dex");
    }
}
