/// Build script: compiles Cap'n Proto schema files into Rust source code.
/// Generated files are placed in `$OUT_DIR/<name>_capnp.rs` and included via
/// `include!` macros in the wire module.
fn main() {
    let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR not set");

    let mut compiler = capnpc::CompilerCommand::new();
    compiler
        .src_prefix("../../schemas")
        .output_path(&out_dir)
        .file("../../schemas/types.capnp")
        .file("../../schemas/proposals.capnp")
        .file("../../schemas/blocks.capnp")
        .file("../../schemas/consensus.capnp")
        .file("../../schemas/network.capnp");

    // Run the compiler; generated Rust files go to $OUT_DIR/<name>_capnp.rs.
    compiler.run().expect("capnp schema compiler failed");

    // Re-run build script if any schema changes.
    println!("cargo:rerun-if-changed=../../schemas/");
}
