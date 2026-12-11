fn main() {
    // A command-line tool has no app bundle to carry its Bluetooth usage
    // description, so macOS reads it from the binary.
    println!("cargo::rerun-if-changed=resources/macos-rnsd-Info.plist");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        let plist = std::path::Path::new(
            &std::env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"),
        )
        .join("resources/macos-rnsd-Info.plist");
        for argument in ["-sectcreate", "__TEXT", "__info_plist"] {
            println!("cargo::rustc-link-arg-bin=rnsd-rs=-Wl,{argument}");
        }
        println!("cargo::rustc-link-arg-bin=rnsd-rs=-Wl,{}", plist.display());
    }
}
