fn main() {
    println!("cargo::rustc-check-cfg=cfg(kani)");
    #[cfg(target_os = "macos")]
    {
        println!("cargo:rerun-if-changed=src/macos_touchid.m");
        cc::Build::new()
            .file("src/macos_touchid.m")
            .flag("-fobjc-arc")
            .compile("mlsgit_touchid");
        println!("cargo:rustc-link-lib=framework=LocalAuthentication");
        println!("cargo:rustc-link-lib=framework=Foundation");
    }
}
