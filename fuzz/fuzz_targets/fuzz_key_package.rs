#![no_main]
use libfuzzer_sys::fuzz_target;
use mlsgit_core::mls;

fuzz_target!(|data: &[u8]| {
    let _ = mls::inspect_key_package(data);
});
