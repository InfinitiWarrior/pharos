//! Coverage-guided fuzzing of `pharos_core::ie::parse_information_elements`
//! on raw, unstructured input: the same TLV-walking logic real IE parsers
//! (wpa_supplicant's `ieee802_11_parse_elems` and friends) implement, kept
//! panic-free here so libFuzzer can hunt purely for logic bugs (infinite
//! loops, incorrect bounds arithmetic) rather than rediscovering the same
//! "didn't bounds-check" crash every run.
//!
//! Run with `cargo +nightly fuzz run ie_parser` from `pharos-fuzz/`.

#![no_main]

use libfuzzer_sys::fuzz_target;
use pharos_core::ie::parse_information_elements;

fuzz_target!(|data: &[u8]| {
    let _ = parse_information_elements(data);
});
