//! Coverage-guided mutation of whole beacon frames: libFuzzer's corpus
//! bytes drive `pharos_core::mutation`'s adversarial IE transforms (rather
//! than being parsed as an IE stream directly), and the result is fed back
//! through the panic-free parser.
//!
//! This target is the harness end meant to point at an external parser --
//! swap the final `parse_information_elements` call for an FFI call into
//! wpa_supplicant's `ieee802_11_parse_elems` (or invoke a subprocess/shared
//! library built from it) to fuzz that code path directly instead of this
//! crate's own parser.
//!
//! Run with `cargo +nightly fuzz run beacon_mutation` from `pharos-fuzz/`.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use pharos_core::ie::{parse_information_elements, InformationElement};
use pharos_core::mutation;

#[derive(Debug, Arbitrary)]
enum FuzzMutation {
    Overflow,
    Mismatched(u8),
    InsertNulls(Vec<u8>),
    RecursiveNest(u8),
}

#[derive(Debug, Arbitrary)]
struct FuzzInput {
    seed_payload: Vec<u8>,
    mutation: FuzzMutation,
}

fuzz_target!(|input: FuzzInput| {
    let base = InformationElement::Raw {
        id: 0xdd,
        data: input.seed_payload,
    };

    let mutated = match input.mutation {
        FuzzMutation::Overflow => mutation::overflow_length(&base),
        FuzzMutation::Mismatched(declared_len) => mutation::mismatched_length(&base, declared_len),
        FuzzMutation::InsertNulls(raw_positions) => {
            // Cap both the count and magnitude of insertion points so a
            // single fuzz input can't blow up allocation size.
            let positions: Vec<usize> = raw_positions
                .into_iter()
                .take(64)
                .map(|p| p as usize)
                .collect();
            mutation::insert_null_bytes(&base.payload(), &positions)
        }
        FuzzMutation::RecursiveNest(depth) => {
            // Cap depth: unbounded recursion here is a test artifact, not
            // a finding -- the interesting case is a parser that mishandles
            // *some* bounded nesting depth, not `depth == u8::MAX`.
            let depth = (depth % 32) as usize;
            mutation::recursive_nest([0x00, 0x50, 0xf2], 0x04, &base.payload(), depth).serialize()
        }
    };

    let _ = parse_information_elements(&mutated);
});
