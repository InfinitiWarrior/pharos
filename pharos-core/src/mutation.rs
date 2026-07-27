//! Deliberately spec-violating (and spec-compliant-but-adversarial) IE
//! transformations, for exercising IE parsers beyond their expected input
//! space.
//!
//! Where [`crate::ie::InformationElement`] always emits well-formed TLVs,
//! everything in this module is free to lie about lengths, nest structures
//! recursively, or otherwise produce byte sequences a compliant encoder
//! would never generate on its own.

use crate::ie::{InformationElement, VendorSpecific};

/// Re-encode `ie` with an explicit, arbitrary declared Length octet instead
/// of `payload.len()`. The payload bytes themselves are untouched, so a
/// `declared_len` smaller than the real payload truncates what a parser
/// will read, and a `declared_len` larger than the real payload has the
/// parser reading past the end of this element into whatever follows it.
pub fn mismatched_length(ie: &InformationElement, declared_len: u8) -> Vec<u8> {
    let payload = ie.payload();
    let mut out = Vec::with_capacity(2 + payload.len());
    out.push(ie.element_id());
    out.push(declared_len);
    out.extend_from_slice(&payload);
    out
}

/// [`mismatched_length`] pinned to the maximum representable length (0xFF),
/// regardless of the element's actual payload size.
pub fn overflow_length(ie: &InformationElement) -> Vec<u8> {
    mismatched_length(ie, 0xff)
}

/// Produce one mutated TLV per declared-length value in `range`, all
/// sharing the same underlying payload. Mirrors the `length_walk` campaign
/// mutation: a sweep from a valid length to a maximal/overflowing one.
pub fn length_walk(
    ie: &InformationElement,
    range: std::ops::RangeInclusive<u8>,
) -> Vec<Vec<u8>> {
    range.map(|len| mismatched_length(ie, len)).collect()
}

/// Insert a `0x00` byte before each offset in `positions` (offsets are
/// interpreted against the *original* `payload`, left to right; each
/// insertion shifts subsequent output but not the input offsets). Offsets
/// beyond the end of `payload` append a trailing null.
pub fn insert_null_bytes(payload: &[u8], positions: &[usize]) -> Vec<u8> {
    let mut sorted_positions: Vec<usize> = positions.to_vec();
    sorted_positions.sort_unstable();

    let mut out = Vec::with_capacity(payload.len() + positions.len());
    let mut cursor = 0usize;
    for &pos in &sorted_positions {
        let clamped = pos.min(payload.len());
        out.extend_from_slice(&payload[cursor..clamped]);
        out.push(0x00);
        cursor = clamped;
    }
    out.extend_from_slice(&payload[cursor..]);
    out
}

/// Build a Vendor-Specific IE whose payload recursively contains another
/// fully-serialized Vendor-Specific IE, `depth` layers deep in total, with
/// `seed` at the innermost core (`depth == 0` is treated as `1`, since the
/// return value must itself be one valid IE layer). IEs have no native
/// nesting; this construct exists purely to probe parsers that recurse into
/// vendor payloads (e.g. WPS/P2P sub-element walkers) without a depth limit.
pub fn recursive_nest(oui: [u8; 3], vendor_type: u8, seed: &[u8], depth: usize) -> InformationElement {
    let layers = depth.max(1);
    let mut data = seed.to_vec();
    for i in 0..layers {
        let vs = VendorSpecific { oui, vendor_type, data };
        if i == layers - 1 {
            return InformationElement::VendorSpecific(vs);
        }
        data = InformationElement::VendorSpecific(vs).serialize();
    }
    unreachable!("layers is always >= 1")
}

/// Concatenate the serialized forms of two elements that make contradictory
/// claims (typically same element ID, different content -- e.g. two SSID
/// IEs, or two DS Parameter Set IEs naming different channels). Each
/// element on its own is well-formed; the contradiction is that a compliant
/// frame should never carry both.
pub fn duplicate_contradictory(a: &InformationElement, b: &InformationElement) -> Vec<u8> {
    let mut out = a.serialize();
    out.extend_from_slice(&b.serialize());
    out
}

/// Named corruption patterns for [`malformed_vendor_blob`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VendorBlobCorruption {
    /// OUI present, but the vendor-type octet and all data are missing.
    MissingVendorType,
    /// A sub-element-style TLV inside the vendor payload claims a length
    /// longer than the bytes actually present.
    TruncatedSubelement,
    /// The vendor payload is a chain of zero-length sub-elements, which
    /// some parsers spin on if they don't check for forward progress.
    ZeroLengthSubelementLoop,
    /// Payload is nothing but the 3-octet OUI, no vendor type, no data at all.
    OuiOnly,
}

/// Build a Vendor-Specific IE (id 221) whose *internal* structure violates
/// the conventional `OUI | vendor-type | sub-elements` shape in the way
/// described by `corruption`. The outer TLV framing (element ID + length)
/// is always correct; only the vendor-defined content is malformed, since
/// that's the part real-world parsers tend to under-validate.
pub fn malformed_vendor_blob(oui: [u8; 3], corruption: VendorBlobCorruption) -> InformationElement {
    let data = match corruption {
        VendorBlobCorruption::MissingVendorType => Vec::new(),
        VendorBlobCorruption::TruncatedSubelement => {
            // sub-element: type=0x01, declared len=0x10 (16), but 2 bytes supplied
            vec![0x01, 0x10, 0xaa, 0xbb]
        }
        VendorBlobCorruption::ZeroLengthSubelementLoop => {
            vec![0x01, 0x00, 0x02, 0x00, 0x03, 0x00, 0x04, 0x00]
        }
        VendorBlobCorruption::OuiOnly => Vec::new(),
    };
    match corruption {
        VendorBlobCorruption::OuiOnly => InformationElement::Raw {
            id: crate::ie::ID_VENDOR_SPECIFIC,
            data: oui.to_vec(),
        },
        _ => InformationElement::VendorSpecific(VendorSpecific {
            oui,
            vendor_type: 0x04,
            data,
        }),
    }
}

/// Named, individually spec-compliant IE combinations that are adversarial
/// as a *set* -- contradictions or edge cases that a strict-per-element
/// validator would miss but a stateful parser might mishandle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdversarialCombo {
    /// DS Parameter Set and an HT Capabilities element implying different
    /// operating channels.
    ConflictingChannel,
    /// Capability Info's Privacy bit semantics aside, pairing an empty
    /// (zero-length) SSID with an RSN element -- "hidden but secured".
    EmptySsidWithRsn,
    /// Two Supported Rates elements (id 1) with disjoint rate sets.
    ConflictingSupportedRates,
}

/// Produce the element list for a named [`AdversarialCombo`]. Every element
/// returned is independently well-formed per [`InformationElement`]'s own
/// encoding; the adversarial property is in how they relate to each other.
pub fn adversarial_combination(kind: AdversarialCombo) -> Vec<InformationElement> {
    match kind {
        AdversarialCombo::ConflictingChannel => vec![
            InformationElement::DsParameterSet { channel: 1 },
            InformationElement::HtCapabilities(crate::ie::HtCapabilities::default()),
            // A second, contradictory DS Parameter Set naming a different channel.
            InformationElement::DsParameterSet { channel: 11 },
        ],
        AdversarialCombo::EmptySsidWithRsn => vec![
            InformationElement::Ssid(Vec::new()),
            InformationElement::Rsn(vec![
                0x01, 0x00, // version 1
                0x00, 0x0f, 0xac, 0x04, // group cipher: CCMP
                0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, // pairwise cipher count=1, CCMP
                0x01, 0x00, 0x00, 0x0f, 0xac, 0x02, // AKM count=1, PSK
                0x00, 0x00, // RSN capabilities
            ]),
        ],
        AdversarialCombo::ConflictingSupportedRates => vec![
            InformationElement::SupportedRates(vec![0x82, 0x84, 0x8b, 0x96]),
            InformationElement::SupportedRates(vec![0x0c, 0x12, 0x18, 0x24]),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ie::InformationElement;

    #[test]
    fn mismatched_length_overrides_declared_byte_only() {
        let ie = InformationElement::Ssid(b"Test".to_vec());
        let bytes = mismatched_length(&ie, 0x20);
        assert_eq!(bytes[0], 0x00); // element id unchanged
        assert_eq!(bytes[1], 0x20); // forced declared length
        assert_eq!(&bytes[2..], b"Test"); // real payload untouched
    }

    #[test]
    fn overflow_length_pins_to_0xff() {
        let ie = InformationElement::DsParameterSet { channel: 6 };
        let bytes = overflow_length(&ie);
        assert_eq!(bytes, vec![0x03, 0xff, 6]);
    }

    #[test]
    fn length_walk_covers_full_range() {
        let ie = InformationElement::Ssid(b"AB".to_vec());
        let walked = length_walk(&ie, 0..=3);
        assert_eq!(walked.len(), 4);
        for (i, bytes) in walked.iter().enumerate() {
            assert_eq!(bytes[1], i as u8);
        }
    }

    #[test]
    fn insert_null_bytes_at_positions() {
        let payload = b"ABCD";
        let out = insert_null_bytes(payload, &[0, 2]);
        assert_eq!(out, vec![0x00, b'A', b'B', 0x00, b'C', b'D']);
    }

    #[test]
    fn insert_null_bytes_past_end_appends() {
        let payload = b"AB";
        let out = insert_null_bytes(payload, &[100]);
        assert_eq!(out, vec![b'A', b'B', 0x00]);
    }

    #[test]
    fn recursive_nest_produces_correct_depth() {
        let nested = recursive_nest([0x00, 0x50, 0xf2], 0x04, b"seed", 3);
        // Unwrap 3 levels and confirm the innermost payload is the seed.
        let mut current = nested.serialize();
        for _ in 0..3 {
            let parsed = crate::ie::parse_information_elements(&current[..]).unwrap();
            assert_eq!(parsed.len(), 1);
            // strip OUI(3) + vendor_type(1) prefix to get the nested data back
            current = parsed[0].payload[4..].to_vec();
        }
        assert_eq!(current, b"seed");
    }

    #[test]
    fn duplicate_contradictory_concatenates_both() {
        let a = InformationElement::Ssid(b"Real".to_vec());
        let b = InformationElement::Ssid(b"Fake".to_vec());
        let bytes = duplicate_contradictory(&a, &b);
        assert_eq!(bytes, vec![
            0x00, 0x04, b'R', b'e', b'a', b'l',
            0x00, 0x04, b'F', b'a', b'k', b'e',
        ]);
    }

    #[test]
    fn malformed_vendor_blob_missing_vendor_type_has_no_payload_bytes() {
        let ie = malformed_vendor_blob([0x00, 0x50, 0xf2], VendorBlobCorruption::MissingVendorType);
        if let InformationElement::VendorSpecific(vs) = ie {
            assert!(vs.data.is_empty());
        } else {
            panic!("expected VendorSpecific variant");
        }
    }

    #[test]
    fn malformed_vendor_blob_oui_only_has_three_byte_payload() {
        let ie = malformed_vendor_blob([0x00, 0x50, 0xf2], VendorBlobCorruption::OuiOnly);
        assert_eq!(ie.payload(), vec![0x00, 0x50, 0xf2]);
    }

    #[test]
    fn adversarial_combination_conflicting_channel_has_two_ds_params() {
        let elements = adversarial_combination(AdversarialCombo::ConflictingChannel);
        let ds_count = elements
            .iter()
            .filter(|e| e.element_id() == crate::ie::ID_DS_PARAMETER_SET)
            .count();
        assert_eq!(ds_count, 2);
    }

    #[test]
    fn adversarial_combination_empty_ssid_with_rsn() {
        let elements = adversarial_combination(AdversarialCombo::EmptySsidWithRsn);
        assert_eq!(elements[0], InformationElement::Ssid(Vec::new()));
        assert_eq!(elements[1].element_id(), crate::ie::ID_RSN);
    }
}
