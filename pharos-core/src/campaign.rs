//! TOML campaign file parsing.
//!
//! A campaign names a monitor-mode interface, a transmit interval, and an
//! ordered list of mutation stages to apply to a base beacon frame. See the
//! module-level example below for the exact shape.
//!
//! ```toml
//! [campaign]
//! name = "ie-length-overflow"
//! interface = "wlan0mon"
//! interval_ms = 100
//!
//! [[campaign.stages]]
//! description = "Walk IE length byte from valid to 0xFF"
//! ie_type = "SSID"
//! mutation = "length_walk"
//! range = [0, 255]
//!
//! [[campaign.stages]]
//! description = "Nested vendor-specific IEs"
//! ie_type = "VendorSpecific"
//! mutation = "recursive_nest"
//! depth = 10
//! ```

use std::fmt;
use std::fs;
use std::path::Path;

use serde::Deserialize;

use crate::ie::{HtCapabilities, InformationElement, VendorSpecific};
use crate::mutation;

/// The IE type a campaign stage targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum IeType {
    #[serde(rename = "SSID")]
    Ssid,
    SupportedRates,
    DsParameterSet,
    Tim,
    Country,
    Rsn,
    ExtendedSupportedRates,
    HtCapabilities,
    ExtendedCapabilities,
    VendorSpecific,
    Raw,
}

impl IeType {
    /// A representative, spec-compliant element of this type, used as the
    /// base payload a mutation stage is applied to.
    pub fn example_element(&self) -> InformationElement {
        match self {
            IeType::Ssid => InformationElement::Ssid(b"pharos".to_vec()),
            IeType::SupportedRates => InformationElement::SupportedRates(vec![0x82, 0x84, 0x8b, 0x96]),
            IeType::DsParameterSet => InformationElement::DsParameterSet { channel: 6 },
            IeType::Tim => InformationElement::Tim(crate::ie::Tim {
                dtim_count: 0,
                dtim_period: 1,
                bitmap_control: 0,
                partial_virtual_bitmap: vec![0x00],
            }),
            IeType::Country => InformationElement::Country {
                country_code: *b"US ",
                triplets: vec![crate::ie::CountryTriplet {
                    first_channel_number: 1,
                    num_channels: 11,
                    max_tx_power_dbm: 20,
                }],
            },
            IeType::Rsn => InformationElement::Rsn(vec![0x01, 0x00]),
            IeType::ExtendedSupportedRates => InformationElement::ExtendedSupportedRates(vec![0x0c, 0x12, 0x18, 0x24]),
            IeType::HtCapabilities => InformationElement::HtCapabilities(HtCapabilities::default()),
            IeType::ExtendedCapabilities => InformationElement::ExtendedCapabilities(vec![0x00, 0x00]),
            IeType::VendorSpecific => InformationElement::VendorSpecific(VendorSpecific {
                oui: [0x00, 0x50, 0xf2],
                vendor_type: 0x04,
                data: vec![0x10, 0x4a, 0x00, 0x01, 0x10],
            }),
            IeType::Raw => InformationElement::Raw { id: 0xdd, data: vec![0x00] },
        }
    }
}

/// The mutation a campaign stage applies to its target IE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MutationKind {
    LengthWalk,
    OverflowLength,
    MismatchedLength,
    InsertNullBytes,
    RecursiveNest,
    DuplicateContradictory,
    MalformedVendorBlob,
}

/// One stage of a campaign: a target IE type, a mutation to apply, and
/// whatever parameters that mutation needs.
#[derive(Debug, Clone, Deserialize)]
pub struct CampaignStage {
    pub description: String,
    pub ie_type: IeType,
    pub mutation: MutationKind,
    #[serde(default)]
    pub range: Option<(u8, u8)>,
    #[serde(default)]
    pub depth: Option<usize>,
    #[serde(default)]
    pub positions: Option<Vec<usize>>,
    #[serde(default)]
    pub declared_length: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageError(String);

impl fmt::Display for StageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "campaign stage error: {}", self.0)
    }
}

impl std::error::Error for StageError {}

impl CampaignStage {
    /// Run this stage's mutation against [`IeType::example_element`],
    /// producing one or more raw mutated byte buffers (more than one only
    /// for `length_walk`, which sweeps a range of declared lengths).
    pub fn generate(&self) -> Result<Vec<Vec<u8>>, StageError> {
        let base = self.ie_type.example_element();
        match self.mutation {
            MutationKind::LengthWalk => {
                let (start, end) = self
                    .range
                    .ok_or_else(|| StageError("length_walk requires `range = [start, end]`".into()))?;
                Ok(mutation::length_walk(&base, start..=end))
            }
            MutationKind::OverflowLength => Ok(vec![mutation::overflow_length(&base)]),
            MutationKind::MismatchedLength => {
                let len = self
                    .declared_length
                    .ok_or_else(|| StageError("mismatched_length requires `declared_length`".into()))?;
                Ok(vec![mutation::mismatched_length(&base, len)])
            }
            MutationKind::InsertNullBytes => {
                let positions = self
                    .positions
                    .clone()
                    .ok_or_else(|| StageError("insert_null_bytes requires `positions`".into()))?;
                Ok(vec![mutation::insert_null_bytes(&base.payload(), &positions)])
            }
            MutationKind::RecursiveNest => {
                let depth = self
                    .depth
                    .ok_or_else(|| StageError("recursive_nest requires `depth`".into()))?;
                let oui = match &base {
                    InformationElement::VendorSpecific(vs) => vs.oui,
                    _ => [0x00, 0x50, 0xf2],
                };
                Ok(vec![mutation::recursive_nest(oui, 0x04, b"pharos", depth).serialize()])
            }
            MutationKind::DuplicateContradictory => {
                let other = self.ie_type.example_element();
                Ok(vec![mutation::duplicate_contradictory(&base, &other)])
            }
            MutationKind::MalformedVendorBlob => {
                let oui = match &base {
                    InformationElement::VendorSpecific(vs) => vs.oui,
                    _ => [0x00, 0x50, 0xf2],
                };
                Ok(vec![mutation::malformed_vendor_blob(
                    oui,
                    mutation::VendorBlobCorruption::TruncatedSubelement,
                )
                .serialize()])
            }
        }
    }
}

/// The `[campaign]` table.
#[derive(Debug, Clone, Deserialize)]
pub struct Campaign {
    pub name: String,
    pub interface: String,
    pub interval_ms: u64,
    #[serde(default)]
    pub stages: Vec<CampaignStage>,
}

/// The top-level structure of a campaign TOML file.
#[derive(Debug, Clone, Deserialize)]
pub struct CampaignFile {
    pub campaign: Campaign,
}

#[derive(Debug)]
pub enum CampaignError {
    Io(std::io::Error),
    Toml(toml::de::Error),
}

impl fmt::Display for CampaignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CampaignError::Io(e) => write!(f, "failed to read campaign file: {e}"),
            CampaignError::Toml(e) => write!(f, "failed to parse campaign TOML: {e}"),
        }
    }
}

impl std::error::Error for CampaignError {}

impl From<std::io::Error> for CampaignError {
    fn from(e: std::io::Error) -> Self {
        CampaignError::Io(e)
    }
}

impl From<toml::de::Error> for CampaignError {
    fn from(e: toml::de::Error) -> Self {
        CampaignError::Toml(e)
    }
}

/// Parse a campaign from a TOML string.
pub fn parse_campaign_str(s: &str) -> Result<Campaign, CampaignError> {
    let file: CampaignFile = toml::from_str(s)?;
    Ok(file.campaign)
}

/// Read and parse a campaign TOML file from disk.
pub fn parse_campaign_file(path: impl AsRef<Path>) -> Result<Campaign, CampaignError> {
    let contents = fs::read_to_string(path)?;
    parse_campaign_str(&contents)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE_TOML: &str = r#"
[campaign]
name = "ie-length-overflow"
interface = "wlan0mon"
interval_ms = 100

[[campaign.stages]]
description = "Walk IE length byte from valid to 0xFF"
ie_type = "SSID"
mutation = "length_walk"
range = [0, 255]

[[campaign.stages]]
description = "Nested vendor-specific IEs"
ie_type = "VendorSpecific"
mutation = "recursive_nest"
depth = 10
"#;

    #[test]
    fn parses_top_level_campaign_fields() {
        let campaign = parse_campaign_str(EXAMPLE_TOML).unwrap();
        assert_eq!(campaign.name, "ie-length-overflow");
        assert_eq!(campaign.interface, "wlan0mon");
        assert_eq!(campaign.interval_ms, 100);
        assert_eq!(campaign.stages.len(), 2);
    }

    #[test]
    fn parses_length_walk_stage() {
        let campaign = parse_campaign_str(EXAMPLE_TOML).unwrap();
        let stage = &campaign.stages[0];
        assert_eq!(stage.description, "Walk IE length byte from valid to 0xFF");
        assert_eq!(stage.ie_type, IeType::Ssid);
        assert_eq!(stage.mutation, MutationKind::LengthWalk);
        assert_eq!(stage.range, Some((0, 255)));
    }

    #[test]
    fn parses_recursive_nest_stage() {
        let campaign = parse_campaign_str(EXAMPLE_TOML).unwrap();
        let stage = &campaign.stages[1];
        assert_eq!(stage.ie_type, IeType::VendorSpecific);
        assert_eq!(stage.mutation, MutationKind::RecursiveNest);
        assert_eq!(stage.depth, Some(10));
    }

    #[test]
    fn length_walk_stage_generates_full_range() {
        let campaign = parse_campaign_str(EXAMPLE_TOML).unwrap();
        let buffers = campaign.stages[0].generate().unwrap();
        assert_eq!(buffers.len(), 256); // inclusive 0..=255
        assert_eq!(buffers[0][1], 0);
        assert_eq!(buffers[255][1], 255);
    }

    #[test]
    fn recursive_nest_stage_generates_one_buffer() {
        let campaign = parse_campaign_str(EXAMPLE_TOML).unwrap();
        let buffers = campaign.stages[1].generate().unwrap();
        assert_eq!(buffers.len(), 1);
        assert_eq!(buffers[0][0], crate::ie::ID_VENDOR_SPECIFIC);
    }

    #[test]
    fn missing_required_param_is_an_error() {
        let stage = CampaignStage {
            description: "bad".into(),
            ie_type: IeType::Ssid,
            mutation: MutationKind::LengthWalk,
            range: None,
            depth: None,
            positions: None,
            declared_length: None,
        };
        assert!(stage.generate().is_err());
    }

    #[test]
    fn rejects_malformed_toml() {
        assert!(parse_campaign_str("not valid toml [[[").is_err());
    }

    #[test]
    fn rejects_unknown_mutation_name() {
        let bad = r#"
[campaign]
name = "x"
interface = "wlan0mon"
interval_ms = 100

[[campaign.stages]]
description = "bad"
ie_type = "SSID"
mutation = "not_a_real_mutation"
"#;
        assert!(parse_campaign_str(bad).is_err());
    }

    #[test]
    fn parse_campaign_file_reads_from_disk() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("pharos-campaign-test-{}.toml", std::process::id()));
        std::fs::write(&path, EXAMPLE_TOML).unwrap();
        let campaign = parse_campaign_file(&path).unwrap();
        assert_eq!(campaign.name, "ie-length-overflow");
        std::fs::remove_file(&path).unwrap();
    }
}
