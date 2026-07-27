//! `pharos craft`: one-shot beacon frame builder, for inspecting exactly
//! what bytes a given SSID/mutation combination produces without
//! transmitting anything.

use clap::Args;
use pharos_core::frame::{BeaconFrameBuilder, CapabilityInfo};
use pharos_core::ie::InformationElement;
use pharos_core::mac::MacAddr;
use pharos_core::{mutation, ssid};

#[derive(Args, Debug)]
pub struct CraftArgs {
    /// BSSID to embed in the frame (colon-separated hex). Random-ish default if omitted.
    #[arg(long, default_value = "02:50:41:52:4f:53")]
    bssid: String,

    /// Literal ASCII/UTF-8 SSID. Mutually exclusive with --ssid-payload.
    #[arg(long, conflicts_with = "ssid_payload")]
    ssid: Option<String>,

    /// Use one of pharos-core's named tier 1 SSID payloads instead of a literal --ssid.
    /// Pass `list` to print the available names and exit.
    #[arg(long)]
    ssid_payload: Option<String>,

    /// Override the SSID IE's declared length byte (0-255), independent of
    /// the actual SSID payload length -- produces a deliberately
    /// length-mismatched IE.
    #[arg(long)]
    mismatched_ssid_length: Option<u8>,

    #[arg(long, default_value_t = 6)]
    channel: u8,

    #[arg(long, default_value_t = 100)]
    beacon_interval: u16,

    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Hex)]
    format: OutputFormat,
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum OutputFormat {
    Hex,
    Raw,
}

pub fn run(args: CraftArgs) -> Result<(), String> {
    if args.ssid_payload.as_deref() == Some("list") {
        for payload in ssid::all_tier1_payloads() {
            println!("{}", payload.label);
        }
        return Ok(());
    }

    let bssid: MacAddr = args
        .bssid
        .parse()
        .map_err(|e| format!("invalid --bssid: {e}"))?;

    let ssid_bytes = if let Some(name) = &args.ssid_payload {
        ssid::all_tier1_payloads()
            .into_iter()
            .find(|p| p.label == name)
            .map(|p| p.bytes)
            .ok_or_else(|| format!("unknown --ssid-payload `{name}`; pass `list` to see options"))?
    } else {
        args.ssid.clone().unwrap_or_else(|| "pharos".to_string()).into_bytes()
    };

    let ssid_ie = InformationElement::Ssid(ssid_bytes);
    let ssid_bytes_final = if let Some(declared_len) = args.mismatched_ssid_length {
        mutation::mismatched_length(&ssid_ie, declared_len)
    } else {
        ssid_ie.serialize()
    };

    let frame = BeaconFrameBuilder::new(bssid)
        .beacon_interval(args.beacon_interval)
        .capability_info(CapabilityInfo::ess_only())
        .element(InformationElement::SupportedRates(vec![0x82, 0x84, 0x8b, 0x96]))
        .element(InformationElement::DsParameterSet { channel: args.channel })
        .build();

    // Build the header+fixed fields, then splice in the (possibly
    // mismatched-length) SSID IE followed by the rest of the elements,
    // rather than going through `.element()` for the SSID.
    let mut bytes = Vec::new();
    frame.header.serialize_into(&mut bytes);
    frame.fixed.serialize_into(&mut bytes);
    bytes.extend_from_slice(&ssid_bytes_final);
    for element in &frame.elements {
        element.serialize_into(&mut bytes);
    }

    match args.format {
        OutputFormat::Hex => println!("{}", hex::encode(&bytes)),
        OutputFormat::Raw => {
            use std::io::Write;
            std::io::stdout().write_all(&bytes).map_err(|e| e.to_string())?;
        }
    }

    Ok(())
}
