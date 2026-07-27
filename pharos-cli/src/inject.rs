//! `pharos inject`: thin wrapper around `pharos_inject::run_campaign`.

use clap::Args;
use pharos_core::campaign;
use pharos_core::mac::MacAddr;

#[derive(Args, Debug)]
pub struct InjectArgs {
    /// Monitor-mode interface to transmit on. Overrides the campaign file's `interface`.
    interface: Option<String>,

    /// Path to a campaign TOML file.
    #[arg(long)]
    campaign: String,

    /// BSSID to use for injected frames (colon-separated hex).
    #[arg(long)]
    bssid: Option<String>,
}

pub fn run(args: InjectArgs) -> Result<(), String> {
    let campaign = campaign::parse_campaign_file(&args.campaign)
        .map_err(|e| format!("failed to load campaign `{}`: {e}", args.campaign))?;

    let bssid = match args.bssid.as_deref().map(str::parse::<MacAddr>) {
        Some(Ok(mac)) => mac,
        Some(Err(e)) => return Err(format!("invalid --bssid: {e}")),
        None => pharos_inject::DEFAULT_BSSID,
    };

    let sent = pharos_inject::run_campaign(&campaign, args.interface.as_deref(), bssid)
        .map_err(|e| format!("campaign `{}` failed: {e}", campaign.name))?;

    println!("sent {sent} frame(s) for campaign `{}`", campaign.name);
    Ok(())
}
