use clap::Parser;
use pharos_core::campaign;
use pharos_core::mac::MacAddr;
use pharos_inject::run_campaign;

/// Raw 802.11 beacon frame injection over AF_PACKET, driven by a campaign file.
#[derive(Parser, Debug)]
#[command(name = "pharos-inject", version, about)]
struct Args {
    /// Monitor-mode interface to transmit on. Overrides the campaign file's `interface`.
    interface: Option<String>,

    /// Path to a campaign TOML file.
    #[arg(long)]
    campaign: String,

    /// BSSID to use for injected frames (colon-separated hex).
    #[arg(long)]
    bssid: Option<String>,
}

fn main() {
    env_logger::init();
    let args = Args::parse();

    let campaign = match campaign::parse_campaign_file(&args.campaign) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("failed to load campaign `{}`: {e}", args.campaign);
            std::process::exit(1);
        }
    };

    let bssid = match args.bssid.as_deref().map(str::parse::<MacAddr>) {
        Some(Ok(mac)) => mac,
        Some(Err(e)) => {
            eprintln!("invalid --bssid: {e}");
            std::process::exit(1);
        }
        None => pharos_inject::DEFAULT_BSSID,
    };

    match run_campaign(&campaign, args.interface.as_deref(), bssid) {
        Ok(sent) => println!("sent {sent} frame(s) for campaign `{}`", campaign.name),
        Err(e) => {
            eprintln!("campaign `{}` failed: {e}", campaign.name);
            std::process::exit(1);
        }
    }
}
