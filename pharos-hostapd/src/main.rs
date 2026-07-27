use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;
use pharos_core::ssid::all_tier1_payloads;
use pharos_hostapd::{rotate_ssids, RotationConfig};

/// Tier 1 SSID fuzzing: rotate a real hostapd AP through every crafted SSID
/// payload in `pharos-core`'s tier 1 generator, one at a time.
#[derive(Parser, Debug)]
#[command(name = "pharos-hostapd", version, about)]
struct Args {
    /// AP-capable wireless interface (does NOT need to be in monitor mode).
    interface: String,

    #[arg(long, default_value_t = 6)]
    channel: u8,

    #[arg(long, default_value = "g")]
    hw_mode: String,

    #[arg(long, default_value = "nl80211")]
    driver: String,

    #[arg(long, default_value = "hostapd")]
    hostapd_bin: String,

    /// How long to run hostapd on each SSID before rotating to the next, in ms.
    #[arg(long, default_value_t = 5000)]
    dwell_ms: u64,

    /// Where to write the generated hostapd.conf between rotations.
    #[arg(long)]
    config_out: Option<PathBuf>,
}

fn main() {
    env_logger::init();
    let args = Args::parse();

    let config_path = args
        .config_out
        .unwrap_or_else(|| std::env::temp_dir().join("pharos-hostapd.conf"));

    let cfg = RotationConfig {
        interface: args.interface,
        driver: args.driver,
        hw_mode: args.hw_mode,
        channel: args.channel,
        hostapd_bin: args.hostapd_bin,
        config_path,
        dwell: Duration::from_millis(args.dwell_ms),
    };

    let payloads = all_tier1_payloads();
    println!("rotating through {} tier 1 SSID payloads on `{}`", payloads.len(), cfg.interface);

    match rotate_ssids(&payloads, &cfg) {
        Ok(outcomes) => {
            for outcome in &outcomes {
                let marker = if outcome.is_notable() { "!!" } else { "  " };
                println!(
                    "{marker} {:<32} ({:>5} bytes) -> {:?}",
                    outcome.label, outcome.ssid_len, outcome.exit_status
                );
            }
            let notable = outcomes.iter().filter(|o| o.is_notable()).count();
            println!("{notable} of {} payload(s) caused hostapd to exit unexpectedly", outcomes.len());
        }
        Err(e) => {
            eprintln!("rotation failed: {e}");
            std::process::exit(1);
        }
    }
}
