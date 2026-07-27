mod craft;
mod fuzz;
mod hostapd;
mod inject;

use clap::{Parser, Subcommand};

/// pharos: an adversarial Wi-Fi beacon frame fuzzer for security research.
#[derive(Parser, Debug)]
#[command(name = "pharos", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Raw 802.11 frame injection over AF_PACKET (requires a monitor-mode
    /// interface and CAP_NET_RAW).
    Inject(inject::InjectArgs),
    /// Tier 1 SSID fuzzing via a real hostapd process (no monitor mode required).
    Hostapd(hostapd::HostapdArgs),
    /// List or run the pharos-fuzz libFuzzer harnesses.
    Fuzz(fuzz::FuzzArgs),
    /// One-shot beacon frame builder: dump raw bytes or a hex string for inspection.
    Craft(craft::CraftArgs),
}

fn main() {
    env_logger::init();
    let cli = Cli::parse();

    let result = match cli.command {
        Commands::Inject(args) => inject::run(args),
        Commands::Hostapd(args) => hostapd::run(args),
        Commands::Fuzz(args) => fuzz::run(args),
        Commands::Craft(args) => craft::run(args),
    };

    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
