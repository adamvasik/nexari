use anyhow::Result;
use std::{panic, path::PathBuf};
use tracing::*;
use tracing_appender::rolling::{RollingFileAppender, Rotation};
use tracing_subscriber::{fmt, prelude::*, EnvFilter};
use crate::core::{Config, Core, FeeConfig, FeeType, Recipient};

pub fn setup_tracing() -> Result<()> {
    let file_appender = RollingFileAppender::new(Rotation::DAILY, "logs", "wallet.log");
    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("trace"));
    
    tracing_subscriber::registry()
        .with(fmt::layer().with_writer(file_appender))
        .with(env_filter)
        .init();
    
    info!("Tracing initialized with daily rotation");
    Ok(())
}

pub fn setup_panic_hook() {
    panic::set_hook(Box::new(|panic_info| {
        let backtrace = std::backtrace::Backtrace::force_capture();
        error!(
            panic=%panic_info,
            backtrace=%backtrace,
            "Application panicked"
        );
    }));
}

pub fn generate_dummy_config(path: &PathBuf) -> Result<()> {
    let dummy_config = Config {
        my_keys: vec![],
        contacts: vec![
            Recipient {
                name: "Alice".to_string(),
                key: PathBuf::from("alice.pub.pem"),
            },
            Recipient {
                name: "Bob".to_string(),
                key: PathBuf::from("bob.pub.pem"),
            },
        ],
        default_node: "127.0.0.1:9000".to_string(),
        fee_config: FeeConfig {
            fee_type: FeeType::Percent,
            value: 0.1,
        },
    };
    
    let config_str = toml::to_string_pretty(&dummy_config)?;
    std::fs::create_dir_all(path.parent().ok_or_else(|| anyhow::anyhow!("Invalid path"))?)?;
    std::fs::write(path, config_str)?;
    info!("Dummy config generated at: {}", path.display());
    Ok(())
}

pub fn sats_to_btc(sats: u64) -> String {
    let btc = sats as f64 / 100_000_000.0;
    format!("{:.8} BTC", btc)
}

pub fn big_mode_btc(core: &Core) -> Result<String> {
    let balance = core.get_balance();
    let btc_str = sats_to_btc(balance);
    text_to_ascii_art::convert(&btc_str).map_err(|e| anyhow::anyhow!("ASCII art conversion failed: {}", e))
}