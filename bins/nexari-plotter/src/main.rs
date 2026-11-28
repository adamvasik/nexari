#![forbid(unsafe_code)]
//! `nexari-plotter` — `NexPlot v1` multi-threaded plot generator and verifier.

use clap::Parser;
use nexari_poc::{NONCE_SIZE_BYTES, PlotFile, PlotId, PlotReader, verify_scoop, write_plot_file};
use std::path::PathBuf;
use std::time::Instant;
use tracing::info;

#[derive(Debug, Parser)]
#[command(
    name = "nexari-plotter",
    version,
    about = "Nexari v2 NexPlot v1 plot generator"
)]
struct Args {
    /// Target `PlotId` in 64-char hex.
    #[arg(long)]
    plot_id: PlotIdParam,
    /// Starting nonce index.
    #[arg(long, default_value_t = 0)]
    start_nonce: u64,
    /// Number of nonces to plot (`256 KiB` per nonce).
    #[arg(long)]
    nonces: u64,
    /// Output `.plot` file path.
    #[arg(long)]
    output: PathBuf,
    /// Worker threads (defaults to logical CPU count).
    #[arg(long)]
    threads: Option<usize>,
    /// Verify written scoop integrity after plotting.
    #[arg(long)]
    verify: bool,
}

#[derive(Debug, Clone)]
struct PlotIdParam(PlotId);

impl std::str::FromStr for PlotIdParam {
    type Err = nexari_primitives::HashParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self(PlotId(s.parse()?)))
    }
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let start = Instant::now();
    let hdr = write_plot_file(
        &args.output,
        args.plot_id.0,
        args.start_nonce,
        args.nonces,
        args.threads,
    )?;
    let elapsed = start.elapsed();
    let total_bytes = u128::from(args.nonces) * (NONCE_SIZE_BYTES as u128);
    #[allow(clippy::cast_precision_loss)]
    let mib_per_sec = (total_bytes as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64().max(1e-6);

    info!(
        plot_id = %hdr.plot_id.0,
        start_nonce = hdr.start_nonce,
        nonces = hdr.num_nonces,
        total_bytes,
        elapsed_ms = elapsed.as_millis(),
        throughput_mib_s = format!("{mib_per_sec:.2}"),
        output = %args.output.display(),
        "plot file generated"
    );

    if args.verify {
        let plot = PlotFile::open(&args.output)?;
        for offset in 0..hdr.num_nonces.min(4) {
            let nonce = hdr.start_nonce + offset;
            let scoop = plot.read_scoop(nonce, 0)?;
            anyhow::ensure!(
                verify_scoop(hdr.plot_id, nonce, 0, &scoop),
                "scoop verification failed for nonce {nonce}"
            );
        }
        info!("plot scoop integrity verification passed");
    }

    Ok(())
}
