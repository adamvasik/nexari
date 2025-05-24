use cursive::views::TextContent;
use tokio::{task::JoinHandle, time::{self, Duration}};
use tracing::*;
use std::sync::Arc;
use lib::types::Transaction;
use crate::{core::Core, ui::run_ui, util::big_mode_btc};

pub async fn update_utxos(core: Arc<Core>, shutdown: tokio::sync::watch::Receiver<()>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = time::interval(Duration::from_secs(20));
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    match core.fetch_utxos().await {
                        Ok(_) => trace!("UTXOs updated successfully"),
                        Err(e) => error!("Failed to update UTXOs: {}", e),
                    }
                }
                _ = shutdown.changed() => {
                    info!("Shutting down UTXO updater");
                    break;
                }
            }
        }
    })
}

pub async fn handle_transactions(
    rx: kanal::AsyncReceiver<Transaction>,
    core: Arc<Core>,
    shutdown: tokio::sync::watch::Receiver<()>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                result = rx.recv() => {
                    match result {
                        Ok(transaction) => {
                            if let Err(e) = core.send_transaction(transaction).await {
                                error!("Failed to send transaction: {}", e);
                            } else {
                                trace!("Transaction sent successfully");
                            }
                        }
                        Err(e) => {
                            error!("Transaction receiver error: {}", e);
                            break;
                        }
                    }
                }
                _ = shutdown.changed() => {
                    info!("Shutting down transaction handler");
                    break;
                }
            }
        }
    })
}

pub async fn ui_task(
    core: Arc<Core>,
    balance_content: TextContent,
    shutdown: tokio::sync::watch::Receiver<()>,
) -> JoinHandle<()> {
    tokio::task::spawn_blocking(move || {
        info!("Starting UI");
        let result = std::panic::catch_unwind(|| {
            run_ui(core, balance_content)
        });
        
        match result {
            Ok(Ok(_)) => info!("UI shut down successfully"),
            Ok(Err(e)) => error!("UI error: {}", e),
            Err(e) => error!("UI panicked: {:?}", e),
        }
    })
}

pub async fn update_balance(
    core: Arc<Core>,
    balance_content: TextContent,
    shutdown: tokio::sync::watch::Receiver<()>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = time::interval(Duration::from_millis(500));
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    trace!("Updating balance string");
                    if let Err(e) = balance_content.set_content(big_mode_btc(&core)) {
                        error!("Failed to update balance: {}", e);
                    }
                }
                _ = shutdown.changed() => {
                    info!("Shutting down balance updater");
                    break;
                }
            }
        }
    })
}