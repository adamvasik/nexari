//! This module defines background tasks for the wallet application.
//! These tasks handle operations like periodically fetching UTXOs,
//! processing outgoing transactions, updating the UI with balance information,
//! and running the main UI loop.

use cursive::views::TextContent;
use tokio::{task::JoinHandle, time::{self, Duration}};
use tracing::*;
use std::sync::Arc;
use lib::types::Transaction;
use crate::{core::Core, ui::run_ui, util::big_mode_btc};

pub async fn update_utxos(core: Arc<Core>, shutdown: tokio::sync::watch::Receiver<()>) -> JoinHandle<()> {
/// Periodically fetches UTXOs from the network.
///
/// This task runs in a loop, triggering a fetch operation at a defined interval.
///
/// # Arguments
///
/// * `core` - An `Arc` wrapped `Core` instance for accessing wallet functionalities.
///
/// # Returns
///
/// A `JoinHandle` for the spawned Tokio task.
pub async fn update_utxos(core:Arc<Core>) -> JoinHandle<()> {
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
            interval.tick().await;
            info!("Periodically fetching UTXOs");
            if let Err(e) = core.fetch_utxos().await {
                error!("Failed to update UTXOs: {}", e);
            }
        }
    })
}

pub async fn handle_transactions(
    rx: kanal::AsyncReceiver<Transaction>,
    core: Arc<Core>,
    shutdown: tokio::sync::watch::Receiver<()>,
) -> JoinHandle<()> {
/// Handles outgoing transactions received from a channel.
///
/// This task listens on a channel for new transactions and sends them to the network.
///
/// # Arguments
///
/// * `rx` - An asynchronous receiver channel for `Transaction` objects.
/// * `core` - An `Arc` wrapped `Core` instance for sending transactions.
///
/// # Returns
///
/// A `JoinHandle` for the spawned Tokio task.
pub async fn handle_transactions(rx: kanal::AsyncReceiver<Transaction>, core: Arc<Core>) -> JoinHandle<()> {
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
        while let Ok(transaction) = rx.recv().await {
            info!("Received transaction to send: {:?}", transaction.hash_hex());
            if let Err(e) = core.send_transaction(transaction).await {
                error!("Failed to send transaction: {}", e);
            }
        }
    })
}

pub async fn ui_task(
    core: Arc<Core>,
    balance_content: TextContent,
    shutdown: tokio::sync::watch::Receiver<()>,
) -> JoinHandle<()> {
/// Runs the user interface in a blocking Tokio task.
///
/// # Arguments
///
/// * `core` - An `Arc` wrapped `Core` instance, passed to the UI.
/// * `balance_content` - `TextContent` for updating the balance display in the UI.
///
/// # Returns
///
/// A `JoinHandle` for the spawned Tokio task.
pub async fn ui_task(core: Arc<Core>, balance_content:TextContent) -> JoinHandle<()> {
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
        info!("Spawning UI task");
        if let Err(e) = run_ui(core, balance_content) {
            eprintln!("UI task ended with error: {e}");
        };
    })
}

pub async fn update_balance(
    core: Arc<Core>,
    balance_content: TextContent,
    shutdown: tokio::sync::watch::Receiver<()>,
) -> JoinHandle<()> {
/// Periodically updates the balance display in the UI.
///
/// # Arguments
///
/// * `core` - An `Arc` wrapped `Core` instance for getting the current balance.
/// * `balance_content` - `TextContent` to update with the formatted balance.
///
/// # Returns
///
/// A `JoinHandle` for the spawned Tokio task.
pub async fn update_balance(core: Arc<Core>, balance_content: TextContent) -> JoinHandle<()> {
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
            tokio::time::sleep(Duration::from_millis(500)).await;
            debug!("Updating balance display string");
            balance_content.set_content(big_mode_btc(&core));
        }
    })
}