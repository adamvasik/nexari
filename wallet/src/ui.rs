use crate::core::Core;
use anyhow::{Result, anyhow};
use cursive::{
    event::{Event, Key},
    traits::*,
    views::{Button, Dialog, EditView, LinearLayout, Panel, ResizedView, TextContent, TextView},
    Cursive,
};
use std::sync::{Arc, Mutex};
use tracing::*;

#[derive(Clone, Copy)]
enum Unit {
    Btc,
    Sats,
}

fn convert_amount(amount: f64, from: Unit, to: Unit) -> f64 {
    match (from, to) {
        (Unit::Btc, Unit::Sats) => amount * 100_000_000.0,
        (Unit::Sats, Unit::Btc) => amount / 100_000_000.0,
        _ => amount,
    }
}

pub fn run_ui(core: Arc<Core>, balance_content: TextContent) -> Result<()> {
    info!("Initializing UI");
    let mut siv = cursive::default();
    setup_siv(&mut siv, core.clone(), balance_content);
    info!("Starting UI event loop");
    siv.run();
    info!("UI event loop ended");
    Ok(())
}

fn setup_siv(siv: &mut Cursive, core: Arc<Core>, balance_content: TextContent) {
    siv.set_autorefresh(true);
    siv.set_fps(30);
    siv.set_window_title("BTC Wallet");
    siv.add_global_callback('q', |s| {
        info!("Quit command received");
        s.quit();
    });
    setup_menubar(siv, core.clone());
    setup_layout(siv, core, balance_content);
    siv.add_global_callback(Event::Key(Key::Esc), |s| s.select_menubar());
    siv.select_menubar();
}

fn setup_menubar(siv: &mut Cursive, core: Arc<Core>) {
    siv.menubar()
        .add_leaf("Send", move |s| show_send_transaction(s, core.clone()))
        .add_leaf("Quit", |s| s.quit());
    siv.set_autohide_menu(false);
}

fn setup_layout(siv: &mut Cursive, core: Arc<Core>, balance_content: TextContent) {
    let instruction = TextView::new("Press Escape to select the top menu");
    let balance_panel = Panel::new(TextView::new_with_content(balance_content)).title("Balance");
    let info_layout = create_info_layout(core);
    let layout = LinearLayout::vertical()
        .child(instruction)
        .child(balance_panel)
        .child(info_layout);
    siv.add_layer(layout);
}

fn create_info_layout(core: &Arc<Core>) -> LinearLayout {
    let mut info_layout = LinearLayout::horizontal();
    let keys_content = core
        .config
        .my_keys
        .iter()
        .map(|key| format!("{}", key.private.display()))
        .collect::<Vec<String>>()
        .join("\n");
    info_layout.add_child(ResizedView::with_full_width(
        Panel::new(TextView::new(keys_content)).title("Your Keys"),
    ));
    let contacts_content = core
        .config
        .contacts
        .iter()
        .map(|contact| contact.name.clone())
        .collect::<Vec<String>>()
        .join("\n");
    info_layout.add_child(ResizedView::with_full_width(
        Panel::new(TextView::new(contacts_content)).title("Contacts"),
    ));
    info_layout
}

fn show_send_transaction(s: &mut Cursive, core: Arc<Core>) {
    info!("Showing send transaction dialog");
    let unit = Arc::new(Mutex::new(Unit::Btc));
    s.add_layer(
        Dialog::around(create_transaction_layout(unit.clone()))
            .title("Send Transaction")
            .button("Send", move |s| {
                send_transaction(s, core.clone(), unit.clone());
            })
            .button("Cancel", |s| {
                debug!("Transaction cancelled");
                s.pop_layer();
            }),
    );
}

fn create_transaction_layout(unit: Arc<Mutex<Unit>>) -> LinearLayout {
    LinearLayout::vertical()
        .child(TextView::new("Recipient:"))
        .child(EditView::new().with_name("recipient"))
        .child(TextView::new("Amount:"))
        .child(EditView::new().with_name("amount"))
        .child(create_unit_layout(unit))
}

fn create_unit_layout(unit: Arc<Mutex<Unit>>) -> LinearLayout {
    LinearLayout::horizontal()
        .child(TextView::new("Unit: "))
        .child(TextView::new_with_content(TextContent::new("BTC")).with_name("unit_display"))
        .child(Button::new("Switch", move |s| switch_unit(s, unit.clone())))
}

fn switch_unit(s: &mut Cursive, unit: Arc<Mutex<Unit>>) {
    let mut unit = unit.lock().unwrap();
    *unit = match *unit {
        Unit::Btc => Unit::Sats,
        Unit::Sats => Unit::Btc,
    };
    s.call_on_name("unit_display", |view: &mut TextView| {
        view.set_content(match *unit {
            Unit::Btc => "BTC",
            Unit::Sats => "Sats",
        });
    });
}

fn send_transaction(s: &mut Cursive, core: Arc<Core>, unit: Arc<Mutex<Unit>>) {
    debug!("Send button pressed");
    let recipient = s
        .call_on_name("recipient", |view: &mut EditView| view.get_content())
        .unwrap_or_default();
    let amount_str = s
        .call_on_name("amount", |view: &mut EditView| view.get_content())
        .unwrap_or_default();

    if recipient.is_empty() {
        show_error_dialog(s, "Recipient address is required");
        return;
    }

    let amount = match amount_str.parse::<f64>() {
        Ok(v) if v > 0.0 => v,
        _ => {
            show_error_dialog(s, "Invalid amount");
            return;
        }
    };

    let unit = unit.lock().unwrap();
    let amount_sats = convert_amount(amount, *unit, Unit::Sats) as u64;
    
    info!("Attempting to send transaction to {} for {} satoshis", recipient, amount_sats);
    
    match core.send_transaction_async(&recipient, amount_sats) {
        Ok(_) => show_success_dialog(s),
        Err(e) => show_error_dialog(s, &e),
    }
}

fn show_success_dialog(s: &mut Cursive) {
    info!("Transaction sent successfully");
    s.add_layer(
        Dialog::text("Transaction sent successfully")
            .title("Success")
            .button("OK", |s| {
                debug!("Closing success dialog");
                s.pop_layer();
                s.pop_layer();
            }),
    );
}

fn show_error_dialog(s: &mut Cursive, error: &impl std::fmt::Display) {
    error!("Failed to send transaction: {}", error);
    s.add_layer(
        Dialog::text(format!("Failed to send transaction: {}", error))
            .title("Error")
            .button("OK", |s| {
                debug!("Closing error dialog");
                s.pop_layer();
            }),
    );
}
