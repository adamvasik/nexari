//! `ratatui` terminal dashboard for `nexari-wallet`.

use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use nexari_primitives::{Amount, Network};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};
use ratatui::{Frame, Terminal};
use std::io;
use std::time::Duration;

/// Live snapshot displayed inside the `nexari-wallet` TUI dashboard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletDashboardState {
    /// Active network preset.
    pub network: Network,
    /// Canonical chain height reported by `nexarid`.
    pub chain_height: Option<u64>,
    /// Connected peer count reported by `nexarid`.
    pub peer_count: Option<usize>,
    /// Primary `Bech32m` receiving address (`index 0`).
    pub receive_address: String,
    /// Mature spendable balance in `nexa`.
    pub spendable_nexa: u64,
    /// Total confirmed balance including immature coinbases in `nexa`.
    pub total_nexa: u64,
    /// Count of tracked UTXOs.
    pub utxo_count: usize,
    /// Count of registered `Plot-NFT` identities.
    pub plot_nft_count: usize,
    /// Connection / operational status line.
    pub status_msg: String,
}

/// Renders the wallet dashboard widgets into a `ratatui` [`Frame`].
pub fn render_dashboard(frame: &mut Frame<'_>, state: &WalletDashboardState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(3),
        ])
        .split(frame.area());

    let height_str = state
        .chain_height
        .map_or_else(|| "offline".to_owned(), |h| h.to_string());
    let peers_str = state
        .peer_count
        .map_or_else(|| "-".to_owned(), |p| p.to_string());
    let header = Paragraph::new(Line::from(vec![
        Span::styled(
            " NEXARI v2 WALLET ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(
            "| Network: {} | Height: {} | Peers: {}",
            state.network, height_str, peers_str
        )),
    ]))
    .block(Block::default().borders(Borders::ALL).title("Node Status"));
    frame.render_widget(header, chunks[0]);

    let spendable = Amount::from_nexa(state.spendable_nexa);
    let total = Amount::from_nexa(state.total_nexa);
    let body_lines = vec![
        Line::from(format!("Primary Address : {}", state.receive_address)),
        Line::from(format!(
            "Spendable       : {spendable} ({} nexa)",
            state.spendable_nexa
        )),
        Line::from(format!(
            "Total Confirmed : {total} ({} nexa)",
            state.total_nexa
        )),
        Line::from(format!(
            "UTXOs / PlotNFTs: {} / {}",
            state.utxo_count, state.plot_nft_count
        )),
        Line::from(""),
        Line::from(format!("Status          : {}", state.status_msg)),
    ];
    let body = Paragraph::new(body_lines).wrap(Wrap { trim: false }).block(
        Block::default()
            .borders(Borders::ALL)
            .title("Account Overview"),
    );
    frame.render_widget(body, chunks[1]);

    let footer = Paragraph::new("Controls: [q] / [Esc] exit TUI")
        .block(Block::default().borders(Borders::ALL).title("Shortcuts"));
    frame.render_widget(footer, chunks[2]);
}

/// Enters alternate-screen raw mode and displays [`WalletDashboardState`] until `q`/`Esc`.
pub fn run_tui(state: &WalletDashboardState) -> io::Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let res = loop {
        terminal.draw(|f| render_dashboard(f, state))?;
        if event::poll(Duration::from_millis(200))?
            && let Event::Key(key) = event::read()?
            && key.kind == KeyEventKind::Press
            && matches!(key.code, KeyCode::Char('q') | KeyCode::Esc)
        {
            break Ok(());
        }
    };

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    res
}

#[cfg(test)]
mod tests {
    use super::{WalletDashboardState, render_dashboard};
    use nexari_primitives::Network;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    #[test]
    fn test_backend_renders_wallet_dashboard() {
        let state = WalletDashboardState {
            network: Network::Regtest,
            chain_height: Some(42),
            peer_count: Some(3),
            receive_address: "rnex1pexampleaddress000000".to_owned(),
            spendable_nexa: 25_0000_0000,
            total_nexa: 50_0000_0000,
            utxo_count: 2,
            plot_nft_count: 1,
            status_msg: "Synced".to_owned(),
        };
        let backend = TestBackend::new(80, 20);
        let mut terminal = Terminal::new(backend).expect("test backend");
        terminal
            .draw(|f| render_dashboard(f, &state))
            .expect("render");
        let buf = terminal.backend().buffer();
        let rendered: String = buf
            .content()
            .iter()
            .map(ratatui::buffer::Cell::symbol)
            .collect();
        assert!(rendered.contains("NEXARI v2 WALLET"));
        assert!(rendered.contains("regtest"));
        assert!(rendered.contains("rnex1pexampleaddress000000"));
        assert!(rendered.contains("25.00000000 NEX"));
    }
}
