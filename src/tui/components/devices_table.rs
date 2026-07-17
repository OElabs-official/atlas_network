use ratatui::{
    Frame,
    layout::Rect,
    text::Line,
    widgets::{Block, Borders, Cell, Paragraph, Row, Table},
};
use crate::port_service::AppState;

pub struct DevicesTable;

impl DevicesTable {
    pub fn render(&self, state: &AppState, frame: &mut Frame, area: Rect) {
        let block = Block::default().borders(Borders::ALL).title(" Devices ");

        // Read device_map synchronously via blocking_read inside terminal.draw callback
        let map = state.device_map.blocking_read();

        if map.is_empty() {
            let empty = Paragraph::new(Line::from("No device mappings")).block(block);
            frame.render_widget(empty, area);
            return;
        }

        // Sort by domain name
        let mut entries: Vec<(&String, &String)> = map.iter().collect();
        entries.sort_by_key(|(domain, _)| *domain);

        let header = Row::new([Cell::from("Domain"), Cell::from("Mapped IP")]);

        let rows = entries
            .into_iter()
            .map(|(domain, ip)| Row::new([Cell::from(domain.as_str()), Cell::from(ip.as_str())]));

        let table = Table::new(
            rows,
            [
                ratatui::layout::Constraint::Min(20),
                ratatui::layout::Constraint::Fill(1),
            ],
        )
        .header(header)
        .block(block);

        frame.render_widget(table, area);
    }
}
