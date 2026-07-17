use ratatui::{
    Frame,
    layout::{Constraint, Rect},
    style::{Color, Modifier, Style},
    text::Line,
    widgets::{Block, Borders, Paragraph, Row, Table},
};
use crate::port_service::AppState;

/// Truncate a string to `max` width, appending "..." if truncated.
fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    format!("{}...", &s[..max.saturating_sub(3)])
}

/// Table component that displays active forwarding rules.
pub struct RulesTable;

impl RulesTable {
    /// Render the rules table at the given area.
    ///
    /// `selected` is the zero-based index of the row to highlight.
    pub fn render(&self, state: &AppState, selected: usize, frame: &mut Frame, area: Rect) {
        // Lock managed_tasks to extract rules.
        let rules: Vec<_> = match state.managed_tasks.try_lock() {
            Ok(tasks) => {
                let mut entries: Vec<_> = tasks.values().map(|(_sender, rule)| rule.clone()).collect();
                entries.sort_by_key(|r| r.port);
                entries
            }
            Err(_) => Vec::new(),
        };

        if rules.is_empty() {
            // Empty state.
            let block = Block::default()
                .borders(Borders::ALL)
                .title(" Rules ");
            let text = vec![
                Line::from("No forwarding rules"),
                Line::from("Press 'a' to add"),
            ];
            let para = Paragraph::new(text).block(block);
            #[allow(deprecated)]
            frame.render_widget(para, area);
            return;
        }

        // Column widths.
        let port_w = 8usize;
        let status_w = 8usize;
        let avail = area.width.saturating_sub(3) as usize;
        let target_w = avail.saturating_sub(port_w + status_w + 2).max(6);

        // Build rows.
        let rows = rules.into_iter().enumerate().map(|(i, rule)| {
            let target_display = truncate(&rule.target, target_w);
            let cells = vec![
                format!("{:>8}", rule.port),
                target_display,
                format!("{:<8}", "active"),
            ];
            if i == selected {
                Row::new(cells).style(Style::default().add_modifier(Modifier::REVERSED))
            } else {
                Row::new(cells)
            }
        });

        // Build and render Table.
        let table = Table::new(
            rows,
            [Constraint::Max(port_w as u16), Constraint::Min(1), Constraint::Max(status_w as u16)],
        )
        .header(
            Row::new(vec![" port", "target", "   status"])
                .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))
                .bottom_margin(1),
        )
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Rules "),
        );

        #[allow(deprecated)]
        frame.render_widget(table, area);
    }
}
