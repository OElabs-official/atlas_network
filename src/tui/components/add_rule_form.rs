use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Paragraph},
};

/// Modal popup form for adding new forwarding rules (ephemeral, input + validation only).
pub struct AddRuleForm;

impl AddRuleForm {
    /// Validate inputs. Returns `Some(String)` error message if invalid, `None` if all valid.
    pub fn validate(listen_port: u16, host: &str, target_port: u16) -> Option<String> {
        // Port 1025 reserved for admin API
        if listen_port == 1025 || target_port == 1025 {
            return Some("Port 1025 is reserved (admin API)".into());
        }

        // Port 0 or > 65535 invalid (note: u16 max is 65535, so >65535 is impossible at
        // the type level — the check guards against the conceptual rule, not a runtime
        // concern. We still reject 0 explicitly.)
        if listen_port == 0 || target_port == 0 {
            return Some("Port must be 1-65535".into());
        }

        // Empty host invalid
        if host.trim().is_empty() {
            return Some("Host cannot be empty".into());
        }

        None
    }

    /// Render the modal overlay centered on screen.
    ///
    /// Inputs:
    /// - `area`: the full frame area to draw into
    /// - `error`: optional validation error message to show in red
    pub fn render(&self, frame: &mut Frame, area: Rect, error: Option<&str>) {
        // Draw a semi-transparent overlay behind the modal
        frame.render_widget(Clear, area);

        // Modal dimensions: ~60% width, ~40% height, centered
        let vertical = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Percentage(30),
                Constraint::Percentage(40),
                Constraint::Percentage(30),
            ])
            .split(area);

        let horizontal = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([
                Constraint::Percentage(20),
                Constraint::Percentage(60),
                Constraint::Percentage(20),
            ])
            .split(vertical[1]);

        let modal_area = horizontal[1];

        // Outer block with title
        let outer_block = Block::default()
            .borders(Borders::ALL)
            .title(" Add Forwarding Rule ");

        frame.render_widget(outer_block, modal_area);

        // Inner content area (padded)
        let inner = modal_area.inner(ratatui::layout::Margin {
            horizontal: 1,
            vertical: 1,
        });

        // Split inner into: [form fields, error spacer, action hints]
        let sections = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1), // Listen Port
                Constraint::Length(1), // Target Host
                Constraint::Length(1), // Target Port
                Constraint::Min(0),    // spacer
                Constraint::Length(1), // error or empty
                Constraint::Length(1), // action hints
            ])
            .split(inner);

        // Input labels and value placeholders
        let listen = Paragraph::new(Line::from(Span::styled(
            "Listen Port: [____]",
            Style::default().fg(Color::Yellow),
        )));
        frame.render_widget(listen, sections[0]);

        let host = Paragraph::new(Line::from(Span::styled(
            "Target Host:  [____]",
            Style::default().fg(Color::Yellow),
        )));
        frame.render_widget(host, sections[1]);

        let target = Paragraph::new(Line::from(Span::styled(
            "Target Port:  [____]",
            Style::default().fg(Color::Yellow),
        )));
        frame.render_widget(target, sections[2]);

        // Error message (if any)
        if let Some(err) = error {
            let error_text = Paragraph::new(Line::from(Span::styled(
                format!("Error: {err}"),
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            )));
            frame.render_widget(error_text, sections[4]);
        }

        // Action hints footer
        let hints = Paragraph::new(Line::from(Span::styled(
            "  [Enter] Submit    [Esc] Cancel ",
            Style::default().fg(Color::Green),
        )));
        frame.render_widget(hints, sections[5]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_port_1025_reserved() {
        assert!(AddRuleForm::validate(1025, "example.com", 8080).is_some());
        assert!(AddRuleForm::validate(8080, "example.com", 1025).is_some());
    }

    #[test]
    fn test_port_zero_rejected() {
        assert!(AddRuleForm::validate(0, "example.com", 8080).is_some());
        assert!(AddRuleForm::validate(8080, "example.com", 0).is_some());
    }

    #[test]
    fn test_empty_host_rejected() {
        assert!(AddRuleForm::validate(9090, "", 8080).is_some());
        assert!(AddRuleForm::validate(9090, "   ", 8080).is_some());
    }

    #[test]
    fn test_valid_inputs_pass() {
        assert!(AddRuleForm::validate(9090, "example.com", 8080).is_none());
        assert!(AddRuleForm::validate(1, "localhost", 1).is_none());
        assert!(AddRuleForm::validate(65535, "my-host.local", 65535).is_none());
    }
}
