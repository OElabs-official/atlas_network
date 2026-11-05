use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout, Margin, Rect},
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
    pub fn render(&self, frame: &mut Frame, area: Rect, error: Option<&str>,
                  listen_port: &str, host: &str, target_port: &str, cursor: usize) {
        frame.render_widget(Clear, area);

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

        let outer_block = Block::default()
            .borders(Borders::ALL)
            .title(" Add Forwarding Rule ");
        frame.render_widget(outer_block, modal_area);

        let inner = modal_area.inner(Margin {
            horizontal: 1,
            vertical: 1,
        });

        let sections = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Min(0),
                Constraint::Length(1),
                Constraint::Length(1),
            ])
            .split(inner);

        let fields = [
            ("Listen Port:", listen_port, 0),
            ("Target Host: ", host, 1),
            ("Target Port: ", target_port, 2),
        ];
        for (i, &(label, value, idx)) in fields.iter().enumerate() {
            let placeholder = if value.is_empty() { "                    " } else { value };
            let display = format!("{}[{}]", label, placeholder);
            let style = if cursor == idx {
                Style::default().fg(Color::White).bg(Color::Cyan).add_modifier(Modifier::BOLD)
            } else {
                Style::default()}
            ;
            let line = Paragraph::new(Line::from(Span::styled(display, style)));
            frame.render_widget(line, sections[i]);
        }

        if let Some(err) = error {
            let error_text = Paragraph::new(Line::from(Span::styled(
                format!("Error: {err}"),
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            )));
            frame.render_widget(error_text, sections[4]);
        }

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
