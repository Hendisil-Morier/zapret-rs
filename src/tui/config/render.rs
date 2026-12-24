//! Pure `ratatui` widget rendering for Tab 3 (TOML preview, `nftables` script, diagnostics).

/// `ratatui` frame, layout, styling, text, and widget primitives.
use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout, Rect},
    style::Style,
    text::{Line, Span},
    widgets::{Paragraph, Wrap},
};

/// Application state read while rendering the Config view.
use crate::tui::state::AppState;
/// Shared panel border helper and TOML / `nftables` syntax highlighters.
use crate::tui::theme::{highlight_nft, highlight_toml, panel_block};
/// Focused panel selector for the Config tab.
use crate::tui::types::ConfigFocus;

/// Formats `nfqws2.toml (<path>)<suffix>` while left-truncating long paths so validation tags stay visible.
fn format_toml_panel_title(path: &str, suffix: &str, max_width: u16) -> String
{
    let overhead = " nfqws2.toml () "
        .chars()
        .count()
        + suffix
            .chars()
            .count();
    let avail = usize::from(max_width.saturating_sub(2)).saturating_sub(overhead);
    let len = path
        .chars()
        .count();
    if len <= avail
    {
        return format!(" nfqws2.toml ({path}){suffix} ");
    }
    if avail < 6
    {
        return format!(" nfqws2.toml{suffix} ");
    }
    let tail_chars = avail.saturating_sub(3);
    let skip = len.saturating_sub(tail_chars);
    let tail: String = path
        .chars()
        .skip(skip)
        .collect();
    format!(" nfqws2.toml (...{tail}){suffix} ")
}

/// Renders Tab 3: scrollable `nfqws2.toml` preview, `nftables` script, and capability diagnostics.
pub(crate) fn draw_config_tab(frame: &mut Frame, area: Rect, state: &AppState)
{
    let t = &state.theme;
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
        .split(area);
    state
        .config
        .config_view_dims
        .set((
            cols[0]
                .width
                .saturating_sub(2)
                .max(1),
            cols[0]
                .height
                .saturating_sub(2)
                .max(1),
            cols[1]
                .width
                .saturating_sub(2)
                .max(1),
            cols[1]
                .height
                .saturating_sub(2)
                .max(1),
        ));

    let toml_focused = state
        .focus
        .config
        == ConfigFocus::Toml;
    let reload_lbl = state
        .keybinds
        .config
        .reload
        .primary_label();
    let (toml_lines, toml_title, border_color, title_color) = if state
        .config
        .active_toml
        .is_empty()
    {
        (
            vec![
                Line::from(Span::styled("# No active nfqws2.toml yet.", Style::default().fg(t.muted))),
                Line::from(Span::styled(
                    format!("# Run a scan on Tab 1 or press '{reload_lbl}' to load from Config Path."),
                    Style::default().fg(t.muted),
                )),
            ],
            format_toml_panel_title(
                &state
                    .finder
                    .output_path,
                "",
                cols[0].width,
            ),
            if toml_focused { t.accent_bright } else { t.frame },
            t.accent_bright,
        )
    }
    else if let Some(err) = &state
        .config
        .toml_error
    {
        let short = err
            .lines()
            .next()
            .unwrap_or(err.as_str());
        (
            highlight_toml(
                &state
                    .config
                    .active_toml,
                t,
            ),
            format_toml_panel_title(
                &state
                    .finder
                    .output_path,
                &format!(" [INVALID: {short}]"),
                cols[0].width,
            ),
            t.err,
            t.err_bright,
        )
    }
    else
    {
        (
            highlight_toml(
                &state
                    .config
                    .active_toml,
                t,
            ),
            format_toml_panel_title(
                &state
                    .finder
                    .output_path,
                &format!(
                    " [VALID: {} profiles]",
                    state
                        .config
                        .parsed_profiles
                        .len()
                ),
                cols[0].width,
            ),
            if toml_focused { t.accent_bright } else { t.ok },
            t.ok_bright,
        )
    };
    let toml_pane = Paragraph::new(toml_lines)
        .scroll((
            state
                .config
                .toml_scroll,
            0,
        ))
        .wrap(Wrap { trim: false })
        .block(panel_block(&toml_title, border_color, title_color));
    frame.render_widget(toml_pane, cols[0]);

    let nft_focused = state
        .focus
        .config
        == ConfigFocus::Nft;
    let nft_border = if nft_focused { t.accent_bright } else { t.frame };
    let (filter_title, nft_script) = state.filter_preview();
    let nft_pane = Paragraph::new(highlight_nft(&nft_script, t))
        .scroll((
            state
                .focus
                .nft_scroll,
            0,
        ))
        .wrap(Wrap { trim: false })
        .block(panel_block(filter_title, nft_border, t.accent_bright));
    frame.render_widget(nft_pane, cols[1]);
}
