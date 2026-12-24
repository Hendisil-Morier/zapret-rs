//! Pure `ratatui` widget rendering for Tab 7 (`Settings` — `config.toml`, theme, and keybinds).

/// `ratatui` layout constraints, styling, list, table, and paragraph primitives.
use ratatui::{
    Frame,
    layout::{Constraint, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Cell, List, ListItem, Paragraph, Row, Table},
};

/// Cached default keybinding baseline used to highlight customized keymaps cleanly.
use crate::tui::keybinds::schema::default_keybinds;
/// Declarative Tab 7 option descriptors providing labels, formatters, and highlights.
use crate::tui::settings::specs::SETTING_SPECS;
/// Selected column and ordered keybinding entry descriptors on Tab 7.
use crate::tui::settings::state::SettingsFocus;
/// Shared TUI state rendered inside Tab 7.
use crate::tui::state::AppState;
/// Shared bordered panel, banner splitter, and inline cursor banner helpers.
use crate::tui::theme::{format_inline_cursor_line, panel_block, split_banner_and_two_columns};
/// Shared visible-window slice helper aligned with mouse hit-testing and cursor formatter.
use crate::tui::types::{format_inline_cursor_value, visible_window};

/// Renders Tab 7: top settings status strip, left `Options` pane, and right `Keybindings` table.
pub(crate) fn draw_settings_tab(frame: &mut Frame, area: Rect, state: &AppState)
{
    let t = &state.theme;
    let (banner_rect, cols) = split_banner_and_two_columns(area, 40, 60);

    let header_line = if state
        .settings
        .capturing_rebind
    {
        let target = crate::tui::keybinds::schema::Keybinds::entry_ids()
            .get(
                state
                    .settings
                    .keybind_sel,
            )
            .map_or("", String::as_str);
        Line::from(vec![
            Span::styled(
                " Rebinding ",
                Style::default()
                    .fg(t.warn_bright)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                target,
                Style::default()
                    .fg(t.accent_bright)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(": press new key or chord  (Esc cancels)", Style::default().fg(t.text)),
        ])
    }
    else if state
        .settings
        .editing_option
    {
        format_inline_cursor_line(
            " Editing Path: ",
            &state
                .settings
                .edit_buf,
            state
                .settings
                .edit_cursor,
            "   (Enter applies, Esc cancels)",
            t,
        )
    }
    else
    {
        let focus_label = if state
            .settings
            .focus
            == SettingsFocus::Options
        {
            "Options"
        }
        else
        {
            "Keybindings"
        };
        let defaults = default_keybinds();
        let ids = crate::tui::keybinds::schema::Keybinds::entry_ids();
        let custom_count = ids
            .iter()
            .filter(|id| {
                state
                    .keybinds
                    .lookup(id)
                    != defaults.lookup(id)
            })
            .count();
        Line::from(Span::styled(
            format!(
                " Theme: {}   Custom keybinds: {custom_count}/{}   Focus: {focus_label}",
                state
                    .theme
                    .name,
                ids.len(),
            ),
            Style::default().fg(t.info),
        ))
    };

    let status_tag = if state
        .settings
        .dirty
    {
        "[MODIFIED]"
    }
    else
    {
        "[SAVED]"
    };
    let header_title = format!(
        " Settings Manager ({}) {status_tag} ",
        state
            .app_config_path
            .display()
    );
    let header_border = if state
        .settings
        .capturing_rebind
        || state
            .settings
            .editing_option
    {
        t.warn_bright
    }
    else if state
        .settings
        .dirty
    {
        t.warn
    }
    else
    {
        t.frame
    };
    let bar = Paragraph::new(header_line).block(panel_block(&header_title, header_border, t.info));
    frame.render_widget(bar, banner_rect);

    draw_options_column(frame, cols[0], state);
    draw_keybinds_column(frame, cols[1], state);
}

/// Computes the focus state and panel border color for a Tab 7 Settings column.
fn column_focus_border(state: &AppState, col: SettingsFocus) -> (bool, Color)
{
    let focused = state
        .settings
        .focus
        == col;
    let border = if focused
    {
        state
            .theme
            .accent_bright
    }
    else
    {
        state
            .theme
            .frame
    };
    (focused, border)
}

/// Left-truncates long option values with `...` so trailing path filenames remain visible.
fn left_truncate_value(val: &str, max_width: usize) -> String
{
    let len = val
        .chars()
        .count();
    if len <= max_width || max_width < 6
    {
        return val.to_owned();
    }
    let keep = max_width - 3;
    let tail: String = val
        .chars()
        .skip(len - keep)
        .collect();
    format!("...{tail}")
}

/// Renders the left `Options` column (`Theme Preset`, paths, and `--no-nft` toggle).
fn draw_options_column(frame: &mut Frame, area: Rect, state: &AppState)
{
    let t = &state.theme;
    let (focused, border) = column_focus_border(state, SettingsFocus::Options);

    let items: Vec<ListItem> = SETTING_SPECS
        .iter()
        .enumerate()
        .map(|(idx, spec)| {
            let selected = idx
                == state
                    .settings
                    .option_sel;
            let prefix = if selected && focused
            {
                "> "
            }
            else if selected
            {
                "* "
            }
            else
            {
                "  "
            };
            let editing = selected
                && state
                    .settings
                    .editing_option;
            let label = spec.label;
            let val = if editing
            {
                format_inline_cursor_value(
                    &state
                        .settings
                        .edit_buf,
                    state
                        .settings
                        .edit_cursor,
                )
            }
            else
            {
                let raw_val = (spec.display)(state);
                let val_budget = usize::from(
                    area.width
                        .saturating_sub(2),
                )
                .saturating_sub(
                    prefix.len()
                        + label
                            .len()
                            .max(14)
                        + 1,
                );
                left_truncate_value(&raw_val, val_budget)
            };
            let bg = if selected { t.highlight_bg } else { Color::Reset };
            let val_col = if (spec.highlight)(state)
            {
                t.warn_bright
            }
            else if selected
            {
                t.accent_bright
            }
            else
            {
                t.text
            };
            ListItem::new(Line::from(vec![
                Span::styled(
                    prefix,
                    Style::default()
                        .fg(t.warn_bright)
                        .bg(bg)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!("{label:<14} "),
                    Style::default()
                        .fg(t.info)
                        .bg(bg),
                ),
                Span::styled(
                    val,
                    Style::default()
                        .fg(val_col)
                        .bg(bg),
                ),
            ]))
        })
        .collect();

    let list = List::new(items).block(panel_block(" App Options (config.toml) ", border, t.accent_bright));
    frame.render_widget(list, area);
}

/// Renders the right scrollable `Keybindings` table highlighting customized rows and active capture.
fn draw_keybinds_column(frame: &mut Frame, area: Rect, state: &AppState)
{
    let t = &state.theme;
    let (focused, border) = column_focus_border(state, SettingsFocus::Keybinds);
    let defaults = default_keybinds();
    let cap = usize::from(
        area.height
            .saturating_sub(3),
    )
    .max(1);
    let ids = crate::tui::keybinds::schema::Keybinds::entry_ids();
    let (start, end) = visible_window(
        ids.len(),
        state
            .settings
            .keybind_sel,
        cap,
    );

    let header = Row::new(["Action", "Binding", "State"]).style(
        Style::default()
            .fg(t.warn_bright)
            .bg(t.highlight_bg)
            .add_modifier(Modifier::BOLD),
    );

    let rows: Vec<Row> = (start..end)
        .map(|idx| {
            let id = ids[idx].as_str();
            let selected = idx
                == state
                    .settings
                    .keybind_sel;
            let cur = state
                .keybinds
                .lookup(id);
            let def = defaults.lookup(id);
            let is_custom = cur != def;
            let capturing = selected
                && state
                    .settings
                    .capturing_rebind;
            let bg = if selected { t.highlight_bg } else { Color::Reset };

            let bind_txt = if capturing
            {
                "<press new key...>".to_owned()
            }
            else
            {
                cur.map_or_else(String::new, |k| k.joined_label())
            };
            let state_txt = if capturing
            {
                "CAPTURING"
            }
            else if is_custom
            {
                "custom"
            }
            else
            {
                "default"
            };
            let bind_col = if capturing
            {
                t.warn_bright
            }
            else if is_custom
            {
                t.special_bright
            }
            else
            {
                t.text
            };
            let state_col = if capturing || is_custom { t.warn_bright } else { t.muted };
            let marker = if selected && focused
            {
                "> "
            }
            else if selected
            {
                "* "
            }
            else
            {
                "  "
            };
            Row::new([
                Cell::from(format!("{marker}{id}")).style(
                    Style::default()
                        .fg(t.info)
                        .bg(bg),
                ),
                Cell::from(bind_txt).style(
                    Style::default()
                        .fg(bind_col)
                        .bg(bg)
                        .add_modifier(Modifier::BOLD),
                ),
                Cell::from(state_txt).style(
                    Style::default()
                        .fg(state_col)
                        .bg(bg),
                ),
            ])
        })
        .collect();

    let title = format!(" Keybindings ({} total, Enter to rebind) ", ids.len());
    let table = Table::new(
        rows,
        [Constraint::Percentage(48), Constraint::Percentage(34), Constraint::Percentage(18)],
    )
    .header(header)
    .block(panel_block(&title, border, t.special_bright));
    frame.render_widget(table, area);
}
