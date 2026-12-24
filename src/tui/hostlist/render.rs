//! Pure `ratatui` widget rendering for Tab 6 (mode-aware Domain Manager and Blacklist panel).

/// `ratatui` frame, layout rectangle, styling, text, and list primitives.
use ratatui::{
    Frame,
    layout::Rect,
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{List, ListItem, Paragraph, Wrap},
};

/// Active Tab 6 domain-management mode derived from `nfqws2.toml`.
use crate::tools::DomainManagerMode;
/// Tab 6 column focus variant.
use crate::tui::hostlist::state::HostlistFocus;
/// Top-level TUI application state read while rendering Tab 6.
use crate::tui::state::AppState;
/// Shared bordered panel and inline cursor banner helpers.
use crate::tui::theme::{format_inline_cursor_line, panel_block, split_banner_and_two_columns};
/// Shared visible-window slice helper aligned with mouse hit-testing.
use crate::tui::types::visible_window;

/// Borrowed row item rendered inside one Tab 6 domain column (`domain` + optional badge tag).
type DomainRow<'a> = (&'a str, Option<String>);

/// Display parameters for rendering one selectable domain column inside Tab 6.
struct DomainColumnView<'a>
{
    /// Target sub-area inside the Tab 6 column split.
    area: Rect,
    /// Formatted header title including domain count and source badge.
    title: &'a str,
    /// Filtered domain items paired with optional inline profile badges.
    items: &'a [DomainRow<'a>],
    /// Currently highlighted item index within `items`.
    selected: usize,
    /// Whether this column holds keyboard focus on Tab 6.
    focused: bool,
    /// Placeholder message shown when `items` is empty.
    empty_msg: &'a str,
    /// Title highlight color matching active target list or Blacklist status.
    accent: Color,
}

/// Builds the colored `Debug Log: ON/OFF` status span shown on Tab 6's header strip.
fn debug_status_span(state: &AppState) -> Span<'static>
{
    let t = &state.theme;
    match &state
        .daemon_overrides
        .autohostlist_debug
    {
        Some(path) =>
        {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("autohostlist_debug.log");
            Span::styled(format!("   Debug Log: ON ({name})"), Style::default().fg(t.warn_bright))
        }
        None => Span::styled("   Debug Log: OFF", Style::default().fg(t.muted)),
    }
}

/// Builds the top search/status strip line for Tab 6 (keybinds live in `[?] Keys`).
fn build_hostlist_header(state: &AppState, left_count: usize, black_count: usize) -> Line<'_>
{
    let t = &state.theme;
    let mode = state
        .config
        .domain_manager_mode;
    if state
        .hostlist
        .filter_editing
    {
        return format_inline_cursor_line(
            " Filter: ",
            &state
                .hostlist
                .filter,
            state
                .hostlist
                .filter_cursor,
            "   (Enter keeps filter, Esc clears)",
            t,
        );
    }
    if !state
        .hostlist
        .filter
        .is_empty()
    {
        let counts = if mode == DomainManagerMode::CatchAll
        {
            format!("Blacklist: {black_count}")
        }
        else
        {
            format!("{}: {left_count}  Blacklist: {black_count}", mode.label())
        };
        return Line::from(vec![
            Span::styled(
                format!(
                    " Filter: \"{}\"  ",
                    state
                        .hostlist
                        .filter
                ),
                Style::default()
                    .fg(t.warn_bright)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(counts, Style::default().fg(t.info)),
        ]);
    }
    if mode == DomainManagerMode::Unconfigured
    {
        return Line::from(vec![
            Span::styled(" No Config   ", Style::default().fg(t.info)),
            Span::styled("(No [[profiles]] loaded yet)", Style::default().fg(t.muted)),
            debug_status_span(state),
        ]);
    }
    if mode == DomainManagerMode::CatchAll
    {
        return Line::from(vec![
            Span::styled(format!(" Catch-All   Blacklist: {black_count}   "), Style::default().fg(t.info)),
            Span::styled("(All non-blacklisted domains are intercepted)", Style::default().fg(t.muted)),
            debug_status_span(state),
        ]);
    }
    let focus_label = match (
        state
            .hostlist
            .focus,
        mode,
    )
    {
        (HostlistFocus::AutoHostlist, DomainManagerMode::AutoHostlist) => "Auto Hostlist",
        (HostlistFocus::AutoHostlist, DomainManagerMode::ScannedOnly) => "Targeted Domains",
        _ => "Blacklist",
    };
    let left_label = if mode == DomainManagerMode::AutoHostlist { "Auto Hostlist" } else { "Targeted" };
    Line::from(vec![
        Span::styled(
            format!(" {left_label}: {left_count}   Blacklist: {black_count}   Focus: {focus_label}"),
            Style::default().fg(t.info),
        ),
        Span::styled("   (Filter: none)", Style::default().fg(t.muted)),
        debug_status_span(state),
    ])
}

/// Renders the left-hand `Auto Hostlist` or `Targeted Domains` column when not in Catch-All mode.
fn draw_left_target_column(frame: &mut Frame, area: Rect, state: &AppState) -> usize
{
    let t = &state.theme;
    let mode = state
        .config
        .domain_manager_mode;
    let add_lbl = state
        .keybinds
        .hostlist
        .add_auto
        .primary_label();

    let (title, rows, empty_msg): (String, Vec<DomainRow<'_>>, String) = if mode
        == DomainManagerMode::AutoHostlist
    {
        let items = state
            .hostlist
            .filtered_auto_rows(&state.config);
        let name = state
            .config
            .autohostlist_paths
            .first()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .unwrap_or("autohostlist.txt");
        let has_scoped = state
            .config
            .autohostlist_sectioned
            .iter()
            .any(|e| {
                e.section
                    .is_some()
            });
        let rows: Vec<DomainRow<'_>> = items
            .into_iter()
            .map(|(d, sec)| {
                let badge = match (sec, has_scoped)
                {
                    (Some(tag), _) => Some(tag.to_owned()),
                    (None, true) => Some("global".to_owned()),
                    (None, false) => None,
                };
                (d, badge)
            })
            .collect();
        let empty = if state
            .config
            .autohostlist_entries
            .is_empty()
        {
            format!("No learned domains yet - press '{add_lbl}' to add or wait for live failures")
        }
        else
        {
            "No Auto Hostlist entries match filter".to_owned()
        };
        (format!(" Auto Hostlist ({}) [{name}] ", rows.len()), rows, empty)
    }
    else
    {
        let items = state
            .hostlist
            .filtered_targeted(&state.config);
        let rows: Vec<DomainRow<'_>> = items
            .into_iter()
            .map(|entry| {
                (
                    entry
                        .domain
                        .as_str(),
                    Some(entry.profile_badge()),
                )
            })
            .collect();
        let empty = if state
            .config
            .targeted_entries
            .is_empty()
        {
            format!("No targeted domains configured - press '{add_lbl}' to add")
        }
        else
        {
            "No Targeted entries match filter".to_owned()
        };
        (format!(" Targeted Domains ({}) [hostlist_domains] ", rows.len()), rows, empty)
    };

    let count = rows.len();
    draw_domain_column(
        frame,
        &DomainColumnView {
            area,
            title: &title,
            items: &rows,
            selected: state
                .hostlist
                .auto_sel,
            focused: state
                .hostlist
                .focus
                == HostlistFocus::AutoHostlist,
            empty_msg: &empty_msg,
            accent: t.ok_bright,
        },
        state,
    );
    count
}

/// Renders Tab 6: top mode/filter strip plus mode-adaptive target and Blacklist columns.
pub(crate) fn draw_hostlist_tab(frame: &mut Frame, area: Rect, state: &AppState)
{
    let t = &state.theme;
    let mode = state
        .config
        .domain_manager_mode;
    let (banner_rect, cols) = split_banner_and_two_columns(area, 56, 44);
    let black_items: Vec<DomainRow<'_>> = state
        .hostlist
        .filtered_blacklist(&state.config)
        .into_iter()
        .map(|d| (d, None))
        .collect();

    let (left_count, black_area) = if mode.is_two_column()
    {
        (draw_left_target_column(frame, cols[0], state), cols[1])
    }
    else
    {
        (0, cols[0].union(cols[1]))
    };

    let panel_title = format!(" Domain Manager [{}] ", mode.label());
    let header_line = build_hostlist_header(state, left_count, black_items.len());
    let bar = Paragraph::new(header_line).block(panel_block(
        &panel_title,
        if state
            .hostlist
            .filter_editing
        {
            t.accent_bright
        }
        else
        {
            t.frame
        },
        t.info,
    ));
    frame.render_widget(bar, banner_rect);

    if mode == DomainManagerMode::Unconfigured
    {
        draw_unconfigured_hostlist(frame, black_area, state);
        return;
    }

    let black_empty = if state
        .config
        .exclude_entries
        .is_empty()
    {
        let blk_lbl = state
            .keybinds
            .hostlist
            .add_blacklist
            .primary_label();
        if mode == DomainManagerMode::CatchAll
        {
            format!("No excluded domains - press '{blk_lbl}' to blacklist domains from Catch-All")
        }
        else
        {
            format!(
                "No excluded domains - press '{blk_lbl}' to blacklist or '{}' from left pane",
                state
                    .keybinds
                    .hostlist
                    .move_entry
                    .joined_label()
            )
        }
    }
    else
    {
        "No Blacklist entries match filter".to_owned()
    };
    let black_title = if mode == DomainManagerMode::CatchAll
    {
        format!(" Blacklist ({}) [hostlist_exclude] ", black_items.len())
    }
    else
    {
        format!(" Blacklist ({}) ", black_items.len())
    };
    draw_domain_column(
        frame,
        &DomainColumnView {
            area: black_area,
            title: &black_title,
            items: &black_items,
            selected: state
                .hostlist
                .blacklist_sel,
            focused: state
                .hostlist
                .focus
                == HostlistFocus::Blacklist,
            empty_msg: &black_empty,
            accent: t.warn_bright,
        },
        state,
    );
}

/// Renders the full-width onboarding notice on Tab 6 when `nfqws2.toml` has no active `[[profiles]]`.
fn draw_unconfigured_hostlist(frame: &mut Frame, area: Rect, state: &AppState)
{
    let t = &state.theme;
    let body = vec![
        Line::from(Span::styled("  No nfqws2.toml profiles are loaded yet.", Style::default().fg(t.text))),
        Line::from(Span::styled(
            "  Run Strategy Finder on Tab 1 ('1') or load/create nfqws2.toml on Tab 3 ('3') to manage domains.",
            Style::default().fg(t.muted),
        )),
    ];
    let p = Paragraph::new(body)
        .wrap(Wrap { trim: false })
        .block(panel_block(" No Active Config ", t.frame, t.info));
    frame.render_widget(p, area);
}

/// Renders one selectable, cursor-highlighted domain column inside Tab 6.
fn draw_domain_column(frame: &mut Frame, view: &DomainColumnView<'_>, state: &AppState)
{
    let t = &state.theme;
    let border = if view.focused { t.accent_bright } else { t.frame };
    if view
        .items
        .is_empty()
    {
        let p = Paragraph::new(Line::from(Span::styled(
            format!("  {}", view.empty_msg),
            Style::default().fg(t.muted),
        )))
        .wrap(Wrap { trim: false })
        .block(panel_block(view.title, border, view.accent));
        frame.render_widget(p, view.area);
        return;
    }

    let capacity = usize::from(
        view.area
            .height
            .saturating_sub(2),
    )
    .max(1);
    let (start, end) = visible_window(
        view.items
            .len(),
        view.selected,
        capacity,
    );
    let rows: Vec<ListItem> = (start..end)
        .map(|idx| {
            let (domain, ref badge) = view.items[idx];
            let is_sel = idx == view.selected;
            let prefix = if is_sel && view.focused
            {
                "> "
            }
            else if is_sel
            {
                "* "
            }
            else
            {
                "  "
            };
            let (base_style, badge_style) = if is_sel && view.focused
            {
                let active = Style::default()
                    .fg(Color::Black)
                    .bg(t.accent_bright)
                    .add_modifier(Modifier::BOLD);
                (active, active)
            }
            else if is_sel
            {
                (
                    Style::default()
                        .fg(view.accent)
                        .add_modifier(Modifier::BOLD),
                    Style::default().fg(t.muted),
                )
            }
            else
            {
                (Style::default().fg(t.text), Style::default().fg(t.muted))
            };
            let mut spans = vec![Span::styled(format!("{prefix}{domain}"), base_style)];
            if let Some(tag) = badge
                && !tag.is_empty()
            {
                spans.push(Span::styled(format!("  [{tag}]"), badge_style));
            }
            ListItem::new(Line::from(spans))
        })
        .collect();
    let list = List::new(rows).block(panel_block(view.title, border, view.accent));
    frame.render_widget(list, view.area);
}
