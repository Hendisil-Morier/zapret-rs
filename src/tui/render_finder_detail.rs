//! Centered Tab 1 `Result Detail` modal overlay showing untruncated baseline details and matched strategies.

/// `ratatui` text styling, wrapped paragraph, and scrolling primitives.
use ratatui::{
    Frame,
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Paragraph, Wrap},
};

/// Desync action parameters summarized for each passing candidate strategy.
use crate::config::DesyncAction;
/// Completed Strategy Finder target result type rendered inside the modal.
use crate::tools::TargetScanResult;
/// Shared panel border helpers and centered detail modal shell helper.
use crate::tui::theme::{panel_block, render_detail_modal_shell};
/// Configurable TUI color palette.
use crate::tui::theme_config::Theme;

/// Formats one [`DesyncAction`] into a compact single-line summary (`func(k=v, ...)`).
fn format_action_brief(action: &DesyncAction) -> String
{
    if action
        .args
        .is_empty()
    {
        return action
            .func
            .clone();
    }
    let pairs: Vec<String> = action
        .args
        .iter()
        .map(|(k, v)| if v.is_empty() { k.clone() } else { format!("{k}={v}") })
        .collect();
    format!("{}({})", action.func, pairs.join(", "))
}

/// Formats summary status label and accent color for one [`TargetScanResult`].
fn classify_result_status(res: &TargetScanResult, theme: &Theme) -> (String, Color)
{
    if res.skipped_unblocked
    {
        ("Direct OK (unblocked; sweep skipped)".to_owned(), theme.ok_bright)
    }
    else if !res
        .matches
        .is_empty()
    {
        (
            format!(
                "{} working match(es)",
                res.matches
                    .len()
            ),
            theme.ok_bright,
        )
    }
    else if res
        .baseline
        .is_dns_failure()
    {
        ("DNS resolution failed (sweep skipped)".to_owned(), theme.warn_bright)
    }
    else
    {
        ("Blocked (0 working matches)".to_owned(), theme.err_bright)
    }
}

/// Builds scrollable styled lines listing all matched strategies or empty-match context.
fn result_matches_lines(res: &TargetScanResult, theme: &Theme) -> Vec<Line<'static>>
{
    if res
        .matches
        .is_empty()
    {
        let note = if res.skipped_unblocked
        {
            "Direct connection succeeded at baseline; no desync rule required."
        }
        else if res
            .baseline
            .is_dns_failure()
        {
            "Baseline DNS resolution failed; fix hosts overrides or DNS preset on Tab 5."
        }
        else
        {
            "No tested candidate bypassed DPI for this target."
        };
        return vec![Line::from(Span::styled(note.to_owned(), Style::default().fg(theme.subtle)))];
    }
    let mut lines = Vec::with_capacity(
        res.matches
            .len()
            * 2,
    );
    for (idx, m) in res
        .matches
        .iter()
        .enumerate()
    {
        lines.push(Line::from(vec![
            Span::styled(
                format!("#{} ", idx + 1),
                Style::default()
                    .fg(theme.info)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                m.strategy
                    .id
                    .clone(),
                Style::default()
                    .fg(theme.ok_bright)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(
                    "  ({} ms, weight {})",
                    m.latency_ms,
                    m.strategy
                        .weight
                ),
                Style::default().fg(theme.warn_bright),
            ),
        ]));
        let acts: Vec<String> = m
            .strategy
            .actions
            .iter()
            .map(format_action_brief)
            .collect();
        if !acts.is_empty()
        {
            lines.push(Line::from(Span::styled(
                format!("   actions: {}", acts.join(" -> ")),
                Style::default().fg(theme.text),
            )));
        }
    }
    lines
}

/// Renders the centered Tab 1 `Result Detail` modal showing untruncated baseline and strategy matches.
pub(crate) fn draw_finder_result_detail_modal(
    frame: &mut Frame,
    res: &TargetScanResult,
    scroll: usize,
    theme: &Theme,
)
{
    let (status_label, accent) = classify_result_status(res, theme);
    let title = format!(" Result Detail: {} ({}/{}) ", res.domain, res.proto, res.ipv);
    let (rows, key_st) = render_detail_modal_shell(frame, title, accent, theme);
    let meta = vec![
        Line::from(vec![
            Span::styled("Target   : ", key_st),
            Span::styled(
                format!("{}  ({} / {})", res.domain, res.proto, res.ipv),
                Style::default()
                    .fg(theme.accent_bright)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("Status   : ", key_st),
            Span::styled(status_label, Style::default().fg(accent)),
        ]),
        Line::from(vec![
            Span::styled("Tested   : ", key_st),
            Span::styled(
                format!("{} candidate(s)", res.tested_count),
                Style::default().fg(theme.warn_bright),
            ),
        ]),
        Line::from(vec![
            Span::styled("Baseline : ", key_st),
            Span::styled(
                res.baseline
                    .summary(),
                Style::default().fg(theme.text),
            ),
        ]),
    ];
    frame.render_widget(Paragraph::new(meta).wrap(Wrap { trim: true }), rows[0]);

    let scroll_y = u16::try_from(scroll).unwrap_or(u16::MAX);
    let strategies_box = Paragraph::new(result_matches_lines(res, theme))
        .block(panel_block(
            format!(
                " Matched Strategies ({}) ",
                res.matches
                    .len()
            ),
            theme.frame,
            theme.accent_bright,
        ))
        .wrap(Wrap { trim: false })
        .scroll((scroll_y, 0));
    frame.render_widget(strategies_box, rows[1]);

    frame.render_widget(
        Paragraph::new(Span::styled(
            "[Esc / d / Enter] Close   [Up / Down] Scroll",
            Style::default()
                .fg(theme.warn_bright)
                .add_modifier(Modifier::BOLD),
        )),
        rows[2],
    );
}
