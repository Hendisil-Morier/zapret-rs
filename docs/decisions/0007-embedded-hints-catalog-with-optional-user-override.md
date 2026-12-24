# ADR-0007: Embedded Hint Catalog (`config/hints.toml`) with Optional User Override

## Status

Accepted

## Date

2026-11-29

## Context

Contextual field help originally lived inline inside `FinderField::description` (`src/tui/types.rs`) and `draw_finder_tooltip` (`src/tui/finder/render.rs`) on Tab 1 only. Expanding hints to all applicable fields and panels across Tabs 1 through 7 raised three structural questions:

1. Whether hint descriptions should load strictly from an external text file on disk or remain compiled into the single `zapret-rs` binary.
2. How hint text can reference user-customized shortcuts without breaking when keys are remapped in Tab 7 (`Settings`).
3. How session hiding, permanent opt-outs, and manual keybind lookup should behave cleanly across restarts and elevated/`setcap` environments.

## Decision

1. **Compiled-in catalog + optional disk overlay (`config/hints.toml`, [src/tui/hints/catalog.rs](../../src/tui/hints/catalog.rs)):** Author all built-in `(title, body)` copy in [config/hints.toml](../../config/hints.toml) and embed it at compile time via `include_str!`. On startup (and `reload_app_config_from_disk`), parse any existing `~/.config/zapret-rs/hints.toml` (or explicit `[hints].file`) and overlay only present `[section.field]` fields (`title` or `body`), falling back cleanly to embedded defaults with a `status_banner` warning on invalid files.
2. **Dynamic keybind interpolation (`resolve_key_placeholders`):** Use `{key:section.field}` tokens resolved against active `Keybinds` via `Keybinds::lookup` using `Cow<'_, str>`, keeping unmodified text zero-copy and leaving unknown placeholders literal. Contracts in [tests/tui_hints.rs](../../tests/tui_hints.rs) verify every `HintId` exists in `config/hints.toml` and every `{key:...}` token resolves to a valid binding.
3. **Three-tier visibility & pure UI/side-effect split ([src/tui/hints/state.rs](../../src/tui/hints/state.rs), [src/tui/hints/context.rs](../../src/tui/hints/context.rs), [src/tui/hints/ui.rs](../../src/tui/hints/ui.rs)):** Track session mute (`Esc` / `[Esc] Hide`), persistent opt-out (`D` / `[D] Never` adding `HintId.key()` to `[hints].dismissed`), global mode (`Auto` / `Manual` / `Off` in `HintsPrefs` + Tab 7 `SettingRow::HintsMode` & `SettingRow::ResetHints`), and on-demand toggling (`global.toggle_hint`, default `F1`). `AppState::handle_key` returns `AppAction::SaveHintsPrefs` executed by [src/tui/session/runner.rs](../../src/tui/session/runner.rs) (`save_hints_prefs_only`) so headless tests never touch `~/.config/zapret-rs/config.toml`.
4. **Pure frame-synchronized overlay placement (`src/tui/hints/ui.rs`):** Compute popup geometry (`resolve_hint_context`, `place_popup_near_anchor`) and footer chip coordinates purely from `(frame_area, state)` in [hints_ui.rs](../../src/tui/hints/ui.rs), keeping `draw_app` read-only and [mouse.rs](../../src/tui/mouse/core.rs) click detection synchronized without polluting tab renderers (enforced by `no_inline_keybind_bars_in_tab_panels` in [tests/repo_hygiene.rs](../../tests/repo_hygiene.rs)).

## Alternatives Considered

### Pure runtime file loading (`hints.toml` required on disk)
- **Pros:** Editable without rebuilding the binary.
- **Cons:** Breaks standalone binaries launched from `/usr/local/bin` or `target/`, adds startup I/O failure states, and drifts whenever TUI fields are added or renamed.
- **Rejected:** Combining compile-time embedding with an optional partial user override preserves single-binary portability while still enabling user translations and customization.

### Keep descriptions hardcoded inside Rust `match` arms
- **Pros:** Zero TOML parser invocation for hints.
- **Cons:** Couples prose maintenance to Rust source files, risks exceeding the 450-line file limit (`tests/repo_hygiene.rs`), and prevents user overrides or translations cleanly.
- **Rejected:** Declarative `config/hints.toml` separates prose from UI state logic and passes `repo_hygiene` cleanly.

## Consequences

- `zapret-rs` remains a single self-contained binary on Linux and Windows with zero required runtime data files.
- All hint text (`HintId::ALL`), keybind placeholders, layout splits (`split_run_tab_rows`), and `[hints]` config persistence remain test-enforced and clone-checked (`jscpd`).
