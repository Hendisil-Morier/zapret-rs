//! Tab 2 (`Run nfqws2`) session lifecycle, remote attach, workers, packet inspector, and renderer.

/// Live packet inspector record decoding, state, and verdict filter model.
pub mod inspect;
/// Live packet inspector `ratatui` table, detail popup, and hex dump renderer.
pub mod inspect_ui;
/// Control socket auto-detection and remote daemon telemetry client for Tab 2 attach mode.
pub mod remote;
/// Tab 2 (`Run nfqws2`) controller, metric cards, and shared log list widgets.
pub(crate) mod render;
/// Tab 2 daemon session lifecycle: active session type, remote IPC control, and idle socket polling.
pub mod session;
/// Background strategy scan and live `nfqws2` NFQUEUE worker handles.
pub mod workers;

/// Re-exported live packet inspector state and verdict filter helpers.
pub use inspect::{PacketInspectorState, VerdictFilter, filtered_packets};
/// Re-exported live packet inspector `ratatui` widgets and hex dump formatter.
pub use inspect_ui::{draw_packet_detail_modal, draw_packet_inspector, format_hex_dump};
/// Re-exported remote attach metadata and control socket auto-detection helpers.
pub use remote::{RemoteDaemonMeta, connect_remote_daemon, detect_control_socket};
