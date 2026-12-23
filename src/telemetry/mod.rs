//! Shared telemetry counters and decoded packet record model for `nfqws2` and the TUI.

/// Lock-free packet counters, verdict classification, and serializable snapshot record builder.
pub mod record;

/// Re-exported packet counters, outcome classification, decoded record, and builder function.
pub use record::{PacketCounters, PacketOutcome, PacketRecord, PacketVerdict, build_packet_record};
