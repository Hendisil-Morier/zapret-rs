//! Lock-free packet outcome counters updated by the live `nfqws2` packet loop.

/// Atomic 64-bit counters and relaxed ordering for low-overhead hot-path increments.
use std::sync::atomic::{AtomicU64, Ordering};

/// Per-packet outcome classification and high-level verdict tag returned with sequence numbers.
use crate::telemetry::record::{PacketOutcome, PacketVerdict};

/// Lock-free packet outcome counters shared across the packet loop, IPC hub, and TUI.
#[derive(Debug, Default)]
pub struct PacketCounters
{
    /// Total packets dispatched to `DesyncEngine::process_packet_traced`.
    pub total: AtomicU64,
    /// Packets returned with [`PacketOutcome::Pass`].
    pub passed: AtomicU64,
    /// Multi-segment TLS/QUIC packets held or re-sent untouched via raw socket (`Reasm`).
    pub reassembled: AtomicU64,
    /// Packets modified in-place by a matched profile (`Modify`).
    pub modified: AtomicU64,
    /// Packets replaced/split via raw socket by a matched profile (`Desync`).
    pub desynced: AtomicU64,
}

impl PacketCounters
{
    /// Returns a consistent snapshot `(total, passed, reassembled, modified, desynced)`.
    pub fn snapshot(&self) -> (u64, u64, u64, u64, u64)
    {
        (
            self.total
                .load(Ordering::Relaxed),
            self.passed
                .load(Ordering::Relaxed),
            self.reassembled
                .load(Ordering::Relaxed),
            self.modified
                .load(Ordering::Relaxed),
            self.desynced
                .load(Ordering::Relaxed),
        )
    }

    /// Resets all packet counters back to zero.
    pub fn reset(&self)
    {
        self.total
            .store(0, Ordering::Relaxed);
        self.passed
            .store(0, Ordering::Relaxed);
        self.reassembled
            .store(0, Ordering::Relaxed);
        self.modified
            .store(0, Ordering::Relaxed);
        self.desynced
            .store(0, Ordering::Relaxed);
    }

    /// Increments `total` and the bucket matching `outcome`, returning `(seq, verdict)`.
    pub fn record_outcome(&self, outcome: &PacketOutcome) -> (u64, PacketVerdict)
    {
        self.record_verdict(outcome.verdict())
    }

    /// Increments `total` and the atomic bucket matching `verdict`, returning `(seq, verdict)`.
    pub fn record_verdict(&self, verdict: PacketVerdict) -> (u64, PacketVerdict)
    {
        let seq = self
            .total
            .fetch_add(1, Ordering::Relaxed)
            + 1;
        match verdict
        {
            PacketVerdict::Pass =>
            {
                self.passed
                    .fetch_add(1, Ordering::Relaxed);
            }
            PacketVerdict::Reasm =>
            {
                self.reassembled
                    .fetch_add(1, Ordering::Relaxed);
            }
            PacketVerdict::Modify =>
            {
                self.modified
                    .fetch_add(1, Ordering::Relaxed);
            }
            PacketVerdict::Desync =>
            {
                self.desynced
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        (seq, verdict)
    }
}
