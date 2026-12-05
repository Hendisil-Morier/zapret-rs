# Architecture Decision Records

Recorded technical decisions capturing context, rejected alternatives, and operational consequences for `zapret-rs`.

| ADR | Title | Status |
|---|---|---|
| [ADR-0001](0001-pure-rust-crypto-and-dissector.md) | Pure-Rust Cryptographic Primitives & Wire Packet Dissector | Accepted |
| [ADR-0002](0002-acyclic-module-dag-and-hygiene-tests.md) | Acyclic Module DAG & Automated Repository Hygiene Constraints | Accepted |
| [ADR-0003](0003-hardened-luajit-sandbox-with-cached-callbacks.md) | Hardened LuaJIT Sandbox with Cached Callback Handles | Accepted |
| [ADR-0004](0004-linux-ambient-caps-and-seamless-reexec.md) | Linux Ambient Capabilities & Seamless `setcap` TUI Re-Exec | Accepted |
| [ADR-0005](0005-bounded-conntrack-and-nfqueue-drain-caps.md) | Bounded Conntrack, Reassembly Memory & NFQUEUE Drain Ceilings | Accepted |
| [ADR-0006](0006-centralized-tui-config-separated-from-nfqws2-toml.md) | Centralized TUI `config.toml` Separated from `nfqws2.toml` | Accepted |
| [ADR-0007](0007-embedded-hints-catalog-with-optional-user-override.md) | Embedded Hint Catalog (`config/hints.toml`) with Optional User Override | Accepted |
| [ADR-0008](0008-zero-copy-packet-view-and-simd-gcm.md) | Zero-Copy `DissectedPacketView`, Static Lua Arg Caching & Runtime-Dispatched AES-GCM | Accepted |
| [ADR-0009](0009-fork-safe-lazy-workers-and-o1-eviction.md) | Post-`fork()` Lazy Workers, $O(1)$ Clock Eviction & Non-Blocking Loopback Auth | Accepted |
