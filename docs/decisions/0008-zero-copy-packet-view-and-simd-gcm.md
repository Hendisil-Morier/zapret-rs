# ADR-0008: Zero-Copy `DissectedPacketView`, Static Lua Arg Caching & Runtime-Dispatched AES-GCM

## Status

Accepted (extends [ADR-0001](0001-pure-rust-crypto-and-dissector.md) and [ADR-0003](0003-hardened-luajit-sandbox-with-cached-callbacks.md))

## Date

2026-12-05

## Context

Profiling packet dispatch and QUIC Initial handshakes highlighted three hot-path bottlenecks that [ADR-0001](0001-pure-rust-crypto-and-dissector.md) and [ADR-0003](0003-hardened-luajit-sandbox-with-cached-callbacks.md) originally left unoptimized for simplicity:

1. Every intercepted packet allocated a full heap-owned `DissectedPacket` (`Vec<u8>` payload copy, `Vec<TcpOption>`, and `Vec<Ipv6ExtHeader>`) before checking `ConntrackPool`, `IpCache`, ports, or cutoffs — even when the packet immediately passed through unmodified.
2. When Lua desync actions ran, `execute_profile_run` materialized `owned_dis` via `.to_owned()` only to serialize it into Lua tables, allocated a duplicate `mlua::LuaString` for `reasm_data` when identical to `dis.payload`, rebuilt static `action.args` tables on every packet, and cloned `PacketOutcome::Desync(Some(profile_name))` even when no control IPC subscriber was listening.
3. Software table-free AES-128-GCM + bit-by-bit GF($2^{128}$) GHASH in pure Rust took `~7.07 us` per 680-byte QUIC Initial packet, dominating `unmatched_443_file_lists` when QUIC probing ran on unmatched UDP/443 traffic.

## Decision

1. **Zero-copy `DissectedPacketView<'a>` & early TCP cutoff fast path ([src/packet/view.rs](../../src/packet/view.rs), [src/conntrack/feed.rs](../../src/conntrack/feed.rs), [src/desync/tcp.rs](../../src/desync/tcp.rs)):**
   - Parse packets into a `Copy` lifetime-borrowed `DissectedPacketView<'a>` across `process_packet_play`, `ConntrackPool::feed_view` (lazy `SynOptions::Raw`), `udp.rs`, and `icmp_ip.rs`. Keep owned `DissectedPacket` only for `reconstruct_packet` and Lua packet manipulation APIs.
   - Inside `process_tcp_packet`, short-circuit already cut-off established flows (`lua_out_cutoff`/`lua_in_cutoff` with inactive autohostlist checks and empty reassembly) directly after `play_prolog`.
   - **Invariant / Gotcha:** `dissect_view_to_lua_with_payload` and `encode_dis_source` must emit an empty Lua string (`""`, not `nil`) whenever L3 headers exist (`dis.ip.is_some() || dis.ip6.is_some()`), matching `dissect_packet`'s `payload: Some(rem.to_vec())` contract so Lua `#desync.dis.payload` checks on bare ACKs or empty FIN segments never fail with a `nil` length error.
2. **Direct view-to-Lua encoding, static arg registry caching & allocation-free telemetry verdicts ([src/lua/packet_encode.rs](../../src/lua/packet_encode.rs), [src/lua/desync_encode.rs](../../src/lua/desync_encode.rs), [src/lua/runtime.rs](../../src/lua/runtime.rs), [src/desync/engine.rs](../../src/desync/engine.rs), [src/tools/daemon/common.rs](../../src/tools/daemon/common.rs)):**
   - Serialize `DissectedPacketView` directly into Lua tables via shared field encoders, share the `dis.payload` `LuaString` handle with `desync.reasm_data` when bytes match, pre-build static `action.args` tables (`compile_static_action_args`, omitting dynamic `%`/`#` substitutions) inside `LuaRuntime::verify_desync_functions`, guard `state.instance` clones in `instance_cutoff`/`lua_cutoff`, replace `string.gmatch` in `lua/zapret-lib.lua::in_list` with linear `string.find` scanning, and update `Cell<PacketVerdict>` in `DesyncEngine::process_packet_with_verdict` when `!active_hub.has_subscribers()`.
3. **Safe runtime-dispatched x86_64 AES-GCM & stack HKDF ([src/crypto/x86_simd.rs](../../src/crypto/x86_simd.rs), [src/crypto/aes_gcm.rs](../../src/crypto/aes_gcm.rs), [src/crypto/sha2.rs](../../src/crypto/sha2.rs), [src/protocol/quic_crypto.rs](../../src/protocol/quic_crypto.rs)):**
   - Gate `core::arch::x86_64` AES-NI (`aeskeygenassist`, `aesenc`, `aesenclast`) and PCLMULQDQ (`_mm_clmulepi64_si128`) 4-block pipelined AES-GCM behind `is_x86_feature_detected!("aes") && is_x86_feature_detected!("pclmulqdq") && is_x86_feature_detected!("sse4.1") && is_x86_feature_detected!("ssse3")`, falling back cleanly to `aes_gcm_crypt_soft` on unsupported CPUs and non-x86_64 targets. Replace heap-allocated HKDF `Vec<u8>` intermediates in QUIC Initial decryption with stack arrays (`hkdf_sha2_extract_array`, `hkdf_sha2_expand_into`, `[u8; MAX_QUIC_AAD_HEADER_LEN]`).

## Alternatives Considered

### Re-introduce `ring` or `aws-lc-rs` into runtime `[dependencies]`
- **Pros:** Pre-tuned assembly kernels without writing custom AES-NI/PCLMULQDQ code.
- **Cons:** Reverses [ADR-0001](0001-pure-rust-crypto-and-dissector.md), re-introducing C/assembler cross-compilation complexity for `x86_64-pc-windows-gnu` and `--no-default-features` environments.
- **Rejected:** `std::arch::x86_64` intrinsics are part of standard `core`, require zero C toolchain dependencies, compile cleanly on both Linux GNU and `x86_64-pc-windows-gnu`, and cut `aes_gcm_crypt_680b` from `7074.2 ns/op` to `421.6 ns/op` (`~16.8x`) while preserving `aes_gcm_crypt_soft` differential testing against `ring`.

### Remove `DissectedPacket` completely
- **Pros:** Only one packet struct across the crate.
- **Cons:** `reconstruct_packet` and Lua `dissect`/`reconstruct_dissect` mutate IPv4/IPv6 headers, TCP options, and extension chains heavily; forcing borrow-only mutation there would complicate ownership without benefiting hot pass-through traffic.
- **Rejected:** Keeping `DissectedPacketView<'a>` on hot dispatch and `DissectedPacket` for mutation/reconstruction isolates complexity cleanly.

## Consequences

- `cargo bench --bench hotpath` shows `tcp_established_cutoff` dropping from `150.3 ns/op` to `90.8 ns/op`, `tcp_established_runnable_miss` from `208.5 ns/op` to `178.1 ns/op`, `unmatched_443_file_lists` from `422.0 ns/op` to `289.8 ns/op`, and `aes_gcm_crypt_680b` from `7074.2 ns/op` to `421.6 ns/op`.
- Static `action.args` registry handles are shared across invocations of an action that uses no `%`/`#` substitutions; built-in `zapret-*.lua` actions only mutate deep-copied `execution_plan` args (`apply_execution_plan`), while future code must not mutate `desync.arg` directly on non-plan actions without copying first.
- All SIMD intrinsics live isolated in [src/crypto/x86_simd.rs](../../src/crypto/x86_simd.rs) with `#[target_feature]` CPU detection and bit-for-bit test parity against `aes_gcm_crypt_soft` and `ring` in [tests/lua_crypto.rs](../../tests/lua_crypto.rs).
