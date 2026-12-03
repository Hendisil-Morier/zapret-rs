# zapret-rs

`zapret-rs` is a fast, memory-safe DPI (Deep Packet Inspection) bypass tool and terminal UI written in Rust, compatible with [`zapret2`](https://github.com/bol-van/zapret2) Lua strategies.

It ships as a single executable (`zapret-rs`) with built-in Lua scripts, an interactive Strategy Finder, a live packet monitor, and `systemd` integration on Linux (plus experimental Windows 10/11 support via WinDivert).

## Quick Start (Linux)

### 1. Download or Build

Download the latest `zapret-rs-*-linux-x86_64.tar.gz` archive from [GitHub Releases](https://github.com/Hendisil-Morier/zapret-rs/releases/latest) and extract it, or build from source:

```bash
cargo build --release
```

Install for your current user (places the binary in `~/.local/bin/zapret-rs`, extracts bundled Lua scripts, and grants network permissions):

```bash
zapret-rs install
```

Or install system-wide with compatibility symlinks (`nfqws2`, `strat_finder`, `ip2net`, `mdig`) and a `systemd` background service:

```bash
sudo zapret-rs install --symlinks --systemd
```

To remove it later, run `zapret-rs uninstall` (or `sudo zapret-rs uninstall --systemd`).

### 2. Launch the Interactive TUI

Run `zapret-rs` in your terminal:

```bash
zapret-rs
```

The TUI has seven tabs (switch with `1`–`7`, or cycle with `H` / `L`):

1. **Finder (`1`):** Enter one or more blocked domains, choose a scan level, and run the finder to automatically discover working bypass rules and save `~/.config/zapret-rs/nfqws2.toml` (with options to merge, replace, or keep your existing config).
2. **Run (`2`):** Start (`r`), stop (`S`), or restart (`R`) `nfqws2` / `WinDivert`, watch live packet counters, and inspect intercepted traffic. On Linux, press `x` to detach and leave the daemon running in the background.
3. **Config (`3`):** View or edit `nfqws2.toml`, inspect temporary `nftables`/filter rules, push profile changes to the running daemon (`p`), or grant network capabilities (`g`) if needed.
4. **Speed Test (`4`):** Measure connection speed before and after enabling your active bypass rules.
5. **Status (`5`):** Inspect live operational health checks (`[OK]` / `[WARN]` / `[ERR]`) for privileges, packet driver (`WinDivert` or `NFQUEUE`/`nftables`), Lua scripts, `curl`, DNS resolver (`n` to cycle DoH/DNS presets, `a` to apply), config, daemon IPC, strategy scan, and speed test (`r` to refresh, `d` to export `zapret-rs-debug.txt`).
6. **Hostlist (`6`):** Browse, search (`/`), add (`a`/`b`), remove directly (`d`/`Delete`), and move (`x`) domains or IPs between Auto Hostlist and Blacklist.
7. **Settings (`7`):** Configure `~/.config/zapret-rs/config.toml` interactively — choose a theme preset, edit `nfqws2_config` / `lua_dir` / `control_socket`, toggle `no_nft`, configure contextual hints (`Auto` / `Manual` / `Off`) and restore dismissed hints, live-rebind any global or per-tab keybinding (`Enter`), and save sparsely (`s`) while preserving comments and `import` entries.

Press `?` at any time to see the keybindings for the current tab, or `F1` to toggle contextual field hints (`Esc` hides hints for the current session; `D` hides the active hint permanently).

### Centralized TUI Settings (`config.toml`)

User UI preferences (`nfqws2_config`, `mouse`, `[finder]`, `[hints]`, `[theme]`, `[keybinds.*]`, and modular `import = "./theme.toml"` fragments) live in `~/.config/zapret-rs/config.toml`, kept separate from generated DPI profiles in `nfqws2.toml`. Passing `--config <file>` auto-detects centralized `config.toml` vs. standalone `nfqws2.toml`, `--nfqws2-config <path>` explicitly overrides the daemon profile path, and `--no-mouse` (or `mouse = false`) disables terminal mouse capture when native drag selection is preferred. Built-in fallback defaults, starter profiles, themes, DNS/DoH resolvers, contextual hints, and strategy finder sweeps live cleanly under [`config/`](config/): [`config.toml`](config/config.toml), [`nfqws2.example.toml`](config/nfqws2.example.toml), [`themes.toml`](config/themes.toml), [`dns.toml`](config/dns.toml) (customizable via `~/.config/zapret-rs/dns.toml`), [`hints.toml`](config/hints.toml) (customizable via `~/.config/zapret-rs/hints.toml`), and [`strategies.toml`](config/strategies.toml).

## Command-Line Mode

If you prefer running without the TUI (or want to script it), `zapret-rs` exposes subcommands for every tool:

```bash
# Find working bypass strategies automatically and write nfqws2.toml
zapret-rs scan --domain example.com --level quick --write-config ~/.config/zapret-rs/nfqws2.toml

# Run the DPI bypass daemon with automatic temporary nftables rules
zapret-rs daemon --config ~/.config/zapret-rs/nfqws2.toml --nft

# Validate a config file without intercepting packets
zapret-rs daemon --config ~/.config/zapret-rs/nfqws2.toml --dry-run

# Collapse IP lists into CIDR subnets (ip2net)
zapret-rs ip2net -4 --prefix-length=22-30 < ips.txt > subnets.txt

# Multi-threaded DNS lookup (mdig)
zapret-rs mdig --family=46 --threads=30 < domains.txt > ips.txt

# Inspect or switch OS DNS/DoH presets (cloudflare, google, quad9, adguard, auto)
zapret-rs dns status
```

If you installed with `--symlinks`, you can also invoke `nfqws2`, `strat_finder`, `ip2net`, and `mdig` directly by name.

## Windows (Experimental)

Windows 10 and 11 (`x64`) are supported via WinDivert, and all required DLL/driver/Lua files are already bundled in the release archive:

1. Download the latest `zapret-rs-*-windows-x86_64.zip` archive from [GitHub Releases](https://github.com/Hendisil-Morier/zapret-rs/releases/latest) and extract it.
2. Open **Windows Terminal (Admin)** (`Win + X` -> **Terminal (Admin)**), change into the extracted folder, and launch the TUI:

```powershell
cd "$HOME\Downloads\zapret-rs-windows-x86_64"
.\zapret-rs.exe
```

Or run without manual Admin prompts after registering once from an elevated terminal:

```powershell
# Option A: Elevated user Scheduled Task (zero-UAC daily start from unelevated TUI)
.\zapret-rs.exe install --task            # add --autostart to run automatically on logon

# Option B: Native LocalSystem Windows Service (%ProgramData%\zapret-rs\nfqws2.toml)
.\zapret-rs.exe install --service         # add --autostart to start cleanly at boot

# Standard unelevated TUI launch (uses Service -> Task -> silent UAC daemon or 'g' UAC prompt)
.\zapret-rs.exe

# Or run the headless daemon manually:
.\zapret-rs.exe daemon --config "$env:USERPROFILE\.config\zapret-rs\nfqws2.toml"
```

Note: Windows' built-in `curl.exe` lacks HTTP/3 support, so Strategy Finder skips HTTP/3 probes unless an HTTP/3-enabled `curl.exe` is installed earlier on `PATH`.

## Configuration (`nfqws2.toml`)

`zapret-rs` uses a TOML config file (generated automatically by `zapret-rs scan` or written by hand):

```toml
qnum = 200
fwmark = 0x40000000
writable = true
lua_init = ["lua/zapret-lib.lua", "lua/zapret-antidpi.lua"]

[[profiles]]
name = "tls-desync"
filter_tcp = ["443"]
filter_l7 = ["tls"]
hostlist = ["zapret-hosts.txt"]

[[profiles.actions]]
func = "fake"
payload = ["tls_client_hello"]
args = { blob = "fake_default_tls", badsum = true, repeats = 2 }
```

### Permissions & `systemd` Service (Linux)

On Linux, packet interception needs only `CAP_NET_ADMIN` and `CAP_NET_RAW` instead of running the whole daemon as `root`. `zapret-rs install` sets these capabilities on the binary automatically, or you can grant them manually:

```bash
sudo setcap cap_net_admin,cap_net_raw+ep ~/.local/bin/zapret-rs
```

When installed with `--systemd`, `zapret-rs.service` runs under your user account with `AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW`, manages its own temporary `nftables` table (`--nft`), and exposes a same-UID control socket at `/run/zapret-rs/control.sock` (or `$XDG_RUNTIME_DIR/zapret-rs/control.sock` when run manually) so the TUI can attach and reload configs without root prompts.

---

## For Developers

### Architecture & ADRs

- [Architecture Overview & Module DAG](docs/architecture/README.md)
  - [Packet Pipeline, Conntrack & Autohostlist Engine](docs/architecture/packet-pipeline.md)
  - [Embedded LuaJIT VM, Timers & Pure-Rust Cryptography](docs/architecture/lua-crypto-runtime.md)
  - [Privilege Lifecycle, Platform Backends, Control IPC & CLI/Web Tools](docs/architecture/runtime-ipc-security.md)
  - [TUI State Machine, Centralized `config.toml` & Remappable Keybinds](docs/architecture/tui-and-config.md)
- [Architecture Decision Records (ADRs)](docs/decisions/)

### Project Layout

Core subsystems live under [src/](src): `packet`, `rawsend`, `intercepter`, `config`, `conntrack`, `protocol`, `lists`, `desync`, `crypto`, `lua`, `timer`, `runtime`, `telemetry`, `control`, `tools` (`daemon/`, `mdig/`, `strat/`, `web/`), and `tui`.

### Running Checks & Tests

```bash
cargo +nightly fmt --check
cargo clippy --all-targets -- -D warnings
cargo clippy --target x86_64-pc-windows-gnu --lib --bins -- -D warnings
cargo check --no-default-features
cargo nextest run
jscpd --no-tips
cargo bench
unshare -r -n bash -c 'ip link set lo up && cargo nextest run --run-ignored only'
```

See [AGENTS.md](AGENTS.md) for coding invariants, copy-paste detection rules ([.jscpd.json](.jscpd.json)), and repository hygiene checks enforced automatically by [tests/repo_hygiene.rs](tests/repo_hygiene.rs).

### Cross-Compiling for Windows from Linux

With the `x86_64-pc-windows-gnu` Rust target and `mingw-w64-gcc` installed:

```bash
cargo build --target x86_64-pc-windows-gnu --release
```

The resulting executable is written to `target/x86_64-pc-windows-gnu/release/zapret-rs.exe`. When running a self-built binary on Windows instead of the release archive, place `WinDivert.dll` and `WinDivert64.sys` from `WinDivert-2.2.2-A` (`x64/`) alongside `zapret-rs.exe`.
