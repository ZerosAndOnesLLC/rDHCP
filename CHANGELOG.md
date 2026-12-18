# Changelog

All notable changes to rDHCP will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.16.5] - 2026-12-18

### Changed
- HA peer mutual TLS now builds its rustls server, client and client-certificate verifier with an explicit aws-lc-rs crypto provider (`builder_with_provider`), replacing the `builder()` functions deprecated in rustls 0.23.49. The default key exchange still offers the X25519MLKEM768 post-quantum hybrid first.
- Upgraded `nix` to 0.32 (#81).
- Refreshed `Cargo.lock` to the latest compatible dependency releases (`rustls` 0.23.49, `aws-lc-rs` 1.20.0, `tokio` 1.54.2, `hyper` 1.13.1, `serde_json` 1.0.157, `socket2` 0.6.7, `sha2` 0.11.3, `rand` 0.10.5, and transitive updates) (#84).
- Stable releases are now announced on the project's Discord (#82, #83).

## [0.16.4] - 2026-11-20

### Fixed
- The pool high-water alert compared a 0–100 utilization percentage against the 0.0–1.0 `pool_high_water` fraction, so it fired for any pool over ~0.9% used and logged values 100x too large (e.g. `utilization="1372.5%"` for a pool 13.7% full). The check now uses a capped 0.0–1.0 ratio and logs the real percentage (#78).

### Changed
- Removed the unused `byteorder` and `tower-http` dependencies and the redundant `homepage` manifest field.

## [0.16.3] - 2026-11-13

### Changed
- Dropped the unmaintained `rustls-pemfile` dependency (RUSTSEC-2025-0134); the HA peer TLS loader now uses rustls' built-in `pki_types` PEM parser.
- Refreshed `Cargo.lock` to the latest compatible dependency releases (`toml` 1.2.1, `rustls-webpki` 0.103.17, `rustls-pki-types` 1.16.0, and transitive updates).
- Docker builder image bumped to `rust:1.100-slim`.

### Fixed
- Fixed-width option parsers (DHCPv4 router/DNS/NTP, DHCPv6 option-request/DNS) now use `as_chunks`, satisfying the newer clippy lint; behavior is unchanged.

## [0.16.2] - 2026-09-14

### Changed
- Refreshed `Cargo.lock` to the latest compatible dependency releases (`rustls` 0.23.45, `tokio-rustls` 0.26.5, `toml` 1.1.6, `tower-http` 0.7.1, `crc32fast` 1.5.2, and transitive updates).

## [0.16.1] - 2026-08-25

### Changed
- Updated `base64` to 0.23.
- Refreshed `Cargo.lock` to the latest compatible dependency releases.

## [0.15.1] - 2026-07-25

### Changed
- Refreshed `Cargo.lock` to the latest compatible dependency releases.
- The crates.io package no longer bundles internal development files (`plan.md`, `docs/`, `bench/`, `.github/`).
- Benchmark harness now samples RSS over time as a memory-leak regression guard (development-only; not part of the shipped binary).

## [0.15.0] - 2026-07-10

### Added
- `[global] recv_buffer_bytes` — configurable DHCPv4/v6 receive socket buffer (`SO_RCVBUF`, default 4 MiB). Lets bursts such as boot storms (many clients powering on at once) queue in the kernel instead of overflowing the small default socket buffer and dropping requests. The granted size is logged on startup, and a warning is emitted when the kernel caps it below the request (raise `net.core.rmem_max` to grant more).

### Fixed
- **DHCPv4: replies no longer contend for inbound traffic in the receive `SO_REUSEPORT` group.** On non-FreeBSD the server used a dedicated `0.0.0.0:67` send socket, which joined the same `SO_REUSEPORT` group as the receive socket(s). The kernel's flow hash could then steer inbound broadcast requests to the send socket — which the server never reads — silently dropping them (non-deterministically, chosen per boot). Replies now come from each worker's own receive socket (correct source port 67, broadcast-capable); FreeBSD keeps its BPF/UDP sender.

### Changed
- Refreshed all dependencies to their latest compatible releases (`cargo update` / `cargo upgrade`).
- Formatted the entire codebase with `cargo fmt` and resolved `clippy` lints. The `dhcpv4_lease_stickiness` integration test now declares `required-features = ["test-helpers"]` so a bare `cargo test` compiles (matching `dhcpv4_relay_gates`).

## [0.13.2] - 2026-04-19

### Fixed
- **DHCPv4: cross-subnet MAC migration no longer hangs clients.** When a MAC with an active lease in subnet A was seen via a relay on subnet B (e.g., a VM whose NIC was moved to a different VLAN bridge), the server silently refused to offer a lease because the `max_leases_per_mac` cap counted the stale subnet-A lease. Clients had no feedback (no DHCPNAK) and DHCP would appear broken until the stale lease expired or an operator deleted it manually. The server now treats an active lease in a different subnet as stale on DISCOVER / REQUEST, releases it (lease store + allocator + WAL), and proceeds with normal allocation on the new subnet. (Fixes #63.)

## [0.13.0] - 2026-04-17

### Added
- Per-subnet `ntp = [...]` field — emits DHCP option 42 (NTP servers) on offers/acks/inform. Mirrors the existing `dns` field.
- Per-subnet `[[subnet.option]]` generic DHCP option override table. Each entry specifies a `code` plus exactly one of `ip` / `ips` / `string` / `u8` / `u16` / `u32` / `hex`. Enables setting any DHCPv4 option (e.g. TFTP 66, bootfile 67, WPAD 252, vendor 43) per subnet without a code change.
- Config-load validation for option overrides: reserved codes rejected (0, 1, 28, 50, 51, 53, 54, 55, 57, 58, 59, 82, 255), duplicates rejected, conflicts with typed `router`/`dns`/`domain`/`ntp` rejected, empty payloads rejected, hex decoded and length-bounded (≤255 bytes).
- (Fixes #60.)

## [0.12.5] - 2026-04-17

### Added
- **DHCPv4 relay agent support on FreeBSD** — a second per-worker receive
  socket on `0.0.0.0:67` is now opened alongside the existing broadcast
  socket so requests forwarded from a DHCP relay (`giaddr != 0`) are
  received and processed. Previously FreeBSD silently dropped these.
  (Fixes #57.)
- `[global] accept_relayed = true|false` — global kill-switch for relayed
  DHCP (default: `true`).
- `[[subnet]] trusted_relays = ["<ip>", ...]` — per-subnet whitelist of
  relay agent source IPs (default: empty = accept any relay).
- Prometheus metrics: `rdhcpd_dhcpv4_relayed_received_total` and
  `rdhcpd_dhcpv4_relayed_dropped_total{reason="..."}` with reasons
  `accept_relayed_disabled`, `bad_giaddr`, `untrusted_relay`, `rate_limit`.

### Security
- `giaddr` is validated against a bogon list (loopback, link-local,
  multicast, broadcast, class E, unspecified) before further processing.
- A per-relay-source rate limiter is applied to relayed traffic in
  addition to the existing per-MAC limiter.

### Changed (post-merge polish)
- Dedicated `relay_rate_limit_burst` / `relay_rate_limit_pps` (defaults 200 / 100.0) — the previous behavior reused per-MAC defaults which were too restrictive for a relay.
- Bad-giaddr and untrusted-relay drops now log at `debug!` (they fire before the per-relay rate limiter — counters remain authoritative).
- Malformed `trusted_relays` entries are now logged as warnings at startup instead of being silently dropped.

## [0.8.0] - 2026-03-29

### Added
- Full DHCPv4 server (RFC 2131/2132) with DORA state machine
- Full DHCPv6 server (RFC 8415) with IA_NA, IA_PD, relay support
- Active/Active HA with split-scope and failover state machine
- Raft HA with leader election and log replication
- mTLS for all HA peer communication (rustls)
- REST management API (axum) with lease/subnet CRUD
- Prometheus metrics endpoint
- DDNS integration (RFC 2136) with TSIG authentication
- Write-ahead log with CRC32 checksums for lease durability
- Bitmap allocator with O(1) free-IP lookup
- DashMap-backed lease store with atomic counters
- BTreeMap expiry queue for O(k) lease cleanup
- SO_REUSEPORT multi-core receive workers
- Per-client rate limiting (token bucket)
- MAC allow/deny lists
- SIGHUP config reload
- Systemd unit file with security hardening
- Docker image (FROM scratch, static musl binary)
- Health check endpoints (/health, /healthz)
- Benchmark suite with perfdhcp

### Performance
- 18,000 DORA/sec peak throughput
- 0.087ms average latency at sustained 1,000/sec
- 3.8 MB RSS with 20k active leases
- Zero-allocation hot path (Arc<str>, stack buffers, MacDisplay)
