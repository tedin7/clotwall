<p align="center">
  <a href="https://tedin7.github.io/clotwall/">
    <img src="site/headline.png" alt="clotwall — Linear-time DFA intrusion-prevention daemon written in Blood 0.0.28 with atomic kernel nftables interval sets" width="800">
  </a>
</p>

<p align="center">
  <strong>2–5 MB RSS, linear-time DFA, atomic nftables.</strong><br>
  Memory-safe intrusion-prevention daemon written in Blood 0.0.28 — drop-in successor to legacy Python <code>fail2ban</code>.
</p>

<p align="center">
  <a href="https://tedin7.github.io/clotwall/"><strong>Live Site &amp; Demo</strong></a> &middot;
  <a href="https://github.com/tedin7/clotwall/actions/workflows/ci.yml">CI</a> &middot;
  <a href="docs/ROADMAP.md">Roadmap</a> &middot;
  <a href="#limitations">Limitations</a> &middot;
  <a href="CONTRIBUTING.md">Contributing</a> &middot;
  <a href="SECURITY.md">Security</a> &middot;
  <a href="llms.txt">llms.txt</a>
</p>

<p align="center">
  <a href="https://github.com/tedin7/clotwall/actions/workflows/ci.yml"><img src="https://github.com/tedin7/clotwall/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-22c55e.svg" alt="License: MIT"></a>
  <a href="llms.txt"><img src="https://img.shields.io/badge/Blood-0.0.28-ef4444.svg" alt="Blood 0.0.28"></a>
  <a href="https://github.com/tedin7/clotwall/issues"><img src="https://img.shields.io/github/issues/tedin7/clotwall" alt="Open issues"></a>
</p>

<p align="center">
  <a href="https://tedin7.github.io/clotwall/"><picture><source srcset="site/demo.webp" type="image/webp"><img src="site/headline.png" width="800" alt="clotwall animated demo: sshd log line matched by linear-time DFA and enforced via nftables interval set"></picture></a>
</p>

> [!WARNING]
> **Pre-1.0 (`v0.1.0`) notice:** Run `clotwall shadow` side-by-side with `fail2ban` to verify rule parity before switching enforcement. The repo ships a reproducible 1M-line corpus suite in `bench/`, but does not yet commit cross-language throughput result JSON. Built-in `blood lint` currently reports 53 pre-existing advice/warning findings (tracked in open issues; CI gates on `blood check --all-errors` and `BLOOD_NO_VERDICT_CACHE=1 blood test`).

## Install

```sh
git clone https://github.com/tedin7/clotwall && cd clotwall && blood build --release
```

## You Need | You Write

| You need | You write |
| --- | --- |
| Validate merged TOML + fail2ban `jail.local` | `clotwall check-config` |
| Run read-only beside legacy fail2ban | `clotwall shadow && clotwall --addr 127.0.0.1:9192 status` |
| Replay a DFA jail filter offline | `clotwall test-filter sshd /var/log/auth.log` |
| Ban or unban a host/CIDR via loopback API | `clotwall ban sshd 203.0.113.42 3600` |
| Verify linear-time ReDoS resistance | `clotwall bench-redos` |
| Export Prometheus metrics | `clotwall metrics` |

## Agent Skill

```sh
npx skills add tedin7/clotwall
```

## Help Build It

Pick a scoped task from [open issues](https://github.com/tedin7/clotwall/issues) or paste into your coding agent:

```text
Clone https://github.com/tedin7/clotwall, read AGENTS.md and JOIN.md, pick an open issue, and run blood check --all-errors and BLOOD_NO_VERDICT_CACHE=1 blood test before opening a PR.
```

---

## Architecture

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="site/flow-dark.svg">
    <img src="site/flow-light.svg" width="800" alt="Three-step clotwall pipeline: SSH and HTTP logs to pure cw_core linear-time DFA engine to atomic nftables and iptables interval sets">
  </picture>
</p>

## Why clotwall over legacy fail2ban

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="site/bench-dark.svg">
    <img src="site/bench-light.svg" width="800" alt="Documented memory footprint (2-5 MB RSS vs 40-100+ MB Python fail2ban) and O(n) DFA / O(1) nftables properties">
  </picture>
</p>

| Capability | legacy fail2ban | clotwall |
|---|---|---|
| Regex engine | Backtracking Python `re` (ReDoS-prone) | Linear-time DFA regex (immune to catastrophic backtracking) |
| Firewall enforcement | Per-IP shell calls / slow chain scans | Kernel `nftables` interval + timeout sets (atomic O(1) lookup) |
| Botnet mitigation | Manual single-IP bans only | Automatic `/24` (IPv4) & `/48` (IPv6) subnet escalation |
| Repeat offenders | Separate recidive jail hacks | Built-in exponential backoff (`bantime_increment`, `bantime_factor`, `bantime_maxtime_s`) |
| Cross-jail awareness | Isolated per-jail tracking | Multi-jail cross-correlation escalation |
| Lockout protection | Manual `ignoreip` lists | Zero-lockout guardrails (Tailscale, active SSH client, RFC/allowlist CIDRs) |
| Observability | Log parsing / CLI polling | Built-in Prometheus `/metrics`, JSON `/status`, rate-limited webhook alerts |
| Migration | N/A | Drop-in `jail.local` + `jail.d` INI compatibility & live read-only `shadow` mode |
| Typical footprint | ~40–100+ MB Python RSS | ~2–5 MB RSS (`MemoryMax=64M` systemd cap) |

## Quick Start

1. Copy the example configuration (uses RFC 5737 documentation ranges only):

   ```sh
   sudo mkdir -p /etc/clotwall
   sudo cp clotwall.example.toml /etc/clotwall/config.toml
   ```

2. Validate merged `clotwall` TOML and existing `/etc/fail2ban/jail.{local,d}` settings:

   ```sh
   clotwall check-config
   ```

3. Run in read-only `shadow` mode side-by-side with `fail2ban` to verify parity before switching:

   ```sh
   clotwall shadow
   clotwall --addr 127.0.0.1:9192 status
   ```

4. Install and start the hardened systemd unit:

   ```sh
   sudo cp packaging/clotwall.service /etc/systemd/system/clotwall.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now clotwall
   ```

## CLI Reference

```text
clotwall [OPTIONS] <COMMAND> [ARGS...]
```

### Subcommands

- `daemon` — Run the enforcement daemon (default when `--daemon` is passed).
- `shadow` — Run in read-only parity mode (`shadow_mode = true`, `firewall = dryrun`, default bind `127.0.0.1:9192`).
- `status [--json]` — Query live daemon `GET /status` and print a summary or raw JSON.
- `metrics` — Query live daemon `GET /metrics` in Prometheus exposition format.
- `ban <jail> <ip-or-cidr> [duration_s]` — Ban a host or CIDR via `POST /api/ban` (URL-encodes `/` and `:`).
- `unban <jail> <ip-or-cidr>` — Unban a host or CIDR via `POST /api/unban`.
- `test-filter <jail> <log-file>` — Replay a jail filter offline against any log file.
- `check-config` — Load and validate merged TOML + fail2ban INI configuration.
- `bench-redos` — Run the linear-time ReDoS and anti-IP-injection self-benchmark.
- `version` / `--version` / `-V` — Print version and exit.
- `help` / `--help` / `-h` — Print usage information and exit.

### Global Options

- `--config <path>` — TOML config path (default: `/etc/clotwall/config.toml`).
- `--fail2ban-jail-local <path>` — fail2ban `jail.local` path (default: `/etc/fail2ban/jail.local`).
- `--fail2ban-jail-d <dir>` — fail2ban `jail.d` directory (default: `/etc/fail2ban/jail.d`).
- `--no-fail2ban-compat` — Disable reading `/etc/fail2ban/*`.
- `--addr <host:port>` — Override HTTP API/metrics bind address (default: `127.0.0.1:9191`).
- `--db <path>` — Override SQLite state database path.
- `--firewall <nftables|iptables|dryrun>` — Override firewall enforcement backend.

## Configuration

See [clotwall.example.toml](clotwall.example.toml) for a documented template covering global guardrails, `nftables` settings, webhook alerts, Prometheus metrics, and per-jail escalation options.

## Limitations

What `clotwall` does **not** do today, and when to use an established alternative instead:

- **Pre-1.0 ecosystem & smaller jail catalog:** `clotwall` is at `v0.1.0` with a focused set of built-in filters. If you need dozens of battle-tested, community-maintained service filters out of the box, use **[fail2ban](https://github.com/fail2ban/fail2ban)** (or run `clotwall shadow` first to validate parity).
- **No distributed threat-intel mesh or WAF:** `clotwall` protects a single Linux host from log-based abuse. If you need collaborative IP reputation feeds, appsec/WAF rules, or multi-node bouncers, use **[CrowdSec](https://www.crowdsec.net/)**.
- **No hot reload (`SIGHUP`) or firewall drift reconciliation yet:** Changing jail configs requires a daemon restart, and external `nftables` table flushes are not yet automatically reconciled (both are on [docs/ROADMAP.md](docs/ROADMAP.md)).
- **No committed throughput benchmark JSON yet:** The `bench/` directory provides a reproducible 1M-line OpenSSH 9.8+ and ReDoS corpus suite, while README footprint numbers (`~2–5 MB RSS` vs `~40–100+ MB`) are typical documented ranges capped by `MemoryMax=64M` in systemd.
- **53 pre-existing `blood lint` findings:** Tracked in open issues; CI enforces `blood check --all-errors` and `BLOOD_NO_VERDICT_CACHE=1 blood test` (57 rootless tests).

## Security & License

`clotwall` runs under a hardened systemd unit (`NoNewPrivileges=yes`, `ProtectSystem=strict`, minimal capabilities `CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH`, `MemoryMax=64M`, `CPUQuota=20%`) and keeps the control API bound to loopback (`127.0.0.1`) by default.

Licensed under the [MIT License](LICENSE).
