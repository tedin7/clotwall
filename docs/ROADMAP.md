# Roadmap — `clotwall`

## What it does today (`v0.1.0`)

`clotwall` is a Blood `0.0.28` intrusion-prevention daemon structured as a three-member workspace (`cw_core` with `caps: []`, `cw_runtime`, and `clotwall` CLI):

- **Pure core (`cw_core`, `caps: []`):**
  - Linear-time DFA regex matching (`regex` package) with `<HOST>` macro expansion and built-in jail patterns (`crates/core/filters.blood`).
  - IPv4/IPv6 CIDR parsing, normalization, overlap checks, loopback and Tailscale detection (`crates/core/ip.blood`).
  - Merged `clotwall` TOML + fail2ban `jail.local`/`jail.d` INI configuration and validation (`crates/core/config.blood`).
  - Detection engine with exponential ban backoff, `/24` (IPv4) & `/48` (IPv6) subnet escalation, cross-jail correlation, zero-lockout guardrails, and `max_tracked_ips` memory bound (`crates/core/engine.blood`).
- **Runtime & CLI (`cw_runtime`, `app/main.blood`):**
  - Atomic `nftables` interval/timeout sets plus `iptables` and `dryrun` backends (`crates/runtime/firewall.blood`).
  - `journalctl` and file-tailing log sources (`crates/runtime/sources.blood`).
  - SQLite (`bsqlite`) persistence for active bans, offense history, and audit log (`crates/runtime/store.blood`).
  - Loopback HTTP control API serving `/status`, Prometheus `/metrics`, `/api/ban`, and `/api/unban` (`crates/runtime/server.blood`), plus rate-limited webhooks (`crates/runtime/webhook.blood`).
  - Subcommands: `daemon`, `shadow`, `status`, `metrics`, `ban`, `unban`, `test-filter`, `check-config`, `bench-redos`, `version`, `help`.
  - Hardened systemd unit at `packaging/clotwall.service` and annotated config at `clotwall.example.toml`.
- **Verification:** `57` rootless unit/integration tests passing under Blood `0.0.28` (`blood check --all-errors` and `BLOOD_NO_VERDICT_CACHE=1 blood test`). `blood lint` currently reports 53 pre-existing advice/warning findings.

## How we're expanding it

### Near-term

- **Clear pre-existing `blood lint` findings:** Fix the 53 existing `silent_catch`, `empty_catch_swallow`, `silent_try_discard`, `needless_clone`, `large_copy_struct`, `unused_needs`, and `swappable_str_params` findings so `blood lint` can be enabled as a strict CI gate.
- **Additional built-in jail filters:** Expand `builtin_patterns` in `crates/core/filters.blood` with curated, ReDoS-free rules and replay fixtures (e.g., `postfix`, `dovecot`, `recidive`, `traefik`, `caddy`, `haproxy`).
- **Structured `check-config` JSON & migration report:** Print a clear summary of effective fail2ban-inherited vs TOML-overridden values and warn on ignored/unsupported fail2ban directives.

### Medium-term

- **Webhook HMAC signing & retry backoff:** Add optional secret-header / HMAC-SHA256 signing and structured failure logging in `crates/runtime/webhook.blood`.
- **Read-only control-API auth & UDS listener:** Support optional Unix domain socket binding alongside loopback TCP for locked-down multi-user hosts.
- **Firewall drift reconciliation:** Periodically reconcile in-memory/SQLite active bans against live `nftables` set membership so external table flushes recover automatically.

### Longer-term

- **Expanded `bench/` parity suite:** Automate reproducible throughput/RSS/ReDoS comparisons against `fail2ban` across synthetic multi-gigabyte log corpora in `bench/`.
- **Hot config reload (`SIGHUP`):** Safely validate and swap jail filters and `ignoreip` allowlists without dropping active ban state or restarting log tailers.
