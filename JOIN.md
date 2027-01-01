# Join `tedin7/clotwall`

Welcome — `clotwall` is a fast, memory-safe intrusion-prevention daemon written in Blood 0.0.28: linear-time DFA regex log matching, kernel `nftables` interval sets, automatic `/24` & `/48` subnet escalation, SQLite persistence, Prometheus `/metrics`, and fail2ban `jail.{local,d}` compatibility.

## 1-Line Coding-Agent Prompt

Copy and paste this into Claude Code, Codex, Antigravity, OpenCode, or another coding agent:

```text
Clone https://github.com/tedin7/clotwall, read JOIN.md, docs/ROADMAP.md, and llms.txt, pick an open `good first issue` or `help wanted` issue (or ask me which one), preserve linear-time regex matching and zero-lockout guardrails, verify with `blood check --all-errors && BLOOD_NO_VERDICT_CACHE=1 blood test`, and prepare a PR.
```

## Local Setup (Blood 0.0.28)

```sh
curl -fsSL https://github.com/anomalyco/blood/releases/download/v0.0.28/blood-0.0.28-linux-x86_64.tar.gz -o /tmp/blood.tar.gz
echo "6722f48ec0407017595c0539682077132385607710f1657e3766884a6483365b  /tmp/blood.tar.gz" | sha256sum -c -
mkdir -p "$HOME/.blood" && tar -xzf /tmp/blood.tar.gz -C "$HOME/.blood" --strip-components=1
export PATH="$HOME/.blood/bin:$PATH"
blood --version
```

Use `blood guide` for syntax/ownership rules and `blood guide std` for standard library signatures.

## Verify Before Opening a PR

```sh
git clone https://github.com/tedin7/clotwall
cd clotwall
blood check --all-errors
BLOOD_NO_VERDICT_CACHE=1 blood test
```

> Note: `blood lint` currently reports 53 pre-existing advice/warning findings (tracked in open issues), so CI runs `blood check --all-errors` and `BLOOD_NO_VERDICT_CACHE=1 blood test`. Avoid introducing new lint warnings in files you edit.

## Code Map

| Package / File | Responsibility |
| --- | --- |
| `crates/core/types.blood` | `GlobalConfig`, `JailConfig`, `Cidr`, `BanRecord`, `EngineAction`, `EngineSnapshot`, `FilterMatch` |
| `crates/core/ip.blood` | IP/CIDR parsing, normalization, overlap checks, loopback & Tailscale detection |
| `crates/core/config.blood` | TOML config loader, fail2ban `jail.local`/`jail.d` INI compatibility, duration parser, validation |
| `crates/core/filters.blood` | `<HOST>` macro expansion, built-in jail patterns, linear-time DFA regex compilation & matching |
| `crates/core/engine.blood` | Detection engine, exponential backoff, `/24` & `/48` subnet escalation, cross-jail correlation, zero-lockout checks |
| `crates/runtime/firewall.blood` | `nftables`, `iptables`, and `dryrun` script/command backends |
| `crates/runtime/sources.blood` | `journalctl` and file-tailing log sources |
| `crates/runtime/store.blood` | SQLite (`bsqlite`) state persistence for bans, offense history, and audit trail |
| `crates/runtime/server.blood` | Loopback HTTP API (`/status`, `/metrics`, `/api/ban`, `/api/unban`) |
| `crates/runtime/webhook.blood` | Rate-limited ban & escalation webhook dispatcher |
| `crates/runtime/daemon.blood` | Daemon loop, `shadow` mode, `test-filter`, `bench-redos`, SSH client auto-protection |
| `app/main.blood` | CLI entry point |

## PR Rules

- Keep `cw_core` at `caps: []` so parsing, IP logic, filters, and engine decisions remain pure and unit-testable.
- Never replace linear-time DFA matching with backtracking regexes.
- Preserve zero-lockout protections (loopback, Tailscale, active SSH client, `ignoreip` CIDRs) and safe `nftables` identifier sanitization.
- Keep default tests rootless using `dryrun` firewall mode and in-memory SQLite.
