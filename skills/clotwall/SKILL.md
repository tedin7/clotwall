---
name: clotwall
description: Use when installing, configuring, testing, or extending clotwall (tedin7/clotwall): Blood intrusion-prevention daemon replacing fail2ban with linear-time DFA regexes, nftables/iptables/dryrun backends, shadow mode, SQLite ban store, Prometheus metrics, and zero-lockout guardrails.
---

# clotwall

Fast, memory-safe intrusion-prevention daemon written in Blood 0.0.28 — linear-time DFA regex successor to fail2ban with atomic kernel nftables interval sets.

## Install

```sh
git clone https://github.com/tedin7/clotwall && cd clotwall && blood build --release
```

- **Repository:** https://github.com/tedin7/clotwall
- **Live demo & docs:** https://tedin7.github.io/clotwall/
- **Package name:** `clotwall (workspace: cw_core, cw_runtime, clotwall)`
- **Capabilities:** cw_core: caps: [] | cw_runtime & app: [.Clock, .Env, .Fs, .Net, .Process, .Random, .Scheduler, .Stdio]

## Quick API Map

| You need | You write |
| --- | --- |
| Validate merged TOML + fail2ban `jail.local` | `clotwall check-config` |
| Run read-only beside legacy fail2ban | `clotwall shadow && clotwall --addr 127.0.0.1:9192 status` |
| Replay a DFA jail filter offline | `clotwall test-filter sshd /var/log/auth.log` |
| Ban or unban a host/CIDR via loopback API | `clotwall ban sshd 203.0.113.42 3600` |
| Verify linear-time ReDoS resistance | `clotwall bench-redos` |
| Export Prometheus metrics | `clotwall metrics` |

## Key Exports

- `crates/core/engine.blood`: `Engine.new`, `record_failure`, `manual_ban`, `manual_unban`, `expire_due`, `snapshot`, `is_target_protected`
- `crates/core/filters.blood`: `expand_host_macro`, `builtin_patterns`, `compile_filter_for_jail`, `match_line_bytes`, `match_line`
- `crates/core/ip.blood`: `parse_ip_token`, `parse_cidr`, `cidr_normalize`, `subnet_of`, `cidr_contains`, `is_loopback`, `is_tailscale`, `default_safe_cidrs`

## Inspect Signatures & Verify

```sh
blood map --sig
blood check --all-errors
blood lint
BLOOD_NO_VERDICT_CACHE=1 blood test
```

## Docs

- `README.md` — full overview, examples, and limits
- `docs/ROADMAP.md` — current features and open expansion areas
- `SECURITY.md` — scope disclaimers and vulnerability reporting
- `llms.txt` — compact machine-readable index
