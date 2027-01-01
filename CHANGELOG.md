# Changelog — `clotwall`

All notable changes to this project will be documented in this file.

## [Unreleased]
- Added GitHub Pages interactive showcase (`index.html`, `site/headline.png`, `site/share.png`, `site/demo.mp4`).
- Added agent skill (`skills/clotwall/SKILL.md`), `AGENTS.md`, `SECURITY.md`, and `CHANGELOG.md`.

## [0.1.0]
- Initial Blood `0.0.28` three-member workspace (`cw_core`, `cw_runtime`, `clotwall`).
- Linear-time DFA regex filters, `/24` & `/48` subnet escalation, exponential backoff, cross-jail correlation, and zero-lockout guardrails.
- Atomic `nftables` interval/timeout sets plus `iptables` and `dryrun` backends, SQLite persistence, Prometheus `/metrics`, and `shadow` mode.
- 57 rootless unit/integration tests passing.
