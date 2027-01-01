# Contributing to `clotwall`

Thank you for contributing! `clotwall` is an independent MIT-licensed intrusion-prevention daemon written in Blood.

## Prerequisites

- Blood `0.0.28` (`blood --version`)
- Clang 16+ (for native builds)

See [JOIN.md](JOIN.md) for install commands and the 1-line coding-agent prompt.

## Development Workflow

1. Fork and create a branch from `main`.
2. Keep pure logic inside `crates/core` (`cw_core`, `caps: []`) whenever possible.
3. Add rootless unit tests using `FirewallKind.Dryrun` and `Store.open_memory()`.
4. Run checks before opening a PR:
   ```sh
   blood check --all-errors
   BLOOD_NO_VERDICT_CACHE=1 blood test
   ```
   (`blood lint` currently has 53 pre-existing findings, so CI omits it until they are cleaned up — please run `blood lint` on any new/modified code to avoid adding warnings.)
5. Open a pull request describing the change, security/lockout implications, and test results.

## Conventions

- **Linear-time matching:** All log filters must compile through Blood's linear-time DFA `regex` package.
- **Anti-injection & guardrails:** Sanitize `nftables` identifiers via `sanitize_ident`, protect loopback/Tailscale/SSH/allowlist CIDRs, and keep the control API bound to loopback by default.
- **Test with `shadow` mode:** Never recommend untested firewall changes directly in enforcement mode.

## AI Assistance

AI-assisted contributions are welcome provided the author reviews the diff, verifies all checks pass, and documents any caveats clearly in the PR.
